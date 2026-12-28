package itest

import "core:fmt"
import "core:slice"
import "core:strings"
import "core:time"
import "elodin:cache"
import "elodin:config"
import "elodin:dns"
import "elodin:server"
import "elodin:testkit"

/*
Wire-level coverage.

Every captured fixture is replayed through the server and compared byte for byte
with what the mock sent, ignoring only the transaction ID. That is the strongest
statement available about "answers all kinds of DNS requests": whatever a real
resolver produced reaches the client unaltered, including compression pointers,
DNSSEC records and types the codec has no case for.
*/

/*
A TXT record whose RDATA is nothing but length bytes of zero.

The shape from issue #351: a `<character-string>` may be zero bytes long, so one
wire byte is one whole string, and 65,000 of them are well formed and legal.
The decoder counts them off the wire and allocates the list once (#351); a
doubling `[dynamic]string` under the arena a request is served from would cost
32 times the record's own length. What this checks is that counting them does
not change what comes back - the record has to survive the
trip byte for byte, and `fit_response` has to still be able to read it.
*/
@(private = "file")
EMPTY_STRINGS_COUNT :: 65000

@(private = "file")
empty_character_strings_answer :: proc(name: string, allocator := context.allocator) -> []u8 {
	strs := make([]string, EMPTY_STRINGS_COUNT, context.temp_allocator)
	// RD is echoed from the query, as an upstream does: the bit is the client's,
	// and the byte-for-byte check below would otherwise read it as a change.
	return encode_reply(name, .TXT, {answer = []dns.Record{{name = name, type = .TXT, class = .IN, ttl = 300, data = dns.Rdata_TXT{strings = strs}}}}, allocator)
}

@(private = "file")
GROWING_QNAME :: "srvgrow.wire.test."
@(private = "file")
GROWING_SRVS :: 3200

/*
An SRV answer near 64 KiB whose re-encode does not fit a stream message.

Every owner and every target is a pointer at the question name, so each record
is 20 bytes as sent and 37 once the encoder writes the target in full, as it
writes every SRV target. The OPT record is followed by an A record, so taking
it out for a client that asked without EDNS has to decode and encode the whole
message again rather than cut bytes off the end.
*/
@(private = "file")
growing_srv_answer :: proc(allocator := context.allocator) -> []u8 {
	buf := make([dynamic]u8, 0, dns.MAX_MESSAGE, allocator)
	append(&buf, 0, 0, 0x81, 0x80, 0, 1, u8(GROWING_SRVS >> 8), u8(GROWING_SRVS & 0xff), 0, 0, 0, 2)
	append(&buf, 7, 's', 'r', 'v', 'g', 'r', 'o', 'w', 4, 'w', 'i', 'r', 'e', 4, 't', 'e', 's', 't', 0, 0, 33, 0, 1)
	for _ in 0 ..< GROWING_SRVS {
		// owner, SRV IN, TTL 300, RDLENGTH 8, priority 1 weight 1 port 53, target
		append(&buf, 0xc0, 0x0c, 0, 33, 0, 1, 0, 0, 1, 0x2c, 0, 8, 0, 1, 0, 1, 0, 53, 0xc0, 0x0c)
	}
	append(&buf, 0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0)
	append(&buf, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 1, 0x2c, 0, 4, 192, 0, 2, 1)
	return buf[:]
}

/*
A reply whose names cost a whole reading's budget, out of a few kilobytes.

Issue #298's shape - MX records whose owner and exchange are both two-byte
pointers at one 255-octet name of unprintable octets - built onto the question
the client asked, so the upstream's answer matches the query that went out.

The point of it here is issue #354: those expansions are bounded by a
per-request counter rather than each reading's, and a reply that spends what a
single reading may spend is still a reply this server forwards. That is the
failure mode a per-request budget invites - one made too tight refuses answers
nobody had a quarrel with - and the only way to see it is through the whole
server. `extra` is how many records it carries past that.
*/
@(private = "file")
name_bomb_answer :: proc(query: []u8, allocator := context.allocator, extra := 0) -> []u8 {
	long: [256]u8
	at := 0
	for l in ([]int{63, 63, 63, 61}) {
		long[at] = u8(l)
		at += 1
		for _ in 0 ..< l {
			long[at] = 0x01
			at += 1
		}
	}
	long[at] = 0
	at += 1
	// What it costs once escaped, read rather than written down.
	owner, _, derr := dns.decode_name(long[:at], 0, context.temp_allocator)
	if derr != .None {
		return nil
	}

	out := make([dynamic]u8, 0, 8192, allocator)
	append(&out, ..query)
	out[2] |= 0x80 // QR
	out[3] |= 0x80 // RA
	// The first record's owner is the long name itself, written out here for
	// every record after it to point at.
	long_at := u16(len(out))
	append(&out, ..long[:at])
	append(&out, 0, u8(dns.Type.MX), 0, u8(dns.Class.IN))
	append(&out, 0, 0, 0x0e, 0x10)
	append(&out, 0, 4, 0, 10)
	append(&out, 0xc0 | u8(long_at >> 8), u8(long_at))

	count := 1
	for count * 2 * len(owner) <= dns.NAME_BUDGET + extra * 2 * len(owner) {
		append(&out, 0xc0 | u8(long_at >> 8), u8(long_at))
		append(&out, 0, u8(dns.Type.MX), 0, u8(dns.Class.IN))
		append(&out, 0, 0, 0x0e, 0x10)
		append(&out, 0, 4, 0, 10)
		append(&out, 0xc0 | u8(long_at >> 8), u8(long_at))
		count += 1
	}
	out[6], out[7] = u8(count >> 8), u8(count)
	return out[:]
}

@(private = "file")
FLAT_QNAME :: "flat.wire.test."

// An answer with no OPT record and no name compression, as an upstream that
// does neither sends one.
@(private = "file")
flat_answer :: proc(allocator := context.allocator) -> []u8 {
	m := dns.Message {
		question = []dns.Question{{name = FLAT_QNAME, type = .A, class = .IN}},
		answer   = []dns.Record {
			{name = FLAT_QNAME, type = .A, class = .IN, ttl = 300, data = dns.Rdata_A{addr = {192, 0, 2, 7}}},
			{name = FLAT_QNAME, type = .A, class = .IN, ttl = 300, data = dns.Rdata_A{addr = {192, 0, 2, 8}}},
		},
	}
	m.flags.qr = true
	m.flags.rd = true
	m.flags.ra = true
	wire, _, err := dns.encode_message(m, allocator, compress = false)
	if err != .None {
		return nil
	}
	return wire
}

@(private = "file")
HEADER_POINTER_QNAME :: "headptr.wire.test."

// The question, then one A record whose owner is the question's labels ended by
// a compression pointer to offset 11 - ARCOUNT's low byte, a zero octet while
// ARCOUNT is zero, so the owner reads as the question's name until it is not.
@(private = "file")
header_pointer_answer :: proc(allocator := context.allocator) -> []u8 {
	msg := make([dynamic]u8, allocator)
	append(&msg, 0, 0, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0)
	append(&msg, 7, 'h', 'e', 'a', 'd', 'p', 't', 'r', 4, 'w', 'i', 'r', 'e', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1)
	append(&msg, 7, 'h', 'e', 'a', 'd', 'p', 't', 'r', 4, 'w', 'i', 'r', 'e', 4, 't', 'e', 's', 't', 0xc0, 11)
	append(&msg, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 9)
	return msg[:]
}

@(private = "file")
OVER_POINTER_QNAME :: "overptr.wire.test."

// The question, an A record at it ending in the octet 2, and a second A record
// whose owner points at that octet: a label of two octets, the pointer itself,
// ended by the zero that starts its type. The labels run over the pointer that
// led to them, so they are no prior occurrence of a name (issue #886).
@(private = "file")
over_pointer_answer :: proc(allocator := context.allocator) -> []u8 {
	msg := make([dynamic]u8, allocator)
	append(&msg, 0, 0, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0)
	append(&msg, 7, 'o', 'v', 'e', 'r', 'p', 't', 'r', 4, 'w', 'i', 'r', 'e', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1)
	append(&msg, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 2)
	two := len(msg) - 1
	append(&msg, 0xc0, u8(two), 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 9)
	return msg[:]
}

@(private = "file")
TTL_POINTER_QNAME :: "ttlptr.wire.test."

/*
The question, then a record of `type` at it whose RDATA is `head` and a pointer
to the third octet of its own TTL, 354: a label of one octet there, `b`, ended by
RDLENGTH's high octet, until the TTL is counted down (issue #892). The TTL is
under the default `max_ttl`, so it is not rewritten ahead of the decode. For A
the record is a CNAME, with an A record behind it whose owner points at that
target.
*/
@(private = "file")
ttl_pointer_answer :: proc(type: dns.Type, head: []u8, allocator := context.allocator) -> []u8 {
	msg := make([dynamic]u8, allocator)
	append(&msg, 0, 0, 0x81, 0x80, 0, 1, 0, 2 if type == .A else 1, 0, 0, 0, 0)
	append(&msg, 6, 't', 't', 'l', 'p', 't', 'r', 4, 'w', 'i', 'r', 'e', 4, 't', 'e', 's', 't', 0, 0, u8(type), 0, 1)
	append(&msg, 0xc0, dns.HEADER_SIZE, 0, u8(dns.Type.CNAME if type == .A else type), 0, 1)
	ttl := len(msg)
	append(&msg, 0, 0, 1, 'b', 0, u8(len(head) + 2))
	append(&msg, ..head)
	target := len(msg)
	append(&msg, 0xc0, u8(ttl + 2))
	if type == .A {
		append(&msg, 0xc0, u8(target), 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 192, 0, 2, 9)
	}
	return msg[:]
}

@(private = "file")
OVER_BUDGET_QNAME :: "overbudget.wire.test."

@(private = "file")
config_passthrough :: proc(udp_port, upstream_port: int, cache := "{ enabled: false }") -> string {
	return base_config(
		udp_port,
		upstream_at(upstream_port),
		tcp = tcp_at(udp_port),
		timeout = "3s",
		cache = cache,
	)
}

run_wire_cases :: proc(r: ^Runner) {
	start_case(r, "harness: a reply the helpers cannot decode fails the case")
	{
		/*
		Twelve bytes that parse as a header and cannot decode as a message: the
		header claims one answer record and the record is not there.

		Every helper fails the case on bytes it cannot decode. Reported as "the
		thing you asked about is absent", they are exactly what a negative
		assertion wants to hear, so a case would go green on bytes nothing read. A scratch runner collects the
		failures instead of this case taking them.
		*/
		bad := []u8{0x12, 0x34, 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0}

		scratch: Runner
		defer {
			for f in scratch.failures {
				delete(f)
			}
			delete(scratch.failures)
		}

		answer_has_type(&scratch, bad, u16(dns.Type.A))
		answer_addresses(&scratch, bad)
		first_cname_or_name(&scratch, bad)
		min_answer_ttl(&scratch, bad)
		find_cookie(&scratch, bad)
		find_padding(&scratch, bad)
		find_keepalive(&scratch, bad)
		check_eq_int(r, len(scratch.failures), 7, "helpers that refused an undecodable reply")

		// And the header reader, whose zero value reads as NOERROR. It fails the
		// case and still hands the zeros back, which is why a case that counts
		// what it reads needs a length guard of its own; assert both halves,
		// since the second is what `cases_queryid.odin` defends against.
		short := parse_header(&scratch, bad[:8])
		check_eq_int(r, len(scratch.failures), 8, "a reply too short for a header also fails")
		check(r, short == Header{}, "a header read from too few bytes is not zeroed")
	}
	end_case(r)

	start_case(r, "harness: a setup failure after a case names that case")
	{
		/*
		A case name is often built in the temporary arena, which `end_case`
		frees, and a group's setup failing before its first case is reported
		after the case before it. The runner keeps its own copy of the name: the
		caller's is overwritten here as the arena's next user would.
		*/
		scratch: Runner
		defer {
			for f in scratch.failures {
				delete(f)
			}
			delete(scratch.failures)
			delete(scratch.current)
		}
		name := fmt.tprintf("wire: %s", "the case before")
		start_case(&scratch, name)
		// As `end_case` leaves it, without freeing the arena under this case.
		scratch.in_case = false
		slice.fill(transmute([]u8)name, 'x')
		fail(&scratch, "the next group's server never became ready")
		check(
			r,
			len(scratch.failures) == 1 && strings.contains(scratch.failures[0], `after "wire: the case before"`),
			"the setup failure reads %v",
			scratch.failures[:],
		)
	}
	end_case(r)

	start_case(r, "harness: a signal mask is read as hex digits and nothing else")
	{
		Mask :: struct {
			text: string,
			n:    u64,
			ok:   bool,
		}
		masks := [?]Mask {
			{text = "0000000000004003", n = 0x4003, ok = true},
			{text = "fffffffffffffffF", n = max(u64), ok = true},
			{text = "", ok = false},
			{text = "+4003", ok = false},
			{text = "40_03", ok = false},
			{text = "0x4003", ok = false},
			{text = "10000000000000000", ok = false},
		}
		for m in masks {
			n, ok := parse_hex_u64(m.text)
			check(r, ok == m.ok && (!ok || n == m.n), "%q read as %x (ok: %v), want %x (ok: %v)", m.text, n, ok, m.n, m.ok)
		}
	}
	end_case(r)

	start_case(r, "harness: a header search folds ASCII case and nothing else")
	{
		Search :: struct {
			head:   string,
			needle: string,
			found:  bool,
		}
		searches := [?]Search {
			{head = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n", needle = "content-type: TEXT", found = true},
			{head = "Vary: accept", needle = "Vary: accept", found = true},
			{head = "Vary: accept", needle = "accepts", found = false},
			{head = "x", needle = "", found = true},
			// U+212A, the Kelvin sign, lowers to `k` in Unicode, never in a header name.
			{head = "Content-Length: 2\r\nX-\u212aey: 1", needle = "x-key", found = false},
		}
		for f in searches {
			check(r, header_contains(f.head, f.needle) == f.found, "%q in %q: want found %v", f.needle, f.head, f.found)
		}
	}
	end_case(r)

	upstream_port := next_port(r)
	mock := mock_make("wire", upstream_port)

	// Every fixture is registered, so one server serves them all.
	for f in FIXTURES {
		mock_reply(mock, f.qname, f.qtype, testkit.unhex(f.response, context.allocator))
	}
	// Too large for any UDP reply, so the mock answers TC over UDP and serves
	// the record itself when elodin comes back over TCP - the way an upstream
	// with a big answer actually behaves.
	empty_strings := empty_character_strings_answer("manystrings.wire.test.")
	defer delete(empty_strings)
	if empty_strings == nil {
		fail(r, "cannot build the empty-character-string answer")
		return
	}
	mock_truncate_udp(mock, "manystrings.wire.test.", u16(dns.Type.TXT), empty_strings)
	growing := growing_srv_answer()
	defer delete(growing)
	mock_truncate_udp(mock, GROWING_QNAME, u16(dns.Type.SRV), growing)

	bomb_query := build_query("namebomb.wire.test.", u16(dns.Type.MX), id = 0x5151, allocator = context.allocator)
	defer delete(bomb_query)
	name_bomb := name_bomb_answer(bomb_query)
	defer delete(name_bomb)
	if name_bomb == nil {
		fail(r, "cannot build the name-bomb answer")
		return
	}
	mock_reply(mock, "namebomb.wire.test.", u16(dns.Type.MX), name_bomb)
	// The same records past a reading's budget, for the cached server below.
	over_query := build_query(OVER_BUDGET_QNAME, u16(dns.Type.MX), id = 0x5252, allocator = context.allocator)
	defer delete(over_query)
	over_bomb := name_bomb_answer(over_query, extra = 1)
	defer delete(over_bomb)
	if over_bomb == nil {
		fail(r, "cannot build the over-budget answer")
		return
	}
	mock_truncate_udp(mock, OVER_BUDGET_QNAME, u16(dns.Type.MX), over_bomb)

	flat := flat_answer(context.allocator)
	defer delete(flat)
	if flat == nil {
		fail(r, "cannot build the uncompressed answer")
		return
	}
	mock_reply(mock, FLAT_QNAME, u16(dns.Type.A), flat)
	header_pointer := header_pointer_answer(context.allocator)
	defer delete(header_pointer)
	mock_reply(mock, HEADER_POINTER_QNAME, u16(dns.Type.A), header_pointer)
	over_pointer := over_pointer_answer(context.allocator)
	defer delete(over_pointer)
	mock_reply(mock, OVER_POINTER_QNAME, u16(dns.Type.A), over_pointer)
	ttl_owner := ttl_pointer_answer(.A, {}, context.allocator)
	defer delete(ttl_owner)
	mock_reply(mock, TTL_POINTER_QNAME, u16(dns.Type.A), ttl_owner)
	ttl_exchange := ttl_pointer_answer(.MX, {0, 10}, context.allocator)
	defer delete(ttl_exchange)
	mock_reply(mock, TTL_POINTER_QNAME, u16(dns.Type.MX), ttl_exchange)

	if !mock_start_or_skip(r, mock, "wire") {
		return
	}
	defer mock_stop(mock)

	udp_port := next_port(r)
	srv, ok := start_server(r, Server_Options{config = config_passthrough(udp_port, upstream_port), udp_port = udp_port, tcp_port = udp_port})
	if !ok {
		return
	}
	defer stop_server(&srv)

	for f in FIXTURES {
		expected := testkit.unhex(f.response)

		// Large answers cannot come back over UDP without EDNS, so those
		// fixtures are checked on TCP where the framing has room.
		use_tcp := len(expected) > dns.MAX_UDP_SIZE

		start_case(r, fmt.tprintf("wire: %s (%s, %d bytes%s)", f.key, f.qname, len(expected), ", tcp" if use_tcp else ""))
		{
			query := testkit.unhex(f.query)
			// Use a distinct ID so ID rewriting is exercised.
			query[0], query[1] = 0x7a, 0x5c

			// The clock either side of the exchange: elodin read it between the two.
			before := u32(time.time_to_unix(time.now())) // lint:allow wall-clock: an RRSIG expiration is an instant on it
			res := use_tcp ? query_tcp(udp_port, query) : query_udp(udp_port, query)
			after := u32(time.time_to_unix(time.now())) // lint:allow wall-clock: an RRSIG expiration is an instant on it
			if check(r, res.ok, "no response") {
				h := parse_header(r, res.wire)
				check(r, h.id == 0x7a5c, "transaction ID: got %04x, want 7a5c", h.id)
				check_eq_int(r, h.ancount, f.ancount, "answer count")
				check_eq_int(r, h.rcode, f.rcode, "rcode")

				/*
				Byte-for-byte, ignoring the ID we deliberately changed and the
				AD bit we deliberately do not pass on.

				This server is configured without DNSSEC, so it authenticated
				nothing and has no business repeating an upstream's claim that
				it did. The bit is checked on its own below; everything else
				still has to arrive exactly as the upstream sent it.
				*/
				want := expected
				want[3] &~= 0x20
				// An RRset whose TTLs arrive unequal leaves at its lowest (RFC
				// 2181 section 5.2): a fixture taken from the wild may hold one.
				// The cache is off here, so the ceiling is `dns.TTL_CAP`.
				dns.cap_ttls(want, dns.TTL_CAP)
				/*
				And the TTLs a signed answer may not be told past its RRSIGs
				(RFC 4034 section 3.1.5, issue #165). Elodin read the clock
				somewhere between `before` and `after`, which can straddle a
				second while a fixture's signatures have fewer seconds left than
				its TTLs, so the payload matches the cap at one of the two.
				*/
				want_late := make([]u8, len(want), context.temp_allocator)
				copy(want_late, want)
				if left, signed := dns.signatures_lapse(want, before); signed {
					dns.cap_ttls(want, left)
					late, _ := dns.signatures_lapse(want_late, after)
					dns.cap_ttls(want_late, late)
				}
				if check(r, len(res.wire) == len(expected), "length: got %d, want %d", len(res.wire), len(expected)) {
					check(
						r,
						slice.equal(res.wire[2:], want[2:]) || slice.equal(res.wire[2:], want_late[2:]),
						"payload differs from what the upstream sent",
					)
					check(
						r,
						res.wire[3] & 0x20 == 0,
						"the upstream's AD bit was forwarded by a server that validates nothing",
					)
				}

				// The decoder must also be able to read it back.
				_, derr := dns.decode_message(res.wire, context.temp_allocator)
				check(r, derr == .None, "the response does not decode: %v", derr)
			}
		}
		end_case(r)
	}

	start_case(r, "wire: a reply that spends a reading's name budget is still forwarded")
	{
		/*
		Issue #354: what one request may take out of its arena is bounded by a
		per-request counter across every reading it makes. A reply that spends
		what a single reading is allowed is far under that, so it goes to the
		client byte for byte, since nothing here reads
		its answer section and nothing rebuilds it. The `manystrings` case above
		is the same statement for the other end of the expansion: a full-length
		TXT record of empty character-strings, which is a megabyte of `string`
		headers a reading, has to survive the trip too.

		Over TCP because it is several kilobytes, and without EDNS: the same
		reply over UDP is `fit_response`'s problem, which `resolver.odin` argues
		on its own.
		*/
		res := query_tcp(udp_port, bomb_query)
		if check(r, res.ok, "no response to a reply that spends a name budget") {
			h := parse_header(r, res.wire)
			check(r, h.id == 0x5151, "transaction ID: got %04x, want 5151", h.id)
			check_eq_int(r, h.rcode, 0, "rcode")
			if check(
				r,
				len(res.wire) == len(name_bomb),
				"length: got %d, want %d",
				len(res.wire),
				len(name_bomb),
			) {
				// A copy: the mock's threads read `name_bomb` as its reply.
				want := slice.clone(name_bomb, context.temp_allocator)
				want[3] &~= 0x20
				check(r, slice.equal(res.wire[2:], want[2:]), "payload differs from what the upstream sent")
			}
		}

		// And the server is still answering afterwards: the reply cost it a
		// bounded amount of arena and nothing that outlives the request.
		f := fixture("a")
		after := query_udp(udp_port, testkit.unhex(f.query))
		check(r, after.ok, "the server stopped answering after a name bomb")
	}
	end_case(r)

	start_case(r, "wire: DNSSEC records survive with the DO bit set")
	{
		f := fixture("dnssec_a")
		query := testkit.unhex(f.query)
		res := query_udp(udp_port, query)
		if check(r, res.ok, "no response") {
			msg, decoded := decode_reply(r, res.wire)
			if decoded {
				found_rrsig := false
				for rec in msg.answer {
					if rec.type == .RRSIG {
						found_rrsig = true
					}
				}
				check(r, found_rrsig, "no RRSIG in the answer section")
				check(r, dns.edns_do(msg), "the DO bit was not preserved")
			}
		}
	}
	end_case(r)

	start_case(r, "edns: the upstream is asked with an OPT record and the client's DO")
	{
		// elodin builds the query it forwards from the question, DO and CD
		// (issue #423), with an OPT record of its own. What matters is
		// therefore what the upstream received.
		// Asked with a size of the client's own, so the upstream's is not the
		// client's copied.
		#assert(dns.MAX_EDNS_UDP_SIZE != server.UPSTREAM_UDP_SIZE)
		f := fixture("a")
		query := build_query(f.qname, f.qtype, edns_size = dns.MAX_EDNS_UDP_SIZE, dnssec_ok = true)
		res := query_udp(udp_port, query)
		if check(r, res.ok, "no response") {
			seen := mock_last_query(mock)
			if check(r, seen != nil, "the upstream saw no query") {
				msg, decoded := decode_reply(r, seen)
				if decoded {
					check(r, dns.edns_present(msg), "the OPT record was dropped on the way upstream")
					check_eq_int(r, int(dns.edns_udp_size(msg)), server.UPSTREAM_UDP_SIZE, "advertised buffer size")
					check(r, dns.edns_do(msg), "the DO bit was dropped on the way upstream")
				}
			}
		}
	}
	end_case(r)

	start_case(r, "a 0x20 client reads its own case back, and the upstream is asked in the key's")
	{
		// Every client asking the name sends the upstream one message, so the
		// name goes out folded as the cache key folds it (issue #423), and the
		// answer's question is put back in the client's case.
		query := build_query("ExAmPle.CoM.", u16(dns.Type.A))
		res := query_udp(udp_port, query)
		if check(r, res.ok, "no response") {
			// The question starts right after the 12-byte header and is never
			// compressed, so the bytes can be compared directly.
			check(
				r,
				len(res.wire) >= 25 && slice.equal(res.wire[12:25], query[12:25]),
				"the answer's question is not the client's byte for byte",
			)
			seen := mock_last_query(mock)
			if check(r, seen != nil, "the upstream saw no query") {
				check(
					r,
					len(seen) >= 25 && slice.equal(seen[12:25], []u8{7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0}),
					"the question was not forwarded in lower case",
				)
			}
		}
	}
	end_case(r)

	start_case(r, "edns: an OPT record minted for an EDNS client is appended to the upstream's bytes")
	{
		/*
		Issue #598. An answer with no OPT record going back to a client that
		asked with one gets a record minted, and the record is written onto the
		end of the bytes: everything ahead of it is what the upstream sent. The
		upstream here writes its names in full, which a decode and re-encode
		compresses - shorter, and not the upstream's bytes. The same
		`match_client_opt` call serves a cache hit, so no EDNS client's hit pays
		for a decode.
		*/
		query := build_query(FLAT_QNAME, u16(dns.Type.A), edns_size = config.DEFAULT_MAX_UDP_RESPONSE)
		res := query_udp(udp_port, query)
		if check(r, res.ok, "no response") {
			if check(r, len(res.wire) == len(flat) + dns.EMPTY_OPT_SIZE, "length: got %d, want %d", len(res.wire), len(flat) + dns.EMPTY_OPT_SIZE) {
				check(
					r,
					slice.equal(res.wire[2:10], flat[2:10]) && slice.equal(res.wire[12:len(flat)], flat[12:]),
					"the bytes ahead of the minted record are not the upstream's",
				)
				check_eq_int(r, int(res.wire[11]), int(flat[11]) + 1, "ARCOUNT")
			}
			msg, decoded := decode_reply(r, res.wire)
			if decoded {
				check(r, dns.edns_present(msg), "no OPT record went back to an EDNS client")
			}
		}
	}
	end_case(r)

	start_case(r, "malformed: an upstream answer whose name points into the header is not read, and not cached")
	{
		/*
		Issue #605. The owner ends in a pointer to offset 11, ARCOUNT's low
		byte, so it reads as the question's name while ARCOUNT is zero and as
		another once an OPT record is appended for an EDNS client - a name the
		upstream can arrange for the client to read differently from any reading
		taken here.
		The decoder refuses the pointer, so the answer is one this server has
		not read: passed on as the upstream sent it, like any other reply that
		does not decode, and never stored. A readable answer beside it is
		stored, so the count is the cache's and not the mock's.
		*/
		cached_port := next_port(r)
		cached_cfg := config_passthrough(cached_port, upstream_port, cache = "{ enabled: true }")
		cached, started := start_server(r, Server_Options{config = cached_cfg, udp_port = cached_port, tcp_port = cached_port})
		if started {
			defer stop_server(&cached)
			asked := proc(r: ^Runner, port: int, mock: ^Mock, qname: string) -> int {
				before := mock_total(mock)
				for _ in 0 ..< 2 {
					res := query_udp(port, build_query(qname, u16(dns.Type.A), edns_size = config.DEFAULT_MAX_UDP_RESPONSE))
					check(r, res.ok, "no response for %s", qname)
				}
				return mock_total(mock) - before
			}
			check_eq_int(r, asked(r, cached_port, mock, FLAT_QNAME), 1, "upstream queries for a readable answer asked twice")
			check_eq_int(r, asked(r, cached_port, mock, HEADER_POINTER_QNAME), 2, "upstream queries for an answer pointing into the header asked twice")
		}
	}
	end_case(r)

	start_case(r, "malformed: an upstream answer whose name runs over its own pointer is not read, and not cached")
	{
		/*
		Issue #886. The second owner's labels run over the pointer that led to
		them, so they lie in no prefix of the message that ends at it: the
		answer cut for a client's payload size would read differently from the
		whole. The decoder refuses the pointer, so the answer is one this server
		has not read, and is never stored, like the header pointer above.
		*/
		_, derr := dns.decode_message(over_pointer, context.temp_allocator)
		check(r, derr == .Bad_Pointer, "the premise: the answer reads as %v, not as a bad pointer", derr)
		cached_port := next_port(r)
		cached_cfg := config_passthrough(cached_port, upstream_port, cache = "{ enabled: true }")
		cached, started := start_server(r, Server_Options{config = cached_cfg, udp_port = cached_port, tcp_port = cached_port})
		if started {
			defer stop_server(&cached)
			before := mock_total(mock)
			for i in 0 ..< 2 {
				res := query_udp(cached_port, build_query(OVER_POINTER_QNAME, u16(dns.Type.A), edns_size = config.DEFAULT_MAX_UDP_RESPONSE))
				check(r, res.ok, "query %d: no response", i)
			}
			check_eq_int(r, mock_total(mock) - before, 2, "upstream queries for an answer whose name runs over its pointer asked twice")
		}
	}
	end_case(r)

	start_case(r, "malformed: an upstream answer whose name points into a TTL is not cached")
	{
		/*
		Issue #892. Kept, the TTL would be counted down in the bytes each hit is
		served from, and the name read out of it with it. An owner like that
		fails the decode; an MX exchange leaves its record unread in a message
		that decodes, so the cache refuses that one itself.
		*/
		_, owner_err := dns.decode_message(ttl_owner, context.temp_allocator)
		check(r, owner_err == .Bad_Pointer, "the premise: the owner reads as %v, not as a bad pointer", owner_err)
		_, exchange_err := dns.decode_message(ttl_exchange, context.temp_allocator)
		check(r, exchange_err == .None, "the premise: the MX answer reads as %v", exchange_err)
		ttl := dns.read_ttl_at(ttl_exchange, len(ttl_exchange) - 10)
		check(r, ttl == 354 && ttl < cache.DEFAULT_MAX_TTL, "the premise: a TTL of %d is capped before the decode", ttl)
		cached_port := next_port(r)
		cached_cfg := config_passthrough(cached_port, upstream_port, cache = "{ enabled: true }")
		cached, started := start_server(r, Server_Options{config = cached_cfg, udp_port = cached_port, tcp_port = cached_port})
		if started {
			defer stop_server(&cached)
			for type in ([2]dns.Type{.A, .MX}) {
				before := mock_total(mock)
				for i in 0 ..< 2 {
					res := query_udp(cached_port, build_query(TTL_POINTER_QNAME, u16(type), edns_size = config.DEFAULT_MAX_UDP_RESPONSE))
					check(r, res.ok, "%v query %d: no response", type, i)
				}
				check_eq_int(r, mock_total(mock) - before, 2, fmt.tprintf("upstream queries for an %v answer whose name points into a TTL asked twice", type))
			}
		}
	}
	end_case(r)

	start_case(r, "wire: a reply past a reading's name budget is refused, and the refusal answers the repeats")
	{
		/*
		Issue #798. A reply whose names run past `dns.NAME_BUDGET` cannot be
		read, stored or checked, so it is refused SERVFAIL with extended error 0,
		and the refusal is remembered: the repeats are answered without asking the
		upstream, which would hand over the same reply to be read again.
		*/
		_, derr := dns.decode_message(over_bomb, context.temp_allocator)
		check(r, derr == .Name_Budget, "the premise: the reply reads as %v, not past the budget", derr)
		cached_port := next_port(r)
		cached_cfg := config_passthrough(cached_port, upstream_port, cache = "{ enabled: true }")
		cached, started := start_server(r, Server_Options{config = cached_cfg, udp_port = cached_port, tcp_port = cached_port})
		if started {
			defer stop_server(&cached)
			ask := build_query(OVER_BUDGET_QNAME, u16(dns.Type.MX), id = 0x5353, edns_size = config.DEFAULT_MAX_UDP_RESPONSE, allocator = context.temp_allocator)
			before := mock_total(mock)
			first_fetch := 0
			for i in 0 ..< 3 {
				res := query_tcp(cached_port, ask, context.temp_allocator)
				if !check(r, res.ok, "query %d: no response", i) {
					continue
				}
				h := parse_header(r, res.wire)
				check_eq_int(r, h.rcode, int(dns.Rcode.Serv_Fail), fmt.tprintf("query %d: rcode", i))
				code, text := extended_error_with_text(r, res.wire)
				check(r, code == dns.EDE_OTHER && text == server.OVER_BUDGET_TEXT, "query %d: extended error %d %q", i, code, text)
				if i == 0 {
					first_fetch = mock_total(mock) - before
				}
			}
			check(r, first_fetch > 0, "the first query never reached the upstream")
			check_eq_int(r, mock_total(mock) - before, first_fetch, "upstream exchanges after two repeats")
		}
	}
	end_case(r)

	start_case(r, "malformed: a datagram shorter than a header gets no reply")
	{
		check(r, expect_no_udp_reply(udp_port, []u8{0x00, 0x01, 0x02}), "the server answered a runt datagram")
	}
	end_case(r)

	start_case(r, "malformed: a response sent to the listener is ignored")
	{
		// QR set: this is an answer, not a question, and must not be processed.
		reply := testkit.unhex(fixture("a").response)
		check(r, expect_no_udp_reply(udp_port, reply), "the server answered a message with QR set")
	}
	end_case(r)

	/*
	RFC 1035 section 4.1.1: QR=1 is a response. One that does not decode is
	dropped as one that does is, before it is read: answering it FORMERR would
	answer a response all the same.
	*/
	start_case(r, "malformed: a response that does not decode is ignored, over UDP and TCP")
	{
		garbled := []u8{0x42, 0x42, 0x81, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 5, 'a', 'b', 'c'}
		check(r, expect_no_udp_reply(udp_port, garbled), "the server answered a garbled response over UDP")
		res := query_tcp(udp_port, garbled, context.temp_allocator, timeout = 400 * time.Millisecond)
		check(r, !res.ok, "the server answered a garbled response over TCP")
		// The premise: as a query, the same bytes are answered.
		as_query := garbled
		as_query[2] = 0x01
		check(r, query_udp(udp_port, as_query).ok, "the premise: the same bytes as a query were not answered over UDP")
		check(r, query_tcp(udp_port, as_query, context.temp_allocator).ok, "the premise: the same bytes as a query were not answered over TCP")
	}
	end_case(r)

	/*
	RFC 9619 section 4: a QUERY with two questions is FORMERR, and no message with
	OPCODE 0 - the response included - carries more than one question. Read
	before the EDNS version, so asking in version 1 is no way past it.
	*/
	start_case(r, "malformed: a query with two questions is FORMERR with one echoed, whatever its EDNS version")
	{
		two := []u8{
			0x69, 0x31, 0x01, 0x00, 0, 2, 0, 0, 0, 0, 0, 0,
			3, 't', 'w', 'o', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1,
			5, 'o', 't', 'h', 'e', 'r', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1,
		}
		// The same, with an OPT record in EDNS version 1.
		v1 := make([dynamic]u8, context.temp_allocator)
		append(&v1, ..two)
		v1[11] = 1
		append(&v1, 0, 0, 41, 0x04, 0xd0, 0, 1, 0, 0, 0, 0)
		Ask :: struct {
			what:    string,
			wire:    []u8,
			tcp:     bool,
		}
		for ask in ([]Ask{{what = "udp", wire = two}, {what = "tcp", wire = two, tcp = true}, {what = "udp, EDNS 1", wire = v1[:]}}) {
			res := query_tcp(udp_port, ask.wire, context.temp_allocator) if ask.tcp else query_udp(udp_port, ask.wire)
			if !check(r, res.ok, "%s: no response", ask.what) {
				continue
			}
			msg, decoded := decode_reply(r, res.wire)
			if !decoded {
				continue
			}
			check(r, dns.rcode_of(msg) == .Form_Err, "%s: rcode %v, want FORMERR", ask.what, dns.rcode_of(msg))
			if check(r, len(msg.question) == 1, "%s: %d questions echoed", ask.what, len(msg.question)) {
				check(r, msg.question[0].name == "two.test.", "%s: echoed %s, not the first question", ask.what, msg.question[0].name)
			}
		}
	}
	end_case(r)

	start_case(r, "malformed: a truncated question yields FORMERR, with the AA and Z it set cleared")
	{
		// A header claiming one question, with the name cut off mid-label, and
		// RD, AA and the reserved Z bit set (RFC 1035 section 4.1.1: Z "Must be
		// zero in all queries and responses", and a forwarder is no authority).
		bad := []u8{0x12, 0x34, 0x05, 0x40, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x'}
		res := query_udp(udp_port, bad)
		if check(r, res.ok, "no response to a truncated question") {
			h := parse_header(r, res.wire)
			check(r, h.rcode == int(dns.Rcode.Form_Err), "rcode %d, want FORMERR", h.rcode)
			check(r, res.wire[2] & 0x04 == 0, "AA echoed: flags %02x%02x", res.wire[2], res.wire[3])
			check(r, res.wire[3] & 0x40 == 0, "Z echoed: flags %02x%02x", res.wire[2], res.wire[3])
		}
	}
	end_case(r)

	start_case(r, "malformed: an OPT record owned by a name other than root yields FORMERR")
	{
		// RFC 6891 section 6.1.2: the OPT record's NAME MUST be 0 (root). The
		// OPT is the last `dns.EMPTY_OPT_SIZE` bytes; its root owner becomes a
		// pointer to the question's name, which is one byte longer.
		f := fixture("a")
		q := build_query(f.qname, f.qtype, edns_size = config.DEFAULT_MAX_UDP_RESPONSE)
		bad := make([dynamic]u8, 0, len(q) + 1, context.temp_allocator)
		append(&bad, ..q[:len(q) - dns.EMPTY_OPT_SIZE])
		append(&bad, 0xc0, 0x0c)
		append(&bad, ..q[len(q) - (dns.EMPTY_OPT_SIZE - 1):])
		before := mock_total(mock)
		res := query_udp(udp_port, bad[:])
		if check(r, res.ok, "no response") {
			h := parse_header(r, res.wire)
			check(r, h.rcode == int(dns.Rcode.Form_Err), "rcode %d, want FORMERR", h.rcode)
			check_eq_int(r, mock_total(mock) - before, 0, "queries forwarded to the upstream")
		}
	}
	end_case(r)

	start_case(r, "malformed: an unsupported opcode yields NOTIMP")
	{
		q := build_query("example.com.", u16(dns.Type.A))
		q[2] = (q[2] & 0x87) | (2 << 3) // opcode STATUS
		res := query_udp(udp_port, q)
		if check(r, res.ok, "no response") {
			h := parse_header(r, res.wire)
			check(r, h.rcode == int(dns.Rcode.Not_Impl), "rcode %d, want NOTIMP", h.rcode)
		}
	}
	end_case(r)

	start_case(r, "truncation: an oversized answer sets TC for a 512-byte client")
	{
		f := fixture("txt_big")
		// No EDNS, so the client is limited to 512 bytes.
		query := build_query(f.qname, f.qtype)
		res := query_udp(udp_port, query)
		if check(r, res.ok, "no response") {
			h := parse_header(r, res.wire)
			check(r, h.tc, "the TC bit was not set")
			check(r, len(res.wire) <= dns.MAX_UDP_SIZE, "response is %d bytes, over the 512 limit", len(res.wire))
			check_eq_int(r, h.qdcount, 1, "question count in a truncated reply")
		}
	}
	end_case(r)

	start_case(r, "truncation: the same answer fits over TCP")
	{
		f := fixture("txt_big")
		query := build_query(f.qname, f.qtype)
		res := query_tcp(udp_port, query)
		if check(r, res.ok, "no response") {
			h := parse_header(r, res.wire)
			check(r, !h.tc, "TC set on a TCP reply")
			check_eq_int(r, h.ancount, f.ancount, "answer count")
		}
	}
	end_case(r)

	start_case(r, fmt.tprintf("wire: a TXT record of %d empty character-strings survives over TCP", EMPTY_STRINGS_COUNT))
	{
		query := build_query("manystrings.wire.test.", u16(dns.Type.TXT))
		res := query_tcp(udp_port, query)
		if check(r, res.ok, "no response") {
			msg, decoded := decode_reply(r, res.wire)
			if decoded {
				if check_eq_int(r, len(msg.answer), 1, "answer records") {
					txt, is_txt := msg.answer[0].data.(dns.Rdata_TXT)
					if check(r, is_txt, "the record came back as %v, not a TXT", msg.answer[0].data) {
						check_eq_int(r, len(txt.strings), EMPTY_STRINGS_COUNT, "character-strings")
						empty := true
						for s in txt.strings {
							if len(s) != 0 {
								empty = false
							}
						}
						check(r, empty, "a character-string came back with bytes in it")
					}
				}
			}
			// And byte for byte, since what the upstream sent is what a client
			// asking a passthrough server has to get.
			if check(r, len(res.wire) == len(empty_strings), "length: got %d, want %d", len(res.wire), len(empty_strings)) {
				check(r, slice.equal(res.wire[2:], empty_strings[2:]), "payload differs from what the upstream sent")
			}
		}
	}
	end_case(r)

	/*
	A client that asked without EDNS has the upstream's OPT record taken out,
	and here that means a rebuild that outgrows `MAX_MESSAGE`. Kept, the
	encoder's cut would reach the client with records dropped and TC set - over
	the TCP connection TC tells it to retry on. Refused, the answer is SERVFAIL
	(RFC 6891 section 6.1.1 still keeps the upstream's record from the client).
	*/
	start_case(r, "wire: an answer whose rebuild outgrows a stream message is not cut with TC")
	{
		query := build_query(GROWING_QNAME, u16(dns.Type.SRV))
		res := query_tcp(udp_port, query)
		if check(r, res.ok, "no response") {
			h := parse_header(r, res.wire)
			check(r, !h.tc, "the TC bit was set on a TCP answer of %d records", h.ancount)
			check(
				r,
				h.ancount == GROWING_SRVS || h.rcode == int(dns.Rcode.Serv_Fail),
				"got %d of %d records with rcode %d",
				h.ancount,
				GROWING_SRVS,
				h.rcode,
			)
		}
	}
	end_case(r)

	start_case(r, "wire: the same record is truncated rather than refused for a 512-byte client")
	{
		// `fit_response` decodes the upstream's reply to cut it down, so this is
		// the counting pass on the path a request actually takes.
		query := build_query("manystrings.wire.test.", u16(dns.Type.TXT))
		res := query_udp(udp_port, query)
		if check(r, res.ok, "no response") {
			h := parse_header(r, res.wire)
			check(r, h.tc, "the TC bit was not set")
			check(r, len(res.wire) <= dns.MAX_UDP_SIZE, "response is %d bytes, over the 512 limit", len(res.wire))
			check_eq_int(r, h.qdcount, 1, "question count in a truncated reply")
			check_eq_int(r, h.rcode, 0, "rcode")
		}
	}
	end_case(r)
}
