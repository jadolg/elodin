package itest

import "core:fmt"
import "elodin:config"
import "elodin:dns"
import "elodin:server"

/*
The ceiling on a UDP response, against the running binary.

A client's advertised EDNS buffer is a request, not a promise: it arrives on a
datagram whose source nothing has verified, so an attacker aiming answers at
somebody else advertises the largest buffer it can and that number is its
amplification factor. `server.max_udp_response` is the ceiling on it, 1232 by
default, and the cases below are the same large answer asked for at 4096 with
the ceiling in place and lifted.

TCP is asked the same question, because the ceiling must not apply there: a
connection was established before the query arrived, so there is nothing to
reflect and no reason to make a client ask twice.
*/

@(private = "file")
config_udp_size :: proc(udp_port, tcp_port, upstream_port: int, ceiling: string, cache := false) -> string {
	return base_config(
		udp_port,
		// TCP, so the mock's oversized answer reaches us whole rather than being
		// clipped on the way in by the thing under test.
		upstreams_at({upstream_port}, scheme = "tcp://"),
		log = "{ level: info }",
		timeout = "3s",
		tcp = tcp_at(tcp_port),
		extra = ceiling == "" ? "" : fmt.tprintf("server:\n  %s", ceiling),
		cache = "{ enabled: true }" if cache else "{ enabled: false }",
	)
}

// The payload size the clients here ask with, and the mock's replies advertise.
@(private = "file")
EDNS_ASKED :: dns.MAX_EDNS_UDP_SIZE

// TXT records in the large answer: about 2600 bytes, over the default ceiling
// and under `EDNS_ASKED`.
@(private = "file")
BIG_RECORDS :: 10

// A response of roughly `count * 260` bytes, built as TXT records so it is the
// answer section rather than anything the server would strip that makes it big.
@(private)
big_txt_answer :: proc(name: string, count: int, allocator := context.allocator) -> []u8 {
	answers := make([]dns.Record, count, context.temp_allocator)
	for i in 0 ..< count {
		chunk := make([]u8, 255, context.temp_allocator)
		for j in 0 ..< len(chunk) {
			chunk[j] = u8('a' + (i + j) % 26)
		}
		strs := make([]string, 1, context.temp_allocator)
		strs[0] = string(chunk)
		answers[i] = dns.Record {
			name  = name,
			type  = .TXT,
			class = .IN,
			ttl   = 300,
			data  = dns.Rdata_TXT{strings = strs},
		}
	}
	return encode_reply(name, .TXT, {answer = answers, additional = []dns.Record{dns.make_opt(EDNS_ASKED, false)}}, allocator)
}

// Additional records behind the empty TXT: at about 260 bytes each, more than a
// 512-byte answer holds.
@(private = "file")
EMPTY_TXT_FILLER :: 3

// One TXT of RDLENGTH 0 in the answer, behind enough additional records to be
// over 512 bytes, so a client asking without EDNS gets it cut to fit.
@(private = "file")
empty_txt_answer :: proc(name: string, allocator := context.allocator) -> []u8 {
	filler := big_txt_answer("filler.example.", EMPTY_TXT_FILLER, context.temp_allocator)
	fm, derr := dns.decode_message(filler, context.temp_allocator)
	if derr != .None || len(fm.answer) != EMPTY_TXT_FILLER {
		panic("the filler for the empty TXT answer did not decode")
	}
	answer := []dns.Record{{name = name, type = .TXT, class = .IN, ttl = 300, data = dns.Rdata_Raw{}}}
	return encode_reply(name, .TXT, {answer = answer, additional = fm.answer}, allocator)
}

// A-record answers in the large answer: about 64 KB, as large as a message is.
@(private = "file")
MANY_A :: 4000

// `count` A records at `name`, the i-th at `prefix`.i/256.i%256, so a reply's
// order can be read back off its addresses. With `edns` the reply carries an OPT
// record advertising `EDNS_ASKED`.
@(private)
a_records_answer :: proc(name: string, count: int, prefix: [2]u8, edns := false, allocator := context.allocator) -> []u8 {
	answers := make([]dns.Record, count, context.temp_allocator)
	for i in 0 ..< count {
		answers[i] = {name = name, type = .A, class = .IN, ttl = 300, data = dns.Rdata_A{addr = {prefix[0], prefix[1], u8(i >> 8), u8(i)}}}
	}
	opt := []dns.Record{dns.make_opt(EDNS_ASKED, false)}
	return encode_reply(name, .A, {answer = answers, additional = opt if edns else nil}, allocator)
}

// One address, over `config.DEFAULT_MAX_UDP_RESPONSE` only by the padding in the
// upstream's OPT record (RFC 7830), which no client is handed.
@(private = "file")
PADDING :: 1200

@(private = "file")
padded_answer :: proc(name: string, allocator := context.allocator) -> []u8 {
	opt := dns.make_opt(EDNS_ASKED, false)
	opt.data = dns.Rdata_OPT {
		options = []dns.EDNS_Option{{code = u16(dns.EDNS_Option_Code.Padding), data = make([]u8, PADDING, context.temp_allocator)}},
	}
	addr := dns.Record{name = name, type = .A, class = .IN, ttl = 300, data = dns.Rdata_A{addr = {192, 0, 2, 7}}}
	return encode_reply(name, .A, {answer = []dns.Record{addr}, additional = []dns.Record{opt}}, allocator)
}

run_udp_size_cases :: proc(r: ^Runner) {
	upstream_port := next_port(r)
	mock := mock_make("udpsize", upstream_port)
	// The two configurations below give visibly different answers to it.
	big := big_txt_answer("big.example.", BIG_RECORDS, context.allocator)
	defer delete(big)
	mock_reply(mock, "big.example.", u16(dns.Type.TXT), big)
	empty_txt := empty_txt_answer("empty-txt.example.", context.allocator)
	defer delete(empty_txt)
	mock_reply(mock, "empty-txt.example.", u16(dns.Type.TXT), empty_txt)
	many := a_records_answer("many.example.", MANY_A, {10, 0}, edns = true)
	defer delete(many)
	mock_reply(mock, "many.example.", u16(dns.Type.A), many)
	padded := padded_answer("padded.example.", context.allocator)
	defer delete(padded)
	mock_reply(mock, "padded.example.", u16(dns.Type.A), padded)
	// For the last case below, which is about the query going out rather than
	// the answer coming back and wants a small one. Registered here with the
	// rest: `mock_synth` appends to the rule list without a lock, and the
	// serving threads read it.
	mock_synth(mock, "buffer.example.", u16(dns.Type.A), {192, 0, 2, 11})
	if !mock_start_or_skip(r, mock, "max_udp_response") {
		return
	}
	defer mock_stop(mock)

	query := build_query("big.example.", u16(dns.Type.TXT), id = 0x60, edns_size = EDNS_ASKED, allocator = context.allocator)
	defer delete(query)

	// One server per configuration, and each case below asks it: the default
	// ceiling first, whose log lines the first case reads, then the default with
	// the cache on, then a raised ceiling.
	{
		udp_port, tcp_port := next_port(r), next_port(r)
		srv, ok := start_server(
			r,
			Server_Options{config = config_udp_size(udp_port, tcp_port, upstream_port, ""), udp_port = udp_port, tcp_port = tcp_port},
		)
		if ok {
			defer stop_server(&srv)
			start_case(r, "max_udp_response: the default holds a client that asks for 4096 to 1232")
			{
				res := query_udp(udp_port, query, context.temp_allocator)
				if check(r, res.ok, "no answer came back") {
					check(
						r,
						len(res.wire) <= config.DEFAULT_MAX_UDP_RESPONSE,
						"the answer is %d bytes, past the %d default ceiling",
						len(res.wire),
						config.DEFAULT_MAX_UDP_RESPONSE,
					)
					h := parse_header(r, res.wire)
					check(r, h.tc, "the truncated answer does not carry TC, so no client would retry")
				}

				// And the message an operator needs in order to know which setting
				// did it, and that it is theirs to change.
				check(r, log_contains(&srv, "max_udp_response"), "the log does not name the setting; log:\n%s", read_log(&srv))
				check(
					r,
					log_contains(&srv, "retry over TCP"),
					"the log does not say what happened to the answer; log:\n%s",
					read_log(&srv),
				)
				check(
					r,
					log_contains(&srv, "raise server.max_udp_response"),
					"the log does not say what to change; log:\n%s",
					read_log(&srv),
				)
			}
			end_case(r)

			// TCP proves the address before a query arrives, so there is nothing to
			// reflect and the ceiling does not belong there.
			start_case(r, "max_udp_response: the ceiling does not apply over tcp")
			{
				res := query_tcp(tcp_port, query, context.temp_allocator)
				if check(r, res.ok, "no answer came back over tcp") {
					check(r, len(res.wire) > config.DEFAULT_MAX_UDP_RESPONSE, "tcp answered only %d bytes; the UDP ceiling leaked", len(res.wire))
					h := parse_header(r, res.wire)
					check(r, !h.tc, "a tcp answer was truncated")
				}
			}
			end_case(r)

			/*
			An answer cut to fit is decoded and encoded again, and RFC 3597 section
			3 has the RDATA come back exactly: a TXT with RDLENGTH 0, which RFC 1035
			section 3.3.14 makes malformed, is not rewritten as one empty string.
			*/
			start_case(r, "max_udp_response: an empty TXT RDATA comes back empty from an answer cut to fit")
			{
				q := build_query("empty-txt.example.", u16(dns.Type.TXT), id = 0x61)
				res := query_udp(udp_port, q, context.temp_allocator)
				if check(r, res.ok, "no answer came back") {
					m, derr := dns.decode_message(res.wire, context.temp_allocator)
					if check(r, derr == .None, "the answer does not decode: %v", derr) &&
					   check(r, len(m.answer) == 1, "%d answers, want the TXT", len(m.answer)) {
						// The premise: filler was dropped, so the answer was cut and re-encoded.
						check(
							r,
							len(m.additional) < EMPTY_TXT_FILLER,
							"all %d filler records came back, so the answer was not cut to fit",
							len(m.additional),
						)
						raw, is_raw := m.answer[0].data.(dns.Rdata_Raw)
						check(r, is_raw && len(raw.data) == 0, "the empty TXT came back as %v", m.answer[0].data)
					}
				}
			}
			end_case(r)

			/*
			The number in the answer's own OPT record, which is what a downstream
			forwarder sizes its buffers on.

			RFC 6891 section 6.2.4 makes that field the responder's, not a copy of the
			requestor's. Echoing the client's 4096 back while sending 1232 tells a
			forwarder chaining through here to expect an answer that cannot arrive, and
			it then pays for the TC bit and the TCP round trip it was told it would not
			need. Both directions are pinned: against the default ceiling the answer
			reads 1232, and against a raised one it reads 4096.
			*/
			start_case(r, "max_udp_response: the answer's OPT reports the ceiling, not the client's figure")
			{
				res := query_udp(udp_port, query, context.temp_allocator)
				if check(r, res.ok, "no answer came back") {
					check_eq_int(r, int(dns.peek_udp_size(res.wire)), config.DEFAULT_MAX_UDP_RESPONSE, "the payload size the answer advertises")
				}
			}
			end_case(r)
		}
	}

	// The default ceiling again, caching, for the case that reads an answer back
	// out of the cache.
	{
		udp_port, tcp_port := next_port(r), next_port(r)
		srv, ok := start_server(
			r,
			Server_Options{config = config_udp_size(udp_port, tcp_port, upstream_port, "", cache = true), udp_port = udp_port, tcp_port = tcp_port},
		)
		if ok {
			defer stop_server(&srv)
			/*
			An answer over the ceiling only by the upstream's EDNS options goes out
			whole once they are taken out, and is not reported as truncated: the
			report is once at warn, so the case below finds it naming its own
			answer only where this one did not take it.
			*/
			start_case(r, "max_udp_response: an answer over it only by the upstream's EDNS options is not reported truncated")
			{
				q := build_query("padded.example.", u16(dns.Type.A), id = 0x63, edns_size = EDNS_ASKED, allocator = context.temp_allocator)
				if check(r, len(padded) > config.DEFAULT_MAX_UDP_RESPONSE, "the mock's answer is %d bytes, within the ceiling", len(padded)) {
					res := query_udp(udp_port, q, context.temp_allocator)
					if check(r, res.ok, "no answer came back") {
						m, merr := dns.decode_message(res.wire, context.temp_allocator)
						check(r, merr == .None && len(m.answer) == 1 && !m.flags.tc, "%v, %d answer records, TC %v", merr, len(m.answer), m.flags.tc)
					}
				}
			}
			end_case(r)

			/*
			An answer of thousands of records goes out over UDP as the records that
			fit, in the upstream's order and as many as the whole answer fitted to
			the ceiling holds, whether it was forwarded or read from the cache - and
			whole over TCP. The UDP path reads only as many records as fit
			(`dns.cut_to_fit`), which is what this holds to the whole answer.
			*/
			start_case(r, "max_udp_response: an answer of thousands of records is cut to the records that fit")
			{
				whole, derr := dns.decode_message(many, context.temp_allocator)
				fitted: []u8
				truncated := false
				enc_err := dns.Encode_Error.None
				if derr == .None {
					fitted, truncated, enc_err = dns.encode_message(whole, context.temp_allocator, max_size = config.DEFAULT_MAX_UDP_RESPONSE)
				}
				want, want_err := dns.decode_message(fitted, context.temp_allocator)
				if check(r, derr == .None && enc_err == .None && want_err == .None, "the mock's answer does not fit: %v %v %v", derr, enc_err, want_err) &&
				   check(r, truncated && len(want.answer) > 0 && len(want.answer) < MANY_A, "the whole answer fits to %d records (truncated: %v)", len(want.answer), truncated) {
					q := build_query("many.example.", u16(dns.Type.A), id = 0x62, edns_size = EDNS_ASKED, allocator = context.temp_allocator)
					before := mock_total(mock)
					for road in ([?]string{"forwarded", "cached"}) {
						res := query_udp(udp_port, q, context.temp_allocator)
						if !check(r, res.ok, "%s: no answer came back", road) {
							continue
						}
						// The premise: the first was asked of the mock and the second not.
						check(r, mock_total(mock) == before + 1, "%s: the mock was asked %d times", road, mock_total(mock) - before)
						if road == "forwarded" {
							// Logged in `fit_response`, before the answer is sent.
							check(r, log_contains(&srv, "answer for many.example. was truncated"), "the truncation was not reported for this answer")
						}
						m, merr := dns.decode_message(res.wire, context.temp_allocator)
						if !check(r, merr == .None, "%s: the answer does not decode: %v", road, merr) {
							continue
						}
						check(r, len(res.wire) <= config.DEFAULT_MAX_UDP_RESPONSE && m.flags.tc, "%s: %d bytes, TC %v", road, len(res.wire), m.flags.tc)
						check(r, len(m.answer) == len(want.answer), "%s: %d answer records, the whole answer fits %d", road, len(m.answer), len(want.answer))
						for rec, i in m.answer {
							a, is_a := rec.data.(dns.Rdata_A)
							if !check(r, is_a && a.addr == [4]u8{10, 0, u8(i >> 8), u8(i)}, "%s: answer %d is %v", road, i, rec.data) {
								break
							}
						}
						_, found := dns.find_opt(m)
						check(r, found, "%s: the answer lost its OPT record", road)
					}
					res := query_tcp(tcp_port, q, context.temp_allocator)
					if check(r, res.ok, "no answer came back over tcp") {
						m, merr := dns.decode_message(res.wire, context.temp_allocator)
						check(r, merr == .None && len(m.answer) == MANY_A && !m.flags.tc, "tcp: %v, %d answer records, TC %v", merr, len(m.answer), m.flags.tc)
					}
				}
			}
			end_case(r)
		}
	}

	{
		udp_port, tcp_port := next_port(r), next_port(r)
		srv, ok := start_server(
			r,
			Server_Options{config = config_udp_size(udp_port, tcp_port, upstream_port, fmt.tprintf("max_udp_response: %d", config.MAX_UDP_RESPONSE)), udp_port = udp_port, tcp_port = tcp_port},
		)
		if ok {
			defer stop_server(&srv)
			// The ceiling is a setting, so raising it has to actually deliver the answer
			// the client asked for rather than only silence the message.
			start_case(r, "max_udp_response: raising it to 4096 sends the whole answer over UDP")
			{
				res := query_udp(udp_port, query, context.temp_allocator)
				if check(r, res.ok, "no answer came back") {
					check(r, len(res.wire) > config.DEFAULT_MAX_UDP_RESPONSE, "the answer is only %d bytes; the ceiling was not lifted", len(res.wire))
					h := parse_header(r, res.wire)
					check(r, !h.tc, "the answer carries TC even though it fits")
					check_eq_int(r, h.ancount, BIG_RECORDS, "answer count")
				}
				check(
					r,
					!log_contains(&srv, "raise server.max_udp_response"),
					"an answer that fit still asked the operator to raise the ceiling; log:\n%s",
					read_log(&srv),
				)
			}
			end_case(r)

			start_case(r, "max_udp_response: a raised ceiling is the number the answer reports")
			{
				res := query_udp(udp_port, query, context.temp_allocator)
				if check(r, res.ok, "no answer came back") {
					check_eq_int(r, int(dns.peek_udp_size(res.wire)), config.MAX_UDP_RESPONSE, "the payload size the answer advertises")
				}
			}
			end_case(r)
		}
	}

	// A client that asked for less than the ceiling gets what it asked for, and
	// nothing is said about a setting that had no part in it.
	start_case(r, "max_udp_response: a client's own small buffer is not blamed on the setting")
	{
		udp_port, tcp_port := next_port(r), next_port(r)
		srv, ok := start_server(
			r,
			Server_Options{config = config_udp_size(udp_port, tcp_port, upstream_port, ""), udp_port = udp_port, tcp_port = tcp_port},
		)
		if ok {
			defer stop_server(&srv)
			small := build_query(
				"big.example.",
				u16(dns.Type.TXT),
				id = 0x61,
				edns_size = 512,
				allocator = context.temp_allocator,
			)
			res := query_udp(udp_port, small, context.temp_allocator)
			if check(r, res.ok, "no answer came back") {
				check(r, len(res.wire) <= 512, "the answer is %d bytes, past what the client asked for", len(res.wire))
				// The reply is held to the client's 512, but the OPT record still
				// reports the ceiling: the field is what this server can deliver,
				// not the size of the datagram it happens to be riding on.
				check_eq_int(r, int(dns.peek_udp_size(res.wire)), config.DEFAULT_MAX_UDP_RESPONSE, "the payload size the answer advertises")
			}
			// Read once, and soundly: the line is written in `fit_response`,
			// one write(2) before the answer goes to the socket, so an answer in
			// hand means a line that was going to be logged for it already is.
			check(
				r,
				!log_contains(&srv, "raise server.max_udp_response"),
				"a client's own 512-byte buffer was reported as the server's ceiling; log:\n%s",
				read_log(&srv),
			)
		}
	}
	end_case(r)

	/*
	And the number this server advertises to its *upstream*, which is the same
	field pointed the other way.

	On a query it says how large a datagram the sender can receive, so forwarded
	verbatim it lets an anonymous client decide that the answers arriving at this
	server should be 65000 bytes of fragmented UDP - and the second fragment
	carries neither port nor transaction ID, which is what fragment-based
	poisoning of a forwarder needs. RFC 9715 and every comparable resolver put
	1232 there instead.

	A plain `udp://` upstream, because that is the deployment the hole is in, and
	read off the query the mock received, because that is the only place the
	number is observable. `src/server/upstream_udp_size_test.odin` holds the same
	property at the unit level, including the half that must not change: a client
	that advertised less is not overruled upward.
	*/
	start_case(r, "upstream: a client's 65000-byte edns buffer is not forwarded upstream")
	{
		udp_port := next_port(r)
		cfg := base_config(udp_port, upstreams_at({upstream_port}, scheme = "udp://"), timeout = "3s")
		srv, ok := start_server(r, Server_Options{config = cfg, udp_port = udp_port})
		if ok {
			defer stop_server(&srv)
			asked := build_query(
				"buffer.example.",
				u16(dns.Type.A),
				id = 0x62,
				edns_size = 65000,
				allocator = context.temp_allocator,
			)
			// The premise, read the same way the assertion below reads the
			// forwarded copy.
			check_eq_int(r, int(dns.peek_udp_size(asked)), 65000, "the payload size the client asked with")
			res := query_udp(udp_port, asked, context.temp_allocator)
			if check(r, res.ok, "no answer came back") {
				forwarded := mock_last_query(mock)
				if check(r, len(forwarded) >= dns.HEADER_SIZE, "the upstream saw no readable query") {
					check_eq_int(
						r,
						int(dns.peek_udp_size(forwarded)),
						server.UPSTREAM_UDP_SIZE,
						"the payload size the upstream was asked with",
					)
				}
			}
		}
	}
	end_case(r)
}
