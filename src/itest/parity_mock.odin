package itest

import "core:mem"

/*
The deterministic upstream the parity check compares against.

Answers any question at all, from a zone synthesised out of a hash of the name
and type, so the generator never has to stay inside a list of names somebody
wrote down. The same question always produces the same answer, which is what
makes a failing seed reproducible.

Built byte by byte rather than with `elodin:dns`, for the reason
`parity_wire.odin` gives: an upstream that encoded its answers with the codec
under test would only ever hand elodin messages that codec already agrees with,
and the records worth worrying about are exactly the ones it does not model.

What the zone is for is coverage of shapes rather than realism. Every RR type
the suite can think of, a compressed name inside the RDATA of each type that may
carry one, character-strings that are empty and character-strings that are full,
TTLs at both ends of their range, unassigned types with opaque RDATA, answers
that fit a datagram and answers that cannot.
*/

@(private = "file")
PM_ZONE :: "parity.test."

// The server half of the cookie this mock issues. Fixed, so a test can tell it
// from one elodin minted.
@(private = "file")
PM_SERVER_COOKIE := []u8{0x9a, 0x11, 0x7e, 0x5e, 0x5e, 0x7e, 0x11, 0x9a}

/*
A response to `query`.

`over_tcp` selects between the whole answer and the truncated stub a datagram
gets when the whole answer would not fit what the query advertised - which is
what a real server does, and what puts elodin's own truncation path under the
comparison rather than around it.
*/
parity_synth_reply :: proc(
	query: []u8,
	over_tcp: bool,
	allocator := context.allocator,
	// Serve the wide scenarios' shapes as well; see parity_wide.odin.
	wide := false,
) -> []u8 {
	name, qtype, qclass, q_end, ok := pm_question(query, allocator)
	if !ok {
		return pm_formerr(query, allocator)
	}

	seed := pm_hash(name, qtype)
	r := Pg_Rand{state = seed}
	shape := int(pg_next(&r) % 16)

	body := make([dynamic]u8, 0, 512, allocator)
	counts: [3]u16
	rcode := u16(0)
	aa := false
	extra: Pm_Wide
	// A validating upstream's claim, which is not this server's to repeat.
	ad := wide && seed >> 20 & 3 == 0

	// A class this zone does not serve is refused, the way a real server does.
	if qclass != 1 && qclass != 255 {
		rcode = 5
	} else {
		switch shape {
		case 0:
			rcode = 3
			counts[1] = pm_soa_authority(&body, &r, allocator)
		case 1:
			counts[1] = pm_soa_authority(&body, &r, allocator)
		case 2:
			counts[0] = pm_cname_chain(&body, &r, qtype, q_end, wide, allocator)
			if wide {
				extra.opt_at = len(body)
				counts[2] = pm_glue(&body, &r, allocator)
			}
		case 3:
			counts[0] = pm_answer(&body, &r, qtype, allocator)
			counts[1] = pm_ns_authority(&body, allocator)
			counts[2] = pm_glue(&body, &r, allocator)
		case 4:
			counts[0] = pm_large_answer(&body, &r, qtype, query[12:q_end - 4], q_end, allocator)
		case 5:
			aa = true
			counts[0] = pm_answer(&body, &r, qtype, allocator)
		case:
			switch {
			case !wide:
				counts[0] = pm_answer(&body, &r, qtype, allocator)
			case shape < 10:
				counts[0] = pm_wide_answer(&body, &r, qtype, allocator)
			case:
				extra = pm_wide_reply(&body, &r, query[12:q_end - 4], qtype, q_end, allocator)
				counts, rcode = extra.counts, extra.rcode
			}
		}
	}

	/*
	One answer in thirty-two carries a second OPT record, in the answer section
	where RFC 6891 section 6.1.1 says none may go - the shape of issue #353,
	which handed on reaches a client as an OPT it never negotiated, or as two. Only behind
	an answer with nothing written after it, so the record lands in the answer
	section; and off the top bits of the hash rather than a draw from `r`, so
	every other name keeps the zone it had and the committed seeds still mean
	what they meant.
	*/
	if rcode == 0 && counts[0] > 0 && counts[1] == 0 && counts[2] == 0 && seed >> 59 == 0 {
		append(&body, ..PM_STRAY_OPT[:])
		counts[0] += 1
	}

	// The OPT record goes last, after every other record has been written, so
	// the additional count is settled before it is bumped for this one.
	opt := pm_opt(query, &r, shape, allocator)
	// An upstream that has handed out a cookie owes one on every reply (RFC 7873
	// section 5.3), so only a query without one is answered without EDNS.
	if extra.no_opt && !pm_sent_cookie(query) {
		opt = nil
	}
	if opt != nil && wide {
		opt = pm_wide_opt(opt, extra.ext_rcode, allocator)
	}
	if opt != nil {
		/*
		One answer in thirty-two owns its OPT record by the question's name
		rather than the root, which RFC 6891 section 6.1.2 forbids - the shape
		of issue #301. Off the hash for the reason the stray record above is.
		Replaced whole, because the truncated stub below carries `opt` too.
		*/
		if seed >> 59 == 1 {
			owned := make([]u8, len(opt) + 1, allocator)
			copy(owned, PM_PTR_Q)
			copy(owned[2:], opt[1:])
			opt = owned
		}
		inject_at(&body, extra.opt_at if extra.opt_at > 0 else len(body), ..opt)
		counts[2] += 1
	}

	reply := pm_assemble(query, q_end, body[:], counts, rcode, aa, ad, allocator)

	// Truncation, decided against what the query said it could receive rather
	// than against a constant: a client that advertised 4096 gets 4096.
	if !over_tcp {
		limit := pm_advertised_size(query)
		if len(reply) > limit {
			/*
			The records go; the OPT record stays.

			A truncated answer is still an EDNS answer, and it still carries the
			cookie the exchange is running on - drop the OPT here and the
			resolver is handed a reply with no cookie to a query that had one,
			which it is right to throw away, and the retry over TCP it was being
			told to make never happens. Which is the same defect this check
			found in elodin's own encoder; a mock that repeated it would be
			testing the recovery path with a message no real server sends.
			*/
			counts_with_opt := [3]u16{0, 0, 0}
			body_with_opt := opt
			if opt != nil {
				counts_with_opt[2] = 1
			}
			stub := pm_assemble(
				query,
				q_end,
				body_with_opt,
				counts_with_opt,
				rcode,
				aa,
				ad,
				allocator,
			)
			stub[2] |= 0x02
			return stub
		}
	}
	return reply
}

// A bare OPT record: root owner, type 41, a payload size of 4096, no options.
@(private = "file")
PM_STRAY_OPT := [11]u8{0, 0, 41, 0x10, 0, 0, 0, 0, 0, 0, 0}

// --- message assembly ------------------------------------------------------

@(private = "file")
pm_assemble :: proc(
	query: []u8,
	q_end: int,
	body: []u8,
	counts: [3]u16,
	rcode: u16,
	aa, ad: bool,
	allocator: mem.Allocator,
) -> []u8 {
	out := make([dynamic]u8, 0, q_end + len(body), allocator)
	// Header and question copied from the query, so the question comes back
	// exactly as it was asked - the case included, which is what a client
	// randomising it is relying on.
	append(&out, ..query[:q_end])

	// The AA shape answers as a careless authoritative-only server does: AA
	// set, RA clear and the reserved Z bit set. None of them is a bit a
	// forwarder passes on (RFC 1035 section 4.1.1).
	flags := u16(0x8000) // QR
	if aa {
		flags |= 0x0400 | 0x0040 // AA, Z
	} else {
		flags |= 0x0080 // RA
	}
	if query[2] & 0x01 != 0 {
		flags |= 0x0100 // RD, echoed
	}
	if query[3] & 0x10 != 0 {
		flags |= 0x0010 // CD, echoed
	}
	if ad {
		flags |= 0x0020 // AD
	}
	flags |= rcode & 0xf

	out[2] = u8(flags >> 8)
	out[3] = u8(flags)
	pm_set16(out[:], 4, 1)
	pm_set16(out[:], 6, counts[0])
	pm_set16(out[:], 8, counts[1])
	pm_set16(out[:], 10, counts[2])

	append(&out, ..body)
	return out[:]
}

@(private = "file")
pm_formerr :: proc(query: []u8, allocator: mem.Allocator) -> []u8 {
	out := make([]u8, 12, allocator)
	copy(out, query[:min(len(query), 12)])
	out[2] = 0x80
	out[3] = 0x01
	for i in 4 ..< 12 {
		out[i] = 0
	}
	return out
}

/*
The question, as the mock needs it.

Its own walk rather than `pw_parse`'s, because a query is not a response and
most of what that returns does not exist here; and its own rather than
`elodin:dns`'s, for the reason at the top of the file.
*/
@(private = "file")
pm_question :: proc(
	query: []u8,
	allocator: mem.Allocator,
) -> (
	name: []u8,
	qtype, qclass: u16,
	q_end: int,
	ok: bool,
) {
	if len(query) < 12 {
		return nil, 0, 0, 0, false
	}
	if pw_u16(query, 4) != 1 {
		return nil, 0, 0, 0, false
	}
	n, next, name_ok := pw_name(query, 12, allocator)
	if !name_ok || next + 4 > len(query) {
		return nil, 0, 0, 0, false
	}
	pw_lower_name(n)
	return n, pw_u16(query, next), pw_u16(query, next + 2), next + 4, true
}

@(private = "file")
pm_sent_cookie :: proc(query: []u8) -> bool {
	_, sent := pw_option(pw_parse(query, context.temp_allocator).opt.options, 10)
	return sent
}

// What the query said it could receive: its EDNS payload size, or the 512 bytes
// a message without EDNS is held to (RFC 1035 section 4.2.1).
@(private = "file")
pm_advertised_size :: proc(query: []u8) -> int {
	m := pw_parse(query, context.temp_allocator)
	if !m.ok || !m.opt.present {
		return 512
	}
	// A payload size below the bare 512 is not a smaller limit; RFC 6891
	// section 6.2.5 says to treat it as 512.
	return max(int(m.opt.udp_size), 512)
}

// --- sections --------------------------------------------------------------

/*
Records of the type that was asked for.

The owner name is always the compression pointer to the question, which is what
a real server writes and what makes every answer here exercise the reader's
decompression rather than only the easy path.
*/
@(private)
pm_answer :: proc(
	body: ^[dynamic]u8,
	r: ^Pg_Rand,
	qtype: u16,
	allocator: mem.Allocator,
) -> u16 {
	if qtype == 255 {
		// ANY: a spread, because an answer holding several types at once is
		// where a re-encode drops the one it has no structure for.
		pm_rr(body, PM_PTR_Q, 1, 1, 300, pm_rdata(r, 1, allocator), allocator)
		pm_rr(body, PM_PTR_Q, 28, 1, 300, pm_rdata(r, 28, allocator), allocator)
		pm_rr(body, PM_PTR_Q, 16, 1, 300, pm_rdata(r, 16, allocator), allocator)
		pm_rr(body, PM_PTR_Q, 15, 1, 300, pm_rdata(r, 15, allocator), allocator)
		return 4
	}
	count := u16(1 + pg_int(r, 3))
	for i in 0 ..< count {
		// TTLs at both ends: zero is legal and means "do not cache", and the
		// top of the range is where a signed-vs-unsigned slip shows up. For odd
		// types the second record has the top bit set instead of zero, which
		// RFC 8767 section 4 reads as positive, so the RRset goes out at 300; a
		// zero beside it would take the set to zero however the top bit is
		// read. Even types keep the zero.
		ttl := u32(300)
		switch i {
		case 1:
			ttl = 0x8000_0010 if qtype % 2 == 1 else 0
		case 2:
			ttl = 0x7fffffff
		}
		pm_rr(body, PM_PTR_Q, qtype, 1, ttl, pm_rdata(r, qtype, allocator), allocator)
	}
	return count
}

// Enough records that the answer cannot fit a datagram, so the truncate-and-
// retry path is walked rather than assumed.
@(private = "file")
pm_large_answer :: proc(
	body: ^[dynamic]u8,
	r: ^Pg_Rand,
	qtype: u16,
	qname: []u8,
	base: int,
	allocator: mem.Allocator,
) -> u16 {
	count := u16(40)
	for _ in 0 ..< count {
		// RRSIG and NSEC owners are spelled out in full, and the re-encode
		// `fit_response` makes when it cuts this answer down compresses them,
		// so the pointer `pm_rdata_aimed` puts in each aims at a moving target.
		if qtype == 46 || qtype == 47 {
			owner_at := base + len(body^)
			pm_rr(body, qname, qtype, 1, 3600, pm_rdata_aimed(r, qtype, owner_at, allocator), allocator)
			continue
		}
		pm_rr(body, PM_PTR_Q, qtype, 1, 3600, pm_rdata(r, qtype, allocator), allocator)
	}
	return count
}

@(private = "file")
pm_cname_chain :: proc(
	body: ^[dynamic]u8,
	r: ^Pg_Rand,
	qtype: u16,
	base: int,
	wide: bool,
	allocator: mem.Allocator,
) -> u16 {
	// Half the chains end at a name a `$dnstype` rule lists, so the walk is
	// judged on the question's type (PARITY_BLOCKED_TYPED). Picked by where the
	// record lands rather than drawn, so a seed replays the stream it found.
	alias := pg_encode_name("typed-alias." + PM_ZONE if base & 1 == 1 else "alias." + PM_ZONE, allocator)
	pm_rr(body, PM_PTR_Q, 5, 1, 600, alias, allocator)
	if qtype == 5 {
		return 1
	}
	// The owner is spelled out in full after a CNAME target spelled out in
	// full, and a re-encode compresses both.
	owner_at := base + len(body^)
	rdata := pm_rdata_aimed(r, qtype, owner_at, allocator)
	if wide {
		rdata = pm_aim_pointers(rdata, qtype, owner_at, allocator)
	}
	pm_rr(body, alias, qtype, 1, 600, rdata, allocator)
	return 2
}

/*
RDATA for `qtype`, with the RRSIG signer or the NSEC next owner compressed into
a pointer at `target`.

RFC 4034 sections 3.1.7 and 4.1.1 forbid compressing either, which is why a
server that does it anyway is worth being. `target` is the record's own owner,
written out in full where a re-encode will compress it, so the offset the
pointer holds names something else in the message the client gets unless the
name was expanded on the way through. A pointer at the question would survive
any re-encode and prove nothing.
*/
@(private = "file")
pm_rdata_aimed :: proc(r: ^Pg_Rand, qtype: u16, target: int, allocator: mem.Allocator) -> []u8 {
	rdata := pm_rdata(r, qtype, allocator)
	switch qtype {
	case 46:
		return pm_compress_name(rdata, 18, target, allocator)
	case 47:
		return pm_compress_name(rdata, 0, target, allocator)
	}
	return rdata
}

// `rdata` with the uncompressed name at `at` replaced by a pointer to `target`.
@(private = "file")
pm_compress_name :: proc(rdata: []u8, at, target: int, allocator: mem.Allocator) -> []u8 {
	end := at
	for rdata[end] != 0 {
		end += 1 + int(rdata[end])
	}
	out := make([dynamic]u8, 0, len(rdata), allocator)
	append(&out, ..rdata[:at])
	append(&out, 0xc0 | u8(target >> 8), u8(target))
	append(&out, ..rdata[end + 1:])
	return out[:]
}

@(private)
pm_soa_authority :: proc(body: ^[dynamic]u8, r: ^Pg_Rand, allocator: mem.Allocator) -> u16 {
	pm_rr(body, pg_encode_name(PM_ZONE, allocator), 6, 1, 900, pm_rdata(r, 6, allocator), allocator)
	return 1
}

@(private)
pm_ns_authority :: proc(body: ^[dynamic]u8, allocator: mem.Allocator) -> u16 {
	pm_rr(
		body,
		pg_encode_name(PM_ZONE, allocator),
		2,
		1,
		1800,
		pg_encode_name("ns1." + PM_ZONE, allocator),
		allocator,
	)
	return 1
}

@(private)
pm_glue :: proc(body: ^[dynamic]u8, r: ^Pg_Rand, allocator: mem.Allocator) -> u16 {
	ns := pg_encode_name("ns1." + PM_ZONE, allocator)
	/*
	One address, or now and then a run of them: an RRset too big for a client
	without EDNS, which has to be left out whole rather than cut where the
	datagram ran out (RFC 2181 section 9). See `pc_whole_rrsets`.

	Decided by the first address, already drawn, and the rest of the run fixed,
	so the generator draws exactly what it drew before: a recorded seed in
	testdata/parity-seeds asks the same queries. A reply whose first address
	starts a run is a larger one than it was when the seed was recorded.
	*/
	first := pm_rdata(r, 1, allocator)
	pm_rr(body, ns, 1, 1, 1800, first, allocator)
	addresses := 1
	if len(first) == 4 && first[3] % 4 == 0 {
		for i in 1 ..< PM_GLUE_RUN {
			pm_rr(body, ns, 1, 1, 1800, []u8{198, 51, 100, u8(i)}, allocator)
		}
		addresses = PM_GLUE_RUN
	}
	pm_rr(body, ns, 28, 1, 1800, pm_rdata(r, 28, allocator), allocator)
	return u16(addresses + 1)
}

// Enough A records for one name to pass 512 bytes on their own.
@(private = "file")
PM_GLUE_RUN :: 40

/*
The response's OPT record.

Present whenever the query carried one, which is what a server that speaks EDNS
does. The DO bit is echoed. What the options hold varies by shape: NSID names
the server that answered, and an unassigned code is there to ask whether an
option nothing in the path recognises still reaches the client.
*/
@(private = "file")
pm_opt :: proc(query: []u8, r: ^Pg_Rand, shape: int, allocator: mem.Allocator) -> []u8 {
	q := pw_parse(query, context.temp_allocator)
	if !q.ok || !q.opt.present {
		return nil
	}

	rdata := make([dynamic]u8, 0, 32, allocator)

	// NSID names the server that answered. Always present, because it is the
	// plainest case of an option a forwarder has no business dropping: it is
	// information the client asked for by name.
	nsid := "parity-mock"
	pm_put16(&rdata, 3)
	pm_put16(&rdata, u16(len(nsid)))
	append(&rdata, nsid)

	/*
	A cookie, when the query carried one.

	Written here rather than by `Mock.cookies`, which would build it with
	elodin's own encoder - and the question being asked is what happens to the
	*other* options when this server takes this cookie back out. An upstream
	whose OPT record was assembled by the codec under test could not ask it.
	*/
	if sent, has_cookie := pw_option(q.opt.options, 10); has_cookie && len(sent) >= PC_COOKIE_CLIENT_LEN {
		pm_put16(&rdata, 10)
		pm_put16(&rdata, u16(PC_COOKIE_CLIENT_LEN + len(PM_SERVER_COOKIE)))
		append(&rdata, ..sent[:PC_COOKIE_CLIENT_LEN])
		append(&rdata, ..PM_SERVER_COOKIE)
	}

	if shape % 4 == 1 {
		// An option nothing in the path recognises, to ask whether a code with
		// no meaning to this server still reaches the client.
		pm_put16(&rdata, 65002)
		pm_put16(&rdata, 4)
		append(&rdata, 0xde, 0xad, 0xbe, 0xef)
	}

	/*
	An idle timeout for a connection this hop is not an end of.

	edns-tcp-keepalive is hop by hop, so an upstream's is meaningless to the
	client and must not reach it - `dns.strip_edns_options` is what stops it, on
	every transport and whether or not elodin writes one of its own.

	One second, where `parity_scenario_config` pins elodin's own timeout at ten. On the
	answers elodin writes no keepalive into, the option's presence is the
	finding and the value is beside the point; on the two transports where it
	writes one, the value is the whole of what is left to read, and this is what
	makes reading it possible. `pc_opt_contents` compares it in this mode for
	that reason and does not in the live one, where the upstream's ten seconds
	would be a coincidence rather than a copy.

	Unconditional, because the leak it asks about is: the check that catches a
	code this server never mints is the one that goes quiet on exactly the
	answers elodin mints a keepalive into, and this has to be in both.
	*/
	pm_put16(&rdata, 11)
	pm_put16(&rdata, 2)
	append(&rdata, 0, 10)

	out := make([dynamic]u8, 0, 16 + len(rdata), allocator)
	append(&out, 0) // root owner name
	pm_put16(&out, 41)
	pm_put16(&out, 1232) // the payload size this mock can receive
	append(&out, 0, 0) // extended rcode, version
	pm_put16(&out, q.opt.flags & PW_DO)
	pm_put16(&out, u16(len(rdata)))
	append(&out, ..rdata[:])
	return out[:]
}

// --- records ---------------------------------------------------------------

// The two bytes that point at the question's name, which always starts at
// offset 12.
@(private)
PM_PTR_Q := []u8{0xc0, 0x0c}

@(private)
pm_rr :: proc(
	body: ^[dynamic]u8,
	name: []u8,
	type, class: u16,
	ttl: u32,
	rdata: []u8,
	allocator: mem.Allocator,
) {
	append(body, ..name)
	pm_put16(body, type)
	pm_put16(body, class)
	pm_put32(body, ttl)
	pm_put16(body, u16(len(rdata)))
	append(body, ..rdata)
}

@(private)
pm_bytes :: proc(r: ^Pg_Rand, n: int, allocator: mem.Allocator) -> []u8 {
	out := make([]u8, n, allocator)
	for i in 0 ..< n {
		out[i] = u8(pg_next(r) & 0xff)
	}
	return out
}

@(private = "file")
pm_hash :: proc(name: []u8, qtype: u16) -> u64 {
	// FNV-1a, so the zone a name gets does not move when anything else here
	// changes.
	h := u64(0xcbf29ce484222325)
	for b in name {
		h = (h ~ u64(b)) * 0x100000001b3
	}
	h = (h ~ u64(qtype)) * 0x100000001b3
	return h
}

@(private = "file")
pm_set16 :: proc(b: []u8, off: int, v: u16) {
	b[off] = u8(v >> 8)
	b[off + 1] = u8(v)
}

@(private)
pm_put16 :: proc(buf: ^[dynamic]u8, v: u16) {
	append(buf, u8(v >> 8), u8(v))
}

@(private)
pm_put32 :: proc(buf: ^[dynamic]u8, v: u32) {
	append(buf, u8(v >> 24), u8(v >> 16), u8(v >> 8), u8(v))
}
