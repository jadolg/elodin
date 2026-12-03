package server

import "core:mem"
import "core:testing"
import "elodin:config"
import "elodin:dns"

/*
What answering over UDP from a large message costs follows what the answer can
hold, not what the message holds (issue #797): the same answer is built from a
message of thousands of records as from one a little over the limit, out of
about as much memory. Measured as the request's arena at its peak, which is
deterministic where time is not, and which every copy and every reading of the
message shows up in.
*/

@(private = "file")
LIMIT :: config.DEFAULT_MAX_UDP_RESPONSE

// A little over what LIMIT holds, against a full-length message.
@(private = "file")
SMALL :: 120

@(private = "file")
LARGE :: 4000

// How much more a large message may take than a small one.
@(private = "file")
FACTOR :: 2

@(private = "file")
NAME :: "www.example.com."

@(private = "file")
a_run :: proc(name: string, n: int) -> []dns.Record {
	out := make([]dns.Record, n, context.temp_allocator)
	for i in 0 ..< n {
		out[i] = a_record(name, {10, 0, u8(i >> 8), u8(i)}, ttl = 300)
	}
	return out
}

// The TC bit and answer count of `wire`, which `t` fails on if it is not a
// message.
@(private = "file")
answer_shape :: proc(t: ^testing.T, wire: []u8, loc := #caller_location) -> (tc: bool, answers: int, ok: bool) {
	m, err := dns.decode_message(wire, context.temp_allocator)
	if !testing.expectf(t, err == .None, "the answer does not decode: %v", err, loc = loc) {
		return false, 0, false
	}
	return m.flags.tc, len(m.answer), true
}

@(private = "file")
Measured :: struct {
	peak:    int,
	tc:      bool,
	answers: int,
}

@(private = "file")
expect_alike :: proc(t: ^testing.T, label: string, small, large: Measured, loc := #caller_location) {
	testing.expectf(t, small.tc == large.tc, "%s: TC is %v from the small message and %v from the large", label, small.tc, large.tc, loc = loc)
	testing.expectf(t, small.answers == large.answers && large.answers > 0, "%s: %d answers from the small message, %d from the large", label, small.answers, large.answers, loc = loc)
	testing.expectf(t, large.peak <= FACTOR * small.peak, "%s: the large message took %d bytes, the small one %d", label, large.peak, small.peak, loc = loc)
}

// A UDP query for NAME answered from a cache entry of `records` A records.
@(private = "file")
hit :: proc(t: ^testing.T, h: ^Harness, records: int, buf: []u8) -> (got: Measured, ok: bool) {
	if !seed_cache(t, h.answers, NAME, test_reply(NAME, .A, ..a_run(NAME, records), additional = {opt_record()})) {
		return
	}
	arena: mem.Arena
	mem.arena_init(&arena, buf)
	out, outcome, served := handle_query(&h.srv, test_query(NAME, opt = opt_record()), .UDP, TEST_CLIENT, mem.arena_allocator(&arena))
	if !testing.expectf(t, served && outcome == .Cached, "%d records: answered %v, %v", records, served, outcome) {
		return
	}
	got.peak = arena.peak_used
	got.tc, got.answers = answer_shape(t, out) or_return
	return got, true
}

@(test)
test_a_udp_hit_on_a_large_entry_costs_what_fits :: proc(t: ^testing.T) {
	h: Harness
	if !harness_start(t, &h, caching = true) {
		return
	}
	defer harness_stop(&h)
	defer free_all(context.temp_allocator)
	buf := make([]u8, 4 << 20)
	defer delete(buf)

	small, small_ok := hit(t, &h, SMALL, buf)
	large, large_ok := hit(t, &h, LARGE, buf)
	if small_ok && large_ok {
		expect_alike(t, "cache hit", small, large)
	}
}

/*
The steps that settle the OPT record walk the whole message, and two of them copy
or rebuild it: a record minted for an EDNS client is appended to the bytes, and
one taken out for a client without EDNS is cut off the end only where it is the
last record. So each of those shapes, through `match_client_opt`.
*/
@(test)
test_matching_the_opt_record_costs_what_fits :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	buf := make([]u8, 4 << 20)
	defer delete(buf)
	Case :: struct {
		label:       string,
		edns_client: bool,
		// The message carries an OPT record, ahead of `trailing` A records in
		// its additional section.
		opt:         bool,
		trailing:    bool,
	}
	cases := [?]Case {
		{label = "no OPT record, an EDNS client", edns_client = true},
		{label = "an OPT record ahead of the additional section, a client without EDNS", opt = true, trailing = true},
		{label = "an OPT record last, an EDNS client", edns_client = true, opt = true},
	}
	for c in cases {
		query_opt: Maybe(dns.Record)
		if c.edns_client {
			query_opt = opt_record()
		}
		query, err := dns.decode_message(test_query(NAME, opt = query_opt), context.temp_allocator)
		if !testing.expectf(t, err == .None, "%s: the query does not decode: %v", c.label, err) {
			continue
		}
		measure :: proc(t: ^testing.T, c: Case, query: dns.Message, records: int, buf: []u8) -> (got: Measured, ok: bool) {
			answers := a_run(NAME, 1 if c.trailing else records)
			additional: []dns.Record
			if c.trailing {
				additional = make([]dns.Record, records + 1, context.temp_allocator)
				additional[0] = opt_record()
				copy(additional[1:], a_run("x.example.com.", records))
			} else if c.opt {
				additional = {opt_record()}
			}
			wire := test_reply(NAME, .A, ..answers, additional = additional)
			arena: mem.Arena
			mem.arena_init(&arena, buf)
			spent := 0
			out := match_client_opt(wire, query, LIMIT, LIMIT, .Cached, &spent, mem.arena_allocator(&arena))
			got.peak = arena.peak_used
			if !testing.expectf(t, len(out) <= LIMIT, "%s: %d bytes from %d records", c.label, len(out), records) {
				return
			}
			got.tc, got.answers = answer_shape(t, out) or_return
			return got, true
		}
		small, small_ok := measure(t, c, query, SMALL, buf)
		large, large_ok := measure(t, c, query, LARGE, buf)
		if small_ok && large_ok {
			expect_alike(t, c.label, small, large)
		}
	}
}

// `fit_response` on its own, as the cookie path reaches it.
@(test)
test_fitting_a_large_answer_costs_what_fits :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	buf := make([]u8, 4 << 20)
	defer delete(buf)
	query, err := dns.decode_message(test_query(NAME, opt = opt_record()), context.temp_allocator)
	if !testing.expectf(t, err == .None, "the query does not decode: %v", err) {
		return
	}
	measure :: proc(t: ^testing.T, query: dns.Message, records: int, buf: []u8) -> (got: Measured, ok: bool) {
		wire := test_reply(NAME, .A, ..a_run(NAME, records), additional = {opt_record()})
		arena: mem.Arena
		mem.arena_init(&arena, buf)
		spent := 0
		out := fit_response(wire, LIMIT, query, &spent, mem.arena_allocator(&arena))
		got.peak = arena.peak_used
		got.tc, got.answers = answer_shape(t, out) or_return
		return got, true
	}
	small, small_ok := measure(t, query, SMALL, buf)
	large, large_ok := measure(t, query, LARGE, buf)
	if small_ok && large_ok {
		expect_alike(t, "fit", small, large)
	}
}

/*
An answer with no OPT record whose cut ends an OPT record or less short of the
limit, for a client that sent one. The answer as stored is over the limit and is
cut whatever happens, so the record minted for the client goes into it and the
fit makes room, as on the answer before the cut; the cut alone would read as an
answer that fits, and a mint that does not fit beside one is given up.
*/
@(test)
test_a_cut_keeps_the_minted_opt_record :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	// One address, a record of `pad` octets, and an RRset the cut runs through.
	unminted :: proc(pad: int) -> []u8 {
		additional := make([]dns.Record, 1 + 200, context.temp_allocator)
		additional[0] = dns.Record {
			name  = "p.example.com.",
			type  = dns.Type(65280),
			class = .IN,
			ttl   = 300,
			data  = dns.Rdata_Raw{data = make([]u8, pad, context.temp_allocator)},
		}
		copy(additional[1:], a_run("q.example.com.", 200))
		return test_reply(NAME, .A, a_record(NAME, {192, 0, 2, 1}), additional = additional)
	}
	wire: []u8
	for pad in 0 ..< LIMIT {
		w := unminted(pad)
		cut, kept := dns.cut_to_fit(w, LIMIT, context.temp_allocator)
		if kept < len(w) && len(cut) > LIMIT - dns.EMPTY_OPT_SIZE && len(cut) <= LIMIT {
			wire = w
			break
		}
	}
	if !testing.expect(t, wire != nil, "no answer cuts to within an OPT record of the limit") {
		return
	}
	has_opt :: proc(t: ^testing.T, label: string, out: []u8) {
		m, err := dns.decode_message(out, context.temp_allocator)
		if testing.expectf(t, err == .None, "%s: the answer does not decode: %v", label, err) {
			_, found := dns.find_opt(m)
			testing.expectf(t, found && len(out) <= LIMIT, "%s: %d bytes, OPT record %v", label, len(out), found)
		}
	}

	query, err := dns.decode_message(test_query(NAME, opt = opt_record()), context.temp_allocator)
	if !testing.expectf(t, err == .None, "the query does not decode: %v", err) {
		return
	}
	spent := 0
	has_opt(t, "forwarded", match_client_opt(wire, query, LIMIT, LIMIT, .Forwarded, &spent, context.temp_allocator))

	h: Harness
	if !harness_start(t, &h, caching = true) {
		return
	}
	defer harness_stop(&h)
	if !seed_cache(t, h.answers, NAME, wire) {
		return
	}
	out, outcome, served := handle_query(&h.srv, test_query(NAME, opt = opt_record()), .UDP, TEST_CLIENT, context.temp_allocator)
	if testing.expectf(t, served && outcome == .Cached, "answered %v, %v", served, outcome) {
		has_opt(t, "cached", out)
	}
}
