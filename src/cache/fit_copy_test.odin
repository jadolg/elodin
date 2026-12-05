package cache

import "core:testing"
import "core:time"
import "elodin:dns"
import "elodin:loop"

/*
`get` with `fit`: a hit on an entry larger than the answer can go out in is
copied as `dns.cut_to_fit` cuts it, and its TTLs are counted down in the records
the copy holds and nowhere else.
*/

@(private = "file")
FIT :: 1232

@(private = "file")
RECORDS :: 4000

// RECORDS A records at www.example.com. with `ttl`, an OPT record with DO set
// behind them, and the wire and key they are stored under.
@(private = "file")
large_entry :: proc(c: ^Cache, kb: []u8, ttl: u32, cname := false) -> (key: string, wire: []u8, ok: bool) {
	answer := make([]dns.Record, RECORDS + (1 if cname else 0), context.temp_allocator)
	owner := "www.example.com."
	if cname {
		answer[0] = {name = owner, type = .CNAME, class = .IN, ttl = ttl, data = dns.Rdata_Name{name = "cdn.example.net."}}
		owner = "cdn.example.net."
	}
	for i in 0 ..< RECORDS {
		answer[len(answer) - RECORDS + i] = {name = owner, type = .A, class = .IN, ttl = ttl, data = dns.Rdata_A{addr = {10, 0, u8(i >> 8), u8(i)}}}
	}
	m := dns.Message {
		id         = 1,
		question   = []dns.Question{{name = "www.example.com.", type = .A, class = .IN}},
		answer     = answer,
		additional = []dns.Record{dns.make_opt(4096, true)},
	}
	m.flags.qr = true
	m.flags.ra = true
	msg: dns.Message
	wire, msg = wire_and_msg(m)
	key = key_for(kb, "www.example.com.")
	return key, wire, put(c, key, wire, msg, 7)
}

// The answer TTLs `wire` carries, and its OPT record's TTL field.
@(private = "file")
read_cut :: proc(t: ^testing.T, wire: []u8) -> (ttls: []u32, opt_ttl: u32, ok: bool) {
	m, err := dns.decode_message(wire, context.temp_allocator)
	if !testing.expectf(t, err == .None, "the copy does not decode: %v", err) {
		return nil, 0, false
	}
	opt, found := dns.find_opt(m)
	if !testing.expect(t, found, "the copy lost its OPT record") {
		return nil, 0, false
	}
	ttls = make([]u32, len(m.answer), context.temp_allocator)
	for rec, i in m.answer {
		ttls[i] = rec.ttl
	}
	return ttls, opt.ttl, true
}

@(test)
test_get_copies_a_large_entry_cut_to_fit :: proc(t: ^testing.T) {
	c := make_cache(Options{max_entries = 8, max_ttl = 3600})
	defer destroy(c)
	defer free_all(context.temp_allocator)
	kb: [KEY_MAX]u8
	key, wire, stored := large_entry(c, kb[:], 300)
	if !testing.expect(t, stored, "the entry was not stored") {
		return
	}
	e := entry_of(c, key)
	if !testing.expect(t, e != nil, "there is no entry") {
		return
	}
	e.inserted = loop.moment_add(loop.moment_now(), -100 * time.Second)

	whole, _, found := get(c, key, context.temp_allocator, checked_against = 7)
	if !testing.expect(t, found, "the entry was not found") {
		return
	}
	testing.expectf(t, len(whole) == len(wire), "without `fit` the copy is %d bytes of %d", len(whole), len(wire))

	cut, hit, cut_found := get(c, key, context.temp_allocator, checked_against = 7, fit = FIT)
	if !testing.expect(t, cut_found && !hit.stale, "the entry was not found fresh") {
		return
	}
	testing.expectf(t, len(cut) < len(wire) / 10, "the copy is %d bytes of the entry's %d", len(cut), len(wire))
	ttls, opt_ttl, ok := read_cut(t, cut)
	if !ok {
		return
	}
	testing.expectf(t, len(ttls) > 0 && len(ttls) < RECORDS, "the copy holds %d of %d answer records", len(ttls), RECORDS)
	for ttl, i in ttls {
		// 199 when the clock crosses a second between the store and the read.
		if !testing.expectf(t, ttl == 200 || ttl == 199, "record %d of the copy says %d, not the 200 left of 300", i, ttl) {
			break
		}
	}
	testing.expectf(t, opt_ttl == 0x8000, "the OPT record's flags and extended rcode read %x, not DO alone", opt_ttl)
}

@(test)
test_get_copies_a_stale_large_entry_cut_to_fit :: proc(t: ^testing.T) {
	c := make_cache(Options{max_entries = 8, max_ttl = 3600, serve_stale = true})
	defer destroy(c)
	defer free_all(context.temp_allocator)
	kb: [KEY_MAX]u8
	key, wire, stored := large_entry(c, kb[:], 300)
	if !testing.expect(t, stored, "the entry was not stored") {
		return
	}
	sync_expire(t, c, key)

	cut, hit, found := get(c, key, context.temp_allocator, checked_against = 7, fit = FIT)
	if !testing.expect(t, found && hit.stale, "the entry was not found stale") {
		return
	}
	testing.expectf(t, len(cut) < len(wire) / 10, "the copy is %d bytes of the entry's %d", len(cut), len(wire))
	ttls, opt_ttl, ok := read_cut(t, cut)
	if !ok {
		return
	}
	for ttl, i in ttls {
		if !testing.expectf(t, ttl == STALE_TTL, "record %d of the copy says %d, not %d", i, ttl, STALE_TTL) {
			break
		}
	}
	testing.expectf(t, opt_ttl == 0x8000, "the OPT record's flags and extended rcode read %x, not DO alone", opt_ttl)
}

// The caller of a `recheck` reads the whole answer against its rules, so that
// copy is not cut.
@(test)
test_get_copies_a_large_entry_to_recheck_whole :: proc(t: ^testing.T) {
	c := make_cache(Options{max_entries = 8, max_ttl = 3600})
	defer destroy(c)
	defer free_all(context.temp_allocator)
	kb: [KEY_MAX]u8
	key, wire, stored := large_entry(c, kb[:], 300, cname = true)
	if !testing.expect(t, stored, "the entry was not stored") {
		return
	}
	out, hit, found := get(c, key, context.temp_allocator, checked_against = 8, fit = FIT)
	if !testing.expect(t, found && hit.recheck, "the entry did not come back to be rechecked") {
		return
	}
	testing.expectf(t, len(out) == len(wire), "the copy to recheck is %d bytes of %d", len(out), len(wire))
}
