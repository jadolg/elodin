package cache

import "core:fmt"
import "core:mem"
import "core:sync"
import "core:testing"
import "core:time"
import "elodin:dns"
import "elodin:loop"
import "elodin:testkit"

// Encodes `m` and decodes it back: the wire a cache entry stores, and the
// message `put` is handed beside it.
@(private)
wire_and_msg :: proc(m: dns.Message, allocator := context.temp_allocator) -> ([]u8, dns.Message) {
	wire, _, err := dns.encode_message(m, allocator)
	if err != .None {
		panic("failed to encode a test message")
	}
	decoded, derr := dns.decode_message(wire, allocator)
	if derr != .None {
		panic("failed to decode a test message")
	}
	return wire, decoded
}

// Whole seconds since `m`, which bounds what a read after `m` takes off a TTL
// stored after it: `get` takes off the whole seconds since the store.
seconds_since :: proc(m: loop.Moment) -> u32 {
	return u32(time.duration_seconds(loop.moment_since(m)))
}

// Whether a TTL read back is the `want` stored, less no more than `gone` seconds.
ttl_fresh :: proc(got, want, gone: u32) -> bool {
	return got <= want && want - got <= gone
}

// An RRSIG over `covered` at `name`, expiring at `expiration`, carried with
// `section_ttl` and stating `original_ttl`; signed by example.com., algorithm 8,
// with a signature nothing verifies.
@(private)
rrsig_record :: proc(name: string, covered: dns.Type, expiration: u32, section_ttl: u32, original_ttl: u32 = 86400) -> dns.Record {
	data := make([]u8, 35, context.temp_allocator)
	data[0], data[1], data[2], data[3] = u8(u16(covered) >> 8), u8(u16(covered)), 8, 2
	dns.write_ttl_at(data, 4, original_ttl)
	dns.write_ttl_at(data, 8, expiration)
	dns.write_ttl_at(data, 12, expiration - 30 * 86400) // inception
	copy(data[16:], []u8{0x12, 0x34, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0xde, 0xad, 0xbe, 0xef})
	return {name = name, type = .RRSIG, class = .IN, ttl = section_ttl, data = dns.Rdata_Raw{data = data}}
}

// An authority section holding `zone`'s SOA, which is what a denial carries
// (RFC 2308 section 2.1) and what the cache reads its lifetime from.
@(private)
nx_target_soa :: proc(zone: string, ttl: u32 = 3600, minimum: u32 = 600) -> []dns.Record {
	soa := make([]dns.Record, 1, context.temp_allocator)
	soa[0] = dns.Record {
		name = zone,
		type = .SOA,
		class = .IN,
		ttl = ttl,
		data = dns.Rdata_SOA {
			ns = "ns.example.net.",
			mbox = "hostmaster.example.net.",
			serial = 1,
			refresh = 7200,
			retry = 3600,
			expire = 1209600,
			minimum = minimum,
		},
	}
	return soa
}

@(private)
build_answer :: proc(name: string, ttl: u32) -> ([]u8, dns.Message) {
	m := dns.Message {
		id       = 0x1111,
		question = []dns.Question{{name = name, type = .A, class = .IN}},
		answer   = []dns.Record {
			{name = name, type = .A, class = .IN, ttl = ttl, data = dns.Rdata_A{addr = {1, 2, 3, 4}}},
		},
	}
	m.flags.qr = true
	m.flags.ra = true
	return wire_and_msg(m)
}

@(private)
build_nxdomain :: proc(name: string, soa_min: u32, edns := false) -> ([]u8, dns.Message) {
	opt := []dns.Record{dns.make_opt(dns.EDNS_UDP_SIZE, false)}
	m := dns.Message {
		id        = 0x2222,
		question  = []dns.Question{{name = name, type = .A, class = .IN}},
		authority = nx_target_soa("example.com.", minimum = soa_min),
	}
	m.flags.qr = true
	m.flags.ra = true
	m.flags.rcode = u8(dns.Rcode.NX_Domain)
	if edns {
		m.additional = opt
	}
	return wire_and_msg(m)
}

@(private)
key_for :: proc(buf: []u8, name: string) -> string {
	return make_key(buf, name, .A, .IN, false)
}

@(test)
test_put_and_get :: proc(t: ^testing.T) {
	c := make_cache(Options{max_entries = 8, max_ttl = 3600})
	defer destroy(c)

	wire, msg := build_answer("example.com.", 300)
	kb: [KEY_MAX]u8
	key := key_for(kb[:], "example.com.")

	before := loop.moment_now()
	testing.expect(t, put(c, key, wire, msg), "put should succeed")
	testing.expect_value(t, len_entries(c), 1)

	got, hit, ok := get(c, key, context.temp_allocator)
	testing.expect(t, ok, "expected a hit")
	testing.expect(t, !hit.stale, "entry should be fresh")

	decoded, derr := dns.decode_message(got, context.temp_allocator)
	if !testing.expect_value(t, derr, dns.Decode_Error.None) || !testing.expect_value(t, len(decoded.answer), 1) {
		return
	}
	ttl := decoded.answer[0].ttl
	testing.expectf(t, ttl_fresh(ttl, 300, seconds_since(before)), "the TTL came back as %d, not the 300 stored", ttl)

	_, _, miss := get(c, key_for(kb[:], "other.com."), context.temp_allocator)
	testing.expect(t, !miss, "expected a miss for an unrelated name")

	s := stats(c)
	testing.expect_value(t, s.hits, u64(1))
	testing.expect_value(t, s.misses, u64(1))
	free_all(context.temp_allocator)
}

@(test)
test_ttl_clamping :: proc(t: ^testing.T) {
	c := make_cache(Options{max_entries = 8, min_ttl = 60, max_ttl = 120})
	defer destroy(c)

	// A 3600s answer must be held no longer than max_ttl.
	wire, msg := build_answer("long.example.", 3600)
	kb: [KEY_MAX]u8
	key := key_for(kb[:], "long.example.")
	before := loop.moment_now()
	testing.expect(t, put(c, key, wire, msg), "put should succeed")

	got, _, ok := get(c, key, context.temp_allocator)
	testing.expect(t, ok, "expected a hit")
	decoded, derr := dns.decode_message(got, context.temp_allocator)
	if !testing.expect_value(t, derr, dns.Decode_Error.None) || !testing.expect_value(t, len(decoded.answer), 1) {
		return
	}
	// And handed out no longer either: the stored figure is clamped with the
	// lifetime, so what the client is told cannot outlast the entry it came
	// from. See `ttl_ceiling_test.odin` for what that is worth.
	testing.expectf(t, ttl_fresh(decoded.answer[0].ttl, 120, seconds_since(before)), "the TTL went out as %d, not the 120 it was clamped to", decoded.answer[0].ttl)
	free_all(context.temp_allocator)
}

@(test)
test_zero_ttl_not_cached :: proc(t: ^testing.T) {
	c := make_cache(Options{max_entries = 8, max_ttl = 3600})
	defer destroy(c)

	wire, msg := build_answer("nocache.example.", 0)
	kb: [KEY_MAX]u8
	testing.expect(t, !put(c, key_for(kb[:], "nocache.example."), wire, msg), "TTL 0 must not be cached")
	testing.expect_value(t, len_entries(c), 0)
	free_all(context.temp_allocator)
}

@(test)
test_negative_caching_uses_soa_minimum :: proc(t: ^testing.T) {
	c := make_cache(Options{max_entries = 8, max_ttl = 86400, negative_ttl = 600})
	defer destroy(c)

	wire, msg := build_nxdomain("gone.example.com.", 120)
	kb: [KEY_MAX]u8
	key := key_for(kb[:], "gone.example.com.")
	testing.expect(t, put(c, key, wire, msg), "nxdomain should be cached")

	got, _, ok := get(c, key, context.temp_allocator)
	testing.expect(t, ok, "expected a hit")
	decoded, derr := dns.decode_message(got, context.temp_allocator)
	if !testing.expect_value(t, derr, dns.Decode_Error.None) {
		return
	}
	testing.expect_value(t, dns.rcode_of(decoded), dns.Rcode.NX_Domain)
	free_all(context.temp_allocator)
}

@(test)
test_servfail_not_cached :: proc(t: ^testing.T) {
	c := make_cache(Options{max_entries = 8, max_ttl = 3600})
	defer destroy(c)

	wire, msg := build_answer("fail.example.", 300)
	msg.flags.rcode = u8(dns.Rcode.Serv_Fail)
	kb: [KEY_MAX]u8
	testing.expect(t, !put(c, key_for(kb[:], "fail.example."), wire, msg), "SERVFAIL must not be cached")
	free_all(context.temp_allocator)
}

/*
The one SERVFAIL this cache keeps, and for a minute rather than for as long as
the bytes beside it claim.

`bogus` is the caller saying it reached this verdict itself, so the rcode gate
above stands aside - and nothing else about the entry may come from the answer
that failed to validate. This fixture is that answer's shape: a record carrying
a five-minute TTL, under an operator floor of an hour. Neither figure decides
anything; the lifetime is `BOGUS_TTL`, which is what stops a broken zone from
choosing how long this server goes on refusing it.
*/
@(test)
test_a_bogus_verdict_is_kept_for_its_own_minute :: proc(t: ^testing.T) {
	c := make_cache(Options{max_entries = 8, min_ttl = 3600, max_ttl = 86400})
	defer destroy(c)

	wire, msg := build_answer("bogus.example.", 300)
	msg.flags.rcode = u8(dns.Rcode.Serv_Fail)
	kb: [KEY_MAX]u8
	key := key_for(kb[:], "bogus.example.")
	if !testing.expect(t, put(c, key, wire, msg, bogus = true), "a bogus verdict was not stored") {
		return
	}

	e := entry_of(c, key)
	if !testing.expect(t, e != nil, "the entry went in under another key") {
		return
	}
	testing.expect_value(t, time.Duration(e.expires - e.inserted), time.Duration(BOGUS_TTL) * time.Second)

	_, _, found := get(c, key, context.temp_allocator)
	testing.expect(t, found, "the verdict was stored and then not found")
	testing.expect(t, e.bogus, "the entry went in as an answer rather than as a verdict")

	// And the flag admits the refusal and nothing else: an answer handed in
	// with it set would be pinned for the minute under none of the rules an
	// answer is kept by.
	answer_wire, answer_msg := build_answer("answer.example.", 300)
	ab: [KEY_MAX]u8
	testing.expect(
		t,
		!put(c, key_for(ab[:], "answer.example."), answer_wire, answer_msg, bogus = true),
		"an answer was stored as a verdict",
	)
	free_all(context.temp_allocator)
}

@(test)
test_truncated_not_cached :: proc(t: ^testing.T) {
	c := make_cache(Options{max_entries = 8, max_ttl = 3600})
	defer destroy(c)

	wire, msg := build_answer("tc.example.", 300)
	msg.flags.tc = true
	kb: [KEY_MAX]u8
	testing.expect(t, !put(c, key_for(kb[:], "tc.example."), wire, msg), "truncated answers must not be cached")
	free_all(context.temp_allocator)
}

@(test)
test_lru_eviction :: proc(t: ^testing.T) {
	c := make_cache(Options{max_entries = 2, max_ttl = 3600})
	defer destroy(c)
	kb: [KEY_MAX]u8

	w1, m1 := build_answer("a.example.", 300)
	testing.expect(t, put(c, key_for(kb[:], "a.example."), w1, m1), "the entry was not stored")
	w2, m2 := build_answer("b.example.", 300)
	testing.expect(t, put(c, key_for(kb[:], "b.example."), w2, m2), "the entry was not stored")

	// Touch "a" so "b" becomes the least recently used entry.
	_, _, _ = get(c, key_for(kb[:], "a.example."), context.temp_allocator) // lint:allow the read is the touch the case is about, not its result

	w3, m3 := build_answer("c.example.", 300)
	testing.expect(t, put(c, key_for(kb[:], "c.example."), w3, m3), "the entry was not stored")

	testing.expect_value(t, len_entries(c), 2)
	_, _, a_ok := get(c, key_for(kb[:], "a.example."), context.temp_allocator)
	testing.expect(t, a_ok, "a should have survived")
	_, _, b_ok := get(c, key_for(kb[:], "b.example."), context.temp_allocator)
	testing.expect(t, !b_ok, "b should have been evicted")
	_, _, c_ok := get(c, key_for(kb[:], "c.example."), context.temp_allocator)
	testing.expect(t, c_ok, "c should be present")
	free_all(context.temp_allocator)
}

@(test)
test_expiry_and_sweep :: proc(t: ^testing.T) {
	c := make_cache(Options{max_entries = 8, max_ttl = 3600})
	defer destroy(c)
	kb: [KEY_MAX]u8

	wire, msg := build_answer("short.example.", 1)
	key := key_for(kb[:], "short.example.")
	testing.expect(t, put(c, key, wire, msg), "the entry was not stored")

	// Force expiry without waiting for real time to pass.
	sync_expire(t, c, key)

	_, _, ok := get(c, key, context.temp_allocator)
	testing.expect(t, !ok, "expired entry should miss")
	testing.expect_value(t, len_entries(c), 0)
	free_all(context.temp_allocator)
}

@(test)
test_serve_stale :: proc(t: ^testing.T) {
	c := make_cache(Options{max_entries = 8, max_ttl = 3600, serve_stale = true})
	defer destroy(c)
	kb: [KEY_MAX]u8

	wire, msg := build_answer("stale.example.", 60)
	key := key_for(kb[:], "stale.example.")
	testing.expect(t, put(c, key, wire, msg), "the entry was not stored")
	sync_expire(t, c, key)

	got, hit, ok := get(c, key, context.temp_allocator)
	testing.expect(t, ok, "stale serving should still hit")
	testing.expect(t, hit.stale, "hit should be flagged stale")
	decoded, derr := dns.decode_message(got, context.temp_allocator)
	if !testing.expect_value(t, derr, dns.Decode_Error.None) || !testing.expect_value(t, len(decoded.answer), 1) {
		return
	}
	testing.expect_value(t, decoded.answer[0].ttl, u32(STALE_TTL))
	free_all(context.temp_allocator)
}

/*
The sweep leaves alone the entries stale serving exists to keep.

`main.maintenance_loop` sweeps every thirty seconds, so an entry the sweep drops
the moment it expires is gone long before an outage has been noticed - and an
outage is the only thing `serve_stale` is for. Such a sweep leaves the setting a
window of 0 to 30 seconds after expiry to work in, which is precisely the window
in which an upstream that has just stopped answering still looks fine, and an
upstream down for two minutes finds the cache already emptied of everything it
would have served.

With the setting off the entry goes at expiry, because keeping expired answers
nobody will serve is only memory held for no reason.
*/
@(test)
test_sweep_keeps_stale_entries :: proc(t: ^testing.T) {
	kb: [KEY_MAX]u8
	key := key_for(kb[:], "stale.example.")
	wire, msg := build_answer("stale.example.", 60)

	c := make_cache(Options{max_entries = 8, max_ttl = 3600, serve_stale = true})
	defer destroy(c)
	testing.expect(t, put(c, key, wire, msg), "the entry was not stored")
	sync_expire(t, c, key)

	testing.expect_value(t, sweep(c), 0)
	_, hit, ok := get(c, key, context.temp_allocator)
	testing.expect(t, ok, "the entry did not survive a sweep with serve_stale on")
	testing.expect(t, hit.stale, "the surviving entry was not flagged stale")

	off := make_cache(Options{max_entries = 8, max_ttl = 3600})
	defer destroy(off)
	testing.expect(t, put(off, key, wire, msg), "the entry was not stored")
	sync_expire(t, off, key)
	testing.expect_value(t, sweep(off), 1)
	free_all(context.temp_allocator)
}

/*
Stale serving is bounded; it is not a licence to answer from last week.

RFC 8767 section 5 asks for a cap on how long expired data may be used and puts
it in the region of a day. Without one, an entry that nothing refreshes would
sit here for as long as the process runs and be handed out during whatever bad
minute an upstream has next - an address that changed months ago, served with
every appearance of being current.

Both the sweep and `get` are held to the same deadline. Either one alone leaves
the other free to contradict it: a sweep that kept the entry would have `get`
serving it, and a `get` that refused it would leave the memory held for a day by
an entry that can no longer be used for anything.
*/
@(test)
test_stale_entries_do_not_outlive_max_stale :: proc(t: ^testing.T) {
	c := make_cache(Options{max_entries = 8, max_ttl = 3600, serve_stale = true})
	defer destroy(c)
	kb: [KEY_MAX]u8
	key := key_for(kb[:], "ancient.example.")
	wire, msg := build_answer("ancient.example.", 60)

	testing.expect(t, put(c, key, wire, msg), "the entry was not stored")
	sync_expire(t, c, key, MAX_STALE + time.Minute)
	_, _, ok := get(c, key, context.temp_allocator)
	testing.expect(t, !ok, "an entry a day past its expiry was still served")
	testing.expect_value(t, len_entries(c), 0)

	testing.expect(t, put(c, key, wire, msg), "the entry was not stored")
	sync_expire(t, c, key, MAX_STALE + time.Minute)
	testing.expect_value(t, sweep(c), 1)

	// Still inside the window, so both leave it where it is.
	testing.expect(t, put(c, key, wire, msg), "the entry was not stored")
	sync_expire(t, c, key, MAX_STALE - time.Minute)
	testing.expect_value(t, sweep(c), 0)
	_, _, fresh_enough := get(c, key, context.temp_allocator)
	testing.expect(t, fresh_enough, "an entry inside the stale window was refused")
	free_all(context.temp_allocator)
}

/*
An expired entry is not a lookup the cache answered.

`get` lends the caller an expired copy to fall back on; whether the client ever
sees it depends on an upstream the cache knows nothing about. Counting that as a
hit would put every stale lookup into `elodin_cache_hits_total`, whose help text
says the lookups it counts were answered from the cache, while the resolver
counts the same query as forwarded - a hit rate above what the cache actually
served, and highest exactly when the data is oldest. The stale answers that do
reach a client are counted by `note_stale_served`, once the resolver knows there
was one.
*/
@(test)
test_a_stale_lookup_is_counted_as_a_miss :: proc(t: ^testing.T) {
	c := make_cache(Options{max_entries = 8, max_ttl = 3600, serve_stale = true})
	defer destroy(c)
	kb: [KEY_MAX]u8
	key := key_for(kb[:], "counted.example.")

	wire, msg := build_answer("counted.example.", 60)
	testing.expect(t, put(c, key, wire, msg), "the entry was not stored")

	_, _, fresh := get(c, key, context.temp_allocator)
	testing.expect(t, fresh, "expected a hit while the entry was fresh")
	testing.expect_value(t, stats(c).hits, u64(1))

	sync_expire(t, c, key)
	_, hit, ok := get(c, key, context.temp_allocator)
	testing.expect(t, ok && hit.stale, "expected a stale hit")

	s := stats(c)
	testing.expect_value(t, s.hits, u64(1))
	testing.expect_value(t, s.misses, u64(1))
	testing.expect_value(t, s.stale, u64(0))

	note_stale_served(c)
	testing.expect_value(t, stats(c).stale, u64(1))
	free_all(context.temp_allocator)
}

@(test)
test_key_distinguishes_type_and_do :: proc(t: ^testing.T) {
	kb1: [KEY_MAX]u8
	kb2: [KEY_MAX]u8
	a := make_key(kb1[:], "example.com.", .A, .IN, false)
	b := make_key(kb2[:], "example.com.", .AAAA, .IN, false)
	testing.expect(t, a != b, "type must be part of the key")

	c := make_key(kb2[:], "example.com.", .A, .IN, true)
	testing.expect(t, a != c, "the DO bit must be part of the key")

	d := make_key(kb2[:], "EXAMPLE.com.", .A, .IN, false)
	testing.expect_value(t, a, d)
}

/*
An answer as large as the ones this bound exists for.

`count` A records under one owner name, which the encoder writes as a pointer
apiece, so each record is sixteen bytes of wire and carries an offset and a TTL
of its own alongside it.
*/
@(private = "file")
build_bulky_answer :: proc(
	name: string,
	count: int,
	ttl: u32,
) -> (
	[]u8,
	dns.Message,
) {
	answers := make([]dns.Record, count, context.temp_allocator)
	for i in 0 ..< count {
		answers[i] = dns.Record {
			name = name,
			type = .A,
			class = .IN,
			ttl = ttl,
			data = dns.Rdata_A{addr = {10, u8(i >> 16), u8(i >> 8), u8(i)}},
		}
	}
	m := dns.Message {
		id       = 0x3333,
		question = []dns.Question{{name = name, type = .A, class = .IN}},
		answer   = answers,
	}
	m.flags.qr = true
	m.flags.ra = true
	return wire_and_msg(m)
}

/*
A count of entries is not a bound on memory, so the cache holds to a byte
budget as well.

An entry holds the response as it arrived - up to 64 KiB, since a query over
TCP, DoT or DoH is answered with a whole message rather than a 512-byte UDP one
- plus an offset and a TTL for each of its records, which for a response packed
with minimal records is a little under half the wire size again. Bounded by
count alone, an attacker serving maximal answers from a zone it controls would
need only distinct names to walk the resolver's memory up until it is killed.

Both halves are checked, because one without the other proves little: the byte
total the eviction loop reads, and what the allocator was actually asked for.
A total that says the right thing while the memory is still held is the failure
this is here to catch.
*/
@(test)
test_cache_holds_to_its_byte_budget :: proc(t: ^testing.T) {
	RECORDS :: 2000 // ~32 KB of wire, ~44 KB accounted, per entry
	INSERTS :: 40
	BUDGET :: 512 * 1024

	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)

	// Told it may hold far more entries than the budget has room for, so the
	// count bound is never what stops it.
	c := make_cache(
		Options{max_entries = INSERTS * 2, max_bytes = BUDGET, max_ttl = 3600},
		mem.tracking_allocator(&track),
	)
	defer destroy(c)

	kb: [KEY_MAX]u8
	names := make([]string, INSERTS, context.temp_allocator)
	for i in 0 ..< INSERTS {
		names[i] = fmt.tprintf("host%d.example.", i)
		wire, msg := build_bulky_answer(names[i], RECORDS, 300)
		testing.expectf(t, put(c, key_for(kb[:], names[i]), wire, msg), "put %d failed", i)
	}

	entry_size := bytes_used(c) / max(1, len_entries(c))
	testing.expectf(
		t,
		bytes_used(c) <= BUDGET,
		"the cache accounts for %d bytes against a %d byte budget",
		bytes_used(c),
		BUDGET,
	)
	// The insertions came to several times the budget, so something had to go.
	testing.expectf(
		t,
		len_entries(c) < INSERTS,
		"all %d entries survived a budget that fits about %d of them",
		INSERTS,
		BUDGET / max(1, entry_size),
	)

	/*
	And the memory itself. The budget charges each block as the heap rounds it
	and the table whole, so what was asked for fits inside it; the Cache itself
	is the one allocation it leaves out.
	*/
	held := track.current_memory_allocated
	testing.expectf(
		t,
		held <= BUDGET + size_of(Cache),
		"the cache is holding %d bytes of allocations against a %d byte budget",
		held,
		BUDGET,
	)

	// Evicted from the tail, so the oldest is gone and the newest is not.
	_, _, first_ok := get(c, key_for(kb[:], names[0]), context.temp_allocator)
	testing.expect(t, !first_ok, "the least recently used entry survived")
	_, _, last_ok := get(c, key_for(kb[:], names[INSERTS - 1]), context.temp_allocator)
	testing.expect(t, last_ok, "the most recently used entry was evicted")

	free_all(context.temp_allocator)
}

// Nothing an operator can set makes this reachable with a real answer, but a
// budget smaller than one entry must refuse it rather than empty the cache for
// something it then drops as well.
@(test)
test_an_entry_larger_than_the_budget_is_refused :: proc(t: ^testing.T) {
	c := make_cache(Options{max_entries = 8, max_bytes = 1024, max_ttl = 3600})
	defer destroy(c)
	kb: [KEY_MAX]u8

	small, small_msg := build_answer("small.example.", 300)
	testing.expect(t, put(c, key_for(kb[:], "small.example."), small, small_msg), "the small answer was refused")

	wire, msg := build_bulky_answer("huge.example.", 500, 300)
	testing.expect(t, !put(c, key_for(kb[:], "huge.example."), wire, msg), "an entry past the whole budget was stored")

	testing.expect_value(t, len_entries(c), 1)
	_, _, ok := get(c, key_for(kb[:], "small.example."), context.temp_allocator)
	testing.expect(t, ok, "the entry that did fit was evicted for one that did not")
	free_all(context.temp_allocator)
}

/*
The byte total has to come back to the table's by every route out of the cache.

A total that only ever goes up is a cache that stops accepting entries once it
has seen enough of them, and a total that goes down too far is a bound that
stops binding. Each path removes an entry somewhere different - `get` on an
expired one, `put` over a key already held, `sweep`, `clear_all` - and each is
its own opportunity to forget.
*/
@(test)
test_byte_accounting_comes_back_to_the_table :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)

	c := make_cache(Options{max_entries = 8, max_ttl = 3600}, mem.tracking_allocator(&track))
	kb: [KEY_MAX]u8

	put_one :: proc(t: ^testing.T, c: ^Cache, kb: []u8, name: string) {
		wire, msg := build_answer(name, 300)
		testing.expect(t, put(c, key_for(kb, name), wire, msg), "the entry was not stored")
	}

	// Replaced in place: the total must count the new entry, not both.
	put_one(t, c, kb[:], "a.example.")
	one := bytes_used(c)
	put_one(t, c, kb[:], "a.example.")
	testing.expect_value(t, bytes_used(c), one)
	testing.expect_value(t, len_entries(c), 1)

	// Dropped by `get`, which is what an expired entry meets first.
	sync_expire(t, c, key_for(kb[:], "a.example."))
	_, _, _ = get(c, key_for(kb[:], "a.example."), context.temp_allocator) // lint:allow the read is the touch the case is about, not its result
	// The table stays, at its least, and is all that is counted.
	testing.expect_value(t, bytes_used(c), tables(c))

	// Dropped by `sweep`.
	put_one(t, c, kb[:], "b.example.")
	sync_expire(t, c, key_for(kb[:], "b.example."))
	testing.expect_value(t, sweep(c), 1)
	testing.expect_value(t, bytes_used(c), tables(c))

	// Dropped by eviction, with the count as the bound this time.
	small := make_cache(Options{max_entries = 1, max_ttl = 3600}, mem.tracking_allocator(&track))
	put_one(t, small, kb[:], "c.example.")
	after_one := bytes_used(small)
	put_one(t, small, kb[:], "d.example.")
	testing.expect_value(t, len_entries(small), 1)
	testing.expect_value(t, bytes_used(small), after_one)
	destroy(small)

	// Dropped by `clear_all`, as a reload does it.
	put_one(t, c, kb[:], "e.example.")
	clear_all(c)
	testing.expect_value(t, bytes_used(c), tables(c))

	destroy(c)
	free_all(context.temp_allocator)
	testkit.expect_no_leaks(t, &track)
}

// The entry under `key`, in whichever shard holds it, or nil.
@(private)
entry_of :: proc(c: ^Cache, key: string) -> ^Entry {
	return shard_for(c, key, sync.atomic_load(&c.shard_bits)).entries[key]
}

// Test helper: age an entry out without sleeping. `ago` is how far past its
// expiry the entry should land, which the stale-lifetime tests need to push
// beyond a day. A missing entry fails `t`: a case that ages nothing would read
// a fresh entry as the expired one.
@(private)
sync_expire :: proc(t: ^testing.T, c: ^Cache, key: string, ago := 1 * time.Second, loc := #caller_location) {
	e := entry_of(c, key)
	if !testing.expect(t, e != nil, "there is no entry to age", loc = loc) {
		return
	}
	e.expires = loop.moment_add(loop.moment_now(), -ago)
	e.inserted = loop.moment_add(loop.moment_now(), -ago - 3600 * time.Second)
}

/*
The stamp a caller leaves on an entry, and what `get` makes of it.

The cache decides nothing about an answer. What it does is remember what its
caller decided and under which of the caller's own numberings, so that a
decision made against rules that have since been replaced is not mistaken for
one made against the rules in force. See `Entry.checked`.
*/

@(private = "file")
build_cname_answer :: proc(name, target: string, ttl: u32) -> ([]u8, dns.Message) {
	m := dns.Message {
		id       = 0x3333,
		question = []dns.Question{{name = name, type = .A, class = .IN}},
		answer   = []dns.Record {
			{name = name, type = .CNAME, class = .IN, ttl = ttl, data = dns.Rdata_Name{name = target}},
			{name = target, type = .A, class = .IN, ttl = ttl, data = dns.Rdata_A{addr = {5, 6, 7, 8}}},
		},
	}
	m.flags.qr = true
	m.flags.ra = true
	return wire_and_msg(m)
}

@(test)
test_an_entry_stored_under_the_current_number_is_not_flagged :: proc(t: ^testing.T) {
	c := make_cache(Options{max_entries = 8, max_ttl = 3600})
	defer destroy(c)

	wire, msg := build_cname_answer("www.example.com.", "cdn.example.net.", 300)
	kb: [KEY_MAX]u8
	key := key_for(kb[:], "www.example.com.")
	testing.expect(t, put(c, key, wire, msg, 7), "the entry was not stored")

	_, hit, ok := get(c, key, context.temp_allocator, checked_against = 7)
	testing.expect(t, ok, "the entry was not found")
	testing.expect(t, !hit.recheck, "an entry stored under the number it was looked up with asked to be looked at again")
	free_all(context.temp_allocator)
}

@(test)
test_an_entry_that_leads_nowhere_is_never_flagged :: proc(t: ^testing.T) {
	c := make_cache(Options{max_entries = 8, max_ttl = 3600})
	defer destroy(c)

	// An address, and an NXDOMAIN with nothing in the answer section at all:
	// neither has anywhere to send a client, so no change of rules can make
	// where they lead worth looking at again.
	wire, msg := build_answer("plain.example.com.", 300)
	kb: [KEY_MAX]u8
	key := key_for(kb[:], "plain.example.com.")
	testing.expect(t, put(c, key, wire, msg, 1), "the entry was not stored")

	nx_wire, nx_msg := build_nxdomain("gone.example.com.", 300)
	nb: [KEY_MAX]u8
	nx_key := key_for(nb[:], "gone.example.com.")
	testing.expect(t, put(c, nx_key, nx_wire, nx_msg, 1), "the nxdomain was not stored")

	_, hit, ok := get(c, key, context.temp_allocator, checked_against = 99)
	testing.expect(t, ok && !hit.recheck, "an address answer asked to be looked at again")
	_, nx_hit, nx_ok := get(c, nx_key, context.temp_allocator, checked_against = 99)
	testing.expect(t, nx_ok && !nx_hit.recheck, "an empty answer asked to be looked at again")
	free_all(context.temp_allocator)
}

@(test)
test_a_redirecting_entry_is_flagged_until_it_is_looked_at_again :: proc(t: ^testing.T) {
	c := make_cache(Options{max_entries = 8, max_ttl = 3600})
	defer destroy(c)

	wire, msg := build_cname_answer("www.example.com.", "cdn.example.net.", 300)
	kb: [KEY_MAX]u8
	key := key_for(kb[:], "www.example.com.")
	testing.expect(t, put(c, key, wire, msg, 1), "the entry was not stored")

	_, hit, ok := get(c, key, context.temp_allocator, checked_against = 2)
	testing.expect(t, ok, "the entry was not found")
	if !testing.expect(t, hit.recheck, "the rules moved on and the entry was served without a word") {
		return
	}

	// Every hit until somebody says otherwise: a flag that cleared itself would
	// be one look, not one look per change.
	_, again, again_found := get(c, key, context.temp_allocator, checked_against = 2)
	if !testing.expect(t, again_found, "the entry was not found") {
		return
	}
	testing.expect(t, again.recheck, "the flag cleared itself without anything having looked")

	note_checked(c, key, hit.serial, 2, 0)
	_, settled, settled_found := get(c, key, context.temp_allocator, checked_against = 2)
	if !testing.expect(t, settled_found, "the entry was not found") {
		return
	}
	testing.expect(t, !settled.recheck, "the entry was looked at and still asks to be looked at again")

	// And the next change puts it back.
	_, moved_on, moved_on_found := get(c, key, context.temp_allocator, checked_against = 3)
	if !testing.expect(t, moved_on_found, "the entry was not found") {
		return
	}
	testing.expect(t, moved_on.recheck, "the rules changed again and the entry did not notice")
	free_all(context.temp_allocator)
}

/*
The verdict follows the bytes it was reached on, not the key.

Two workers can be in the same key at once: one holding a copy it has just
looked at, the other storing a fresh answer over the top of it. Without the
serial, the first one's verdict would land on the second one's answer - and if
that answer was stored under older rules, the entry would be trusted under rules
nothing had ever matched it against.
*/
@(test)
test_a_verdict_does_not_land_on_an_answer_that_replaced_the_one_it_was_reached_on :: proc(t: ^testing.T) {
	c := make_cache(Options{max_entries = 8, max_ttl = 3600})
	defer destroy(c)

	wire, msg := build_cname_answer("www.example.com.", "cdn.example.net.", 300)
	kb: [KEY_MAX]u8
	key := key_for(kb[:], "www.example.com.")
	testing.expect(t, put(c, key, wire, msg, 1), "the entry was not stored")

	_, hit, ok := get(c, key, context.temp_allocator, checked_against = 3)
	testing.expect(t, ok && hit.recheck, "the entry should have asked to be looked at")

	// Another worker's answer takes the key, stored under an older number than
	// the one the first worker was checking against.
	other_wire, other_msg := build_cname_answer("www.example.com.", "tracker.example.org.", 300)
	testing.expect(t, put(c, key, other_wire, other_msg, 2), "the replacement was not stored")

	note_checked(c, key, hit.serial, 3, 0)

	_, after, after_found := get(c, key, context.temp_allocator, checked_against = 3)
	if !testing.expect(t, after_found, "the entry was not found") {
		return
	}
	testing.expect(t, after.recheck, "a verdict reached on bytes that are gone cleared the answer that replaced them")
	free_all(context.temp_allocator)
}

/*
A denial with no SOA is not remembered (RFC 2308 section 5): there is nothing
in it to say how long it holds, and the fallback would make one upstream that
stumbled - an empty NOERROR from a rate-limited server, or a referral from one
that did not recurse - the answer every client gets for `negative_ttl`.
*/
@(test)
test_a_denial_without_a_soa_is_not_cached :: proc(t: ^testing.T) {
	// A `min_ttl` floor, which would otherwise lift the zero lifetime a denial
	// without a SOA has into one worth storing.
	c := make_cache(Options{max_entries = 8, max_ttl = 86400, min_ttl = 60, negative_ttl = 300})
	defer destroy(c)
	kb: [KEY_MAX]u8

	// NOERROR, empty answer, empty authority.
	nodata := dns.Message{id = 1, question = []dns.Question{{name = "nodata.example.test.", type = .A, class = .IN}}}
	nodata.flags.qr = true
	nodata.flags.ra = true
	w1, m1 := wire_and_msg(nodata)
	testing.expect(t, !put(c, key_for(kb[:], "nodata.example.test."), w1, m1), "a NODATA without a SOA was cached")

	// NXDOMAIN, empty authority.
	nx := nodata
	nx.question = []dns.Question{{name = "nx.example.test.", type = .A, class = .IN}}
	nx.flags.rcode = u8(dns.Rcode.NX_Domain)
	w2, m2 := wire_and_msg(nx)
	testing.expect(t, !put(c, key_for(kb[:], "nx.example.test."), w2, m2), "an NXDOMAIN without a SOA was cached")

	// A referral: NOERROR, RA=0, NS in authority, no SOA.
	ref := dns.Message {
		id        = 3,
		question  = []dns.Question{{name = "referral.example.test.", type = .A, class = .IN}},
		authority = []dns.Record{{name = "example.test.", type = .NS, class = .IN, ttl = 3600, data = dns.Rdata_Name{"ns1.example.test."}}},
	}
	ref.flags.qr = true
	w3, m3 := wire_and_msg(ref)
	testing.expect(t, !put(c, key_for(kb[:], "referral.example.test."), w3, m3), "a referral was cached as NODATA")

	testing.expect_value(t, len_entries(c), 0)

	// The control: the same NODATA with a SOA beside it is kept, so the three
	// refusals above are the missing SOA and not something else about them.
	nodata.authority = nx_target_soa("example.test.")
	w4, m4 := wire_and_msg(nodata)
	testing.expect(t, put(c, key_for(kb[:], "nodata.example.test."), w4, m4), "a NODATA with a SOA was not cached")
	free_all(context.temp_allocator)
}

// A SOA TTL with its top bit set is positive (RFC 8767 section 4), so the
// denial it sits beside is kept, not refused as having no lifetime.
@(test)
test_a_denial_whose_soa_ttl_has_the_top_bit_set_is_kept :: proc(t: ^testing.T) {
	c := make_cache(Options{max_entries = 8, max_ttl = 86400, negative_ttl = 300})
	defer destroy(c)
	kb: [KEY_MAX]u8

	nx := dns.Message{id = 1, question = []dns.Question{{name = "nx.example.test.", type = .A, class = .IN}}}
	nx.flags.qr = true
	nx.flags.ra = true
	nx.flags.rcode = u8(dns.Rcode.NX_Domain)
	nx.authority = nx_target_soa("example.test.")
	nx.authority[0].ttl = 0x8000_0e10
	w, m := wire_and_msg(nx)
	key := key_for(kb[:], "nx.example.test.")
	before := loop.moment_now()
	if !testing.expect(t, put(c, key, w, m), "a denial with a top-bit SOA TTL was not cached") {
		return
	}
	got, _, found := get(c, key, context.temp_allocator)
	if !testing.expect(t, found, "the denial was stored but not served") {
		return
	}
	served, derr := dns.decode_message(got, context.temp_allocator)
	if !testing.expect(t, derr == .None && len(served.authority) == 1, "the served denial lost its SOA") {
		return
	}
	// Each record goes out at its own TTL up to `max_ttl`: positive and capped.
	testing.expectf(t, ttl_fresh(served.authority[0].ttl, 86400, seconds_since(before)), "the SOA went out at %d, not the 86400 max_ttl allows", served.authority[0].ttl)
	free_all(context.temp_allocator)
}

@(test)
test_a_cache_made_where_another_was_is_not_that_cache :: proc(t: ^testing.T) {
	// The allocator is free to hand a new cache the memory of one just
	// destroyed; `identity` is what tells them apart.
	a := make_cache(Options{max_entries = 4})
	first := identity(a)
	destroy(a)
	b := make_cache(Options{max_entries = 4})
	defer destroy(b)
	testing.expect(t, first != 0 && identity(b) != 0, "a cache has no identity")
	testing.expect(t, identity(b) != first, "a new cache took an old one's identity")
	testing.expect_value(t, identity(nil), u64(0))
}

/*
A lookup that will not read the bytes takes no copy of them (issue #532).

The copy is up to 64 KB made under the shard's lock. An expired entry is
forwarded past while the upstream is healthy, and an entry whose refusal is
current is refused from its flags, so a copy for either is thrown away. The panic allocator is the
assertion: a copy made anyway fails the test.
*/
@(test)
test_a_lookup_that_will_not_read_the_bytes_takes_no_copy :: proc(t: ^testing.T) {
	c := make_cache(Options{max_entries = 8, max_ttl = 3600, serve_stale = true})
	defer destroy(c)

	wire, msg := build_cname_answer("www.example.com.", "cdn.example.net.", 300)
	kb: [KEY_MAX]u8
	key := make_key(kb[:], "www.example.com.", .A, .IN, false)
	testing.expect(t, put(c, key, wire, msg, 1), "the entry was not stored")
	_, first, first_found := get(c, key, context.temp_allocator, checked_against = 1)
	if !testing.expect(t, first_found, "the entry was not found") {
		return
	}
	note_checked(c, key, first.serial, 2, 1)

	none := mem.panic_allocator()
	out, refused, ok := get(c, key, none, checked_against = 2, copy_refused = false)
	testing.expect(t, ok && out == nil && refused.refused == 1, "a refusal that stands came back without its flags or with bytes")

	// Owed a look under rules that moved on, the bytes are what the look reads.
	moved, owed, owed_ok := get(c, key, context.temp_allocator, checked_against = 3, copy_refused = false)
	testing.expect(t, owed_ok && owed.recheck && len(moved) == len(wire), "an entry owed a re-walk came back without its bytes")

	sync_expire(t, c, key)
	held, stale, sok := get(c, key, none, checked_against = 2, copy_stale = false)
	testing.expect(t, sok && held == nil && stale.stale, "an expired entry came back without its flag or with bytes")

	// Lent while its refusal stands, an expired entry is refused from the flags too.
	barred, still, bok := get(c, key, none, checked_against = 2, copy_refused = false)
	testing.expect(t, bok && barred == nil && still.stale && still.refused == 1, "an expired standing refusal was copied when lent")

	// Asked for, the stale copy is still made, with the short TTL.
	lent, lend, lok := get(c, key, context.temp_allocator, checked_against = 2)
	testing.expect(t, lok && lend.stale && len(lent) == len(wire), "the stale copy was not lent")
	free_all(context.temp_allocator)
}
