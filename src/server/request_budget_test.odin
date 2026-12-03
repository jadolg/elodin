package server

import "core:mem"
import "core:testing"
import "elodin:dns"
import "elodin:dnssec"

/*
Issue #354: a request reads far more than one message, so the decoder's budget
is the request's, not each reading's.

`decode_answer` reads the upstream's reply for the cache and, when a malformed
record past the answer section stops that, again for the answer section alone;
`fit_response` reads it a third time when it passes the client's limit, and the
validator reads a reply of its own for every step of the chain - about thirty-five readings, all into the one arena the request is served
from. A fresh `dns.NAME_BUDGET` for each, with nothing bounding what it
allocated besides names, would let five kilobytes of wire reach 23 MB of names
and a full-length TXT record reach 37 MB of `string` headers, in a single
in-flight request; a few dozen such queries in flight at once are the box.

The counter belongs to the request. `handle_query` owns it and hands it to
everything that reads into its arena, which is what the readings below stand in
for. What each shape costs is `dns/request_budget_test.odin`; what is measured
here is that the request's own procedures charge the one counter.
*/

// What one request can hold: two readings in `decode_answer`, one in
// `fit_response`, and `dnssec.MAX_LOOKUPS_PER_QUERY` chain lookups.
@(private = "file")
READINGS :: 2 + 1 + dnssec.MAX_LOOKUPS_PER_QUERY
// `decode_answer`'s pairs, then `fit_response` once: the loop below spends an odd
// count.
#assert(READINGS % 2 == 1)

/*
The most a reply can make `decode_answer` spend: as many MX records of
`name_budget_bomb` as a reading's budget holds, then an authority record cut
short. The whole-message reading spends all but the last name of a budget and
fails on the tail, and the answer section is read again, as dear.
*/
@(private = "file")
request_bomb :: proc(t: ^testing.T) -> (msg: []u8, ok: bool) {
	records := name_bomb_records_within(t) or_return
	return name_budget_bomb(records = records, trailing_authority = true), true
}

@(private = "file")
BOMB_QUESTION := []dns.Question{{name = "x.", type = .MX, class = .IN}}

/*
What the readings of one request may come to.

The names are `dns.REQUEST_DECODE_BUDGET` and nothing else. Everything else a
reading builds - the record array, the RDATA copies - is outside that budget and
stays a fixed multiple of the message read, which twenty-four times over covers
with room to spare.
*/
@(private = "file")
request_ceiling :: proc(msg_len: int) -> int {
	return dns.REQUEST_DECODE_BUDGET + READINGS * 24 * msg_len
}

/*
Every reading a request makes charges the one counter the request owns.

The readings here are the request's real ones - `decode_answer`'s pair, then
`fit_response` - run until `READINGS` are spent. Without the shared
counter this is 23 MB of arena for a reply of five kilobytes.
*/
@(test)
test_the_readings_of_one_request_share_one_name_budget :: proc(t: ^testing.T) {
	msg, built := request_bomb(t)
	if !built {
		return
	}
	defer delete(msg)

	backing := make([]u8, 64 << 20)
	defer delete(backing)
	arena: mem.Arena
	mem.arena_init(&arena, backing)
	a := mem.arena_allocator(&arena)

	spent: int
	// Each call reads the whole message, fails, and reads the answer section
	// again: two of `READINGS`, and `fit_response` is the last one.
	for _ in 0 ..< (READINGS - 1) / 2 {
		decode_answer(msg, true, &spent, a)
	}
	fit_response(msg, dns.MAX_UDP_SIZE, dns.Message{question = BOMB_QUESTION}, &spent, a)

	testing.expectf(
		t,
		arena.offset <= request_ceiling(len(msg)),
		"%d readings of a %d-byte reply cost %d bytes of arena, over the %d one request may hold",
		READINGS,
		len(msg),
		arena.offset,
		request_ceiling(len(msg)),
	)
	/*
	The overshoot is one reading's and not one per reading. A name is charged
	after it is decoded, because that is when what it cost is known, so the
	reading that crosses the budget pays for the name that told it - and for
	the other name of the same RDATA layout, which are read one after another
	before anything checks again. Every reading after that one is refused
	before it reads anything.
	*/
	testing.expectf(
		t,
		spent <= dns.REQUEST_DECODE_BUDGET + 2 * dns.MAX_NAME_PRESENTATION,
		"the request took %d bytes, past the %d it may",
		spent,
		dns.REQUEST_DECODE_BUDGET,
	)
}

/*
The shorter reading still gets a budget of its own to work with.

This is the failure mode a shared counter has, and the reason the request's
figure is several times the reading's rather than equal to it: `decode_answer`
falls back to the answer section alone when a malformed record past it stops the
whole message, so a counter the first reading can empty refuses the second one
too - and that is refusing an answer this server had no opinion about, which is
the thing the fallback exists to stop.

The first reading here spends all but the last name of a reading's budget before
it reaches the malformed tail.
*/
@(test)
test_an_expensive_first_reading_does_not_take_the_shorter_one_with_it :: proc(t: ^testing.T) {
	msg, built := request_bomb(t)
	if !built {
		return
	}
	defer delete(msg)

	backing := make([]u8, 8 << 20)
	defer delete(backing)
	arena: mem.Arena
	mem.arena_init(&arena, backing)

	spent: int
	out := decode_answer(msg, true, &spent, mem.arena_allocator(&arena))
	testing.expect_value(t, out.full_err, dns.Decode_Error.Short_Buffer)
	testing.expect(t, out.partial, "the answer section should have read on its own")
	testing.expect_value(t, len(out.msg.answer), int(msg[6]) << 8 | int(msg[7]))
	testing.expectf(t, spent > dns.NAME_BUDGET, "both readings came to %d, so the one counter was not charged for both", spent)
}
