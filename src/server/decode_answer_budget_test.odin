package server

import "core:mem"
import "core:slice"
import "core:testing"
import "elodin:dns"

/*
What the arena may hold after `decode_answer`: two readings, each costing a name
budget and a record array with the RDATA copies beside it.

The array and the copies are not in the budget and do not need to be - a record
costs at least eleven wire bytes, so they are already a fixed multiple of the
message - but they are in what is measured here, and each reading makes its own.
That multiple is what the smallest record sets: eleven wire bytes buy a `Record`
of `size_of(Record)`, which is around eight times over, and the RDATA copies are
one more. Twelve covers it whatever the fixtures below happen to use.
*/
@(private = "file")
budget_ceiling :: proc(msg_len: int) -> int {
	return 2 * (dns.NAME_BUDGET + 12 * msg_len)
}

@(private = "file")
expect_within_ceiling :: proc(t: ^testing.T, msg: []u8, arena: ^mem.Arena, loc := #caller_location) {
	testing.expectf(
		t,
		arena.offset <= budget_ceiling(len(msg)),
		"reading a %d-byte reply cost %d bytes of arena",
		len(msg),
		arena.offset,
		loc = loc,
	)
}

@(private = "file")
read_answer :: proc(msg: []u8, arena: ^mem.Arena) -> Decoded_Answer {
	backing, err := make([]u8, 16 << 20)
	if err != nil {
		panic("the answer's arena could not be made")
	}
	mem.arena_init(arena, backing)
	return decode_answer(msg, answer_section = true, spent = nil, allocator = mem.arena_allocator(arena))
}

@(private = "file")
free_arena :: proc(arena: ^mem.Arena) {
	delete(arena.data)
}

/*
A reply over the budget is read once. `finish_answer` refuses it whole
(`refuse_over_budget`), so the answer-section reading would have no reader, and
the arena holds one budget's expansion where it held two.
*/
@(test)
test_a_reply_over_the_budget_is_read_once :: proc(t: ^testing.T) {
	msg := name_budget_bomb()
	defer delete(msg)

	arena: mem.Arena
	out := read_answer(msg, &arena)
	defer free_arena(&arena)

	testing.expect(t, !out.full && !out.partial, "the reply should not have read at all")
	testing.expect_value(t, out.full_err, dns.Decode_Error.Name_Budget)
	testing.expect_value(t, out.partial_err, dns.Decode_Error.None)
	// One reading, which overshoots by at most a name.
	testing.expectf(
		t,
		arena.offset <= budget_ceiling(len(msg)) / 2 + dns.MAX_NAME_PRESENTATION,
		"reading a %d-byte reply cost %d bytes of arena, more than one reading",
		len(msg),
		arena.offset,
	)
}

/*
The bound holds when the first reading failed for some reason other than names.

An answer section that costs most of a budget, followed by a malformed record in
the authority section: the whole-message decode fails on the malformed record,
the answer section is read again, and those names are expanded a second time
into the same arena. Nothing about that is particular to a budget failure, which
is why the ceiling is stated for the pair rather than for the one error.

The record count is taken from the budget rather than written down, at two
thirds of it a reading, so that neither end is near a boundary: the first
reading has to survive - the point is a failure that is not the budget's - while
the two together have to come to more than one budget, or nothing here is being
charged twice.
*/
@(test)
test_a_near_budget_answer_read_twice_stays_within_the_pair :: proc(t: ^testing.T) {
	// Two names a record, each a 255-octet name of unprintable octets, so each
	// costs about `MAX_NAME_PRESENTATION`.
	records := dns.NAME_BUDGET / (3 * dns.MAX_NAME_PRESENTATION)
	msg := name_budget_bomb(records = records, trailing_authority = true)
	defer delete(msg)

	arena: mem.Arena
	out := read_answer(msg, &arena)
	defer free_arena(&arena)

	testing.expect_value(t, out.full_err, dns.Decode_Error.Short_Buffer)
	testing.expect(t, out.partial, "the answer section should have read on its own")
	testing.expectf(
		t,
		arena.offset > dns.NAME_BUDGET,
		"%d records read twice cost only %d bytes, so they were not read twice",
		records,
		arena.offset,
	)
	expect_within_ceiling(t, msg, &arena)
}

/*
A cheap answer section does not earn a reply over the budget its shorter reading:
the reply cannot be stored, so serving the answer section would have every
repeat of the question fetch and read it again (issue #798). The shorter reading
stays for a malformed tail, above.
*/
@(test)
test_a_cheap_answer_over_an_expensive_additional_section_is_not_read :: proc(t: ^testing.T) {
	bomb := name_budget_bomb()
	defer delete(bomb)

	// The same bytes, with the answer count moved to the additional count: one
	// MX record answers, the rest of the reply is past the budget.
	msg := slice.clone(bomb)
	defer delete(msg)
	an := (int(msg[6]) << 8 | int(msg[7])) - 1
	msg[6], msg[7] = 0, 1
	msg[10], msg[11] = u8(an >> 8), u8(an)
	// The premise: the answer section reads on its own.
	_, aerr := dns.decode_through_answer(msg, context.temp_allocator)
	testing.expect_value(t, aerr, dns.Decode_Error.None)

	arena: mem.Arena
	out := read_answer(msg, &arena)
	defer free_arena(&arena)

	testing.expect_value(t, out.full_err, dns.Decode_Error.Name_Budget)
	testing.expect(t, !out.partial, "the answer section was read on its own")
	free_all(context.temp_allocator)
}
