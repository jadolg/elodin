package dns

import "core:mem"
import "core:testing"

/*
Every reading of a request charges one counter, the request's.

A single query reads the upstream's reply for the cache, reads it again when only
the answer section will parse, reads it a third time in `fit_response` when it
passes the client's limit, and the validator reads a reply of its own for every
step of the chain: `READINGS` readings, all into the one arena the request is
served from. `NAME_BUDGET` bounds one reading's names; the request's counter
bounds everything its readings take, against `REQUEST_DECODE_BUDGET`.
*/

// What one request can hold: two readings in `decode_answer`, one in
// `fit_response`, and `dnssec.MAX_LOOKUPS_PER_QUERY` chain lookups. dns cannot
// import dnssec; the server package's request_budget_test derives the same
// figure from the constant, against the same `REQUEST_DECODE_BUDGET`.
@(private = "file")
READINGS :: 35

/*
A reply that spends a whole reading's name budget out of a few kilobytes of wire.

MX records whose owner and exchange are both two-byte pointers at one
full-length name, which is issue #298's shape: sixteen wire bytes buy two
expansions of about `MAX_NAME_PRESENTATION` each. Short deliberately - what is
being measured is the names, and a 64 KB reply would bury them under everything
else a reading builds.
*/
@(private = "file")
name_bomb :: proc() -> []u8 {
	name := long_wire_name()
	defer delete(name)
	// What one of these costs once escaped, read rather than written down, so
	// the fixture follows `NAME_BUDGET` and the escaping wherever they go.
	owner, _, err := decode_name(name, 0)
	defer delete(owner)
	if err != .None {
		panic("the long name did not decode")
	}

	msg := make([dynamic]u8, 0, 8192)
	put_header(&msg, 0)
	append(&msg, ..name)
	append_u16(&msg, u16(Type.MX))
	append_u16(&msg, u16(Class.IN))

	// One record past the budget: two names apiece, and the reading has to be
	// refused rather than land just inside it.
	count := u16(0)
	for int(count) * 2 * len(owner) <= NAME_BUDGET {
		put_pointer_record(&msg, .MX, {0, 10, 0xc0, 0x0c})
		count += 1
	}
	put_be16(msg[:], 6, u16(count))
	return msg[:]
}

/*
The most records a message can carry: a root owner, a type this decoder does not
model, and no RDATA at all - eleven wire bytes for a `Record` of about ninety.

The cheap end of the same amplification. Nothing here expands a name or holds a
list; it is the record array itself, once per reading.
*/
@(private = "file")
record_count_bomb :: proc() -> []u8 {
	msg := make([dynamic]u8, 0, MAX_MESSAGE)
	put_header(&msg, 0)
	append(&msg, 1, 'x', 0)
	append_u16(&msg, u16(Type.A))
	append_u16(&msg, u16(Class.IN))
	count := 0
	for len(msg) + EMPTY_OPT_SIZE <= MAX_MESSAGE {
		append(&msg, 0)
		append_u16(&msg, 999)
		append_u16(&msg, u16(Class.IN))
		append(&msg, 0, 0, 0x0e, 0x10)
		append_u16(&msg, 0)
		count += 1
	}
	put_be16(msg[:], 6, u16(count))
	return msg[:]
}

/*
What the readings of one request may come to.

`REQUEST_DECODE_BUDGET` is what the decoder takes out of the arena; the slop
above it is the overshoot each kind of charge can reach. A name is charged after
it is decoded, because that is when what it cost is known, and an RDATA layout
reads its names one after another before anything checks again. Everything else
is charged before it is taken - the sizes are known - except the two copies
`decode_raw_rdata` makes, which cannot fail and are one record's RDATA each.
*/
@(private = "file")
request_ceiling :: proc() -> int {
	return REQUEST_DECODE_BUDGET + 2 * MAX_NAME_PRESENTATION + 2 * MAX_MESSAGE
}

@(private = "file")
read_many :: proc(msg: []u8, readings: int) -> (used: int, spent: int) {
	backing := make([]u8, 64 << 20)
	defer delete(backing)
	arena: mem.Arena
	mem.arena_init(&arena, backing)
	a := mem.arena_allocator(&arena)

	defer request_release(&spent)
	for _ in 0 ..< readings {
		decode_message(msg, a, &spent)
	}
	return arena.offset, spent
}

/*
Every reading of a request charges the one budget the request owns.

Three shapes, because the amplification has three ends and the budget has to
hold for all of them: names, a repeated RDATA element, and the record array.
Without the request's counter each is bounded per reading, which is to say
bounded `READINGS` times over.
*/
@(test)
test_the_readings_of_one_request_share_one_budget :: proc(t: ^testing.T) {
	for fixture in ([]struct {
			what: string,
			msg:  []u8,
		} {
			{"names", name_bomb()},
			{"character-strings", txt_of_empty_character_strings()},
			{"records", record_count_bomb()},
		}) {
		defer delete(fixture.msg)

		used, _ := read_many(fixture.msg, READINGS)
		testing.expectf(
			t,
			used <= request_ceiling(),
			"%s: %d readings of a %d-byte reply cost %d bytes of arena, over the %d one request may take",
			fixture.what,
			READINGS,
			len(fixture.msg),
			used,
			request_ceiling(),
		)
	}
}

/*
The per-reading name budget still holds inside a request.

One reading cannot spend the request's whole allowance on names, which is what
keeps a single bomb from taking the readings after it down with it: the reply
here is refused for `NAME_BUDGET` having paid for about one budget's worth of
names, not for the eight megabytes the request owns.
*/
@(test)
test_one_reading_of_a_request_still_stops_at_its_own_name_budget :: proc(t: ^testing.T) {
	msg := name_bomb()
	defer delete(msg)

	backing := make([]u8, 8 << 20)
	defer delete(backing)
	arena: mem.Arena
	mem.arena_init(&arena, backing)

	spent := 0
	defer request_release(&spent)
	_, err := decode_message(msg, mem.arena_allocator(&arena), &spent)
	testing.expect_value(t, err, Decode_Error.Name_Budget)
	testing.expectf(
		t,
		spent <= NAME_BUDGET + 12 * len(msg),
		"one reading charged the request %d bytes, past its own %d plus what the records cost",
		spent,
		NAME_BUDGET,
	)
}

/*
A reading refused for the request's budget says so, rather than blaming the
message.

The same bytes read on their own decode perfectly well here - the fixture is a
single ordinary MX record - so `Name_Budget`, or any other error about the
message, would be this server reporting its own accounting as something the
reply did. The validator reads that distinction and answers `Indeterminate`
instead of calling a zone forged; see `zone_step`.
*/
@(test)
test_a_reading_past_the_request_budget_is_not_blamed_on_the_message :: proc(t: ^testing.T) {
	msg := name_bomb()
	defer delete(msg)

	backing := make([]u8, 64 << 20)
	defer delete(backing)
	arena: mem.Arena
	mem.arena_init(&arena, backing)
	a := mem.arena_allocator(&arena)

	spent := 0
	defer request_release(&spent)
	// Bounded, so a reading that stops charging fails here rather than hangs.
	for _ in 0 ..< READINGS * 64 {
		if spent > REQUEST_DECODE_BUDGET {
			break
		}
		decode_message(msg, a, &spent)
	}
	if !testing.expectf(t, spent > REQUEST_DECODE_BUDGET, "the readings stopped charging at %d of %d", spent, REQUEST_DECODE_BUDGET) {
		return
	}

	// One plain MX record under a short name: nothing here is worth a budget.
	plain := one_record_message(.MX, {0, 10, 0xc0, 0x0c})
	defer delete(plain)

	_, err := decode_message(plain, a, &spent)
	testing.expect_value(t, err, Decode_Error.Request_Budget)

	// And on its own, with a counter of its own, it is a message like any other.
	fresh := 0
	defer request_release(&fresh)
	_, ferr := decode_message(plain, a, &fresh)
	testing.expect_value(t, ferr, Decode_Error.None)
}

// A full-length answer of ordinary A records under one printable name, which is
// what a large legitimate reply looks like.
@(private = "file")
ordinary_answer :: proc() -> []u8 {
	return pointer_owned_rrset({3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0})
}

// What a chain step answers with: a DNSKEY RRset of the size a rollover reaches.
@(private = "file")
chain_reply :: proc() -> []u8 {
	name := []u8{7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0}
	msg := make([dynamic]u8, 0, 4096)
	put_header(&msg, 4)
	append(&msg, ..name)
	append_u16(&msg, u16(Type.DNSKEY))
	append_u16(&msg, u16(Class.IN))
	// A 4096-bit key, the size a rollover's largest reaches.
	KEY_BITS :: 4096
	key: [KEY_BITS / 8]u8
	mem.set(&key, 0x2a, len(key))
	for _ in 0 ..< 4 {
		put_pointer_record(&msg, .DNSKEY, key[:])
	}
	return msg[:]
}

/*
A heavy request of the ordinary kind is nowhere near the budget.

The worst shape a legitimate query reaches, and the figure the budget is sized
against: a full-length answer read the three times the answer path reads one,
and a DNSKEY reply for each of the `READINGS - 3` steps a chain walk may take. That
is about 1.36 MB, against the eight megabytes a request may have -
what the budget refuses costs that much out of a few kilobytes of wire, and what
real traffic does costs this.
*/
@(test)
test_a_heavy_but_ordinary_request_stays_well_inside_the_budget :: proc(t: ^testing.T) {
	answer := ordinary_answer()
	defer delete(answer)
	chain := chain_reply()
	defer delete(chain)

	backing := make([]u8, 64 << 20)
	defer delete(backing)
	arena: mem.Arena
	mem.arena_init(&arena, backing)
	a := mem.arena_allocator(&arena)

	spent := 0
	defer request_release(&spent)
	for i in 0 ..< 3 {
		_, err := decode_message(answer, a, &spent)
		testing.expectf(t, err == .None, "reading %d of an ordinary answer was refused: %v", i, err)
	}
	for i in 0 ..< READINGS - 3 {
		_, err := decode_message(chain, a, &spent)
		testing.expectf(t, err == .None, "chain step %d was refused: %v", i, err)
	}
	testing.expectf(
		t,
		spent * 4 < REQUEST_DECODE_BUDGET,
		"a heavy but ordinary request spent %d of the request's %d, which leaves too little room to be a bound on abuse",
		spent,
		REQUEST_DECODE_BUDGET,
	)
}

/*
A raw RDATA expansion the request cannot pay for is the request's fault, not the
record's.

`expand_rdata_names` reports failure as "this walk got nowhere", which is the
same answer a pointer into nonsense gets, and `decode_raw_rdata` answers it by
copying the RDATA verbatim - it has no error to return, since keeping RDATA
nothing understands is its whole job. So the budget's refusal has to surface
somewhere else or it would read as a record this decoder merely could not
expand: `decode_record` checks the budget after the fallback, and the message
comes back `Request_Budget` like every other path.

The fixture is a PX record - a type this decoder does not model, with a layout
of two names - whose RDATA is two pointers at a 255-octet name. The counter is
primed so that the walk's own buffer is the charge that crosses.
*/
@(test)
test_a_raw_expansion_the_request_cannot_pay_for_is_not_the_record_s_fault :: proc(t: ^testing.T) {
	msg := px_pointer_record()
	defer delete(msg)

	backing := make([]u8, 1 << 20)
	defer delete(backing)
	arena: mem.Arena
	mem.arena_init(&arena, backing)
	a := mem.arena_allocator(&arena)

	// What the whole message costs a request that has room for it, which is
	// also the control: this message is well formed and decodes.
	whole := 0
	_, err := decode_message(msg[:], a, &whole)
	testing.expect_value(t, err, Decode_Error.None)

	// Primed so the last charge of that sequence - the walk's buffer - is the
	// one that crosses.
	spent := REQUEST_DECODE_BUDGET - whole + 1
	_, over := decode_message(msg[:], a, &spent)
	testing.expect_value(t, over, Decode_Error.Request_Budget)
}

/*
Past the ordinary allowance a request needs one of the process's heavy slots
(#547). With every slot taken, the charge that would have crossed is refused and
not made - the total stays where it was, at or under the allowance - so the
request's total still says truthfully that it holds none, and its end gives back
nothing it did not take. Driven on a slot table of its own, since the process's
is shared with every other test.
*/
@(test)
test_a_request_past_the_allowance_needs_a_heavy_slot :: proc(t: ^testing.T) {
	h := Heavy_Slots {
		limit = 1,
	}
	first, second: int
	// Inside the allowance: no slot asked for.
	testing.expect(t, charge_against(&h, &first, REQUEST_ORDINARY_DECODE), "the allowance itself was refused")
	testing.expect_value(t, h.held, 0)
	// Across it: the one slot.
	testing.expect(t, charge_against(&h, &first, 1), "the first heavy request found no slot")
	testing.expect_value(t, h.held, 1)
	// A second request across it finds none, and is not charged.
	second = REQUEST_ORDINARY_DECODE - 10
	testing.expect(t, !charge_against(&h, &second, 100), "a second heavy request was let past a full table")
	testing.expect_value(t, second, REQUEST_ORDINARY_DECODE - 10)
	release_against(&h, &second)
	testing.expect_value(t, h.held, 1)
	// The first ends and gives its slot back; the second may now cross.
	release_against(&h, &first)
	testing.expect_value(t, h.held, 0)
	testing.expect(t, charge_against(&h, &second, 100), "the slot given back was not free")
	testing.expect_value(t, h.held, 1)
	// And the whole budget still binds a request that holds a slot.
	testing.expect(t, !charge_against(&h, &second, REQUEST_DECODE_BUDGET), "a request ran past the whole budget")
	release_against(&h, &second)
	testing.expect_value(t, h.held, 0)

	// No limit: every request may cross, and each is still counted.
	free_table := Heavy_Slots{}
	a, b: int
	testing.expect(t, charge_against(&free_table, &a, REQUEST_ORDINARY_DECODE + 1))
	testing.expect(t, charge_against(&free_table, &b, REQUEST_ORDINARY_DECODE + 1))
	testing.expect_value(t, free_table.held, 2)
}
