package dns

import "core:testing"

/*
A compression pointer leads to a prior occurrence of a name (RFC 1035 section
4.1.4): one that lies wholly before the labels read so far, so its target is
before where they start and the labels read from it end before there too. Each
name then reads only bytes before the end of its own pointer, and a prefix of
the message reads every name in it as the whole message does (issue #886).
*/

// `pointer_owned_run`'s A records' length, and where its question `a.` ends.
@(private = "file")
RUN_RECORD :: 16
@(private = "file")
RUN_QUESTION_END :: HEADER_SIZE + 3 + 4

/*
The nightly dns fuzz target's shape: 50 A answers owned by a pointer to the
question name, and the owner of the last record a cut at `MAX_UDP_SIZE` keeps
(`fit_records`) aimed at `target` instead. One byte back, at the last octet of
the address before it, which reads as a label of 20 octets, it is a name that
runs on over its own pointer and the record holding it into the next one, the
fifth byte of which (the high byte of its class) ends it. Neither the whole
message nor its cut decodes then.
*/
@(private = "file")
pointer_owned_run :: proc(target: int) -> (msg: []u8) {
	N :: 50
	msg = make([]u8, RUN_QUESTION_END + N * RUN_RECORD, context.temp_allocator)
	put_be16(msg, 0, 7)
	put_be16(msg, 2, 0x8180)
	put_be16(msg, 4, 1)
	put_be16(msg, 6, N)
	copy(msg[HEADER_SIZE:], []u8{1, 'a', 0, 0, 1, 0, 1})
	for i in 0 ..< N {
		copy(msg[RUN_QUESTION_END + i * RUN_RECORD:], []u8{0xc0, HEADER_SIZE, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 10, 0, 0, u8(i)})
	}
	at := RUN_QUESTION_END + (fit_records(MAX_UDP_SIZE) - 1) * RUN_RECORD
	msg[at - 1] = 20
	put_be16(msg, at, u16(0xc000 | target))
	return
}

// Every target the last kept owner can take: wherever the whole message
// decodes, so does its cut, and the one that runs over the pointer decodes in
// neither.
@(test)
test_a_cut_of_a_message_that_decodes_decodes :: proc(t: ^testing.T) {
	at := RUN_QUESTION_END + (fit_records(MAX_UDP_SIZE) - 1) * RUN_RECORD
	overrun := pointer_owned_run(at - 1)
	_, over := decode_message(overrun, context.temp_allocator)
	testing.expect_value(t, over, Decode_Error.Bad_Pointer)
	overrun_cut, overrun_kept := cut_to_fit(overrun, MAX_UDP_SIZE, context.temp_allocator)
	_, cut_over := decode_message(overrun_cut, context.temp_allocator)
	testing.expectf(t, overrun_kept < len(overrun) && cut_over != .None, "the cut of the message that runs over its pointer kept %d of %d bytes and reads as %v", overrun_kept, len(overrun), cut_over)
	free_all(context.temp_allocator)
	decoded := 0
	for target in HEADER_SIZE ..< at {
		msg := pointer_owned_run(target)
		if _, err := decode_message(msg, context.temp_allocator); err == .None {
			decoded += 1
			cut, kept := cut_to_fit(msg, MAX_UDP_SIZE, context.temp_allocator)
			_, cut_err := decode_message(cut, context.temp_allocator)
			testing.expectf(t, kept < len(msg) && cut_err == .None, "pointer to %d: the cut of a message that decodes reads as %v", target, cut_err)
		}
		free_all(context.temp_allocator)
	}
	// The question's name, and the addresses' zero octets that read as the root.
	testing.expectf(t, decoded > 1, "only %d targets decoded: the fixture tests nothing", decoded)
}

/*
Labels at a target that run on to the name's own start: over the pointer that
led there, or through it with a zero octet behind to end the name.
`decode_name` reads neither, so long as the bytes are inside the message; past
its end is a short buffer still.
*/
@(test)
test_a_pointer_target_reads_no_further_than_the_name_s_start :: proc(t: ^testing.T) {
	H :: HEADER_SIZE
	Case :: struct {
		label: string,
		// From offset H on; the name under test is at `at`.
		bytes: []u8,
		at:    int,
		want:  Decode_Error,
	}
	cases := [?]Case {
		// The label at H ends at the pointer, which is then read again.
		{"onto the pointer", {2, 1, 'x', 0xc0, H}, H + 3, .Bad_Pointer},
		// The label at H holds the pointer, and the zero behind it ends the name.
		{"through the pointer", {4, 1, 'x', 0xc0, H, 0}, H + 3, .Bad_Pointer},
		// "x." then a pointer to it: a prior occurrence.
		{"before the name", {1, 'x', 0, 0xc0, H}, H + 3, .None},
		// "y" then a pointer to "x.", reached through a pointer to "y": each target
		// before the last, each name read wholly before the last start.
		{"a chain of prior occurrences", {1, 'x', 0, 1, 'y', 0xc0, H, 0xc0, H + 3}, H + 7, .None},
		// The label at H runs past the end of the message.
		{"past the message", {9, 'x', 0xc0, H}, H + 2, .Short_Buffer},
	}
	for c in cases {
		msg := make([dynamic]u8, H, context.temp_allocator)
		append(&msg, ..c.bytes)
		_, _, err := decode_name(msg[:], c.at, context.temp_allocator)
		testing.expectf(t, err == c.want, "%s: %v, want %v", c.label, err, c.want)
	}

	// Read from H itself the bytes "through the pointer" holds are a name, one
	// label and the root, and the pointer at H + 3 that leads to them is not that
	// name: `wire_names_equal` holds each side to its own bound, as `decode_name`
	// does, and not to the other's when the two meet.
	fields: Fixed_Fields
	msg := make([dynamic]u8, H, context.temp_allocator)
	append(&msg, 4, 1, 'x', 0xc0, H, 0)
	_, _, err := decode_name(msg[:], H, context.temp_allocator)
	testing.expect_value(t, err, Decode_Error.None)
	testing.expect(t, !wire_names_equal(msg[:], H + 3, H, &fields), "a pointer whose labels run through it read as the name at its target")
	testing.expect(t, !wire_names_equal(msg[:], H, H + 3, &fields), "a pointer whose labels run through it read as the name at its target, as the second name")
	free_all(context.temp_allocator)
}

/*
A chain whose second pointer's two octets run over where the first began: the
first, at 194, aims at 193, and the octets there, 0xc0 0xc0, aim at the zero
octet at 192. `name_is_root`, `wire_names_equal` and `peek_opt_unreadable` read
it as `decode_name` does, so what the walkers pass is what the decoder reads.
*/
@(test)
test_the_name_walkers_follow_the_decoder_s_pointer_rule :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	fields: Fixed_Fields
	// No question; one answer of a private-use type whose RDATA holds the chain,
	// then an OPT record owned by its first pointer.
	msg := make([dynamic]u8, context.temp_allocator)
	put_header(&msg, 1, arcount = 1, qdcount = 0)
	append(&msg, 0, 0xff, 0, 0, 1, 0, 0, 0, 0, 0, 0)
	rdata := len(msg)
	for len(msg) < 192 {
		append(&msg, 0xff)
	}
	append(&msg, 0, 0xc0)
	put_be16(msg[:], rdata - 2, u16(len(msg) - rdata))
	first := len(msg)
	put_opt(&msg, size = MAX_EDNS_UDP_SIZE, owner = 193)

	_, _, err := decode_name(msg[:], first, context.temp_allocator)
	testing.expect_value(t, err, Decode_Error.Bad_Pointer)
	testing.expect(t, !name_is_root(msg[:], first), "name_is_root read the root where decode_name refuses")
	testing.expect(t, !wire_names_equal(msg[:], first, 192, &fields), "wire_names_equal read one name where decode_name refuses")
	testing.expect(t, peek_opt_unreadable(msg[:]), "peek_opt_unreadable passed an OPT owner decode_name refuses")

	// The control: the first pointer straight at the zero octet.
	msg[first + 1] = 192
	_, _, err = decode_name(msg[:], first, context.temp_allocator)
	testing.expect_value(t, err, Decode_Error.None)
	testing.expect(t, name_is_root(msg[:], first), "a pointer to the root is not root")
	testing.expect(t, wire_names_equal(msg[:], first, 192, &fields), "a pointer to the root is not the root")
	testing.expect(t, !peek_opt_unreadable(msg[:]), "an OPT owned by a pointer to the root is unreadable")
}
