package dns

import "core:testing"

/*
A name reads no octet of a record's TYPE, CLASS, TTL or RDLENGTH (issue #892).

The TTL is an octet this server writes in place: `cap_ttls` bounds it, and the
cache counts it down in the wire it keeps. A name read out of one would be a
different name for the client than for the checks run on it here.
*/

// `x. A` answered by `x. TXT` whose one string holds `text` and whose TTL is
// 0x00026162, by a second TXT of two empty strings, then by an A record owned by
// a pointer to `target`.
@(private = "file")
fixed_field_answer :: proc(target: int, text: [4]u8) -> []u8 {
	msg := make([dynamic]u8, context.temp_allocator)
	append(&msg, 0x12, 0x34, 0x81, 0x80, 0, 1, 0, 3, 0, 0, 0, 0)
	append(&msg, 1, 'x', 0, 0, 1, 0, 1)
	append(&msg, 0xc0, HEADER_SIZE, 0, 16, 0, 1, 0, 2, 'a', 'b', 0, 5, 4, text[0], text[1], text[2], text[3])
	append(&msg, 0xc0, HEADER_SIZE, 0, 16, 0, 1, 0, 0, 1, 44, 0, 2, 0, 0)
	append(&msg, 0xc0, u8(target), 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 192, 0, 2, 1)
	return msg[:]
}

@(private = "file")
TXT_AT :: HEADER_SIZE + 7
@(private = "file")
FIXED_AT :: TXT_AT + 2
@(private = "file")
TEXT_AT :: FIXED_AT + 11
@(private = "file")
SECOND_AT :: TEXT_AT + 4
@(private = "file")
OWNER_AT :: SECOND_AT + 14

@(test)
test_a_name_that_reads_a_record_s_fixed_fields_is_refused :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	Case :: struct {
		label:  string,
		target: int,
		text:   [4]u8,
		// The name the octets at `target` spell, or "" where the reader refuses it.
		want:   string,
	}
	cases := [?]Case {
		// 2 'a' 'b' 0: the TTL's last three octets and RDLENGTH's first.
		{"into a TTL", FIXED_AT + 5, {0, 0, 0, 0}, ""},
		{"onto a TTL's zero octet", FIXED_AT + 4, {0, 0, 0, 0}, ""},
		{"onto TYPE", FIXED_AT, {0, 0, 0, 0}, ""},
		{"onto RDLENGTH", FIXED_AT + 8, {0, 0, 0, 0}, ""},
		// Labels that start in RDATA, where a name may, and run through the next
		// record's fixed fields to a zero octet of them.
		{"a label into the fields behind it", TEXT_AT + 3, {0, 0, 0, 8}, ""},
		// The label ends with them, and the zero octet after is RDATA.
		{"a label over the fields behind it", TEXT_AT + 3, {0, 0, 0, 12}, ""},
		// QCLASS's low octet is a label of one, and the next, of twelve, runs
		// through the record's fixed fields.
		{"from the question through a record's fields", HEADER_SIZE + 6, {0, 0, 0, 0}, ""},
		{"into a later record's TTL", SECOND_AT + 6, {0, 0, 0, 0}, ""},
		// Labels that end right before the fixed fields: the next record's owner.
		{"a pointer to a pointer owner", TXT_AT, {0, 0, 0, 0}, "x."},
		{"a name in RDATA", TEXT_AT, {2, 'h', 'i', 0}, "hi."},
		{"a name in RDATA led on by a pointer", TEXT_AT, {1, 'h', 0xc0, HEADER_SIZE}, "h.x."},
		// The same through a pointer in RDATA that leads to the TTL.
		{"a second hop into a TTL", TEXT_AT, {1, 'h', 0xc0, FIXED_AT + 5}, ""},
	}
	for c in cases {
		wire := fixed_field_answer(c.target, c.text)
		m, err := decode_message(wire, context.temp_allocator)
		fields: Fixed_Fields
		same := wire_names_equal(wire, OWNER_AT, c.target, &fields)
		if c.want == "" {
			testing.expectf(t, err == .Bad_Pointer, "%s: %v, want a bad pointer", c.label, err)
			testing.expectf(t, !same, "%s: wire_names_equal read the name", c.label)
			continue
		}
		testing.expectf(t, same, "%s: wire_names_equal does not read the name", c.label)
		if testing.expectf(t, err == .None && len(m.answer) == 3, "%s: %v, want %s", c.label, err, c.want) {
			testing.expectf(t, m.answer[2].name == c.want, "%s: read as %s, want %s", c.label, m.answer[2].name, c.want)
		}
	}
}

// An OPT owner on a TTL's zero octet is the root only until the TTL is written.
@(test)
test_an_opt_owner_in_a_ttl_is_not_the_root :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	wire := fixed_field_answer(FIXED_AT + 4, {0, 0, 0, 0})
	testing.expect_value(t, wire[FIXED_AT + 4], u8(0))
	testing.expect(t, !name_is_root(wire, OWNER_AT), "name_is_root read the root out of a TTL")
	wire = fixed_field_answer(TEXT_AT, {0, 0, 0, 0})
	testing.expect(t, name_is_root(wire, OWNER_AT), "a pointer to a zero octet of RDATA is not the root")
}

// A pointer reaches 16383 and the labels there run on past it, so a record
// that far in is held to the rule as the first is.
@(test)
test_the_fixed_fields_at_a_pointer_s_furthest_reach_are_refused :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	REACH :: 0x3fff
	for over in 0 ..= 1 {
		msg := make([dynamic]u8, context.temp_allocator)
		append(&msg, 0, 1, 0x81, 0x80, 0, 0, 0, 3, 0, 0, 0, 0)
		// One NULL record up to the target, a label of eight octets there. With
		// `over` it is the record's last octet, and the label is the next record.
		append(&msg, 0, 0, 10, 0, 1, 0, 0, 0, 60, 0, 0)
		rdata := len(msg)
		for len(msg) < REACH {
			append(&msg, 0xff)
		}
		append(&msg, 8)
		if over == 0 {
			append(&msg, 'l', 'a', 'b', 'e', 'l', 'l', 'e', 'd', 0)
		}
		put_be16(msg[:], rdata - 2, u16(len(msg) - rdata))
		append(&msg, 0, 0, 16, 0, 1, 0, 0, 0, 0, 0, 2, 1, 'z')
		append(&msg, 0xff, 0xff, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 192, 0, 2, 1)
		m, err := decode_message(msg[:], context.temp_allocator)
		if over == 1 {
			testing.expect_value(t, err, Decode_Error.Bad_Pointer)
		} else if testing.expect_value(t, err, Decode_Error.None) {
			testing.expect_value(t, m.answer[2].name, "labelled.")
		}
	}
}

/*
A target the decoder leaves unread is a pointer into the message it came in, so
a message written anew does not carry it: it would name whatever lies there. No
sender may compress one (RFC 9460 section 2.2).
*/
@(test)
test_encode_refuses_an_svcb_target_left_unread :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	for type in ([2]Type{.SVCB, .HTTPS}) {
		for target in ([2]u8{HEADER_SIZE, FIXED_AT + 5}) {
			wire := make([dynamic]u8, context.temp_allocator)
			append(&wire, 0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0)
			append(&wire, 1, 'x', 0, 0, u8(type), 0, 1)
			// SvcPriority 1, the target, and an empty `no-default-alpn`.
			append(&wire, 0xc0, HEADER_SIZE, 0, u8(type), 0, 1, 0, 2, 'a', 'b', 0, 8, 0, 1, 0xc0, target, 0, 2, 0, 0)
			m, derr := decode_message(wire[:], context.temp_allocator)
			if !testing.expectf(t, derr == .None, "%v: decodes as %v", type, derr) {
				continue
			}
			want := Encode_Error.None if target == HEADER_SIZE else Encode_Error.Bad_Rdata
			_, _, err := encode_message(m, context.temp_allocator)
			testing.expectf(t, err == want, "%v with its target at %d: encoded with %v, want %v", type, target, err, want)
		}
	}
}
