package dns

import "core:mem"
import "core:testing"

/*
What a repeated RDATA element costs in memory, against what it costs on the wire.

Names are not the decoder's only expansion. Two RDATA types hold a list whose
length the wire chooses: TXT's `<character-string>`s and OPT's options. A
`<character-string>` may be zero bytes long, so one length byte buys a 16-byte
`string` header; an EDNS option is four wire bytes at its smallest and 24 in
memory.

The count is on the wire in both cases - follow the length fields and stop at the
RDATA's end - so it is read before anything is taken and each list is allocated
once, at its counted size. Under an arena, which is what a caller serving a query
hands in, a list that grew as it went would leave every buffer it outgrew behind.
What these measure is that nothing is left behind: what remains is the element
itself, which is inherent to keeping it.
*/

/*
One TXT record whose RDATA is nothing but length bytes of zero.

65,504 well-formed empty character-strings in 65,535 bytes of wire, which is the
shape reported in #351 and the most `[]string` headers a message can ask for:
one wire byte is one 16-byte `string` header.
*/
@(private)
txt_of_empty_character_strings :: proc() -> []u8 {
	msg := make([dynamic]u8, 0, MAX_MESSAGE)
	put_header(&msg, 1)
	append(&msg, 1, 'x', 0)
	append_u16(&msg, u16(Type.TXT))
	append_u16(&msg, u16(Class.IN))
	append(&msg, 0xc0, 0x0c)
	append_u16(&msg, u16(Type.TXT))
	append_u16(&msg, u16(Class.IN))
	append(&msg, 0, 0, 0x0e, 0x10)
	rdlength := MAX_MESSAGE - (len(msg) + 2)
	append_u16(&msg, u16(rdlength))
	for _ in 0 ..< rdlength {
		append(&msg, 0)
	}
	return msg[:]
}

@(test)
test_txt_of_empty_character_strings_stays_within_the_decode_ceiling :: proc(t: ^testing.T) {
	msg := txt_of_empty_character_strings()
	defer delete(msg)

	used, err := decode_into_arena(msg)
	testing.expect_value(t, err, Decode_Error.None)
	testing.expectf(
		t,
		used <= DECODE_CEILING * len(msg),
		"a %d-byte reply of empty character-strings expanded into %d bytes of arena",
		len(msg),
		used,
	)
}

// One OPT record whose RDATA is 16,376 options of zero length: four wire bytes
// each, and the most `EDNS_Option`s a message can ask for.
@(private = "file")
opt_of_empty_options :: proc() -> []u8 {
	msg := make([dynamic]u8, 0, MAX_MESSAGE)
	put_header(&msg, 0, arcount = 1)
	append(&msg, 1, 'x', 0)
	append_u16(&msg, u16(Type.A))
	append_u16(&msg, u16(Class.IN))
	append(&msg, 0) // OPT's owner is the root
	append_u16(&msg, u16(Type.OPT))
	append_u16(&msg, MAX_EDNS_UDP_SIZE) // class: the requestor's payload size
	append(&msg, 0, 0, 0, 0)
	options := (MAX_MESSAGE - (len(msg) + 2)) / 4
	append_u16(&msg, u16(options * 4))
	for _ in 0 ..< options {
		append_u16(&msg, 0) // an unassigned option code
		append_u16(&msg, 0) // of zero length
	}
	return msg[:]
}

@(test)
test_opt_of_empty_options_is_barely_charged :: proc(t: ^testing.T) {
	msg := opt_of_empty_options()
	defer delete(msg)

	used, err := decode_into_arena(msg)
	testing.expect_value(t, err, Decode_Error.None)
	// Tighter than `DECODE_CEILING` on purpose: an option is 24 bytes in memory
	// against four on the wire, so six times over is what this shape costs once
	// the doubling is gone and there is nothing else in the message to pay for.
	testing.expectf(
		t,
		used <= 8 * len(msg),
		"a %d-byte reply of empty EDNS options expanded into %d bytes of arena",
		len(msg),
		used,
	)
}

/*
Counting the elements before reading them does not change what is read.

Both lists are sized from a pass that follows the length fields, so that pass
and the read after it have to agree about where every element starts and where
the RDATA ends - including for the RDATA that is wrong, which the decoder keeps
as `Rdata_Raw` rather than rejecting.
*/
@(test)
test_a_counted_list_decodes_every_element :: proc(t: ^testing.T) {
	backing := make([]u8, 1 << 20)
	defer delete(backing)
	arena: mem.Arena
	mem.arena_init(&arena, backing)
	a := mem.arena_allocator(&arena)

	// A TXT of three strings, one empty and one 255 bytes long: the count has to
	// survive both ends of the length byte's range.
	rdata := make([dynamic]u8, 0, 512)
	defer delete(rdata)
	append(&rdata, 2, 'h', 'i')
	append(&rdata, 0)
	append(&rdata, 255)
	for _ in 0 ..< 255 {
		append(&rdata, 'z')
	}

	msg := one_record_message(.TXT, rdata[:])
	defer delete(msg)
	m, err := decode_message(msg, a)
	if !testing.expect_value(t, err, Decode_Error.None) {
		return
	}
	if txt, ok := m.answer[0].data.(Rdata_TXT); testing.expect(t, ok, "expected a TXT record") {
		testing.expect_value(t, len(txt.strings), 3)
		testing.expect_value(t, txt.strings[0], "hi")
		testing.expect_value(t, len(txt.strings[1]), 0)
		testing.expect_value(t, len(txt.strings[2]), 255)
	}

	/*
	An empty TXT or SPF RDATA is malformed - RFC 1035 section 3.3.14 asks for
	"One or more <character-string>s" - so it is kept as raw bytes, which encode
	back to RDLENGTH 0 as RFC 3597 section 3 has a server preserve them. Read as
	a list of no strings, it would encode as one empty string, RDLENGTH 1.
	*/
	for type in ([]Type{.TXT, .SPF}) {
		empty := one_record_message(type, {})
		defer delete(empty)
		em, eerr := decode_message(empty, a)
		if !testing.expectf(t, eerr == .None, "%v: empty RDATA did not decode: %v", type, eerr) {
			continue
		}
		raw, is_raw := em.answer[0].data.(Rdata_Raw)
		testing.expectf(t, is_raw && len(raw.data) == 0, "%v: empty RDATA read as %v", type, em.answer[0].data)
		out, _, encerr := encode_message(em, a)
		if testing.expectf(t, encerr == .None, "%v: did not encode again: %v", type, encerr) {
			testing.expectf(t, string(out) == string(empty), "%v: re-encoded as %v from %v", type, out, empty)
		}
	}

	// A well-formed OPT of two options, one of them empty.
	opt_msg := one_opt_message({0, 10, 0, 2, 'a', 'b', 0, 11, 0, 0})
	defer delete(opt_msg)
	om, oerr := decode_message(opt_msg, a)
	if !testing.expect_value(t, oerr, Decode_Error.None) {
		return
	}
	if opt, ok := om.additional[0].data.(Rdata_OPT); testing.expect(t, ok, "expected an OPT record") {
		testing.expect_value(t, len(opt.options), 2)
		testing.expect_value(t, string(opt.options[0].data), "ab")
		testing.expect_value(t, len(opt.options[1].data), 0)
	}

	/*
	RDATA whose last length field runs past the end of the RDATA.

	The decoder keeps RDATA it could not parse as `Rdata_Raw` rather than
	rejecting the message, whether the read stops at `.Short_Buffer` or at the
	end-of-RDATA check, depending on whether the overrun left the message as
	well. The counting pass has to refuse exactly the same ones: a count taken
	from lengths the read then disagrees with is a list the wrong size.
	*/
	for fixture in ([]struct {
			what:  string,
			type:  Type,
			rdata: []u8,
		} {
			{"a character-string longer than the RDATA left", .TXT, {2, 'h', 'i', 5, 'a', 'b'}},
			{"an option longer than the RDATA left", .OPT, {0, 3, 0, 9, 'a', 'b'}},
			{"an option header split by the end of the RDATA", .OPT, {0, 3, 0, 0, 0}},
		}) {
		bad := one_record_message(fixture.type, fixture.rdata)
		defer delete(bad)
		bm, berr := decode_message(bad, a)
		if !testing.expect_value(t, berr, Decode_Error.None) {
			continue
		}
		_, raw := bm.answer[0].data.(Rdata_Raw)
		testing.expectf(t, raw, "%s: expected raw RDATA, got %v", fixture.what, bm.answer[0].data)
	}
}

// An OPT record in the additional section, with its root owner and the payload
// size its class field carries.
@(private = "file")
one_opt_message :: proc(rdata: []u8) -> []u8 {
	msg := make([dynamic]u8, 0, 512)
	put_header(&msg, 0, arcount = 1)
	append(&msg, 1, 'x', 0)
	append_u16(&msg, u16(Type.A))
	append_u16(&msg, u16(Class.IN))
	append(&msg, 0)
	append_u16(&msg, u16(Type.OPT))
	append_u16(&msg, MAX_EDNS_UDP_SIZE)
	append(&msg, 0, 0, 0, 0)
	append_u16(&msg, u16(len(rdata)))
	append(&msg, ..rdata)
	return msg[:]
}
