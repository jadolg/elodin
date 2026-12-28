package dns

import "core:bytes"
import "core:fmt"
import "core:mem"
import "core:strings"
import "core:testing"

/*
`cut_to_fit` against the fit it stands in front of: decoding and encoding the
cut at a limit has to give the bytes decoding and encoding the whole message
there gives, while reading no more records than the limit can hold.
*/

@(private = "file")
FIT_LIMITS :: [?]int{MAX_UDP_SIZE, EDNS_UDP_SIZE, MAX_EDNS_UDP_SIZE}

// `msg` decoded whole and encoded at `limit`: the fit as it reads every record.
@(private = "file")
fit_whole :: proc(t: ^testing.T, msg: []u8, limit: int, loc := #caller_location) -> (out: []u8, ok: bool) {
	m, err := decode_message(msg, context.temp_allocator)
	if !testing.expectf(t, err == .None, "the message did not decode: %v", err, loc = loc) {
		return nil, false
	}
	enc_err: Encode_Error
	out, _, enc_err = encode_message(m, context.temp_allocator, limit)
	return out, testing.expectf(t, enc_err == .None, "the message did not encode at %d: %v", limit, enc_err, loc = loc)
}

@(private = "file")
ns_at :: proc(zone, target: string) -> Record {
	return Record{name = zone, type = .NS, class = .IN, ttl = 300, data = Rdata_Name{name = target}}
}

@(private = "file")
a_run :: proc(name: string, n: int) -> []Record {
	out := make([]Record, n, context.temp_allocator)
	for i in 0 ..< n {
		// Two octets of address, so a run of thousands holds no record twice
		// (RFC 2181 section 5).
		out[i] = Record{name = name, type = .A, class = .IN, ttl = 300, data = Rdata_A{addr = {10, 0, u8(i >> 8), u8(i)}}}
	}
	return out
}

// `n` A records, one apiece at `h<i>.example.com.`, in the temp arena.
@(private)
a_apiece :: proc(n: int) -> []Record {
	out := make([]Record, n, context.temp_allocator)
	for i in 0 ..< n {
		out[i] = Record{name = fmt.tprintf("h%d.example.com.", i), type = .A, class = .IN, ttl = 300, data = Rdata_A{addr = {10, 1, u8(i >> 8), u8(i)}}}
	}
	return out
}

// `n` bytes of OPT RDATA whose first option header claims more than they hold.
@(private)
overclaiming_options :: proc(n: int) -> []u8 {
	out := make([]u8, n, context.temp_allocator)
	for &b in out {
		b = 0xff
	}
	return out
}

@(private = "file")
with_opt :: proc(records: []Record, at: int, ext_rcode: u8 = 0) -> []Record {
	out := make([]Record, len(records) + 1, context.temp_allocator)
	copy(out, records[:at])
	out[at] = make_opt(MAX_EDNS_UDP_SIZE, true, ext_rcode)
	copy(out[at + 1:], records[at:])
	return out
}

/*
An answer with an extended rcode and an OPT record of a shape this server never
builds (#887): RDATA that does not read as an option list, or an owner other
than the root. Ahead of it, one RRset of 60 A records, and behind that more
RRsets than any limit holds. Where nothing keeps the OPT record its room, those
fill it and the rcode is lost: at 512 bytes, where the RRset does not fit and is
left out whole, in the whole message's fit alone, since the cut ends inside the
RRset; at the larger limits, in both.
*/
@(private = "file")
odd_opt_message :: proc(raw: bool) -> Message {
	opt := make_opt(MAX_EDNS_UDP_SIZE, true, ext_rcode = 1)
	if raw {
		opt.data = Rdata_Raw{data = overclaiming_options(24)}
	} else {
		opt.name = "x.example."
	}
	additional := make([dynamic]Record, context.temp_allocator)
	append(&additional, ..a_run("big.example.com.", 60))
	append(&additional, ..a_apiece(600))
	append(&additional, opt)
	return response_to("example.com.", a_run("example.com.", 1), nil, additional[:])
}

@(test)
test_cut_to_fit_fits_as_the_whole_message_does :: proc(t: ^testing.T) {
	// The shapes are built here, so the scratch is freed once, after them all.
	defer free_all(context.temp_allocator)
	long := strings.concatenate({strings.repeat("a.", 100, context.temp_allocator), "example.com."}, context.temp_allocator)
	Shape :: struct {
		label: string,
		msg:   Message,
	}
	shapes := [?]Shape {
		{"answer", response_to("example.com.", a_run("example.com.", 4000), nil, with_opt(nil, 0))},
		{"answer under a long name", response_to(long, a_run(long, 2400), nil, with_opt(nil, 0))},
		{"authority", response_to("example.com.", a_run("example.com.", 3), a_run("example.net.", 2000), with_opt(nil, 0))},
		{"additional", response_to("example.com.", a_run("example.com.", 1), nil, with_opt(a_run("x.example.com.", 3000), 3000))},
		{"OPT first in the additional section", response_to("example.com.", a_run("example.com.", 1), nil, with_opt(a_run("x.example.com.", 3000), 0))},
		{"no OPT", response_to("example.com.", a_run("example.com.", 4000), nil, nil)},
		{"extended rcode", response_to("example.com.", a_run("example.com.", 4000), nil, with_opt(nil, 0, ext_rcode = 1))},
	}
	for shape in shapes {
		msg := test_wire(shape.msg)
		for limit in FIT_LIMITS {
			want, ok := fit_whole(t, msg, limit)
			if !ok {
				continue
			}
			cut, kept := cut_to_fit(msg, limit, context.temp_allocator)
			testing.expectf(t, len(cut) < len(msg) && kept < len(msg), "%s at %d: nothing was cut (%d of %d bytes)", shape.label, limit, len(cut), len(msg))
			_, total, _, walked := records_start(cut)
			testing.expectf(t, walked && total <= fit_records(limit) + 1, "%s at %d: the cut holds %d records", shape.label, limit, total)
			testing.expectf(t, bytes.equal(msg[HEADER_SIZE:kept], cut[HEADER_SIZE:kept]), "%s at %d: the kept bytes moved", shape.label, limit)
			got, got_ok := fit_whole(t, cut, limit)
			if got_ok {
				testing.expectf(t, bytes.equal(got, want), "%s at %d: the cut fits to %d bytes, the whole message to %d", shape.label, limit, len(got), len(want))
			}
		}
	}
}

/*
`odd_opt_message` cut and fitted states the rcode, and the answer and authority
records, its whole fit does (#887). Not its additional records: the cut runs
through the RRset ahead of the OPT record and leaves the ones behind it out,
which the whole message's fit may write (see `cut_to_fit`).
*/
@(test)
test_cut_to_fit_keeps_the_rcode_of_an_odd_opt_record :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	for raw in ([?]bool{true, false}) {
		msg := test_wire(odd_opt_message(raw = raw))
		whole, err := decode_message(msg, context.temp_allocator)
		opt, found := find_opt(whole)
		_, held := opt.data.(Rdata_Raw)
		if !testing.expectf(t, err == .None && found && rcode_of(whole) == .Bad_Vers && held == raw && (opt.name == ".") == raw, "raw %v: the fixture does not read as built: %v, OPT %v", raw, err, opt) {
			continue
		}
		for limit in FIT_LIMITS {
			want_wire, want_ok := fit_whole(t, msg, limit)
			cut, kept := cut_to_fit(msg, limit, context.temp_allocator)
			got_wire, got_ok := fit_whole(t, cut, limit)
			if !want_ok || !got_ok || !testing.expectf(t, kept < len(msg), "raw %v at %d: nothing was cut", raw, limit) {
				continue
			}
			want, want_err := decode_message(want_wire, context.temp_allocator)
			got, got_err := decode_message(got_wire, context.temp_allocator)
			if !testing.expectf(t, want_err == .None && got_err == .None, "raw %v at %d: a fit does not decode: %v, %v", raw, limit, want_err, got_err) {
				continue
			}
			testing.expectf(t, rcode_of(want) == .Bad_Vers && rcode_of(got) == .Bad_Vers, "raw %v at %d: the whole message fits to %v, the cut to %v", raw, limit, rcode_of(want), rcode_of(got))
			testing.expectf(t, len(want.answer) == len(got.answer) && len(want.authority) == len(got.authority) && want.flags.tc == got.flags.tc, "raw %v at %d: the fits differ in their answer, authority or TC", raw, limit)
		}
	}
}

// What the cut is for: the records it holds follow the limit, not the message.
@(test)
test_cut_to_fit_reads_what_the_limit_holds :: proc(t: ^testing.T) {
	for n in ([?]int{1000, 4000}) {
		msg := test_wire(response_to("example.com.", a_run("example.com.", n), nil, with_opt(nil, 0)))
		cut, kept := cut_to_fit(msg, EDNS_UDP_SIZE, context.temp_allocator)
		testing.expectf(t, kept < len(msg), "%d records: nothing was cut", n)
		_, total, sections, walked := records_start(cut)
		testing.expectf(t, walked && total == fit_records(EDNS_UDP_SIZE) + 1, "%d records cut to %d, not %d", n, total, fit_records(EDNS_UDP_SIZE) + 1)
		testing.expectf(t, sections.additional == 1, "the cut of %d records holds %d additional records, not its OPT record", n, sections.additional)
		again, again_kept := cut_to_fit(cut, EDNS_UDP_SIZE, context.temp_allocator)
		testing.expectf(t, raw_data(again) == raw_data(cut) && again_kept == len(cut), "the cut of %d records was cut again", n)
		free_all(context.temp_allocator)
	}
}

// A message no larger than the limit holds is handed back as it is.
@(test)
test_cut_to_fit_leaves_what_it_cannot_shorten :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	msg := test_wire(response_to("example.com.", a_run("example.com.", 20), nil, with_opt(nil, 0)))
	cut, kept := cut_to_fit(msg, MAX_UDP_SIZE, context.temp_allocator)
	testing.expect(t, raw_data(cut) == raw_data(msg) && kept == len(msg), "a message within the record bound was copied")

	// And one it cannot walk: the last record runs off the end.
	long := test_wire(response_to("example.com.", a_run("example.com.", 200), nil, nil))
	short := long[:len(long) - 2]
	cut, kept = cut_to_fit(short, MAX_UDP_SIZE, context.temp_allocator)
	testing.expect(t, raw_data(cut) == raw_data(short) && kept == len(short), "a message that cannot be walked was cut")
}

/*
The OPT record's owner, written as a compression pointer at a zero octet in a
record the cut leaves out, still reads as the root behind the cut: the pointer
would aim past the cut's end, or at bytes the cut put elsewhere.
*/
@(test)
test_cut_to_fit_writes_out_the_opt_owner :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	m := response_to("example.com.", a_run("example.com.", 300), nil, nil)
	plain := test_wire(m)
	// The last A record's RDATA is 10.0.x.y, so point at the zero in its second
	// octet, at RDATA offset 1.
	zero := len(plain) - 3
	if !testing.expect(t, plain[zero] == 0, "the fixture has no zero octet where the pointer aims") {
		return
	}
	wire := make([dynamic]u8, 0, len(plain) + 12, context.temp_allocator)
	append(&wire, ..plain)
	append(&wire, 0xc0 | u8(zero >> 8), u8(zero), 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 0)
	put_be16(wire[:], 10, 1)

	want, ok := fit_whole(t, wire[:], MAX_UDP_SIZE)
	if !ok {
		return
	}
	whole, err := decode_message(wire[:], context.temp_allocator)
	opt, found := find_opt(whole)
	if !testing.expect(t, err == .None && found && opt.name == ".", "the fixture's OPT record is not read as the root's") {
		return
	}
	cut, kept := cut_to_fit(wire[:], MAX_UDP_SIZE, context.temp_allocator)
	testing.expect(t, kept < len(plain), "the cut kept the record the pointer aims into")
	got, got_ok := fit_whole(t, cut, MAX_UDP_SIZE)
	if got_ok {
		testing.expectf(t, bytes.equal(got, want), "the cut fits to %d bytes, the whole message to %d", len(got), len(want))
	}
}

/*
Glue left unread behind a referral is a truncation (RFC 9471 section 3.3): a
referral whose additional section runs past the cut has its unread A record for
the in-domain name server reported with TC, where the whole message's fit
writes it. And only for an in-domain server, whose address nothing else gives.
*/
@(test)
test_cut_to_fit_marks_unread_glue :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	Case :: struct {
		label:     string,
		ns_target: string,
		// Filler records ahead of `glue` addresses of the name server.
		filler:    int,
		glue:      int,
		tc:        bool,
	}
	keep := fit_records(MAX_UDP_SIZE)
	cases := [?]Case {
		{label = "in-domain", ns_target = "ns1.zone.example.", filler = keep, glue = 1, tc = true},
		{label = "out-of-domain", ns_target = "ns1.example.net.", filler = keep, glue = 1, tc = false},
		// The cut, behind the authority record, falls between the second
		// address and the third, and an RRset is kept whole or not at all.
		{label = "in-domain, split by the cut", ns_target = "ns1.zone.example.", filler = keep - 3, glue = 3, tc = true},
	}
	for c in cases {
		authority := []Record{ns_at("zone.example.", c.ns_target)}
		filler := a_run("filler.zone.example.", c.filler)
		additional := make([]Record, len(filler) + c.glue + 1, context.temp_allocator)
		copy(additional, filler)
		for i in 0 ..< c.glue {
			additional[len(filler) + i] = a_answer(c.ns_target, 300, u8(i))
		}
		additional[len(filler) + c.glue] = make_opt(MAX_EDNS_UDP_SIZE, false)
		m := response_to("www.zone.example.", nil, authority, additional)
		msg := test_wire(m)

		whole_out, whole_ok := fit_whole(t, msg, MAX_UDP_SIZE)
		if !whole_ok {
			continue
		}
		whole, whole_err := decode_message(whole_out, context.temp_allocator)
		if !testing.expectf(t, whole_err == .None, "%s: the whole fit did not decode: %v", c.label, whole_err) {
			continue
		}
		testing.expectf(t, holds_a(whole, c.ns_target) && !whole.flags.tc, "%s: the whole message's fit does not write the address untruncated", c.label)

		cut, kept := cut_to_fit(msg, MAX_UDP_SIZE, context.temp_allocator)
		testing.expectf(t, len(cut) < len(msg) && kept < len(msg), "%s: nothing was cut", c.label)
		got, ok := fit_whole(t, cut, MAX_UDP_SIZE)
		if !ok {
			continue
		}
		fitted, err := decode_message(got, context.temp_allocator)
		if !testing.expectf(t, err == .None, "%s: the fit did not decode: %v", c.label, err) {
			continue
		}
		testing.expectf(t, !holds_a(fitted, c.ns_target), "%s: the name server's address was not behind the cut", c.label)
		testing.expectf(t, fitted.flags.tc == c.tc, "%s: TC is %v", c.label, fitted.flags.tc)
	}
}

// Whether `m`'s additional section holds an A record for `name`.
@(private = "file")
holds_a :: proc(m: Message, name: string) -> bool {
	for rec in m.additional {
		if rec.type == .A && name_equal_fold(rec.name, name) {
			return true
		}
	}
	return false
}

/*
Behind a referral's glue, addresses for names no name server has are additional
data the fit drops without TC (RFC 2181 section 9), wherever the cut leaves them.
*/
@(test)
test_cut_to_fit_leaves_other_addresses_untruncated :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	ns := "ns1.zone.example."
	filler := a_run("www.example.net.", fit_records(MAX_UDP_SIZE))
	additional := make([]Record, len(filler) + 2, context.temp_allocator)
	additional[0] = a_answer(ns, 300, 1)
	copy(additional[1:], filler)
	additional[len(additional) - 1] = make_opt(MAX_EDNS_UDP_SIZE, false)
	msg := test_wire(response_to("www.zone.example.", nil, []Record{ns_at("zone.example.", ns)}, additional))

	whole_out, whole_ok := fit_whole(t, msg, MAX_UDP_SIZE)
	if !whole_ok {
		return
	}
	whole, whole_err := decode_message(whole_out, context.temp_allocator)
	if !testing.expectf(t, whole_err == .None && !whole.flags.tc && holds_a(whole, ns), "the whole message's fit is not the glue without TC: %v", whole_err) {
		return
	}
	cut, kept := cut_to_fit(msg, MAX_UDP_SIZE, context.temp_allocator)
	testing.expect(t, kept < len(msg), "nothing was cut")
	got, ok := fit_whole(t, cut, MAX_UDP_SIZE)
	if !ok {
		return
	}
	fitted, err := decode_message(got, context.temp_allocator)
	if testing.expectf(t, err == .None, "the fit did not decode: %v", err) {
		testing.expect(t, holds_a(fitted, ns) && !fitted.flags.tc, "the cut's fit is not the glue without TC")
	}
}

/*
The fit leaves an additional RRset that does not fit out whole and goes on with
the ones behind it (RFC 2181 section 9), so it may write records that lie past
the cut. A cut through one of those RRsets would hand the fit part of it to
write as though it were all of it; the cut leaves it out whole instead.
*/
@(test)
test_cut_to_fit_keeps_additional_rrsets_whole :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	keep := fit_records(MAX_UDP_SIZE)
	// One answer and `big` records too many to fit, then `z` records the cut
	// falls among.
	big := keep - 6
	z := 10
	additional := make([]Record, big + z + 1, context.temp_allocator)
	copy(additional, a_run("y.example.com.", big))
	copy(additional[big:], a_run("z.example.com.", z))
	additional[big + z] = make_opt(MAX_EDNS_UDP_SIZE, false)
	msg := test_wire(response_to("example.com.", a_run("example.com.", 1), nil, additional))

	count_z :: proc(t: ^testing.T, wire: []u8) -> (n: int, tc: bool, ok: bool) {
		m, err := decode_message(wire, context.temp_allocator)
		if !testing.expectf(t, err == .None, "the fit did not decode: %v", err) {
			return 0, false, false
		}
		for rec in m.additional {
			if name_equal_fold(rec.name, "z.example.com.") {
				n += 1
			}
		}
		return n, m.flags.tc, true
	}
	whole_out, whole_ok := fit_whole(t, msg, MAX_UDP_SIZE)
	if !whole_ok {
		return
	}
	whole_z, _, whole_read := count_z(t, whole_out)
	if !whole_read || !testing.expectf(t, whole_z == z, "the whole message's fit writes %d of the %d records behind the RRset it leaves out", whole_z, z) {
		return
	}
	cut, kept := cut_to_fit(msg, MAX_UDP_SIZE, context.temp_allocator)
	testing.expect(t, kept < len(msg), "nothing was cut")
	got, ok := fit_whole(t, cut, MAX_UDP_SIZE)
	if !ok {
		return
	}
	got_z, tc, read := count_z(t, got)
	if read {
		testing.expectf(t, got_z == 0 || got_z == z, "the cut's fit writes %d of the RRset's %d records", got_z, z)
		testing.expect(t, !tc, "additional data left out set TC")
	}
}

/*
The addresses left out of a referral are read for glue up to as many as the cut
keeps; behind those, one more is taken for glue unread and sets TC, so what the
cut reads follows the limit.
*/
@(test)
test_cut_to_fit_reads_left_out_addresses_up_to_the_bound :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	keep := fit_records(MAX_UDP_SIZE)
	authority := []Record{ns_at("zone.example.", "ns1.zone.example.")}
	for tc, extra in ([?]bool{false, true}) {
		// An address apiece at as many owners, so none is read for another, all
		// behind the cut and none of them glue.
		n := 2 * keep - 1 + extra
		additional := make([]Record, n + 1, context.temp_allocator)
		for i in 0 ..< n {
			additional[i] = a_answer(fmt.tprintf("h%d.example.net.", i), 300, u8(i))
		}
		additional[n] = make_opt(MAX_EDNS_UDP_SIZE, false)
		msg := test_wire(response_to("www.zone.example.", nil, authority, additional))
		cut, kept := cut_to_fit(msg, MAX_UDP_SIZE, context.temp_allocator)
		got := wire_flags(cut).tc
		testing.expectf(t, kept < len(msg) && got == tc, "%d addresses left out: TC %v, want %v", n - keep + 1, got, tc)
	}
}

/*
A cut through an additional RRset whose owner is written once and then as
pointers to it, as compression writes it, still cuts when that owner is long:
comparing the run's owners, then reading them again for glue, costs two names'
room beside the one held however many records the run holds.
*/
@(test)
test_cut_to_fit_cuts_through_a_long_compressed_owner :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	label := strings.repeat("\\000", 63, context.temp_allocator)
	last := strings.repeat("\\000", 61, context.temp_allocator)
	// MAX_NAME_WIRE octets, each written as four characters.
	long := strings.concatenate({label, ".", label, ".", label, ".", last, "."}, context.temp_allocator)
	Row :: struct {
		label: string,
		owner: string,
	}
	rows := [?]Row{{"short owner", "host.example.net."}, {"longest owner", long}}
	authority := []Record{ns_at("zone.example.", "ns1.zone.example.")}
	for row in rows {
		msg := test_wire(response_to("www.zone.example.", nil, authority, a_run(row.owner, 60)))
		_, total, _, walked := records_start(msg)
		if !testing.expectf(t, walked && total > fit_records(MAX_UDP_SIZE) + 1, "%s: the fixture holds %d records, which a cut does not shorten", row.label, total) {
			continue
		}
		cut, kept := cut_to_fit(msg, MAX_UDP_SIZE, context.temp_allocator)
		testing.expectf(t, kept < len(msg) && len(cut) < len(msg), "%s: nothing was cut (%d of %d bytes kept)", row.label, kept, len(msg))
	}
}

/*
A referral the cut cannot judge for glue, for want of room to list its name
servers, is handed back whole rather than cut without TC: a referral short its
in-domain glue with nobody told is what RFC 9471 section 3.3 rules out.
*/
@(test)
test_cut_to_fit_without_room_for_glue_does_not_drop_tc :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	keep := fit_records(MAX_UDP_SIZE)
	// One glue RRset the cut runs through from its first record, so the cut
	// ends where the additional section starts and needs less room than the
	// glue list does.
	additional := make([]Record, keep + 6, context.temp_allocator)
	copy(additional, a_run("ns1.zone.example.", keep + 5))
	additional[keep + 5] = make_opt(MAX_EDNS_UDP_SIZE, false)
	msg := test_wire(response_to("www.zone.example.", nil, []Record{ns_at("zone.example.", "ns1.zone.example.")}, additional))

	// The premise: with room to spare the cut leaves the glue out and says so.
	roomy, roomy_kept := cut_to_fit(msg, MAX_UDP_SIZE, context.temp_allocator)
	if !testing.expect(t, roomy_kept < len(msg) && wire_flags(roomy).tc, "with room to spare the cut does not carry TC") {
		return
	}
	// Past what the cut and its glue list take, so some sizes cut.
	backing := make([]u8, 16 * mem.Kilobyte)
	defer delete(backing)
	cuts, untruncated, first_bad := 0, 0, -1
	for size in 0 ..= len(backing) {
		arena: mem.Arena
		mem.arena_init(&arena, backing[:size])
		cut, kept := cut_to_fit(msg, MAX_UDP_SIZE, mem.arena_allocator(&arena))
		if kept == len(msg) {
			continue
		}
		cuts += 1
		if !wire_flags(cut).tc {
			untruncated += 1
			if first_bad < 0 {
				first_bad = size
			}
		}
	}
	testing.expect(t, cuts > 0, "no arena was large enough to cut")
	testing.expectf(t, untruncated == 0, "%d of %d arena sizes cut the referral without TC, the first at %d bytes", untruncated, cuts, first_bad)
}
