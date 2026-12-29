package dnssec

import "core:fmt"
import "core:mem"
import "core:testing"
import "elodin:dns"

// A response header announcing `answers` answer records, and the question
// `www.example. ANY`, in the temp arena.
@(private = "file")
any_question :: proc(answers: int) -> [dynamic]u8 {
	w := make([dynamic]u8, context.temp_allocator)
	append(&w, 0x12, 0x34, 0x85, 0x80, 0, 1)
	dns.append_u16(&w, u16(answers))
	append(&w, 0, 0, 0, 0)
	append(&w, 3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0, 0, u8(dns.Type.ANY), 0, 1)
	return w
}

/*
An answer to `www.example. ANY` holding `rrsets` one-record RRsets of distinct
types and `sigs` RRSIGs at the same owner, every one covering the first type:
the shape that costs a validator which looks up each RRset's records and
signatures by scanning the section `rrsets` times `sigs` RRSIG parses.
*/
@(private = "file")
many_rrsets_wire :: proc(rrsets, sigs: int) -> []u8 {
	w := any_question(rrsets + sigs)
	for i in 0 ..< rrsets {
		type := FIRST_TYPE + i
		append(&w, 0xc0, 0x0c, u8(type >> 8), u8(type), 0, 1, 0, 0, 1, 0x2c, 0, 0)
	}
	for i in 0 ..< sigs {
		rdata := sig_rdata(dns.Type(FIRST_TYPE), 2, u16(i))
		append(&w, 0xc0, 0x0c, 0, u8(dns.Type.RRSIG), 0, 1, 0, 0, 1, 0x2c, 0, len(rdata))
		append(&w, ..rdata[:])
	}
	return w[:]
}

// The RDATA of an RRSIG over `covered` with `labels` labels, signed by
// `example.` with ECDSA P-256 for 300 seconds, its key tag `tag`: a signature
// shaped right that verifies nothing.
@(private = "file")
sig_rdata :: proc(covered: dns.Type, labels: u8, tag: u16) -> [28]u8 {
	return {
		u8(u16(covered) >> 8), u8(covered), 13, labels, 0, 0, 1, 0x2c,
		0x7f, 0, 0, 0, 0x60, 0, 0, 0, u8(tag >> 8), u8(tag),
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0, 0xaa,
	}
}

// The first of the type numbers the RRsets take, unassigned (RFC 6895 section
// 3.1) for as many as a section holds.
@(private = "file")
FIRST_TYPE :: 1000

// What validating `wire(n, sigs)`, an answer to `www.example. ANY`, takes out
// of its allocators.
@(private = "file")
judged_allocations :: proc(n, sigs: int, wire: proc(_, _: int) -> []u8) -> (allocations: i64, result: Result) {
	none: []Fixture
	v := scenario_validator(&none)
	defer destroy_validator(v)

	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.temp_allocator)
	defer mem.tracking_allocator_destroy(&track)
	tracked := mem.tracking_allocator(&track)

	answer := wire(n, sigs)
	context.temp_allocator = tracked
	result = validate(v, "www.example.", .ANY, answer, fixture_now(), allocator = tracked)
	return track.total_allocation_count, result
}

// `owner`'s `type` in the answer section of `wire`, and the signatures over it.
@(private = "file")
wire_rrset :: proc(t: ^testing.T, wire: []u8, owner: string, type: dns.Type) -> (records: []dns.Record, sigs: []Rrsig, ok: bool) {
	msg, err := dns.decode_message(wire, context.temp_allocator)
	if !testing.expect_value(t, err, dns.Decode_Error.None) {
		return nil, nil, false
	}
	records, sigs = rrset_with_sigs(group_section(msg.answer, context.temp_allocator), owner, type, .IN)
	return records, sigs, true
}

/*
A section's work grows with the section, not with its square (issue #795).
Doubling both the RRsets and the RRSIGs beside them doubles what validating the
answer allocates; a lookup that re-reads the section for each RRset parses every
RRSIG once per RRset, and quadruples it.
*/
@(test)
test_section_grouping_is_linear :: proc(t: ^testing.T) {
	// The RRSIGs cover the first RRset, so they are what a lookup for it reads.
	if _, sigs, ok := wire_rrset(t, many_rrsets_wire(200, 200), "www.example.", dns.Type(FIRST_TYPE)); !ok || !testing.expect_value(t, len(sigs), 200) {
		return
	}
	small, small_result := judged_allocations(200, 200, many_rrsets_wire)
	large, large_result := judged_allocations(400, 400, many_rrsets_wire)
	// The RRsets were judged, against a chain no upstream answers for.
	testing.expect_value(t, small_result.reason, CHAIN_UNAVAILABLE)
	testing.expect_value(t, large_result.reason, CHAIN_UNAVAILABLE)
	testing.expectf(t, large < 3 * small, "validating twice the RRsets and RRSIGs took %d allocations against %d", large, small)
}

/*
An answer to `www.example.` holding a DNAME at `example.` pointing to
`target.`, `sigs` RRSIGs at `example.` covering it, and `cnames` unsigned CNAMEs
`<label>.example.` to `<label>.target.`, the ones that DNAME synthesizes: each
CNAME sends the validator to the DNAME and its signatures.
*/
@(private = "file")
many_cnames_wire :: proc(cnames, sigs: int) -> []u8 {
	w := any_question(1 + sigs + cnames)
	// `example.` sits at 0x10, inside the question's `www.example.`.
	append(&w, 0xc0, 0x10, 0, u8(dns.Type.DNAME), 0, 1, 0, 0, 1, 0x2c, 0, 8)
	target := len(w)
	append(&w, 6, 't', 'a', 'r', 'g', 'e', 't', 0)
	for i in 0 ..< sigs {
		rdata := sig_rdata(.DNAME, 1, u16(i))
		append(&w, 0xc0, 0x10, 0, u8(dns.Type.RRSIG), 0, 1, 0, 0, 1, 0x2c, 0, len(rdata))
		append(&w, ..rdata[:])
	}
	for i in 0 ..< cnames {
		label := [3]u8{'c', 'a' + u8(i / 26 % 26), 'a' + u8(i % 26)}
		append(&w, 3, label[0], label[1], label[2], 0xc0, 0x10, 0, u8(dns.Type.CNAME), 0, 1, 0, 0, 1, 0x2c, 0, 6)
		append(&w, 3, label[0], label[1], label[2], 0xc0 | u8(target >> 8), u8(target))
	}
	return w[:]
}

/*
The same for the CNAMEs a DNAME synthesizes: each sends the validator to the
DNAME, and finding it, with its signatures, costs a lookup up the CNAME's
owner and not a pass over the section.
*/
@(test)
test_dname_lookups_are_linear :: proc(t: ^testing.T) {
	// The DNAME carries the RRSIGs and synthesizes the CNAMEs, so each CNAME
	// reaches it.
	dname, sigs, ok := wire_rrset(t, many_cnames_wire(200, 200), "example.", .DNAME)
	if !ok || !testing.expect_value(t, len(dname), 1) || !testing.expect_value(t, len(sigs), 200) {
		return
	}
	testing.expect(t, dname_synthesizes("example.", dname[0].data.(dns.Rdata_Name).name, "caa.example.", "caa.target.", context.temp_allocator), "the DNAME does not synthesize the CNAMEs")
	small, small_result := judged_allocations(200, 200, many_cnames_wire)
	large, large_result := judged_allocations(400, 400, many_cnames_wire)
	testing.expect_value(t, small_result.reason, CHAIN_UNAVAILABLE)
	testing.expect_value(t, large_result.reason, CHAIN_UNAVAILABLE)
	testing.expectf(t, large < 3 * small, "validating twice the CNAMEs and RRSIGs took %d allocations against %d", large, small)
}

// An A record in `class`, its last octet telling it apart.
@(private = "file")
grouped_a :: proc(owner: string, class: dns.Class, last: u8) -> dns.Record {
	return {name = owner, type = .A, class = class, ttl = 300, data = dns.Rdata_A{addr = {192, 0, 2, last}}}
}

// An RRSIG at `owner` over `covered`, signed by `example.`, its key tag telling it apart.
@(private = "file")
grouped_sig :: proc(owner: string, covered: dns.Type, tag: u8) -> dns.Record {
	fixed := sig_rdata(covered, 2, u16(tag))
	rdata := make([]u8, len(fixed), context.temp_allocator)
	copy(rdata, fixed[:])
	return {name = owner, type = .RRSIG, class = .IN, ttl = 300, data = dns.Rdata_Raw{data = rdata}}
}

/*
What `group_section` makes of a section: an RRset is its owner folded and its
type, its records and signatures come back in section order, a signature is
filed under the type it covers, and the class is part of a lookup but not of
which record leads a walk - `first_of_class` is the test that counts it.
*/
@(test)
test_group_section :: proc(t: ^testing.T) {
	section := []dns.Record {
		grouped_a("www.example.", .CH, 1), // 0: leads the walk, in a class asked for by nobody
		grouped_sig("www.example.", .A, 1), // 1
		grouped_a("WWW.Example.", .IN, 2), // 2: first of the IN set
		grouped_sig("www.example.", .TXT, 2), // 3: covers another type, and is in record 1's RRSIG set
		grouped_a("other.example.", .IN, 3), // 4
		grouped_a("www.EXAMPLE.", .IN, 4), // 5
		grouped_sig("WWW.example.", .A, 3), // 6
	}
	g := group_section(section, context.temp_allocator)
	if !testing.expect_value(t, len(g.records), len(section)) {
		return
	}

	records, sigs := rrset_with_sigs(g, "www.example.", .A, .IN)
	if testing.expect_value(t, len(records), 2) {
		testing.expect_value(t, records[0].data.(dns.Rdata_A).addr[3], 2)
		testing.expect_value(t, records[1].data.(dns.Rdata_A).addr[3], 4)
	}
	if testing.expect_value(t, len(sigs), 2) {
		testing.expect_value(t, sigs[0].key_tag, 1)
		testing.expect_value(t, sigs[1].key_tag, 3)
	}
	ch, ch_sigs := rrset_with_sigs(g, "Www.Example.", .A, .CH)
	testing.expect_value(t, len(ch), 1)
	testing.expect_value(t, len(ch_sigs), 0)
	_, txt_sigs := rrset_with_sigs(g, "www.example.", .TXT, .IN)
	testing.expect_value(t, len(txt_sigs), 1)
	missing, missing_sigs := rrset_with_sigs(g, "nowhere.example.", .A, .IN)
	testing.expect_value(t, len(missing) + len(missing_sigs), 0)

	leads := []bool{true, true, false, false, true, false, false}
	of_class := []bool{true, true, true, false, true, false, false}
	for rec, i in section {
		testing.expectf(t, g.leads[i] == leads[i], "record %d (%s %v %v) leads: %v", i, rec.name, rec.type, rec.class, g.leads[i])
		first := first_of_class(g, i)
		testing.expectf(t, first == of_class[i], "record %d (%s %v %v) first of its class: %v", i, rec.name, rec.type, rec.class, first)
	}
}

/*
Section order within an RRset holds however long the section is: the records
and signatures of one RRset, interleaved with others' and spelled in mixed case,
come back in the order the section holds them.
*/
@(test)
test_group_section_keeps_section_order :: proc(t: ^testing.T) {
	RECORDS :: 60
	section := make([]dns.Record, 3 * RECORDS, context.temp_allocator)
	for i in 0 ..< RECORDS {
		owner := "www.example." if i % 2 == 0 else "WWW.EXAMPLE."
		section[3 * i] = grouped_sig(owner, .A, u8(i))
		section[3 * i + 1] = grouped_a(fmt.tprintf("n%d.example.", i), .IN, u8(i))
		section[3 * i + 2] = grouped_a(owner, .IN, u8(i))
	}
	records, sigs := rrset_with_sigs(group_section(section, context.temp_allocator), "www.example.", .A, .IN)
	if !testing.expect_value(t, len(records), RECORDS) || !testing.expect_value(t, len(sigs), RECORDS) {
		return
	}
	for i in 0 ..< RECORDS {
		testing.expectf(t, records[i].data.(dns.Rdata_A).addr[3] == u8(i), "record %d is the section's record %d", i, records[i].data.(dns.Rdata_A).addr[3])
		testing.expectf(t, sigs[i].key_tag == u16(i), "signature %d is the section's signature %d", i, sigs[i].key_tag)
	}
}
