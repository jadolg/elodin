package dns

import "core:mem"

/*
Expansion of the compressed domain names a few early RR types may carry inside
their RDATA.

RFC 1035 section 4.1.4 lets a name inside RDATA be a pointer to an earlier name
in the same message, and the types that predate RFC 3597 make full use of it: an
authoritative server compresses the hostname of an AFSDB, the mailbox of an RP or
MINFO, and the exchanger of an RT or PX against names it has already written.
This codec models only a handful of RR types and keeps the rest as `Rdata_Raw`,
so for the types below the pointer arrives as opaque bytes.

Those bytes only mean anything against the message they came in. The writer
copies a raw blob out at whatever offset the record lands at, and the pointer
then names whichever byte now sits at the offset it holds, which is how an
answer comes to name a host nobody asked about. RFC 3597 section 4 lets a
receiver expand compressed RDATA names instead of carrying them along, and that
is what happens here: the names are decoded against the message still in hand and
written back out in full, so the blob means the same thing wherever it is put
down afterwards. It also gives DNSSEC the uncompressed form RFC 4034 section 6.2
requires of canonical RDATA, which a pointer could never be turned into once the
message around it was gone.

Nothing else about the record changes, and a blob holding no pointer is copied
byte for byte, so the only records that come out different are the ones that
would otherwise have come out wrong.
*/

Raw_Layout :: struct {
	fixed:   int,
	strings: int,
	names:   int,
}

/*
Where the domain names sit inside the RDATA of a type kept as raw bytes: some
fixed-width bytes, then some character-strings, then the names. Everything past
the last name is carried through untouched.

Only types whose RDATA may carry a domain name need an entry. Most layouts
follow from the type alone; three are read from the RDATA too. An IPSECKEY
(RFC 4025 section 2) or AMTRELAY (RFC 8777 section 4) holds a name only when
its gateway or relay type is 3, and a HIP record's rendezvous servers (RFC 8005
section 5) start after a HIT and a public key whose lengths it states, and run
to the end. A HIP record with more rendezvous servers than `MAX_RAW_NAMES` is
not expanded, and a pointer in it is refused by the writer instead.

A6 is left out: where its name starts depends on a prefix length in its own
RDATA, and it has been formally obsolete since RFC 6563. An A6 record therefore
still forwards with its pointer intact. TKEY and TSIG are left out because they
belong to one transaction and are never forwarded as an answer.

Some of the types listed may not legally be compressed at all: RFC 4034
sections 3.1.7 and 4.1.1 forbid it for the RRSIG signer and the NSEC next owner,
and RFC 3597 section 4 for every type defined after it, which covers TALINK, LP,
DSYNC, IPSECKEY, AMTRELAY, HIP, SVCB and HTTPS. A sender that does it anyway still hands this
decoder a pointer, and expanding it is what Unbound does too; carrying it through
would put a different name in the answer than the sender wrote.

The types this decoder models natively - NS, CNAME, PTR, DNAME, MB, MG, MR,
NSAP-PTR, SOA, MX, SRV, SVCB, HTTPS - are on the list too, because a record of one of them
still lands here when its RDATA fails to parse for some other reason. An MX whose
RDLENGTH counts one byte more than its two fields, a SOA whose serial is short, a
CNAME whose name will not decode: `decode_record` catches the failure and keeps
the bytes as `Rdata_Raw`, and the compressed name inside is then exactly as stale
as any other once the message it pointed into is gone.

`dnssec.write_downcased_raw` walks this table too, to lowercase the names for
canonical form, but only for the types RFC 4034 section 6.2 names
(`dnssec.downcases_rdata_names`): this table is "a name may be compressed in
here", that list is "a name in here is lowercased for a signature".
*/
raw_rdata_layout :: proc "contextless" (t: Type, rdata: []u8) -> (layout: Raw_Layout, ok: bool) {
	#partial switch t {
	case .IPSECKEY:
		if len(rdata) > 1 && rdata[1] == 3 {
			return {3, 0, 1}, true
		}
	case .AMTRELAY:
		if len(rdata) > 1 && rdata[1] & 0x7f == 3 {
			return {2, 0, 1}, true
		}
	case .HIP:
		if len(rdata) < 4 {
			break
		}
		fixed := 4 + int(rdata[0]) + int(be16(rdata, 2))
		if names, counted := count_names(rdata, fixed); counted {
			return {fixed, 0, names}, true
		}
	case .NS, .CNAME, .PTR, .DNAME, .MB, .MG, .MR, .MD, .MF, .NXT, .NSAP_PTR:
		return {0, 0, 1}, true
	case .SOA, .MINFO, .RP:
		return {0, 0, 2}, true
	case .MX, .AFSDB, .RT, .KX, .SVCB, .HTTPS:
		return {2, 0, 1}, true
	case .PX:
		return {2, 0, 2}, true
	case .NAPTR:
		return {4, 3, 1}, true
	case .SRV:
		return {6, 0, 1}, true
	case .SIG, .RRSIG:
		return {18, 0, 1}, true
	case .NSEC:
		return {0, 0, 1}, true
	case .TALINK:
		return {0, 0, 2}, true
	case .LP:
		return {2, 0, 1}, true
	case .DSYNC:
		return {5, 0, 1}, true
	}
	return {}, false
}

// How many names run from `pos` to the end of `rdata`, each ending at a root
// label or a pointer. False when they do not end exactly at the end.
@(private)
count_names :: proc "contextless" (rdata: []u8, pos: int) -> (n: int, ok: bool) {
	pos := pos
	for pos < len(rdata) {
		end, _, named := raw_name_end(rdata, pos)
		if !named {
			return n, end == len(rdata)
		}
		pos = end
		n += 1
	}
	return n, pos == len(rdata)
}

/*
Where the wire name at `pos` in `rdata` ends, and whether it ends in a
compression pointer, whose two octets `end` counts whether or not both are
there. False on a reserved label type (`end` then 0), and for a name that runs
off the end without a root label, with `end` where its labels stopped.
*/
raw_name_end :: proc "contextless" (rdata: []u8, pos: int) -> (end: int, pointer: bool, ok: bool) {
	p := pos
	for p < len(rdata) {
		l := rdata[p]
		switch {
		case l & 0xc0 == 0xc0:
			return p + 2, true, true
		case l & 0xc0 != 0:
			return 0, false, false
		case l == 0:
			return p + 1, false, true
		}
		p += 1 + int(l)
	}
	return p, false, false
}

/*
Take a copy of the RDATA at `msg[start:end]`, expanding any compressed name in
it.

Never fails: RDATA that does not walk cleanly - too short for its own layout, a
name that will not decode or that runs past the end of the record, an expansion
that would not fit an RDLENGTH - is copied exactly as it arrived. That is the
decoder's standing posture for odd RDATA, and a record that cannot be understood
here may still be the answer somebody wanted. A record whose expansion would
pass the message's name budget lands here too, and its pointer travels on
unexpanded - which matters only for the last record of a message, since the
budget stays spent and the next owner name refuses the decode outright.
*/
@(private)
decode_raw_rdata :: proc(r: ^Reader, type: Type, start, end: int, allocator: mem.Allocator) -> Rdata_Raw {
	msg := r.msg
	// Walking costs an allocation and a charge against the budget, and the
	// overwhelming majority of raw RDATA has no pointer where a name belongs.
	// Checking that slot rather than every byte matters for RRSIG, whose
	// signature nearly always holds a byte that looks like one.
	if layout, known := raw_rdata_layout(type, msg[start:end]); known && raw_rdata_holds_pointer(layout, msg[start:end]) {
		if expanded, ok := expand_rdata_names(r, layout, start, end, allocator); ok {
			return Rdata_Raw{data = expanded}
		}
	}

	/*
	Charged, and taken whatever the charge says. This procedure cannot fail -
	RDATA nothing understands is kept as bytes, which is the whole of its job -
	so a request with nothing left buys one more copy of one record's RDATA
	here, and `decode_record` refuses the message on the check after it. The
	same bounded overshoot a name over the budget has, and for the same reason.
	*/
	_ = charge_bytes(r, end - start)
	// An allocation that fails here is reported the same way, by
	// `budget_spent` on the way out of `decode_record`.
	verbatim, built := alloc_slice([]u8, end - start, allocator)
	_ = ran_dry(r, built)
	copy(verbatim, msg[start:end])
	return Rdata_Raw{data = verbatim}
}

// The most names a walk holds on the stack. Every fixed layout has two at most; a
// HIP record with more rendezvous servers than this is not expanded.
@(private)
MAX_RAW_NAMES :: 2

@(private)
expand_rdata_names :: proc(
	r: ^Reader,
	layout: Raw_Layout,
	start, end: int,
	allocator: mem.Allocator,
) -> (
	out: []u8,
	ok: bool,
) {
	msg := r.msg
	if layout.names > MAX_RAW_NAMES {
		return nil, false
	}

	// Walk to where the names start. Everything before them is carried through
	// byte for byte, so its length is all that is needed here.
	head := start + (raw_names_start(msg[start:end], layout) or_return)
	pos := head

	/*
	Expand the names onto the stack before anything is taken from the allocator.

	The blob is then made at what this record actually came to rather than at
	what a record of its type might: a PX whose two names are both the root
	expands four bytes into four, and reserving 510 for it would be half a
	kilobyte of arena, charged to the budget, for an expansion that never
	happened. A reply of such records is well formed and a thousand of them fit
	in 20 KB, which is a long way under what the budget means to refuse.

	Nothing is allocated for a walk that fails, either - a record whose RDATA
	does not add up costs the decoder no buffer at all.
	*/
	wire: [MAX_RAW_NAMES][MAX_NAME_WIRE]u8
	lengths: [MAX_RAW_NAMES]int
	total := head - start

	for i in 0 ..< layout.names {
		// `decode_name` reads the whole message, which is the point - a pointer
		// aims outside the record - but the name's own bytes have to lie inside
		// it. `next` is the first byte after the name in the record being
		// walked, so a name that overran the RDATA shows up as an end past it.
		name, next, derr := decode_name(msg, pos, allocator, r.fixed)
		if derr != .None {
			r.dry |= derr == .Out_Of_Memory
			return nil, false
		}
		defer delete(name, allocator)
		// The expansion is thrown away once it has been written back out in
		// wire form, but a decoder fed an arena does not get the bytes back, so
		// it is charged like any other name. That charge covers the wire copy
		// kept beside it too, which is never the longer of the two. See
		// `NAME_BUDGET`.
		if charge_name(r, len(name)) != .None {
			return nil, false
		}
		if next > end {
			return nil, false
		}
		n, eerr := encode_name(name, wire[i][:])
		if eerr != .None {
			return nil, false
		}
		lengths[i] = n
		total += n
		pos = next
	}

	total += end - pos
	if total > MAX_RDLENGTH {
		return nil, false
	}

	/*
	A walk that cannot be paid for gives up like any other walk that gets
	nowhere, and the refusal surfaces elsewhere.

	`false` here is not "this RDATA is malformed" - it is the same answer a
	pointer into nonsense gives - so `decode_raw_rdata` does what it does for
	those: it copies the RDATA verbatim, charges that copy, and reports no error
	at all, because keeping RDATA nothing understands is its whole job. What
	refuses the message is `decode_record`'s budget check on the way out, as
	`Request_Budget`, which is the same error every other path over the budget
	produces and is deliberately not an accusation about the record. See
	`test_a_raw_expansion_the_request_cannot_pay_for_is_not_the_record_s_fault`.

	The charge above stays spent although nothing was taken for it, and the
	verbatim copy is then charged on top. An over-count in the safe direction,
	and not one anything can read: the reading it happened in is refused as
	soon as this returns, and every reading after it is refused before it allocates
	anything at all. Refunding it would be a second way to move the counter for
	no gain.
	*/
	if charge_bytes(r, total) != .None {
		return nil, false
	}
	buf, built := alloc_slice([]u8, total, allocator)
	if ran_dry(r, built) != .None {
		return nil, false
	}
	copy(buf, msg[start:head])
	at := head - start
	for i in 0 ..< layout.names {
		copy(buf[at:], wire[i][:lengths[i]])
		at += lengths[i]
	}
	copy(buf[at:], msg[pos:end])
	return buf, true
}

/*
Where the names start in `rdata` laid out as `layout`: past its fixed bytes and
its character-strings. False where those run past the end of `rdata`.
*/
raw_names_start :: proc "contextless" (rdata: []u8, layout: Raw_Layout) -> (pos: int, ok: bool) {
	pos = layout.fixed
	if pos > len(rdata) {
		return 0, false
	}
	for _ in 0 ..< layout.strings {
		if pos >= len(rdata) {
			return 0, false
		}
		pos += 1 + int(rdata[pos])
		if pos > len(rdata) {
			return 0, false
		}
	}
	return pos, true
}

/*
Whether a raw blob laid out as `layout` (`raw_rdata_layout`) still holds a
compression pointer where a name belongs.

Answers only when the walk reaches a name; a blob that does not add up is
reported as clean because nothing here can tell where its names were meant to
start. That is the conservative direction: the writer refuses what this returns
true for, and refusing a record that was fine would cost an answer for nothing.
*/
@(private)
raw_rdata_holds_pointer :: proc "contextless" (layout: Raw_Layout, rdata: []u8) -> bool {
	pos, walked := raw_names_start(rdata, layout)
	if !walked {
		return false
	}

	for _ in 0 ..< layout.names {
		// A reserved label type is not a pointer, and not something whose length
		// is known well enough to walk past.
		end, pointer, named := raw_name_end(rdata, pos)
		if pointer || !named {
			return pointer
		}
		pos = end
	}
	return false
}

// Whether `rdata`, as `type` lays it out, holds a compression pointer where a
// name belongs; false for a type whose layout is not known here.
@(private)
raw_rdata_points :: proc "contextless" (type: Type, rdata: []u8) -> bool {
	layout, known := raw_rdata_layout(type, rdata)
	return known && raw_rdata_holds_pointer(layout, rdata)
}

/*
Whether a record of `msg` holds a name the decoder left unread: one kept as
`Rdata_Raw` with a compression pointer where a name belongs. What a client reads
there is not known here.
*/
holds_unread_name :: proc(msg: Message) -> bool {
	for section in ([3][]Record{msg.answer, msg.authority, msg.additional}) {
		for rec in section {
			raw := rec.data.(Rdata_Raw) or_continue
			if raw_rdata_points(rec.type, raw.data) {
				return true
			}
		}
	}
	return false
}
