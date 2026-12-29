package dns

import "core:bytes"
import "core:mem"

/*
`msg` cut down to the records `encode_message(m, max_size = max_size)` can write
from it, with its OPT record, so what reading and fitting the result costs follows
`max_size` rather than how many records `msg` holds (issue #797).

Every record goes out in at least `MIN_RECORD_WIRE` bytes, so no more than
`fit_records(max_size) - 1` of them fit; the first `fit_records(max_size)`,
across the sections in order, are kept as they lie on the wire. Compression
pointers aim backwards (`decode_name` refuses any other), so each kept record
decodes as it did in `msg`. Behind them goes the additional section's first OPT
record, the message's own (`find_opt`), with its owner written out in full,
since a pointer there may aim at a record left out.

So decoding the result gives the message the fit would have read, minus records
it could not have written or that are additional data:

  - an answer or authority section cut short holds more records than fit, so the
    encode truncates inside them and sets TC as it would on `msg`;
  - an additional section cut short loses records with no TC (RFC 2181 section
    9). The encode leaves out an additional RRset that does not fit and goes on
    with the ones behind it, so it may have written some of those; an RRset the
    cut runs through is left out whole, so none goes out in part. Except glue:
    an address left out for an in-domain name server of a referral is a
    truncation (RFC 9471 section 3.3, `omitted_glue_truncates`), and sets TC.
    So does an address past the first `fit_records(max_size)` left out, which
    is not read to find out: reading them would cost what the cut saves, and a
    referral holds a few dozen.

`kept` is how many leading bytes of `msg` the result holds as they were, so a
caller patching fields at offsets into `msg` patches those below it. `msg`
itself comes back, and `kept` is its length, where it holds no more records than
a cut does, where it cannot be walked or a name it reads cannot be (the decode
that follows meets the same fault), and where `allocator` runs dry. Allocates
the result from `allocator`, and the authority section of a referral cut in its
additional section, against `spent` (see `REQUEST_DECODE_BUDGET`).
*/
cut_to_fit :: proc(
	msg: []u8,
	max_size: int,
	allocator := context.allocator,
	spent: ^int = nil,
) -> (
	out: []u8,
	kept: int,
) {
	start, total, sections, walked := records_start(msg)
	keep := fit_records(max_size)
	// One past `keep` is what a cut holds, its OPT record behind its records.
	if !walked || total <= keep + 1 {
		return msg, len(msg)
	}
	ahead := sections.answer + sections.authority
	end, additional_at, opt_kept, kept_walked := walk_kept(msg, start, ahead, keep)
	if !kept_walked {
		return msg, len(msg)
	}

	// One `Fixed_Fields` serves every name read from `msg` (see the type).
	owners: Owners
	n := keep
	if keep > ahead {
		cut_at, cut_n, ok := whole_rrsets(msg, additional_at, ahead, end, keep, &owners, allocator)
		if !ok {
			return msg, len(msg)
		}
		end, n = cut_at, cut_n
	}

	left := Left_Out {
		opt_at   = -1,
		opt_kept = opt_kept,
	}
	// Only a cut in the additional section leaves the authority whole to judge.
	if sections.answer == 0 && keep > ahead {
		listed: bool
		left.glue, listed = referral_glue(msg, start, sections.authority, &owners.fixed, allocator, spent)
		if !listed {
			return msg, len(msg)
		}
	}
	if !walk_left_out(&left, msg, end, n, ahead, total, keep, &owners, allocator) {
		return msg, len(msg)
	}
	built: bool
	out, built = assemble_cut(msg, end, n, sections, &left, &owners.fixed, allocator, spent)
	if !built {
		return msg, len(msg)
	}
	return out, end
}

/*
Where the first `keep` records of `msg`, from `start`, end; where the additional
section, from record `ahead`, starts among them; and whether the message's OPT
record is one of them. False where a record cannot be walked.
*/
@(private = "file")
walk_kept :: proc(msg: []u8, start, ahead, keep: int) -> (end, additional_at: int, opt_kept, ok: bool) {
	end, additional_at = start, start
	for i in 0 ..< keep {
		if i == ahead {
			additional_at = end
		}
		type, _, next, walked := skip_record(msg, end)
		if !walked {
			return
		}
		opt_kept |= i >= ahead && type == .OPT
		end = next
	}
	return end, additional_at, opt_kept, true
}

// `glue_targets` of the `count` authority records at `start` of `msg`, reading
// names with `fixed`, `msg`'s own.
@(private = "file")
referral_glue :: proc(msg: []u8, start, count: int, fixed: ^Fixed_Fields, allocator: mem.Allocator, spent: ^int) -> (glue: map[string]struct{}, ok: bool) {
	r := Reader{msg = msg, pos = start, spent = spent, fixed = fixed}
	authority, err := decode_records(&r, count, allocator)
	if err != .None {
		return nil, false
	}
	return glue_targets(authority, allocator)
}

// What the records behind a cut hold that the cut needs.
@(private = "file")
Left_Out :: struct {
	// The in-domain name servers to read left-out addresses against.
	glue:        map[string]struct{},
	glue_unread: bool,
	// Whether the message's OPT record is among the kept records.
	opt_kept:    bool,
	// The message's OPT record behind the cut: -1 at `opt_at` where none is.
	opt_at:      int,
	opt_fixed:   int,
	opt_end:     int,
}

/*
Walk the records from `n` to `total`, starting at `pos`, for what `l` holds.
Addresses left out of a referral are read for glue up to `keep` of them; one
more is glue unread. False where a record cannot be walked or an owner read.
*/
@(private = "file")
walk_left_out :: proc(
	l: ^Left_Out,
	msg: []u8,
	pos, n, ahead, total, keep: int,
	owners: ^Owners,
	allocator: mem.Allocator,
) -> bool {
	pos := pos
	read := 0
	for i in n ..< total {
		type, fixed, next, ok := skip_record(msg, pos)
		if !ok {
			return false
		}
		if len(l.glue) > 0 && !l.glue_unread && (type == .A || type == .AAAA) {
			if read == keep {
				l.glue_unread = true
			} else {
				name, named := owners_read(owners, msg, pos, allocator)
				folded, err := name_fold(name, mem.arena_allocator(&owners.arena))
				if !named || err != nil {
					return false
				}
				l.glue_unread = folded in l.glue
				read += 1
			}
		}
		if i >= ahead && type == .OPT && !l.opt_kept && l.opt_at < 0 {
			l.opt_at, l.opt_fixed, l.opt_end = pos, fixed, next
		}
		pos = next
	}
	return true
}

/*
The cut: `msg`'s first `end` bytes, its first `n` records, then the OPT record
`l` found behind them with its owner written out, and the header's counts and
TC to match. False where the owner cannot be read or `allocator` runs dry.
*/
@(private = "file")
assemble_cut :: proc(
	msg: []u8,
	end, n: int,
	sections: Section_Counts,
	l: ^Left_Out,
	fixed: ^Fixed_Fields,
	allocator: mem.Allocator,
	spent: ^int,
) -> (
	out: []u8,
	ok: bool,
) {
	owner: [MAX_NAME_WIRE]u8
	owner_len := 0
	if l.opt_at >= 0 {
		name, _, err := decode_name(msg, l.opt_at, allocator, fixed)
		if err != .None || !request_charge(spent, len(name)) {
			return nil, false
		}
		n_owner, enc_err := encode_name(name, owner[:])
		if enc_err != .None {
			return nil, false
		}
		owner_len = n_owner
	}
	out = alloc_slice([]u8, end + owner_len + l.opt_end - l.opt_fixed, allocator) or_return
	copy(out, msg[:end])
	copy(out[end:], owner[:owner_len])
	copy(out[end + owner_len:], msg[l.opt_fixed:l.opt_end])

	answer := min(sections.answer, n)
	authority := min(sections.authority, n - answer)
	additional := n - answer - authority + (1 if l.opt_at >= 0 else 0)
	put_be16(out, 6, u16(answer))
	put_be16(out, 8, u16(authority))
	put_be16(out, 10, u16(additional))
	if l.glue_unread {
		flags, _ := peek_flags(out)
		flags.tc = true
		put_flags(out, flags)
	}
	return out, true
}

/*
Where a cut of `keep` records that ends at `end`, in the additional section
starting at `additional_at` (record `ahead`), ends once the RRset the record at
`end` belongs to is left out whole, and how many records that leaves. The run of
records before `end` of that RRset is the one the encode would write or leave
out together with it (`same_rrset`). The message's OPT record is not an RRset
the encode drops, so a cut before it stands.
*/
@(private = "file")
whole_rrsets :: proc(
	msg: []u8,
	additional_at, ahead, end, keep: int,
	owners: ^Owners,
	allocator: mem.Allocator,
) -> (
	cut_at: int,
	n: int,
	ok: bool,
) {
	type, fixed, _, walked := skip_record(msg, end)
	if !walked {
		return
	}
	if type == .OPT {
		return end, keep, true
	}
	cut := key_at(msg, end, fixed)
	cut_at, n = end, keep
	pos := additional_at
	run_at, run_n := -1, 0
	for i in ahead ..< keep {
		_, rec_fixed, next, _ := skip_record(msg, pos) // lint:allow walked by `cut_to_fit` before the cut, so it reads
		same := same_set(owners, msg, key_at(msg, pos, rec_fixed), cut, allocator) or_return
		if !same {
			run_at = -1
		} else if run_at < 0 {
			run_at, run_n = pos, i
		}
		pos = next
	}
	if run_at >= 0 {
		cut_at, n = run_at, run_n
	}
	return cut_at, n, true
}

// What makes a record one of an RRset (`same_rrset`), as it lies on the wire:
// its owner is `msg[at:fixed]`.
@(private = "file")
Rr_Key :: struct {
	at, fixed: int,
	type:      Type,
	class:     u16,
	covers:    Type,
}

@(private = "file")
key_at :: proc(msg: []u8, at, fixed: int) -> Rr_Key {
	k := Rr_Key{at = at, fixed = fixed, type = Type(be16(msg, fixed)), class = be16(msg, fixed + 2)}
	if k.type == .RRSIG && be16(msg, fixed + 8) >= 2 {
		k.covers = Type(be16(msg, fixed + 10))
	}
	return k
}

/*
The in-domain name servers a referral's authority section names
(`in_domain_target`), folded, so an address left out is told for glue
(`omitted_glue_truncates`) with one lookup rather than one comparison per name
server. Empty where the message is no referral of that kind.
*/
@(private = "file")
glue_targets :: proc(authority: []Record, allocator: mem.Allocator) -> (targets: map[string]struct{}, ok: bool) {
	for ns in authority {
		target := in_domain_target(ns) or_continue
		if targets == nil {
			merr: mem.Allocator_Error
			targets, merr = make(map[string]struct{}, len(authority), allocator)
			if merr != nil {
				return nil, false
			}
		}
		folded, err := name_fold(target, allocator)
		if err != nil {
			return targets, false
		}
		if _, ierr := map_insert(&targets, folded, struct{}{}); ierr != nil {
			return targets, false
		}
	}
	return targets, true
}

/*
Owner names read to compare, into one buffer taken from the allocator the first
time one is: `first` is held below `held`, and each other name is read over the
last, with its folded form behind it, so comparing any number of records costs
two names' room beside it.
*/
@(private = "file")
Owners :: struct {
	arena:    mem.Arena,
	ready:    bool,
	first:    string,
	first_at: int,
	held:     int,
	fixed:    Fixed_Fields,
}

// The owner of the record at `at`, valid until the next call.
@(private = "file")
owners_read :: proc(o: ^Owners, msg: []u8, at: int, allocator: mem.Allocator) -> (name: string, ok: bool) {
	if !o.ready {
		buf, made := alloc_slice([]u8, 3 * (MAX_NAME_PRESENTATION + 16), allocator)
		if !made {
			return "", false
		}
		mem.arena_init(&o.arena, buf)
		o.ready = true
		o.first_at = -1
	}
	// Read over the last name, `first` too, so the room taken stays two names'.
	o.arena.offset = o.held
	if o.first_at == at {
		return o.first, true
	}
	read, _, err := decode_name(msg, at, mem.arena_allocator(&o.arena), &o.fixed)
	return read, err == .None
}

// Whether `a` and `b` are of one RRset: equal owner bytes are one name, and
// owners written differently are read to compare. `b`'s owner is the one held.
@(private = "file")
same_set :: proc(o: ^Owners, msg: []u8, a, b: Rr_Key, allocator: mem.Allocator) -> (same: bool, ok: bool) {
	if a.type != b.type || a.class != b.class || a.covers != b.covers {
		return false, true
	}
	if bytes.equal(msg[a.at:a.fixed], msg[b.at:b.fixed]) {
		return true, true
	}
	if !o.ready || o.first_at != b.at {
		o.first_at, o.held = -1, 0
		first := owners_read(o, msg, b.at, allocator) or_return
		o.first, o.first_at, o.held = first, b.at, o.arena.offset
	}
	name := owners_read(o, msg, a.at, allocator) or_return
	return name_equal_fold(name, o.first), true
}

// One more record than `max_size` holds at `MIN_RECORD_WIRE` bytes each.
@(private)
fit_records :: proc(max_size: int) -> int {
	return max(max_size - HEADER_SIZE, 0) / MIN_RECORD_WIRE + 1
}
