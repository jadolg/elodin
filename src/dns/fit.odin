package dns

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
it could not have written:

  - an answer or authority section cut short holds more records than fit, so the
    encode truncates inside them and sets TC as it would on `msg`;
  - an additional section cut short loses records with no TC, as past the
    encode's own `DROPPED_RRSETS` bound. Except glue: an A or AAAA record left
    out of a referral with an in-domain name server may be glue it cannot be read
    without (RFC 9471 section 3.3, `omitted_glue_truncates`), and it is not read
    to find out, so TC is set.

`kept` is how many leading bytes of `msg` the result holds as they were, so a
caller patching fields at offsets into `msg` patches those below it. `msg`
itself comes back, and `kept` is its length, where it holds no more records than
are kept, and where it cannot be walked or the OPT record's owner read; the
decode that follows meets the same fault. Allocates the result from
`allocator`, and the authority section of a referral cut in its additional
section, against `spent` (see `REQUEST_DECODE_BUDGET`).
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
	if !walked || total <= keep {
		return msg, len(msg)
	}
	ahead := sections.answer + sections.authority
	end := start
	opt_kept := false
	for i in 0 ..< keep {
		type, _, next, ok := skip_record(msg, end)
		if !ok {
			return msg, len(msg)
		}
		opt_kept |= i >= ahead && type == .OPT
		end = next
	}

	// Only a cut in the additional section leaves the authority whole to judge.
	referral := false
	if sections.answer == 0 && keep > ahead {
		r := Reader{msg = msg, pos = start, spent = spent}
		authority, err := decode_records(&r, sections.authority, allocator)
		if err != .None {
			return msg, len(msg)
		}
		referral = in_domain_glue(Message{authority = authority})
	}

	opt_at, opt_fixed, opt_end := -1, 0, 0
	glue_unread := false
	pos := end
	for i in keep ..< total {
		type, fixed, next, ok := skip_record(msg, pos)
		if !ok {
			return msg, len(msg)
		}
		if i >= ahead {
			glue_unread |= referral && (type == .A || type == .AAAA)
			if type == .OPT && !opt_kept && opt_at < 0 {
				opt_at, opt_fixed, opt_end = pos, fixed, next
			}
		}
		pos = next
	}

	owner: [MAX_NAME_WIRE]u8
	owner_len := 0
	if opt_at >= 0 {
		name, _, err := decode_name(msg, opt_at, allocator)
		if err != .None || !request_charge(spent, len(name)) {
			return msg, len(msg)
		}
		n, enc_err := encode_name(name, owner[:])
		if enc_err != .None {
			return msg, len(msg)
		}
		owner_len = n
	}

	built: bool
	out, built = alloc_slice([]u8, end + owner_len + opt_end - opt_fixed, allocator)
	if !built {
		return msg, len(msg)
	}
	copy(out, msg[:end])
	copy(out[end:], owner[:owner_len])
	copy(out[end + owner_len:], msg[opt_fixed:opt_end])

	answer := min(sections.answer, keep)
	authority := min(sections.authority, keep - answer)
	additional := keep - answer - authority + (1 if opt_at >= 0 else 0)
	put_be16(out, 6, u16(answer))
	put_be16(out, 8, u16(authority))
	put_be16(out, 10, u16(additional))
	if glue_unread {
		out[2] |= 0x02
	}
	return out, end
}

// One more record than `max_size` holds at `MIN_RECORD_WIRE` bytes each.
@(private)
fit_records :: proc(max_size: int) -> int {
	return max(max_size - HEADER_SIZE, 0) / MIN_RECORD_WIRE + 1
}
