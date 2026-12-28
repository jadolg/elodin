package dns

import "base:intrinsics"
import "core:mem"
import "core:strings"
import "core:unicode"
import "core:unicode/utf8"

// Domain names are carried around in escaped presentation form, always fully
// qualified: "www.example.com." and "." for the root. Any byte that is not a
// printable non-special ASCII character is escaped as \DDD, so a name string
// round-trips to the exact wire bytes it came from.

// Worst case: 255 wire bytes, each rendered as a 4-character escape.
MAX_NAME_PRESENTATION :: MAX_NAME_WIRE * 4

@(private)
needs_escape :: proc "contextless" (c: u8) -> bool {
	return c <= 0x20 || c >= 0x7f || c == '.' || c == '\\'
}

@(private)
append_escaped_byte :: proc(buf: []u8, n: int, c: u8) -> int {
	n := n
	if needs_escape(c) {
		buf[n] = '\\'
		buf[n + 1] = '0' + (c / 100)
		buf[n + 2] = '0' + ((c / 10) % 10)
		buf[n + 3] = '0' + (c % 10)
		return n + 4
	}
	buf[n] = c
	return n + 1
}

// How far from where a pointer leads a name can be read: its labels stop with the
// one that takes it past `MAX_NAME_WIRE`.
@(private)
NAME_REACH :: MAX_NAME_WIRE + 1 + MAX_LABEL_LEN

/*
Where the fixed fields of a message's records start, TYPE through RDLENGTH, for
`pointer_limit`. One value serves every name read from one message, and is
filled only as far as a name is led past the question section. Only `next` has
to start at zero: `starts` is cleared when the first record is walked, so a
message with no such name does not pay for its 2 KB.
*/
@(private)
Fixed_Fields :: struct {
	// Where the first record starts, and the next one to walk; zero until asked.
	records, next: int,
	// A bit for each octet a 14-bit pointer can lead a name to.
	starts:        [(0x4000 + NAME_REACH + 63) / 64]u64,
}

/*
Where the labels a pointer leads to at `target`, for a name starting at `start`,
have to end: by `start`, and before the fixed fields of the first record behind
`target`, or the first record where `target` is in the question section. False
where `target` is itself in a record's fixed fields. The records are walked once
per `f`, however many names ask.

No name lives in those fields, and the TTL among them is written in place: by
`cap_ttls`, and by the cache on each hit. The name a client reads out of one
would not be the one checked here (issue #892). RFC 1035 section 4.1.4 is silent
on it, as on the header (`follow_pointer`).
*/
@(private)
pointer_limit :: proc(f: ^Fixed_Fields, msg: []u8, target, start: int) -> (limit: int, ok: bool) {
	if f.next == 0 {
		first, _, _, walked := records_start(msg)
		f.records = first if walked else len(msg)
		f.next = f.records
	}
	if target < f.records {
		return min(start, f.records), true
	}
	if f.next == f.records {
		f.starts = {}
	}
	for f.next < start {
		_, fixed, next, walked := skip_record(msg, f.next)
		if fixed > 0 && fixed / 64 < len(f.starts) {
			f.starts[fixed / 64] |= 1 << uint(fixed % 64)
		}
		f.next = next if walked else len(msg)
	}

	// The first fields that end past `target`, which hold it if they start by it.
	from, reach := target - RECORD_FIXED_WIRE + 1, target + NAME_REACH
	ahead := f.starts[from / 64] &~ (1 << uint(from % 64) - 1)
	for word := from / 64; word * 64 < reach; word += 1 {
		if word > from / 64 {
			ahead = f.starts[word]
		}
		if ahead != 0 {
			fields := word * 64 + int(intrinsics.count_trailing_zeros(ahead))
			return min(start, fields), fields > target
		}
	}
	return min(start, reach), true
}

/*
Why `n` bytes at `pos` of `msg` cannot be read for a name whose reading has to
stop at `limit`: past the end of `msg`, a short buffer, and past `limit` within
it, a pointer that did not lead to a prior occurrence (`decode_name`).
*/
@(private)
name_read_fault :: proc "contextless" (msg: []u8, pos, n, limit: int) -> Decode_Error {
	if pos < 0 || pos + n > len(msg) {
		return .Short_Buffer
	}
	if pos + n > limit {
		return .Bad_Pointer
	}
	return .None
}

/*
Follows the compression pointer at `pos` by `decode_name`'s rule, for a name
whose labels since the last hop began at `start^` and must end by `limit^`: the
pointer's two octets end by `limit^`, and its target is before `start^`, past the
header and, by `fixed` unless it is nil, outside every record's fixed fields. The
two move to the target, which is returned.
*/
@(private)
follow_pointer :: proc(msg: []u8, pos: int, start, limit: ^int, fixed: ^Fixed_Fields) -> (target: int, err: Decode_Error) {
	if fault := name_read_fault(msg, pos, 2, limit^); fault != .None {
		return 0, fault
	}
	target = int(be16(msg, pos) & 0x3fff)
	// Nor into the header, where no name lives: one that does reads the ID, the
	// flags or a count as label data, and those are bytes this server writes in
	// place - the ID for each client, AD, and ARCOUNT when an OPT record is
	// appended or cut - so the name a client reads would not be the one checked
	// here (issue #605). RFC 1035 section 4.1.4 and RFC 9267 section 2 are
	// silent on it; Knot refuses it (`knot_dname_wire_check`), BIND and Unbound
	// do not. A standalone name has no header, and no pointer either.
	if target >= start^ || target < HEADER_SIZE {
		return 0, .Bad_Pointer
	}
	end := start^
	if fixed != nil {
		clear: bool
		if end, clear = pointer_limit(fixed, msg, target, end); !clear {
			return 0, .Bad_Pointer
		}
	}
	start^, limit^ = target, end
	return target, .None
}

/*
Decode a domain name starting at `offset`.

Returns the presentation form, plus the offset of the first byte after the name
*in the section being parsed* (following a compression pointer does not advance
the caller's cursor past the pointer itself).

A pointer leads to "a prior occurance of the same name" (RFC 1035 section
4.1.4), which lies wholly before the labels read so far: so its target is before
where they start, and the labels read from it end before there too. RFC 9267
section 2 asks only for a target before the pointer, which lets the labels at
it run on over the pointer and past the record holding it; BIND's
`dns_name_fromwire` holds each target below the last (`biggest_pointer`). Read
this way, every byte a name reads lies before the end of its own pointer, so a
prefix of the message reads each name in it as the whole message does
(`cut_to_fit`, issue #886).

`fixed` is the message's `Fixed_Fields`, and a pointer that leads a name to or
through a record's fixed fields is refused (`pointer_limit`). Nil is for bytes
that are a name on their own and no message, where no pointer is followed.
*/
decode_name :: proc(msg: []u8, offset: int, allocator := context.allocator, fixed: ^Fixed_Fields = nil) -> (name: string, next: int, err: Decode_Error) {
	buf: [MAX_NAME_PRESENTATION]u8
	blen := 0

	pos := offset
	next = -1
	wire_len := 0
	jumps := 0
	// Where the labels read since the last jump start, and where they must end.
	start, limit := offset, len(msg)

	for {
		if fault := name_read_fault(msg, pos, 1, limit); fault != .None {
			return "", 0, fault
		}
		n := msg[pos]

		switch n & 0xc0 {
		case 0x00:
			if n == 0 {
				pos += 1
				if next < 0 {
					next = pos
				}
				if blen == 0 {
					buf[0] = '.'
					blen = 1
				}
				cloned, cerr := strings.clone(string(buf[:blen]), allocator)
				if cerr != nil || len(cloned) != blen {
					return "", 0, .Out_Of_Memory
				}
				return cloned, next, .None
			}
			label_len := int(n)
			if fault := name_read_fault(msg, pos, 1 + label_len, limit); fault != .None {
				return "", 0, fault
			}
			wire_len += 1 + label_len
			// The 255 of RFC 1035 2.3.4 counts the whole encoding, and every
			// name ends with the zero octet that terminates it, so the root is
			// one of the 255 whether or not it has been read yet. Counting it
			// keeps out a name whose labels come to 255 octets: that is 256 on
			// the wire, one byte more than `encode_name` - which counts it too -
			// writes.
			if wire_len + 1 > MAX_NAME_WIRE {
				return "", 0, .Name_Too_Long
			}
			for c in msg[pos + 1:pos + 1 + label_len] {
				blen = append_escaped_byte(buf[:], blen, c)
			}
			buf[blen] = '.'
			blen += 1
			pos += 1 + label_len

		case 0xc0:
			target, fault := follow_pointer(msg, pos, &start, &limit, fixed)
			if fault != .None {
				return "", 0, fault
			}
			if next < 0 {
				next = pos + 2
			}
			// Each target is below the last, which alone bounds the walk; the
			// counter is a second line of defence.
			jumps += 1
			if jumps > MAX_NAME_WIRE / 2 {
				return "", 0, .Loop_Detected
			}
			pos = target

		case:
			// 0x40 and 0x80 are reserved / obsolete (EDNS0 extended labels).
			return "", 0, .Bad_Label
		}
	}
}

/*
Encode a presentation-form name into wire bytes, writing into `out`.

`out` must be at least MAX_NAME_WIRE bytes. Also fills `label_offsets` with the
index into `out` of every label boundary (including the terminating root), which
the message writer uses to find compression targets.
*/
encode_name :: proc(name: string, out: []u8, label_offsets: ^[dynamic]int = nil) -> (n: int, err: Encode_Error) {
	if label_offsets != nil {
		clear(label_offsets)
	}
	if name == "" || name == "." {
		if len(out) < 1 {
			return 0, .Buffer_Too_Small
		}
		if label_offsets != nil && append(label_offsets, 0) != 1 {
			return 0, .Out_Of_Memory
		}
		out[0] = 0
		return 1, .None
	}

	i := 0
	n = 0
	for i < len(name) {
		// A boundary missing from the list would quietly change what the
		// writer compresses, so an append that did not land fails the name.
		if label_offsets != nil && append(label_offsets, n) != 1 {
			return 0, .Out_Of_Memory
		}
		if n >= len(out) {
			return 0, .Buffer_Too_Small
		}
		len_pos := n
		n += 1
		label_len := 0

		for i < len(name) {
			c := name[i]
			if c == '.' {
				i += 1
				break
			}
			if c == '\\' {
				i += 1
				if i >= len(name) {
					return 0, .Bad_Escape
				}
				d := name[i]
				if d >= '0' && d <= '9' {
					if i + 2 >= len(name) {
						return 0, .Bad_Escape
					}
					v := 0
					for k in 0 ..< 3 {
						dd := name[i + k]
						if dd < '0' || dd > '9' {
							return 0, .Bad_Escape
						}
						v = v * 10 + int(dd - '0')
					}
					if v > 255 {
						return 0, .Bad_Escape
					}
					c = u8(v)
					i += 3
				} else {
					c = d
					i += 1
				}
			} else {
				i += 1
			}

			if label_len >= MAX_LABEL_LEN {
				return 0, .Label_Too_Long
			}
			if n >= len(out) {
				return 0, .Buffer_Too_Small
			}
			out[n] = c
			n += 1
			label_len += 1
		}

		if label_len == 0 {
			// An empty label is only valid as the terminating root, which is
			// written explicitly once the loop is done.
			return 0, .Bad_Name
		}
		out[len_pos] = u8(label_len)
		if n + 1 > MAX_NAME_WIRE {
			return 0, .Name_Too_Long
		}
	}

	if label_offsets != nil && append(label_offsets, n) != 1 {
		return 0, .Out_Of_Memory
	}
	if n >= len(out) {
		return 0, .Buffer_Too_Small
	}
	out[n] = 0
	n += 1
	if n > MAX_NAME_WIRE {
		return 0, .Name_Too_Long
	}
	return n, .None
}

// Lowercase ASCII letters only, per DNS case-insensitivity rules.
name_fold :: proc(name: string, allocator := context.allocator) -> (folded: string, err: mem.Allocator_Error) #optional_allocator_error {
	buf, built := alloc_slice([]u8, len(name), allocator)
	if !built {
		return "", .Out_Of_Memory
	}
	fold_into(name, buf) // fits: `buf` is the name's length
	return string(buf), nil
}

/*
`name` with ASCII A-Z lowered (RFC 4343) into `buf`, which may be `name`'s own
bytes; false where `buf` is too short for it. Every other byte is copied as it
stands, so a UTF-8 or escaped byte is never folded. Allocates nothing.
*/
fold_into :: proc "contextless" (name: string, buf: []u8) -> (folded: string, ok: bool) {
	if len(name) > len(buf) {
		return "", false
	}
	for i in 0 ..< len(name) {
		buf[i] = fold_byte(name[i])
	}
	return string(buf[:len(name)]), true
}

// One byte of `fold_into`, for a caller that folds as it goes rather than into a
// buffer.
fold_byte :: #force_inline proc "contextless" (c: u8) -> u8 {
	return c + 32 if c >= 'A' && c <= 'Z' else c
}

name_equal_fold :: proc(a, b: string) -> bool {
	if len(a) != len(b) {
		return false
	}
	for i in 0 ..< len(a) {
		if fold_byte(a[i]) != fold_byte(b[i]) {
			return false
		}
	}
	return true
}

// Whether `names` holds `name`, compared as `name_equal_fold` compares.
name_listed :: proc(names: []string, name: string) -> bool {
	for n in names {
		if name_equal_fold(n, name) {
			return true
		}
	}
	return false
}

/*
Whether `name` sits strictly below `zone`, the zone's own name excluded.

The comparison folds case throughout, since DNS names compare without regard to
it (RFC 1035 section 2.3.3, restated for every label by RFC 4343) and the names
reaching here are whatever the sender spelled - nothing lowers them on the way,
deliberately, so that a response can echo the question back byte for byte. That
rules out any byte-wise shortcut on the suffix, however tempting one looks in
front of the fold.

Asked label by label: the zone has to begin right after a label break, or
"notexample.com." would count as a name below "example.com.", and a dot escaped
inside a label (`\046` as the decoder and `name_canonical` spell it, or `\.`)
is part of that label rather than a break - so "a\.example.com." is one label
under "com.", not a name below "example.com.". The root is below nothing and holds every other
name.

The server package asks the question of configured zones and wildcards,
`encode_message` asks it, through `name_at_or_below`, of a delegation it is
about to drop glue from, `dnssec` asks it of a signer's bailiwick, and `config`
of the routes it checks against the zones answered locally. One answer, so none
of them can be tightened without the others following.
*/
name_below :: proc(name, zone: string) -> bool {
	// At or below, and not by matching the whole name: `name_at_or_below` only
	// matches at a label start, so the same length is the zone itself.
	return len(name) != len(zone) && name_at_or_below(name, zone)
}

// Whether `name` is at or below any of `zones` (`name_at_or_below`).
name_in_zones :: proc(name: string, zones: []string) -> bool {
	for zone in zones {
		if name_at_or_below(name, zone) {
			return true
		}
	}
	return false
}

// `name_below`, with the zone's own name counting as inside it.
name_at_or_below :: proc(name, zone: string) -> bool {
	if zone == "." {
		return true
	}
	// A dot before the zone and then the suffix, which turn most names away
	// without a walk. The dot is needed but not enough: it may be escaped.
	start := len(name) - len(zone)
	if start < 0 || (start > 0 && name[start - 1] != '.') || !name_equal_fold(name[start:], zone) {
		return false
	}
	// Then the label starts, so only a real break can begin the zone.
	i := 0
	for i < start {
		i = label_end(name, i) + 1
	}
	return i == start
}

// "www.example.com." -> "example.com."; "." -> "."
name_parent :: proc(name: string) -> string {
	if name == "" || name == "." {
		return "."
	}
	end := label_end(name, 0)
	if end >= len(name) {
		return "."
	}
	rest := name[end + 1:]
	return rest if rest != "" else "."
}

/*
Where the label that starts at `i` in presentation-form `name` ends: the index of
the unescaped dot after it, or `len(name)` when there is none. Both escape forms
(`\X` and `\DDD`) continue with characters that cannot be a separator, so a
backslash steps over two.
*/
label_end :: proc "contextless" (name: string, i: int) -> int {
	j := i
	for j < len(name) && name[j] != '.' {
		j += 2 if name[j] == '\\' else 1
	}
	return min(j, len(name))
}

// Drops the trailing root dot for display / config matching. "." becomes "".
name_trim_root :: proc(name: string) -> string {
	if len(name) > 0 && name[len(name) - 1] == '.' {
		return name[:len(name) - 1]
	}
	return name
}

/*
Accepts "example.com" or "example.com." and returns the canonical form, or false
where the allocator ran dry: an empty result would read as the root.

Spelled as `decode_name` spells it, so a name written in configuration compares
equal to the same name read off the wire. RFC 1035 section 5.1 lets `a\.b` and
`a\046b` both write the label "a.b", and the decoder writes only the second; a
UTF-8 byte is `\DDD` there too. Folded in ASCII only (RFC 4343 section 3), as
the comparisons are. A name that does not encode keeps its own spelling, for
the caller's wire check to refuse.
*/
name_canonical :: proc(name: string, allocator := context.allocator) -> (canonical: string, ok: bool) #optional_ok {
	trimmed := name_trim_root(name)
	// The name as given, not `trimmed`: "a.." without its last dot would
	// encode, and an empty label is for the caller to refuse.
	wire: [MAX_NAME_WIRE]u8
	if n, eerr := encode_name(name, wire[:]); eerr == .None {
		spelled, _, derr := decode_name(wire[:n], 0, allocator)
		if derr == .Out_Of_Memory {
			return "", false
		}
		if derr == .None {
			fold_into(spelled, transmute([]u8)spelled) // in place: never short of room
			return spelled, true
		}
	}
	buf := alloc_slice([]u8, len(trimmed) + 1, allocator) or_return
	copy(buf, trimmed)
	buf[len(trimmed)] = '.'
	fold_into(string(buf), buf) // in place: never short of room
	return string(buf), true
}

// What to write instead of a name holding a character `idn_holds` admits: a
// client asks for an international name as its A-label (RFC 5891 section 5).
IDN_HINT :: "an international name matches only when written in punycode (xn--...)"

/*
Whether `r`, a character outside ASCII that follows `before` in its label ('.'
at a label's start), has a place in an international name, so that its A-label
(RFC 5890 section 2.3.2.1) is what a client asks for: a letter, number or mark,
which a label holds; a joiner or punctuation mark RFC 5892 appendix A admits in
context; or an ideographic, fullwidth or halfwidth full stop, which a lookup
reads as a dot (RFC 3490 section 3.1). A no-break or zero-width space, a BOM, a
symbol, and U+FFFD, which stands for a byte that is not UTF-8, have none.

The joiners, geresh and gershayim follow a Virama, a joining letter or a Hebrew
letter (appendix A.1, A.2, A.5, A.6), so after ASCII they have no place either.
Past ASCII, `before` is taken to be one of those: the tables that would say are
not linked.
*/
idn_holds :: proc(r: rune, before: rune) -> bool {
	switch r {
	case 0x200c, 0x200d, 0x05f3, 0x05f4:
		return before >= utf8.RUNE_SELF
	case 0x00b7, 0x0375, 0x30fb, 0x3002, 0xff0e, 0xff61:
		return true
	}
	return unicode.is_letter(r) || unicode.is_number(r) || unicode.is_nonspacing_mark(r) || unicode.is_spacing_mark(r)
}
