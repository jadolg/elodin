package dns

import "core:mem"

find_opt :: proc(m: Message) -> (opt: Record, found: bool) {
	for rec in m.additional {
		if rec.type == .OPT {
			return rec, true
		}
	}
	return {}, false
}

// The requester's advertised UDP payload size. Without EDNS0 it is 512.
edns_udp_size :: proc(m: Message) -> u16 {
	opt, found := find_opt(m)
	if !found {
		return MAX_UDP_SIZE
	}
	size := u16(opt.class)
	return clamp(size, MAX_UDP_SIZE, MAX_EDNS_UDP_SIZE)
}

edns_present :: proc(m: Message) -> bool {
	_, found := find_opt(m)
	return found
}

edns_do :: proc(m: Message) -> bool {
	opt, found := find_opt(m)
	if !found {
		return false
	}
	return opt.ttl & EDNS_DO != 0
}

/*
The EDNS version the requestor asked in, from the second byte of the OPT
record's TTL.

RFC 6891 section 6.1.3 divides that 32-bit field into an extended rcode, this
version number, and sixteen flag bits of which DO is the top one. The three are
windows onto one number. Reading only the two at either end of it would leave a
request asking in a version this server does not implement indistinguishable
from one asking in version 0, and it would get an answer in a version nobody had
agreed on.

A message with no OPT record asked in no version at all, and zero is the right
answer for it: a requestor that never mentioned EDNS is asking for something
this server can answer, which is what a caller comparing against the version it
implements needs to hear.
*/
edns_version :: proc(m: Message) -> u8 {
	opt, found := find_opt(m)
	if !found {
		return 0
	}
	return u8(opt.ttl >> 16)
}

make_opt :: proc(udp_size: u16, do_bit: bool, ext_rcode: u8 = 0) -> Record {
	ttl := u32(ext_rcode) << 24
	if do_bit {
		ttl |= EDNS_DO
	}
	return Record{name = ".", type = .OPT, class = Class(udp_size), ttl = ttl}
}

/*
Build a response skeleton mirroring `query`: same ID and question, QR set, RD
copied, RA set, and an OPT record echoed back when the query carried one.

RA is answered per RFC 1035 section 4.1.1: whether this server supports
recursive service at all, not whether this particular query got any. A query
refused for arriving with RD=0 still gets RA=1 back - the same way BIND and
Unbound keep answering RA=1 to a query an ACL declines to recurse for. The
capability is on offer; this request just did not use it.
*/
make_response :: proc(
	query: Message,
	rcode: Rcode,
	allocator := context.allocator,
) -> (
	resp: Message,
	err: mem.Allocator_Error,
) #optional_allocator_error {
	resp.id = query.id
	resp.flags.qr = true
	resp.flags.opcode = query.flags.opcode
	resp.flags.rd = query.flags.rd
	resp.flags.ra = true
	resp.flags.cd = query.flags.cd
	resp.flags.rcode = u8(rcode) & 0xf
	// One question at most: RFC 9619 section 4 forbids more in any message with
	// OPCODE 0, a response to a query that asked two included.
	resp.question = query.question[:min(len(query.question), 1)]

	if _, found := find_opt(query); found {
		// Without its OPT record the answer would state a different rcode
		// (RFC 6891 section 6.1.3) and lose the client's EDNS, so a failed
		// allocation is reported rather than the record left out.
		add, built := alloc_slice([]Record, 1, allocator)
		if !built {
			resp.incomplete = true
			return resp, .Out_Of_Memory
		}
		add[0] = make_opt(edns_udp_size(query), edns_do(query), u8(u16(rcode) >> 4))
		resp.additional = add
	}
	return resp, nil
}

/*
The smallest complete answer there is: the question back, with TC set.

Thirty-odd bytes for a query of the same size, so it is no use to anyone
reflecting traffic off this server, and it says the one thing a rate-limited
client needs to hear - ask again over TCP, where a handshake proves the address
the answer would go to. A datagram source cannot do that, which is the point.

Built from the query's own bytes rather than from a decoded message: this runs
on the read loop while a flood is in progress, and decoding is work the flood
would be paying us to do. The question is copied only if it is there and
uncompressed - a pointer in a question is not legal and not worth echoing - and
otherwise the answer is the header alone, which a client still reads as TC.

A query with a readable OPT record in version 0 gets one back, stating
`udp_size`, version 0 and the query's DO bit: RFC 6891 section 6.1.1 has a
responder answer EDNS with EDNS, and RFC 3225 section 3 copies DO. Any other
OPT record - unreadable, or in a later version - leaves the reply without one,
since the full path answers those FORMERR or BADVERS and a slip does not
compose either.
*/
truncated_response :: proc(query_bytes: []u8, udp_size: u16, allocator := context.allocator) -> (out: []u8, ok: bool) {
	if len(query_bytes) < HEADER_SIZE {
		return nil, false
	}

	end := HEADER_SIZE
	questions: u16 = 0
	// A pointer has nothing to point back to in a question's first name.
	if qdcount, counted := peek_qdcount(query_bytes); counted && qdcount == 1 {
		if p, named := skip_name(query_bytes, HEADER_SIZE, pointers = false); named && p + 4 <= len(query_bytes) {
			end = p + 4
			questions = 1
		}
	}

	do_bit, with_opt := slip_opt(query_bytes)
	buf := alloc_slice([]u8, end + (EMPTY_OPT_SIZE if with_opt else 0), allocator) or_return
	copy(buf, query_bytes[:end])
	patch_reply_flags(buf, true, 0)
	put_be16(buf, 4, questions)
	for i in 6 ..< HEADER_SIZE {
		buf[i] = 0
	}
	if with_opt {
		put_opt_header(buf, end, udp_size, EDNS_DO if do_bit else 0, 0)
		put_be16(buf, 10, 1)
	}
	return buf, true
}

// An OPT record with no options: a record at its least, the root owner, TYPE,
// CLASS, TTL and RDLENGTH.
EMPTY_OPT_SIZE :: MIN_RECORD_WIRE

/*
An OPT record's fixed part at `out[at:]`, `EMPTY_OPT_SIZE` bytes: the root
owner, TYPE OPT, the payload size `udp_size` as CLASS, `ttl` (extended rcode,
version and flags) and RDLENGTH `rdlen`. The caller has made the room.
*/
@(private)
put_opt_header :: proc "contextless" (out: []u8, at: int, udp_size: u16, ttl: u32, rdlen: int) {
	out[at] = 0
	put_be16(out, at + 1, u16(Type.OPT))
	put_be16(out, at + 3, udp_size)
	put_be32(out, at + 5, ttl)
	put_be16(out, at + 9, u16(rdlen))
}

/*
Whether the slipped reply to `query_bytes` carries an OPT record, and its DO
bit: only when the query's own OPT record is readable and in version 0 (see
`truncated_response`). Walks the query without decoding it.
*/
@(private)
slip_opt :: proc(query_bytes: []u8) -> (do_bit: bool, ok: bool) {
	if peek_opt_unreadable(query_bytes) {
		return false, false
	}
	span := find_opt_span(query_bytes) or_return
	// The TTL ends at RDLENGTH: extended rcode, version, then the flags' top byte.
	if query_bytes[span.rdlen_pos - 3] != 0 {
		return false, false
	}
	return query_bytes[span.rdlen_pos - 2] & u8(EDNS_DO >> 8) != 0, true
}

/*
Encode a bare error response for a query we could not or would not answer.

Falls back to patching the request's own header when there is no decoded query
to build from, which is the only way to answer a malformed datagram at all.
*/
error_response :: proc(
	query_bytes: []u8,
	query: Message,
	rcode: Rcode,
	allocator := context.allocator,
	max_size := MAX_UDP_SIZE,
) -> (
	out: []u8,
	ok: bool,
) {
	/*
	A query that did not decode arrives here as an empty message, and an empty
	message encodes perfectly well - into twelve bytes carrying id zero and no
	question. Taking that as success would leave the fallback below unreachable
	and send a malformed query a reply its client has no way to recognise: a
	stub matches on the transaction ID, so it drops that reply as unsolicited
	and waits out its full timeout.

	So the decision is made on whether there is anything to build from, not on
	whether the encoder objected.

	An extended rcode is the third thing there is to build from. Its top bits
	live in an OPT record and nowhere else, so the fallback below - twelve bytes
	and no additional section - cannot carry one: BADVERS would go back as
	NOERROR and BADCOOKIE as YXRRSET, which is a weaker answer than the refusal
	meant, and in BADVERS' case is this server agreeing to a version it cannot
	speak. A query that carries an OPT record is enough to answer from, whatever
	else it left out - `make_response` echoes that record and puts the top bits
	in it.
	*/
	usable := len(query.question) > 0 || query.id != 0 || (u16(rcode) > 0xf && edns_present(query))
	if usable {
		/*
		An allocator that ran dry - here or in `make_response` - still tries
		the header below, which is twelve bytes where the encode wanted its
		buffer, compression state and records: a nearly full arena can hold
		one and not the other. Not for an extended rcode, whatever stopped the
		encode, since the header alone would state it as a different one; that
		is reported as no answer, which the caller already has to handle.
		*/
		resp := make_response(query, rcode, allocator)
		bytes, _, err := encode_message(resp, allocator, max_size)
		if err == .None {
			return bytes, true
		}
		if u16(rcode) > 0xf {
			return nil, false
		}
	}

	/*
	A caller with the decoded query and not its bytes - an answer built for
	itself, a chase - still gets the header, from the ID and flags it has: the
	fields below are all this reads of the bytes, and the counts are cleared.
	*/
	header := query_bytes
	from_msg: [HEADER_SIZE]u8
	if len(header) < HEADER_SIZE && usable {
		fv := transmute(u16)query.flags
		put_be16(from_msg[:], 0, query.id)
		put_be16(from_msg[:], 2, fv)
		header = from_msg[:]
	}
	if len(header) < HEADER_SIZE {
		return nil, false
	}
	buf := alloc_slice([]u8, HEADER_SIZE, allocator) or_return
	copy(buf, header[:HEADER_SIZE])
	patch_reply_flags(buf, false, u8(rcode) & 0xf)
	// Drop every section count; the sections themselves are not copied.
	for i in 4 ..< HEADER_SIZE {
		buf[i] = 0
	}
	return buf, true
}

/*
Turn the query's flags at `buf[2:4]` into a reply's, for the two answers built
out of the query's own header: QR and RA set, AD, AA and Z clear, TC and the
rcode as given.

Every bit there started as the client's. AD, AA and Z must not survive the
round trip: AD would read as this server vouching for a message it may not even
have parsed, AA as this forwarder claiming authority, and Z "Must be zero in all
queries and responses" (RFC 1035 section 4.1.1).
*/
@(private)
patch_reply_flags :: proc(buf: []u8, tc: bool, rcode: u8) {
	flags, _ := peek_flags(buf) // every caller hands it a whole header
	flags.qr = true
	flags.ra = true
	flags.tc = tc
	flags.ad = false
	flags.aa = false
	flags.z = false
	flags.rcode = rcode
	put_flags(buf, flags)
}

// Where the wire name at `pos` ends; false when it runs off the end, uses a
// reserved label type, or holds a compression pointer and `pointers` is false.
@(private)
skip_name :: proc(msg: []u8, pos: int, pointers := true) -> (next: int, ok: bool) {
	p := pos
	for {
		if p >= len(msg) {
			return 0, false
		}
		n := msg[p]
		switch n & 0xc0 {
		case 0x00:
			if n == 0 {
				return p + 1, true
			}
			p += 1 + int(n)
		case 0xc0:
			if !pointers || p + 1 >= len(msg) {
				return 0, false
			}
			return p + 2, true
		case:
			return 0, false
		}
	}
}

/*
Whether the name at `pos` is the root: a zero octet, or a compression pointer
that leads to one (RFC 1035 section 4.1.4), which is the name the decoder reads
as ".". A pointer `decode_name` refuses, or one past the jumps it follows, is not
root, so the two agree on every owner.
*/
@(private)
name_is_root :: proc(msg: []u8, pos: int) -> bool {
	if pos < len(msg) && msg[pos] == 0 {
		return true
	}
	fixed: Fixed_Fields = ---
	fixed.next = 0
	p, start, limit := pos, pos, len(msg)
	for jumps := 0; p < len(msg) && msg[p] & 0xc0 == 0xc0; jumps += 1 {
		target, err := follow_pointer(msg, p, &start, &limit, &fixed)
		if err != .None || jumps == MAX_NAME_WIRE / 2 {
			return false
		}
		p = target
	}
	return p < len(msg) && msg[p] == 0
}

/*
Locate every TTL field in a message.

Used by the cache, which stores upstream answers as untouched wire bytes and
rewrites the TTLs on each hit. That keeps the original name compression intact
instead of round-tripping through the decoder. OPT records are skipped: their
"TTL" is really the extended rcode and flags.

The offsets are `u16`, which every offset into a DNS message fits: RFC 1035
section 4.2.2 frames a message with a two-byte length, so none is longer than
`MAX_MESSAGE`. A longer one is refused rather than have its offsets wrap. The
cache keeps a copy of the list for as long as it keeps the answer, a quarter of
what `int`s would take.
*/
scan_ttl_offsets :: proc(msg: []u8, allocator := context.allocator) -> (offsets: []u16, ok: bool) {
	if len(msg) > MAX_MESSAGE {
		return nil, false
	}
	pos, total, _ := records_start(msg) or_return

	/*
	Counts that cannot possibly fit are refused before `total` is spent as a
	capacity: past the question section a record needs at least 11 bytes on the
	wire - a root name plus the fixed fields - which is the arithmetic
	`decode_message` makes for records, for the same reason.

	The caller is `cache.put`, which `resolve_query` reaches only with a
	response it has decoded. A 17-byte reply claiming three sections of 65535 records would
	otherwise allocate 384 KiB for a walk that fails on the first name, and a
	guard that costs one comparison is not worth removing for a caller that
	might hand it bytes nothing has checked.
	*/
	if total * MIN_RECORD_WIRE > len(msg) - pos {
		return nil, false
	}

	/*
	Reserved whole, so no `append` below can fail: a list short of a record
	would read as a message with fewer TTLs, and the cache would store the
	answer with the upstream's figures in it and nothing to count them down.
	*/
	out := alloc_list([dynamic]u16, total, allocator) or_return
	for _ in 0 ..< total {
		type, fixed, next, rec_ok := skip_record(msg, pos)
		if !rec_ok {
			delete(out)
			return nil, false
		}
		if type != .OPT {
			append(&out, u16(fixed + 4))
		}
		pos = next
	}
	return out[:], true
}

/*
The EDNS0 payload size a message advertises, read off the wire.

Answers the question a sender has to answer before it can size a receive buffer:
how large may the reply to this be? Returns MAX_UDP_SIZE when there is no OPT
record, or when the message cannot be walked as far as its OPT record and over
it - the 512 bytes RFC 1035 says a responder must assume without being told
otherwise. The record is the one `find_opt_span` finds, so this reads the field
`set_edns_udp_size` writes.

Distinct from `edns_udp_size`, which clamps into the range this server is
willing to *send*; this reports what the message actually said.

Only the additional section is looked in, for the reason `find_opt_span` gives:
that is where RFC 6891 section 6.1.1 puts the record, and it is the only section
`find_opt` and `find_opt_span` read, so a record of type OPT anywhere else is not
the message's EDNS record. A client can put one in its answer section for the
asking - and a reader that took it would be sizing a buffer, and picking the
figure a rewrite writes, off a record the writer never touches and the upstream
never reads.
*/
peek_udp_size :: proc(msg: []u8) -> u16 {
	span, found := find_opt_span(msg)
	if !found {
		return MAX_UDP_SIZE
	}
	// OPT carries the payload size where every other type carries its class,
	// where `set_edns_udp_size` writes it.
	class_pos := span.rdlen_pos - 6
	return be16(msg, class_pos)
}

/*
Whether a reply is a referral rather than an answer, read off the wire.

RFC 2308 section 2.2, type 4: NOERROR, nothing in the answer section, and name
servers in the authority section with no SOA beside them. That is a server
saying "ask them", which is what an authority that does not recurse sends in
reply to RD=1 (RFC 1034 section 4.3.1). It is not a NODATA - that is told apart,
in the RFC's own words, by the SOA being there or the NS not being - and a
client handed one reads "the name has no records of this type" (issue #410).

And the same after a CNAME, which is RFC 2308 section 2.1's own REFERRAL
RESPONSE example: `an.example. CNAME tripple.xx.` in the answer, `xx. NS` in
authority, no SOA. The chain stops at a name the server does not hold, and a
client handed it gets an alias and no address (issue #451). What makes it one
is where the NS sit: at or above the chain's target and not above the name
asked. An authority that includes its own apex NS beside a CNAME out of its
zone - BIND does, for `mail.corp. CNAME ghs.googlehosted.com.` - has answered
all it holds, and a stub that follows CNAMEs resolves that today; it is left
alone. A CNAME on the chain whose target cannot be read (`Rdata_Raw`, issue
#299) leaves where the NS sit unknown, so it is a referral wherever they sit:
"cannot tell" is not passed on as an answer. Only CNAME, DNAME and their RRSIGs
may stand in the answer: anything else there is data, and the reply is an
answer.

The RA bit is not read. A server that clears it on answers it does give exists,
and one that sets it over a referral has still not answered; what the reply
holds is the whole test.

The AA bit is, over an empty answer. A referral is sent from above the cut,
where the server is not the authority for the name asked (RFC 1035 section
4.1.1), so no server sets it on one; an authority that does set it over an
empty answer with only its own NS beside it is sending a NODATA without the
SOA, and that is its answer. Beside a CNAME it says nothing: the authority for
the alias sets it, and the target is still somebody else's.

The rcode is the composed one, so an extended rcode whose low nibble is zero is
not a NOERROR here. A message that cannot be walked is not a referral: what a
decode would refuse is refused where it is decoded.

The walk allocates nothing. Only a reply already of the partial shape - every
answer record an alias, NS and no SOA in authority - has its question, answer
and NS owners decoded, into scratch, to follow the chain. And only one no larger
than `MAX_ALIAS_REFERRAL_RECORDS` in either section: every judgement of a reply
reads this, several times per reply and once per chain-walk step, and none of
those readings is charged to the request's decode budget (issue #354). A reply
past it is left as the answer it claims to be (issue #451).
*/
peek_referral :: proc(msg: []u8) -> bool {
	if len(msg) < HEADER_SIZE {
		return false
	}
	qdcount := int(be16(msg, 4))
	ancount := int(be16(msg, 6))
	nscount := int(be16(msg, 8))
	// A header rcode other than zero composes to something other than NOERROR
	// whatever the OPT record adds, so only a zero one needs the walk below.
	flags, _ := peek_flags(msg)
	if nscount == 0 || flags.rcode != 0 || (ancount == 0 && flags.aa) {
		return false
	}
	// The alias branch reads one question, and decodes nothing for any other.
	if ancount > 0 && (qdcount != 1 || ancount > MAX_ALIAS_REFERRAL_RECORDS || nscount > MAX_ALIAS_REFERRAL_RECORDS) {
		return false
	}

	pos, _, _, walked := records_start(msg)
	if !walked {
		return false
	}
	// The answer first: an ordinary answer's first record ends this here.
	for _ in 0 ..< ancount {
		type, _, next, ok := skip_record(msg, pos)
		if !ok {
			return false
		}
		#partial switch type {
		case .CNAME, .DNAME, .RRSIG:
		case:
			return false
		}
		pos = next
	}
	// The rcode after the counts and the answer: composing it walks the whole
	// message for the OPT record.
	if peek_rcode(msg) != .No_Error {
		return false
	}
	ns := false
	authority_at := pos
	for _ in 0 ..< nscount {
		type, _, next, ok := skip_record(msg, pos)
		if !ok {
			return false
		}
		#partial switch type {
		case .SOA:
			return false
		case .NS:
			ns = true
		}
		pos = next
	}
	if !ns || ancount == 0 {
		return ns
	}
	return referred_past_alias(msg, authority_at, nscount)
}

/*
The resource record at `pos`: its type, where its fixed fields start (TYPE,
CLASS, TTL, RDLENGTH, so the TTL is at `fixed + 4` and the RDATA at
`fixed + 10`), and where the record after it starts. `ok` is false where the
record runs past the end of `msg`.

`type` and `fixed` are set whenever the owner name and the fixed fields lie
inside `msg`, even where the RDATA runs past it and `ok` is false; `fixed` is
zero where they do not. `cap_ttls` bounds the TTL of such a record.
*/
@(private)
skip_record :: proc(msg: []u8, pos: int) -> (type: Type, fixed: int, next: int, ok: bool) {
	at, named := skip_name(msg, pos)
	if !named || at + 10 > len(msg) {
		return
	}
	fixed = at
	type = Type(be16(msg, at))
	end := at + 10 + int(be16(msg, at + 8))
	if end > len(msg) {
		return
	}
	return type, fixed, end, true
}

// The most answer or authority records a chain is followed through, by
// `peek_referral` and the server's `nodata_over_rewrite`: a chain as long as the
// validator follows (`dnssec.MAX_CNAME_CHAIN`), each link beside its RRSIG. It
// bounds both the decode and the walk, which is quadratic in the answer.
MAX_ALIAS_REFERRAL_RECORDS :: 32

/*
Where the CNAME chain in a reply's answer section ends: the name a client that
follows it asks next. `aliased` is false where the chain goes nowhere - no CNAME
from the question's name, a loop back to it, or a question whose CNAME is the
data rather than a step (a CNAME, DNAME or RRSIG asked for, or ANY, which
matches the CNAME and is not followed: RFC 1034 section 4.3.2, step 3a) - and
where a link on it is unreadable, since then nobody here knows where it goes.

For `resolve_query`, which asks it of a reply `peek_referral` has already called
a referral past an alias, and so already bounded.
*/
peek_alias_target :: proc(msg: []u8) -> (target: string, aliased: bool) {
	_, target, aliased, _ = alias_chain(msg)
	return
}

/*
`unreadable` where a link on the chain was kept raw (`decode_record`): the chain
goes somewhere and nobody here can say where, so `aliased` is false beside it.
Every CNAME at an owner is looked at, not just the first, so where a second one
sits in the section does not decide whether the chain can be read. Unbounded:
the caller holds the answer to `MAX_ALIAS_REFERRAL_RECORDS`.
*/
alias_chain :: proc(msg: []u8) -> (asked, target: string, aliased, unreadable: bool) {
	decoded, err := decode_through_answer(msg, context.temp_allocator)
	// A chain this server had no memory to read goes nobody here knows where.
	if reading_refused(err) {
		return "", "", false, true
	}
	if err != .None || len(decoded.question) != 1 {
		return
	}
	#partial switch decoded.question[0].type {
	case .CNAME, .DNAME, .RRSIG, .ANY:
		return
	}
	asked = decoded.question[0].name
	target = asked
	// One step per answer record at most, so a loop in the chain ends.
	for _ in decoded.answer {
		next := ""
		for rec in decoded.answer {
			if rec.type != .CNAME || !name_equal_fold(rec.name, target) {
				continue
			}
			alias, is_name := rec.data.(Rdata_Name)
			if !is_name {
				return asked, target, false, true
			}
			if next == "" {
				next = alias.name
			}
		}
		if next == "" {
			break
		}
		target = next
	}
	return asked, target, !name_equal_fold(target, asked), false
}

// The CNAME half of `peek_referral`: whether the authority's NS are for the
// chain's target rather than for the name asked. `authority_at` is where the
// authority section starts, which `peek_referral` has already walked.
@(private)
referred_past_alias :: proc(msg: []u8, authority_at, nscount: int) -> bool {
	asked, target, aliased, unreadable := alias_chain(msg)
	// Where the chain ends is unknown, so whether the NS are for it is too, and
	// "cannot tell" is not passed on as an answer (see `cloaked_chain_target`).
	if unreadable {
		return true
	}
	if !aliased {
		return false
	}
	pos := authority_at
	fields: Fixed_Fields = ---
	fields.next = 0
	for _ in 0 ..< nscount {
		type, _, next, ok := skip_record(msg, pos)
		// A record that does not walk leaves the rest unread: "cannot tell".
		if !ok {
			return true
		}
		if type == .NS {
			zone, _, nerr := decode_name(msg, pos, context.temp_allocator, &fields)
			// Unread for want of memory is "cannot tell", as above.
			if nerr == .Out_Of_Memory {
				return true
			}
			if nerr == .None && name_at_or_below(target, zone) && !name_at_or_below(asked, zone) {
				return true
			}
		}
		pos = next
	}
	return false
}

/*
The largest TTL this server writes or acts on: 2^31-1.

RFC 8767 section 4 reads the 32-bit field as unsigned, but a resolver that still
follows RFC 2181 section 8 reads a value with the top bit set as zero, so
nothing here goes out above this. Doubles as the "no ceiling" argument to
`cap_ttls`, since no TTL that has been through `sane_ttl` is above it.
*/
TTL_MAX :: u32(0x7fff_ffff)

/*
The ceiling on a TTL when no cache is configured: seven days, the cap RFC 8767
section 4 recommends ("Values SHOULD be capped on the order of days to weeks,
with a recommended cap of 604,800 seconds"). With a cache, `cache.max_ttl` is
the ceiling instead.
*/
TTL_CAP :: u32(604_800)

/*
A TTL as this server reads it, per RFC 8767 section 4: an unsigned value, so
one with the top bit set is positive ("Interpreting values that have the
high-order bit set as being positive, rather than 0, is a change from
[RFC2181]"), capped at `TTL_MAX`.

Applied where a TTL is acted on rather than in `decode_message`, which goes on
reporting the field as it stands: a decoded message is also what the DNSSEC
validator and the query log read, and those want to see what arrived.
*/
sane_ttl :: proc(v: u32) -> u32 {
	return min(v, TTL_MAX)
}

/*
The TTL field at `off`, read and written as the four big-endian bytes it is.

One spelling of the pair, because several places move a TTL in and out of a
message in place - `read_ttls`, `cap_ttls`, `patch_ttls` and the cache's stale
branch - and `signatures_lapse` reads an RRSIG's expiration, the same four
bytes, with it. Arithmetic typed out at each is arithmetic that can be typed
wrong once.

Neither bounds-checks. Every offset in play was established to be inside the
message before it was handed over - by `scan_ttl_offsets` for the cache's
callers, and by their own walks for `cap_ttls` and `signatures_lapse` - so a
check here would be dead in every caller; Odin's own bounds checks stay on in
release builds and catch a caller that invents one.
*/
read_ttl_at :: proc(msg: []u8, off: int) -> u32 {
	return be32(msg, off)
}

write_ttl_at :: proc(msg: []u8, off: int, v: u32) {
	put_be32(msg, off, v)
}

// The two-byte and four-byte network-order (big-endian) fields at `at`, as the
// wire writes every count, length, type and TTL (RFC 1035 section 2.3.2). The
// caller has bounds-checked `at`; Odin's own checks stay on in release builds,
// so a field past the end panics rather than reading or writing beside it.
be16 :: #force_inline proc "contextless" (b: []u8, at: int) -> u16 {
	return u16(b[at]) << 8 | u16(b[at + 1])
}

@(private)
be32 :: #force_inline proc "contextless" (b: []u8, at: int) -> u32 {
	return u32(b[at]) << 24 | u32(b[at + 1]) << 16 | u32(b[at + 2]) << 8 | u32(b[at + 3])
}

// `v` appended to `out` in network byte order.
append_u16 :: proc(out: ^[dynamic]u8, v: u16) {
	append(out, u8(v >> 8), u8(v))
}

// `v` appended to `out` in network byte order.
append_u32 :: proc(out: ^[dynamic]u8, v: u32) {
	append(out, u8(v >> 24), u8(v >> 16), u8(v >> 8), u8(v))
}

put_be16 :: #force_inline proc "contextless" (b: []u8, at: int, v: u16) {
	b[at] = u8(v >> 8)
	b[at + 1] = u8(v)
}

@(private)
put_be32 :: #force_inline proc "contextless" (b: []u8, at: int, v: u32) {
	b[at] = u8(v >> 24)
	b[at + 1] = u8(v >> 16)
	b[at + 2] = u8(v >> 8)
	b[at + 3] = u8(v)
}

// Empty when the list cannot be allocated, which a caller tells from a message
// with no TTLs by comparing it with `offsets`.
read_ttls :: proc(msg: []u8, offsets: []u16, allocator := context.allocator) -> []u32 {
	ttls, built := alloc_slice([]u32, len(offsets), allocator)
	if !built {
		return nil
	}
	for off, i in offsets {
		ttls[i] = sane_ttl(read_ttl_at(msg, int(off)))
	}
	return ttls
}


// How many records each of the three sections after the question claims.
@(private)
Section_Counts :: struct {
	answer, authority, additional: int,
}

// Where the first resource record starts, past the header and the question
// section, how many the three sections after it claim in all, and in each;
// false when the question section runs off the end. For the walks below that
// read the records' fixed fields in place.
@(private)
records_start :: proc(msg: []u8) -> (pos: int, total: int, sections: Section_Counts, ok: bool) {
	if len(msg) < HEADER_SIZE {
		return
	}
	qdcount := int(be16(msg, 4))
	sections = {answer = int(be16(msg, 6)), authority = int(be16(msg, 8)), additional = int(be16(msg, 10))}
	total = sections.answer + sections.authority + sections.additional
	pos = HEADER_SIZE
	for _ in 0 ..< qdcount {
		next, name_ok := skip_name(msg, pos)
		if !name_ok {
			return
		}
		pos = next + 4
		if pos > len(msg) {
			return
		}
	}
	return pos, total, sections, true
}

/*
Bound every TTL a message carries, on the wire, in place, and give each RRset
the lowest TTL among its records (RFC 2181 section 5.2; see the body).

For the answers that never pass through the cache - a miss is forwarded to the
client from the upstream's own bytes, and with `cache.enabled: false` no answer
passes through it at all. The cache bounds the copies it serves by bounding what
it stores (see `cache.put`), and that leaves the copy the client gets on the very
miss that filled the entry, which is the one that carries the upstream's figure
untouched.

Best-effort, and deliberately so: every record this can read is bounded, and the
walk stops at the first one it cannot. It does not refuse the message, and it
reports nothing for a caller to act on.

Refusing the whole message - SERVFAIL rather than forwarding it with the
sender's own figures in it - would refuse the wrong messages. Records are laid
out answer first, so the section a client acts on is the section already bounded
by the time any later one goes wrong; what a whole-message refusal would turn
away is junk in an authority or additional section, sections no TTL decision here
depends on, and it would turn it into SERVFAIL for a name whose answer section is
clean. That is the same fail-closed-on-the-wrong-evidence `server.resolve_query` documents
at length for the chain walk, and it is settled the same way: hold the refusal to
the part that was actually read.

Nothing is given up by not refusing. A message this cannot fully walk is one
`scan_ttl_offsets` refuses too, so `cache.put` will not store it and no entry
ever pins the sender's figure; the exposure is the single forwarded copy, whose
answer section this bounded on the way past. An answer section this cannot walk
is one the client's own parser has to contend with, and where blocking is on
`resolve_query` refuses it later for reasons of its own.

Walks the message itself rather than taking offsets from the caller: the one
caller that has already scanned is the cache, and it has its own reason to hold
the offsets. Nothing is allocated here - the walk writes as it goes rather than
collecting offsets first - so a reply claiming three sections of 65535 records
costs the loop iterations it takes to fail on the first one and no memory at all.
*/
cap_ttls :: proc(msg: []u8, ceiling: u32) {
	pos, total, sections, ok := records_start(msg)
	if !ok {
		return
	}
	// Where each section ends, counted in records.
	answers := sections.answer
	authority := answers + sections.authority
	section_of :: proc(i, answers, authority: int) -> int {
		return 0 if i < answers else 1 if i < authority else 2
	}

	/*
	RFC 2181 section 5.2: "the TTLs of all RRs in an RRSet must be the same", and
	one that arrives otherwise is to be treated "as if all TTLs in the RRSet had
	been set to the value of the lowest TTL in the RRSet. In no case may a server
	send an RRSet with TTLs not all equal." Unbound gives a parsed RRset the
	lowest of its TTLs as well. The cache stores the TTLs this leaves, so what it
	serves later agrees with what is forwarded now.

	An RRset is a run of records next to each other with one owner, type and
	class in one section, as `encode_message` keeps one whole (RFC 2181 section
	9): regrouping members scattered through a section would cost a comparison
	per pair, quadratic in a reply of thousands. RRSIG and OPT never join one:
	an RRSIG's TTL follows the RRset it covers, which another RRSIG beside it
	need not share, and OPT's "TTL" is the extended rcode and flags. An RRSIG
	right after a run, on its owner and covering its type, is held to the run's
	TTL instead: RFC 4034 section 3, "The TTL value of an RRSIG RR MUST match the
	TTL value of the RRset it covers".
	*/
	run := Ttl_Run{}
	// The run the RRSIGs being walked follow, settled when the first of them
	// ended it; empty once any other record comes.
	signed := Ttl_Run{}
	fields: Fixed_Fields = ---
	fields.next = 0
	for i in 0 ..< total {
		type, fixed, next, rec_ok := skip_record(msg, pos)
		if fixed == 0 {
			break
		}
		// A record whose RDATA runs past the end still has its TTL bounded, and
		// ends the walk.
		if type != .OPT {
			ttl := min(sane_ttl(read_ttl_at(msg, fixed + 4)), ceiling)
			class := be16(msg, fixed + 2)
			section := section_of(i, answers, authority)
			if type == .RRSIG {
				if run.count > 0 {
					ttl_run_settle(msg, run)
					signed, run = run, Ttl_Run{}
				}
				// Type covered is RDATA's first two bytes, so an RDLENGTH under two
				// covers nothing (`key_at` in `cut_to_fit` reads it the same way).
				if rec_ok && next - (fixed + 10) >= 2 && signed.count > 0 && class == signed.class && section == signed.section {
					covered := Type(be16(msg, fixed + 10))
					if covered == signed.type && wire_names_equal(msg, pos, signed.owner, &fields) {
						ttl = min(ttl, signed.lowest)
					}
				}
				write_ttl_at(msg, fixed + 4, ttl)
				if !rec_ok {
					break
				}
				pos = next
				continue
			}
			signed = Ttl_Run{}
			write_ttl_at(msg, fixed + 4, ttl)
			if run.count > 0 && type == run.type && class == run.class && section == run.section && wire_names_equal(msg, pos, run.owner, &fields) {
				run.count += 1
				run.lowest = min(run.lowest, ttl)
			} else {
				ttl_run_settle(msg, run)
				run = Ttl_Run{owner = pos, type = type, class = class, section = section, count = 1, lowest = ttl}
			}
		} else {
			ttl_run_settle(msg, run)
			run, signed = Ttl_Run{}, Ttl_Run{}
		}
		if !rec_ok {
			break
		}
		pos = next
	}
	ttl_run_settle(msg, run)
}

// One run of an RRset's records as `cap_ttls` walks them: where its first
// record starts, what makes a record one of it, how many it has so far and the
// lowest TTL among them.
@(private)
Ttl_Run :: struct {
	owner:   int,
	type:    Type,
	class:   u16,
	section: int,
	count:   int,
	lowest:  u32,
}

// Give every record of `run` its lowest TTL. Each record was already walked
// once, so this walks them again from the first; nothing to do for one alone.
@(private)
ttl_run_settle :: proc(msg: []u8, run: Ttl_Run) {
	if run.count < 2 {
		return
	}
	pos := run.owner
	for _ in 0 ..< run.count {
		_, fixed, next, _ := skip_record(msg, pos)
		if fixed == 0 {
			return
		}
		write_ttl_at(msg, fixed + 4, run.lowest)
		pos = next
	}
}

/*
Whether the names at `a` and `b` in `msg` are one name, compression pointers
followed and letters compared without regard to ASCII case (RFC 4343). False
for any that cannot be read, or holds a pointer `decode_name` refuses, by the
message's `fixed` fields too. Bounded by `2 * MAX_NAME_WIRE` steps besides, as a
name holds at most `MAX_NAME_WIRE` bytes.
*/
@(private)
wire_names_equal :: proc(msg: []u8, a, b: int, fixed: ^Fixed_Fields) -> bool {
	pa, pb := a, b
	// Where each side's labels since its last hop began, and must end by.
	start_a, limit_a, start_b, limit_b := a, len(msg), b, len(msg)
	for _ in 0 ..< 2 * MAX_NAME_WIRE {
		// The same bytes read under the same bound are the same name from here on.
		if pa == pb && limit_a == limit_b {
			return true
		}
		if name_read_fault(msg, pa, 1, limit_a) != .None || name_read_fault(msg, pb, 1, limit_b) != .None {
			return false
		}
		// Each hop lands before the last, so a loop cannot form and the walk is
		// bounded by the bytes.
		if msg[pa] & 0xC0 == 0xC0 {
			target, err := follow_pointer(msg, pa, &start_a, &limit_a, fixed)
			if err != .None {
				return false
			}
			pa = target
			continue
		}
		if msg[pb] & 0xC0 == 0xC0 {
			target, err := follow_pointer(msg, pb, &start_b, &limit_b, fixed)
			if err != .None {
				return false
			}
			pb = target
			continue
		}
		la, lb := int(msg[pa]), int(msg[pb])
		if la != lb || la & 0xC0 != 0 {
			return false
		}
		if la == 0 {
			return true
		}
		if name_read_fault(msg, pa, 1 + la, limit_a) != .None || name_read_fault(msg, pb, 1 + lb, limit_b) != .None {
			return false
		}
		for k in 1 ..= la {
			if fold_byte(msg[pa + k]) != fold_byte(msg[pb + k]) {
				return false
			}
		}
		pa += 1 + la
		pb += 1 + lb
	}
	return false
}

/*
Seconds before the first RRSIG anywhere in the message expires, and whether it
carries one at all.

RFC 4034 section 3.1.5: an RRSIG "MUST NOT be used for authentication after the
expiration date", so nothing that hands one out - a forwarded copy, a cached
one, a stale one - should tell a client to hold it past that. Every section is
read, the additional one included: each goes to the client, and a DO client
checks each signature it is handed.

The expiration is the 32-bit field at offset 8 of the RDATA, compared in the
serial-number space of RFC 1982 as validators compare it, so one already behind
`now` reads as zero rather than as a lifetime of a century. An RRSIG too short
to hold the field is read as one that has lapsed: these bytes reach a client
unvalidated when it set CD or validation is off, and a signature that cannot
say when it expires is no reason to keep anything.

Walks the wire as `cap_ttls` does and stops where it does, at the first record
it cannot read; nothing is allocated.
*/
signatures_lapse :: proc(msg: []u8, now: u32) -> (left: u32, signed: bool) {
	left = max(u32)
	pos, total, _, ok := records_start(msg)
	if !ok {
		return
	}
	for _ in 0 ..< total {
		type, fixed, next, rec_ok := skip_record(msg, pos)
		if !rec_ok {
			return
		}
		pos = next
		if type != .RRSIG {
			continue
		}
		signed = true
		rdata := fixed + 10
		if next - rdata < 12 {
			return 0, true
		}
		expiration := read_ttl_at(msg, rdata + 8)
		remaining := expiration - now
		if i32(remaining) <= 0 {
			return 0, true
		}
		left = min(left, remaining)
	}
	return
}

/*
`age` seconds off every TTL in `msg`, in place, floored at zero: a reply that
has sat that long in a cache (RFC 8484 section 5.1). Each TTL is read through
`sane_ttl` first. OPT's TTL field is the extended rcode and flags and is left
alone. In a denial (NXDOMAIN, or no answer records), a SOA in the authority
section is first brought down to its MINIMUM, so the negative TTL, the lesser of
the two (RFC 2308 section 5), loses the age as well; the MINIMUM itself is
RDATA under the SOA's RRSIG and is not touched.
Allocates nothing; a record that runs off the end ends the walk, its TTL aged if
its fixed fields are inside the message.
*/
age_ttls :: proc(msg: []u8, age: u32) {
	if age == 0 {
		return
	}
	pos, total, sections, ok := records_start(msg)
	if !ok {
		return
	}
	answers := sections.answer
	authority := answers + sections.authority
	flags, _ := peek_flags(msg)
	denial := answers == 0 || flags.rcode == u8(Rcode.NX_Domain)
	for i in 0 ..< total {
		type, fixed, next, rec_ok := skip_record(msg, pos)
		if fixed == 0 {
			return
		}
		if type != .OPT {
			ttl := sane_ttl(read_ttl_at(msg, fixed + 4))
			// MINIMUM is the RDATA's last four bytes; two root names and five
			// 32-bit fields are the least a SOA holds.
			if denial && rec_ok && type == .SOA && i >= answers && i < authority && next - (fixed + 10) >= 22 {
				ttl = min(ttl, sane_ttl(read_ttl_at(msg, next - 4)))
			}
			write_ttl_at(msg, fixed + 4, ttl - age if ttl > age else 0)
		}
		if !rec_ok {
			return
		}
		pos = next
	}
}

// Rewrites each TTL to `original - elapsed`, floored at `floor_ttl`.
patch_ttls :: proc(msg: []u8, offsets: []u16, originals: []u32, elapsed: u32, floor_ttl: u32 = 0) {
	for o, i in offsets {
		off := int(o)
		if off + 4 > len(msg) || i >= len(originals) {
			break
		}
		v := originals[i]
		v = v - elapsed if v > elapsed else floor_ttl
		if v < floor_ttl {
			v = floor_ttl
		}
		write_ttl_at(msg, off, v)
	}
}

min_ttl :: proc(ttls: []u32) -> (v: u32, ok: bool) {
	if len(ttls) == 0 {
		return 0, false
	}
	v = max(u32)
	for t in ttls {
		v = min(v, t)
	}
	return v, true
}

// TTL to cache a negative answer for: the SOA MINIMUM capped by the SOA TTL
// (RFC 2308), each read through `sane_ttl`. `has_soa` is false when the
// authority section holds no SOA.
negative_ttl :: proc(m: Message) -> (ttl: u32, has_soa: bool) {
	for rec in m.authority {
		if soa, is_soa := rec.data.(Rdata_SOA); is_soa {
			return min(sane_ttl(soa.minimum), sane_ttl(rec.ttl)), true
		}
	}
	return 0, false
}

rcode_of :: proc(m: Message) -> Rcode {
	base := u16(m.flags.rcode)
	if opt, found := find_opt(m); found {
		base |= u16(opt.ttl >> 24) << 4
	}
	return Rcode(base)
}

/*
Copy the question name's byte case from `query` into `resp`.

A cached answer may have been stored for a differently-cased spelling of the
same name. Clients that use 0x20 randomisation check that the echoed question
matches theirs byte for byte, so the stored copy is re-cased before it goes out.
Question names are never compressed, so both encodings have identical lengths.
*/
copy_question_case :: proc(resp: []u8, query: []u8) {
	if len(resp) < HEADER_SIZE || len(query) < HEADER_SIZE {
		return
	}
	if qd, counted := peek_qdcount(resp); !counted || qd == 0 {
		return
	}
	q_end, q_ok := skip_name(query, HEADER_SIZE)
	r_end, r_ok := skip_name(resp, HEADER_SIZE)
	if !q_ok || !r_ok {
		return
	}
	if q_end - HEADER_SIZE != r_end - HEADER_SIZE {
		return
	}
	copy(resp[HEADER_SIZE:r_end], query[HEADER_SIZE:q_end])
}

/*
Whether two messages ask the same first question, read where they lie: the name
label by label without regard to ASCII case (RFC 4343), then TYPE and CLASS.

Allocates nothing, so a reader with no memory to spare still tells a reply to
its own question from one that is not. A compression pointer in either name is
no match: the first question follows the header, so a pointer there could only
aim back into the header, which no well-formed message does - the same reading
`truncated_response` takes.
*/
same_question :: proc(a, b: []u8) -> bool {
	if len(a) < HEADER_SIZE || len(b) < HEADER_SIZE {
		return false
	}
	a_qd, a_counted := peek_qdcount(a)
	b_qd, b_counted := peek_qdcount(b)
	if !a_counted || !b_counted || a_qd == 0 || b_qd == 0 {
		return false
	}
	p := HEADER_SIZE
	for {
		if p >= len(a) || p >= len(b) {
			return false
		}
		n := int(a[p])
		if n != int(b[p]) || n & 0xc0 != 0 || p + 1 + n > len(a) || p + 1 + n > len(b) {
			return false
		}
		if !name_equal_fold(string(a[p + 1:][:n]), string(b[p + 1:][:n])) {
			return false
		}
		p += 1 + n
		if n == 0 {
			break
		}
	}
	if p + 4 > len(a) || p + 4 > len(b) {
		return false
	}
	return a[p] == b[p] && a[p + 1] == b[p + 1] && a[p + 2] == b[p + 2] && a[p + 3] == b[p + 3]
}

/*
`n` elements from `allocator`, or false where it ran dry.

Asked of the length as well as the error: an allocator that hands back nothing
is not obliged to call it a failure (`mem.nil_allocator` does not), and a
caller that indexes or patches what it asked for traps on the empty slice
either way.
*/
alloc_slice :: proc($T: typeid/[]$E, n: int, allocator: mem.Allocator) -> (out: T, ok: bool) {
	err: mem.Allocator_Error
	out, err = make(T, n, allocator)
	return out, err == nil && len(out) == n
}

/*
An allocator that hands every request to `backing` and sets `dry^` when one is
refused: an error, or less than was asked for. For a caller whose callees report
a refusal each their own way, or not at all - an append that drops its element,
a string that comes back empty - and so cannot tell a result built short from
one built whole.
*/
Dry_Watch :: struct {
	backing: mem.Allocator,
	dry:     ^bool,
}

dry_watch_allocator :: proc(w: ^Dry_Watch) -> mem.Allocator {
	return {procedure = dry_watch_proc, data = w}
}

@(private)
dry_watch_proc :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	loc := #caller_location,
) -> (
	[]byte,
	mem.Allocator_Error,
) {
	w := cast(^Dry_Watch)data
	out, err := w.backing.procedure(w.backing.data, mode, size, alignment, old_memory, old_size, loc)
	#partial switch mode {
	case .Alloc, .Alloc_Non_Zeroed, .Resize, .Resize_Non_Zeroed:
		if err != nil || len(out) < size {
			w.dry^ = true
		}
	}
	return out, err
}

/*
A `Dry_Watch` that holds its own flag, for a result whose lists and maps keep the
watched allocator as theirs after the call that built it returns. Made in
`backing`, so it lives as long as anything allocated through it; nil where
`backing` refuses it.
*/
Kept_Watch :: struct {
	watch: Dry_Watch,
	dry:   bool,
}

kept_watch :: proc(backing: mem.Allocator) -> ^Kept_Watch {
	w, err := new(Kept_Watch, backing)
	if err != nil || w == nil {
		return nil
	}
	w.watch = {backing, &w.dry}
	return w
}

/*
An empty list with room for `n` from `allocator`, or false where it ran dry.
Reserved whole, so no append within it can fail and drop an element.
*/
alloc_list :: proc($T: typeid/[dynamic]$E, n: int, allocator: mem.Allocator) -> (out: T, ok: bool) {
	err: mem.Allocator_Error
	out, err = make(T, 0, n, allocator)
	return out, err == nil && cap(out) >= n
}

/*
Whether `t` is a type a question must not ask for: OPT, and the meta range from
NXNAME (128) through TSIG (250), which holds TKEY, TSIG and the unassigned rest
of RFC 6895 section 3.1's "Q and Meta" block below the QTYPEs. Each describes
one message on one hop, or nothing a server stores (RFC 9824 section 3.5 for
NXNAME). The QTYPEs above it - IXFR, AXFR, MAILB, MAILA and ANY - are questions
a client may ask, and are not included.
*/
is_meta_type :: proc(t: Type) -> bool {
	return t == .OPT || (u16(t) >= u16(Type.NXNAME) && u16(t) <= u16(Type.TSIG))
}
