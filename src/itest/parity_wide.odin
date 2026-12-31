package itest

import "core:mem"
import "elodin:dns"

/*
The wide scenarios' traffic: what a standards-abiding client may send and a
standards-abiding upstream may answer that the ordinary generator and zone do
not cover.

Behind `Parity_Scenario.wide` rather than mixed into the ordinary traffic,
because every draw a generator makes moves the ones after it: the seeds in
testdata/parity-seeds would otherwise stop asking what they were kept for.
*/

// --- queries ---------------------------------------------------------------

// The assigned types PG_QTYPES leaves out, and again the ones
// `pm_rdata_variant` has a second shape for.
@(private = "file")
PG_WIDE_QTYPES := []u16 {
	3, 4, 7, 8, 9, 10, 11, 14, 19, 20, 22, 23, 25, 27, 30, 36, 37, 38, 42, 45, 49, 51,
	53, 55, 56, 57, 58, 59, 60, 62, 63, 66, 104, 105, 106, 107, 109, 258, 259, 260, 261,
	32768, 32769, 65280,
	2, 6, 10, 15, 16, 33, 35, 42, 43, 46, 47, 48, 50, 59, 60, 64, 65, 257, 64000,
}

// Types a forwarder answers itself; `parity_local_rcode` says with what.
@(private = "file")
PG_REFUSED_QTYPES := []u16{41, 128, 200, 249, 250, 251, 252, 253, 254}

// NOTIFY, UPDATE, STATUS, IQUERY, DSO and two nobody has assigned.
@(private = "file")
PG_OPCODES := []u8{1, 2, 4, 5, 6, 3, 15}

// Below, at and beside 512 (RFC 6891 section 6.2.3 reads the ones below as 512).
@(private = "file")
PG_WIDE_UDP_SIZES := []u16{0, 1, 511, 513, 1220, 8192}

// The header bits a query has no say in: AA, TC, RA, the reserved bit, rcode.
@(private = "file")
PG_JUNK_HEADER :: u16(0x0400 | 0x0200 | 0x0080 | 0x0040 | 0x000f)

// Turn an ordinary query into one of the wide scenarios'.
@(private)
pg_widen :: proc(g: ^Parity_Gen, q: ^Parity_Query, allocator: mem.Allocator) {
	r := &g.rand
	switch {
	case pg_chance(r, 3):
		q.qtype = pg_pick(r, PG_REFUSED_QTYPES)
		q.local = true
	case pg_chance(r, 60):
		q.qtype = pg_pick(r, PG_WIDE_QTYPES)
	}
	if pg_chance(r, 3) {
		q.opcode = pg_pick(r, PG_OPCODES)
		q.local = true
	}
	if pg_chance(r, 15) {
		q.header_junk = u16(pg_next(r)) & PG_JUNK_HEADER
	}
	if !q.edns {
		return
	}
	if pg_chance(r, 25) {
		q.udp_size = pg_pick(r, PG_WIDE_UDP_SIZES)
	}
	if pg_chance(r, 20) {
		q.opt_junk = u16(pg_next(r)) &~ PW_DO
	}
	if q.options == nil && pg_chance(r, 40) {
		q.options = pg_wide_options(r, allocator)
	}
}

// One option the ordinary generator does not send, or one of its own in another
// legal shape.
@(private = "file")
pg_wide_options :: proc(r: ^Pg_Rand, allocator: mem.Allocator) -> []Pw_Option {
	out := make([]Pw_Option, 1, allocator)
	switch pg_int(r, 7) {
	case 0: // DAU, DHU, N3U (RFC 6975)
		out[0] = {code = u16(5 + pg_int(r, 3)), data = pm_bytes(r, 1 + pg_int(r, 4), allocator)}
	case 1: // EXPIRE, empty in a query (RFC 7314)
		out[0] = {code = 9}
	case 2: // CHAIN: the closest trust point, a name (RFC 7901)
		out[0] = {code = 13, data = pg_encode_name("parity.test.", allocator)}
	case 3: // edns-key-tag (RFC 8145)
		out[0] = {code = 14, data = pm_bytes(r, 2 * (1 + pg_int(r, 3)), allocator)}
	case 4: // Client subnet: IPv6 /56
		data := make([dynamic]u8, 0, 11, allocator)
		append(&data, 0, 2, 56, 0, 0x20, 0x01, 0x0d, 0xb8, 0, 1, 0)
		out[0] = {code = 8, data = data[:]}
	case 5: // Client subnet: the /0 that asks for none to be sent (RFC 7871 section 7.1.2)
		data := make([dynamic]u8, 0, 4, allocator)
		append(&data, 0, 1, 0, 0)
		out[0] = {code = 8, data = data[:]}
	case 6: // A server cookie this server never issued, at either legal length
		out[0] = {code = 10, data = pm_bytes(r, pg_pick(r, []int{PC_COOKIE_MIN_LEN, PC_COOKIE_MAX_LEN}), allocator)}
	}
	return out
}

/*
The rcode this server owes a question it must not forward, or `known` false for
one it must. QCLASS ANY is the second kind though the generator marks it local.
RFC 1035 section 4.1.1 has a query without RD answered from what is already
known, so a cached answer is as good there as the REFUSED; see `parity_settle`.

Read off the RFCs and in the order the gates apply: an unimplemented EDNS version
(RFC 6891 section 6.1.3), an opcode or a QTYPE not implemented (RFC 1035 section
4.1.1), a cookie demanded first (RFC 7873 section 5.2.3), a meta-type (RFC 9824
section 3.5), then the policy refusals.
*/
@(private)
parity_local_rcode :: proc(q: Parity_Query, policy: Parity_Policy) -> (rcode: dns.Rcode, known: bool) {
	switch {
	case q.version != 0:
		return .Bad_Vers, true
	case q.opcode != 0:
		return .Not_Impl, true
	// Any other query has shown its cookie by now; see `parity_cookie_handshake`.
	case q.local && policy.cookies_required && q.transport == .UDP && parity_sent_cookie(q) != nil:
		return .Bad_Cookie, true
	case q.qtype == 41 || (q.qtype >= 128 && q.qtype <= 250):
		return .Form_Err, true
	case q.qclass != 1 && q.qclass != 255:
		return .Refused, true
	case q.qtype == 251 || q.qtype == 252:
		return .Refused, true
	case q.qtype == 253 || q.qtype == 254:
		return .Not_Impl, true
	case !q.rd:
		return .Refused, true
	}
	return .No_Error, false
}

// --- replies ---------------------------------------------------------------

@(private = "file")
Pm_Shape :: enum u8 {
	// An rcode the header holds, and nothing else.
	Rcode,
	// An rcode that needs the OPT record's upper eight bits.
	Extended_Rcode,
	// A DNAME above the question and the CNAME synthesised from it (RFC 6672).
	Dname,
	// A denial of what a CNAME leads to, as NXDOMAIN and as NODATA (RFC 2308
	// sections 2.1 and 2.2; RFC 6604 for whose rcode it is).
	Cname_NX,
	Cname_No_Data,
	Referral,
	// A denial with the zone's NS records beside its SOA, which is not one (RFC
	// 2308 section 2.2, type 1).
	No_Data_With_NS,
	// Eight CNAMEs, each owner a pointer into the RDATA before it.
	Long_Chain,
	// The OPT record ahead of the glue: RFC 6891 section 6.1.1 lets it sit
	// anywhere in the additional section.
	Opt_First,
	// No OPT record: an upstream without EDNS (RFC 6891 section 7).
	No_Opt,
	// Near the 65535 bytes a message can be.
	Huge,
	// An owner that is a pointer into RDATA that ends in a pointer.
	Rdata_Pointer,
	// The owner spelled in capitals, and another RRset between two of its records.
	Shouted_Owner,
}

// What a wide reply sets beside its records.
@(private)
Pm_Wide :: struct {
	counts:    [3]u16,
	rcode:     u16,
	ext_rcode: u8,
	no_opt:    bool,
	// Where in the body the OPT record goes; zero for the end.
	opt_at:    int,
}

// Types whose RDATA is as long as the sender likes.
@(private = "file")
pm_free_form :: proc(qtype: u16) -> bool {
	switch qtype {
	case 10, 37, 49, 56, 61, 64000, 65280, 65534:
		return true
	}
	return false
}

/*
The body of a wide reply. `qname` is the question's name as it stands at offset
12, and `base` is where the body starts in the message, which is what a pointer
into it is worked out from.
*/
@(private)
pm_wide_reply :: proc(
	body: ^[dynamic]u8,
	r: ^Pg_Rand,
	qname: []u8,
	qtype: u16,
	base: int,
	allocator: mem.Allocator,
) -> (
	w: Pm_Wide,
) {
	// ANY is answered with an address wherever one record is wanted.
	type := qtype if qtype != 255 else 1
	switch shape := Pm_Shape(pg_int(r, len(Pm_Shape))); shape {
	case .Rcode:
		w.rcode = pg_pick(r, []u16{1, 2, 4, 5, 6, 7, 8, 9, 10, 11, 12, 15})
	case .Extended_Rcode:
		// Not BADCOOKIE, which is the other hop's exchange rather than an answer.
		full := pg_pick(r, []u16{16, 17, 22, 24, 3841, 4095})
		w.rcode, w.ext_rcode = full & 0xf, u8(full >> 4)
	case .Dname:
		w.counts[0], w.rcode = pm_dname(body, r, qname, type, base, allocator)
		// Glue behind the OPT record has the message written again, which is
		// what moves the pointers `pm_aim_pointers` aimed.
		w.opt_at = len(body)
		w.counts[2] = pm_glue(body, r, allocator)
	case .Cname_NX, .Cname_No_Data:
		pm_rr(body, PM_PTR_Q, 5, 1, 600, pg_encode_name("gone.parity.test.", allocator), allocator)
		w.counts = {1, pm_soa_authority(body, r, allocator), 0}
		w.rcode = 3 if shape == .Cname_NX else 0
	case .Referral:
		w.counts = {0, pm_ns_authority(body, allocator), pm_glue(body, r, allocator)}
	case .No_Data_With_NS:
		w.counts = {0, pm_soa_authority(body, r, allocator) + pm_ns_authority(body, allocator), 0}
	case .Long_Chain:
		w.counts[0] = pm_long_chain(body, r, type, base, allocator)
	case .Opt_First:
		w.counts[0] = pm_wide_answer(body, r, type, allocator)
		w.counts[1] = pm_ns_authority(body, allocator)
		w.opt_at = len(body)
		w.counts[2] = pm_glue(body, r, allocator)
	case .No_Opt:
		w.counts[0] = pm_wide_answer(body, r, type, allocator)
		w.no_opt = true
	case .Huge:
		w.counts[0] = pm_huge(body, r, type, base, allocator)
	case .Rdata_Pointer:
		w.counts = pm_rdata_pointer(body, r, qname, type, base, allocator)
	case .Shouted_Owner:
		w.counts[0] = pm_shouted_owner(body, r, qname, type, allocator)
	}
	return
}

// Records up to about 63000 bytes, for a type whose RDATA may be long.
@(private = "file")
pm_huge :: proc(body: ^[dynamic]u8, r: ^Pg_Rand, type: u16, base: int, allocator: mem.Allocator) -> (count: u16) {
	if !pm_free_form(type) {
		return pm_wide_answer(body, r, type, allocator)
	}
	for base + len(body) < 63000 {
		pm_rr(body, PM_PTR_Q, type, 1, 3600, pm_bytes(r, 2000, allocator), allocator)
		count += 1
	}
	return
}

// A compression pointer to `at` in the message (RFC 1035 section 4.1.4).
@(private = "file")
pm_pointer :: proc(at: int, allocator: mem.Allocator) -> []u8 {
	out := make([]u8, 2, allocator)
	dns.put_be16(out, 0, 0xc000 | u16(at))
	return out
}

@(private = "file")
pm_rdata_pointer :: proc(
	body: ^[dynamic]u8,
	r: ^Pg_Rand,
	qname: []u8,
	type: u16,
	base: int,
	allocator: mem.Allocator,
) -> [3]u16 {
	answers := pm_wide_answer(body, r, type, allocator)
	// "ns" in front of the question where that fits a name, else the question
	// itself.
	target := make([dynamic]u8, 0, 5, allocator)
	if len(qname) + 3 <= PW_MAX_NAME {
		append(&target, 2, 'n', 's')
	}
	append(&target, ..PM_PTR_Q)
	pm_rr(body, PM_PTR_Q, 2, 1, 1800, target[:], allocator)
	at := base + len(body) - len(target)
	pm_rr(body, pm_pointer(at, allocator), 1, 1, 1800, pm_bytes(r, 4, allocator), allocator)
	return {answers, 1, 1}
}

@(private = "file")
pm_shouted_owner :: proc(body: ^[dynamic]u8, r: ^Pg_Rand, qname: []u8, type: u16, allocator: mem.Allocator) -> u16 {
	shouted := make([]u8, len(qname), allocator)
	// Length bytes stop at 63, short of 'a'.
	for b, i in qname {
		shouted[i] = b - 32 if b >= 'a' && b <= 'z' else b
	}
	pm_rr(body, shouted, type, 1, 300, pm_rdata(r, type, allocator), allocator)
	pm_rr(body, PM_PTR_Q, 65534, 1, 300, pm_bytes(r, 20, allocator), allocator)
	pm_rr(body, PM_PTR_Q, type, 1, 300, pm_rdata(r, type, allocator), allocator)
	return 3
}

/*
A DNAME at the question's parent, and what follows from it: the synthesised CNAME
and the target's record, or now and then YXDOMAIN and the DNAME alone, which is
the answer where the substituted name would not fit (RFC 6672 section 2.2).
*/
@(private = "file")
pm_dname :: proc(
	body: ^[dynamic]u8,
	r: ^Pg_Rand,
	qname: []u8,
	type: u16,
	base: int,
	allocator: mem.Allocator,
) -> (
	count: u16,
	rcode: u16,
) {
	label := int(qname[0])
	if label == 0 {
		// The root has no parent.
		return pm_wide_answer(body, r, type, allocator), 0
	}
	elsewhere := pg_encode_name("elsewhere.parity.test.", allocator)
	pm_rr(body, []u8{0xc0, u8(12 + 1 + label)}, 39, 1, 600, elsewhere, allocator)
	if pg_chance(r, 25) {
		return 1, 6
	}
	target := make([dynamic]u8, 0, 1 + label + len(elsewhere), allocator)
	append(&target, ..qname[:1 + label])
	append(&target, ..elsewhere)
	pm_rr(body, PM_PTR_Q, 5, 1, 600, target[:], allocator)
	rdata := pm_aim_pointers(pm_rdata(r, type, allocator), type, base + len(body), allocator)
	pm_rr(body, target[:], type, 1, 600, rdata, allocator)
	return 3, 0
}

/*
`rdata` with the pointers `pm_rdata` aims at the question aimed at `target`
instead: the record's own owner, spelled out where a re-encode will compress it.
The question never moves, so a pointer at it survives a re-encode that copied it
blindly, and proves nothing about the types RFC 1035 section 4.1.4 has
compressed.
*/
@(private)
pm_aim_pointers :: proc(rdata: []u8, qtype: u16, target: int, allocator: mem.Allocator) -> []u8 {
	at, names := 0, 1
	switch qtype {
	case 2, 3, 4, 7, 8, 9, 12, 23, 30: // NS, MD, MF, MB, MG, MR, PTR, NSAP-PTR, NXT
	case 14, 17: // MINFO, RP
		names = 2
	case 15, 18, 21, 36: // MX, AFSDB, RT, KX
		at = 2
	case 24: // SIG
		at = 18
	case 26: // PX
		at, names = 2, 2
	case 33: // SRV
		at = 6
	case 35: // NAPTR: behind its strings, at the end
		at = len(rdata) - 2
	case:
		return rdata
	}
	// A copy: `pm_rdata` answers some types with the shared PM_PTR_Q.
	out := make([]u8, len(rdata), allocator)
	copy(out, rdata)
	for i in 0 ..< names {
		dns.put_be16(out, at + 2 * i, 0xc000 | u16(target))
	}
	return out
}

@(private = "file")
pm_long_chain :: proc(body: ^[dynamic]u8, r: ^Pg_Rand, type: u16, base: int, allocator: mem.Allocator) -> u16 {
	LINKS :: 8
	owner := PM_PTR_Q
	for i in 0 ..< LINKS {
		target := pg_encode_name("hop0.parity.test.", allocator)
		target[4] = '0' + u8(i)
		pm_rr(body, owner, 5, 1, 600, target, allocator)
		owner = pm_pointer(base + len(body) - len(target), allocator)
	}
	pm_rr(body, owner, type, 1, 600, pm_rdata(r, type, allocator), allocator)
	return LINKS + 1
}

// One to three records of the type asked for, about half in their second shape.
@(private)
pm_wide_answer :: proc(body: ^[dynamic]u8, r: ^Pg_Rand, qtype: u16, allocator: mem.Allocator) -> u16 {
	if qtype == 255 {
		return pm_answer(body, r, qtype, allocator)
	}
	count := u16(1 + pg_int(r, 3))
	for _ in 0 ..< count {
		rdata, has := pm_rdata_variant(r, qtype, allocator)
		if !has || pg_chance(r, 50) {
			rdata = pm_rdata(r, qtype, allocator)
		}
		pm_rr(body, PM_PTR_Q, qtype, 1, 300, rdata, allocator)
	}
	return count
}

/*
`opt` as a server with more to say writes it: reserved flag bits set, more
options about the other hop, and the upper half of an extended rcode.
*/
@(private)
pm_wide_opt :: proc(opt: []u8, ext_rcode: u8, allocator: mem.Allocator) -> []u8 {
	OPTIONS := [?]u8 {
		0, 15, 0, 5, 0, 3, 'o', 'l', 'd', // extended error 3, stale answer
		0, 8, 0, 7, 0, 1, 24, 24, 192, 0, 2, // client subnet, scoped
		0, 9, 0, 4, 0, 0, 14, 16, // EXPIRE
		0, 12, 0, 3, 0, 0, 0, // padding
	}
	out := make([dynamic]u8, 0, len(opt) + len(OPTIONS), allocator)
	append(&out, ..opt)
	append(&out, ..OPTIONS[:])
	// Root owner, type and class, then the TTL's extended rcode, version and
	// flags, and RDLENGTH.
	out[5] = ext_rcode
	out[7] |= 0x40
	out[8] |= 0x01
	dns.put_be16(out[:], 9, u16(len(out) - dns.EMPTY_OPT_SIZE))
	return out[:]
}
