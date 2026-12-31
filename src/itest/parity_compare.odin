package itest

import "core:fmt"
import "core:mem"
import "core:slice"
import "core:strings"
import "core:time"
import "elodin:cache"
import "elodin:dns"

/*
Hold elodin's answer against the upstream's and say where they differ.

The rule the comparison enforces is that a forwarding resolver is a pipe: what
came in goes out. Every place elodin is nonetheless entitled to change something
has to be written down here, with the reason, and anything not written down is a
failure. That is deliberate and it is the whole value of the file - a divergence
nobody can name is a divergence nobody decided on, and the way this test earns
its keep is by making someone name it.

Two things the resolver does are outside the comparison rather than allowed
inside it, because for them there is no upstream answer to compare against at
all: a name the sinkhole blocks, and a name a rewrite answers. Both are settled
before an upstream is consulted, and both have cases of their own elsewhere in
this suite.
*/

Parity_Mode :: enum u8 {
	/*
	Compare against the bytes a mock upstream actually put on the wire.

	The strongest form: the reference is not another answer to the same
	question, it is the very message elodin was handed, so any difference is
	elodin's doing and nothing else's.
	*/
	Mock,
	/*
	Compare against a second, byte-identical query put to the same resolver
	directly.

	Weaker, because a real resolver may answer the same question twice in two
	ways, and everything this mode reports has to survive that (see
	`parity_stable_twice`). What it buys is answers no mock would think to
	serve.
	*/
	Live,
}

Parity_Policy :: struct {
	mode: Parity_Mode,
	// Validation is on. It decides whether the AD bit may be set at all and
	// whether DNSSEC records are stripped for a client that did not ask for
	// them.
	dnssec_validation: bool,
	/*
	Hold a TTL to the upstream's exactly.

	True only in the mock mode, and only because that mode earns it: the
	reference there is the very message elodin was handed, so the TTL that comes
	out must be the TTL that went in and any other number is a finding.

	The live mode cannot have this. Its reference is a separate fetch of the
	same name at a slightly different moment, and both sides are serving copies
	that have been counting down since whenever each was taken - so the two
	numbers differ by an amount that says nothing about elodin. Bounding it does
	not help either: a resolver whose cached copy is nearly expired reports a
	handful of seconds where a fresh fetch reports the zone's full TTL, and any
	bound loose enough to admit that is loose enough to admit anything. So the
	live mode names the difference and moves on, and the strict check lives
	where it can actually hold.
	*/
	ttl_exact: bool,
	// The client's transport, which decides whether padding may appear and
	// whether the answer had to fit a datagram.
	transport: Parity_Transport,
	// What the client advertised it could receive, or 512 with no EDNS.
	client_udp_limit: int,
	/*
	`cookies.enabled`: this server hands a cookie to a client that sends one.

	Decides two things. With it on, a client's own eight bytes have to come back
	at the front of the cookie it is handed (RFC 7873 section 5.2.2), or the
	client throws the answer away. With it off this server mints none, so a
	cookie on the answer can only be the upstream's.
	*/
	client_cookies: bool,
	// `cookies.require`: over UDP, a cookie this server did not issue is
	// answered BADCOOKIE before the question is read.
	cookies_required: bool,
	/*
	The cache is on, and so a ttl may be less than the upstream's.

	Two ways, and both are bounded rather than waved through. An answer served
	from the cache has been counting down since it was stored, by at most
	`cache_age` seconds - which the caller knows, because it stored the
	reference at the same moment. And `cache.max_ttl` caps what a client is
	told to hold a record for (`cache.put` in src/cache/cache.odin).

	`cache.negative_ttl` is not in it. It bounds how long the entry lives here
	and is never written into the answer, so the SOA of a denial comes back as
	the upstream sent it, counted down like any other record.
	*/
	cache:     bool,
	cache_age: u32,
}

// RFC 7873 section 4: a client cookie is 8 bytes, and a whole cookie, client
// half and server half, is 16 to 40. Written out rather than taken from
// `elodin:server`, so the comparator does not judge the server by its own numbers.
PC_COOKIE_CLIENT_LEN :: 8
PC_COOKIE_MIN_LEN :: 16
PC_COOKIE_MAX_LEN :: 40

// What a server cookie costs an answer: four bytes of option header, the client
// half, and the 16-byte server half of RFC 9018 section 4.
PC_COOKIE_OPTION :: 4 + PC_COOKIE_CLIENT_LEN + 16

// The shipped `cache.max_ttl`, which no scenario moves.
PARITY_CACHE_MAX_TTL :: cache.DEFAULT_MAX_TTL

Parity_Kind :: enum u8 {
	Parse,
	Identity,
	Header,
	Rcode,
	Question,
	Answer,
	Authority,
	Additional,
	Edns,
}

Parity_Diff :: struct {
	kind:     Parity_Kind,
	what:     string,
	upstream: string,
	elodin:   string,
	// Empty for a failure. Anything else is the written-down reason this
	// difference is the resolver doing its job.
	reason:   string,
}

parity_failed :: proc(diffs: []Parity_Diff) -> bool {
	for d in diffs {
		if d.reason == "" {
			return true
		}
	}
	return false
}

Parity_Compare :: struct {
	diffs:     [dynamic]Parity_Diff,
	allocator: mem.Allocator,
	// The two messages, kept so a failing query can be printed in full without
	// the caller having to carry them alongside.
	reference: []u8,
	answer:    []u8,
	// True when the two messages were the same bytes once the transaction ID
	// and the question's case are set aside. Not required - a re-encoded
	// message can be perfectly faithful - but a run's proportion of them is the
	// quickest read on whether the fast path is still the fast path.
	identical: bool,
}

parity_compare :: proc(
	q: Parity_Query,
	up_wire: []u8,
	el_wire: []u8,
	policy: Parity_Policy,
	allocator := context.temp_allocator,
) -> Parity_Compare {
	c := Parity_Compare {
		diffs     = make([dynamic]Parity_Diff, 0, 8, allocator),
		allocator = allocator,
		reference = up_wire,
		answer    = el_wire,
	}

	up := pw_parse(up_wire, allocator)
	el := pw_parse(el_wire, allocator)
	c.identical = pc_same_but_for_id(up_wire, el_wire)

	if !up.ok || !el.ok {
		pc_parse_diff(&c, up, el)
		return c
	}

	// An upstream reply this server refuses leaves nothing of it to compare:
	// the SERVFAIL in its place is this server's own.
	if what, why := pc_refused(up); what != "" {
		pc_add(&c, .Rcode, what, pc_rcode_text(up.rcode, c.allocator), pc_rcode_text(el.rcode, c.allocator), why)
		pc_own(&c, q, up, el, policy, .Serv_Fail)
		return c
	}
	pc_identity(&c, q, el)
	if pc_stray_opt(el) {
		pc_add(&c, .Edns, "an opt record outside the additional section, or a second one", "-", "present", "")
	}
	dropped := pc_first_dropped(&c, up, el)
	pc_header(&c, q, up, el, policy, dropped)
	pc_records(&c, q, up, el, policy)
	pc_edns(&c, q, up, el, policy, pc_first_dropped(&c, up, el, false))
	return c
}

/*
What about an upstream reply has it answered SERVFAIL rather than handed on, and
why; empty for a reply that is handed on.
*/
@(private = "file")
pc_refused :: proc(up: Pw_Msg) -> (what, why: string) {
	switch {
	case pc_opt_refused(up):
		// Issues #353 and #301: one OPT record, in the additional section,
		// owned by the root.
		return "an upstream reply with a malformed opt record",
			"the upstream's opt record is malformed (RFC 6891 sections 6.1.1 and 6.1.2), so the reply is refused rather than handed on"
	case up.rcode > 0xf:
		return "an upstream reply with an extended rcode",
			"a stub reads the header's four bits alone, and would take an extended rcode (RFC 6891 section 6.1.3) for another one"
	case up.rcode == 0 && !up.aa && pc_referral(up) && !pc_has_soa(up):
		return "an upstream reply that is a referral",
			"a referral says who else to ask, and handed to a stub it reads as the name having no such record (issue #410)"
	}
	return "", ""
}

// With a SOA in the authority section, NS records beside it or not, an empty
// answer is a NODATA (RFC 2308 section 2.2, types 1 and 2).
@(private = "file")
pc_has_soa :: proc(m: Pw_Msg) -> bool {
	for rec in m.authority {
		if rec.type == PC_SOA {
			return true
		}
	}
	return false
}

/*
An answer this server wrote itself, held to what the RFCs ask of any response to
`q`. `rcode` is the one it owes, where the question settles that; an answer with
one is a refusal, so it carries no records and is never cut.
*/
parity_compare_own :: proc(
	q: Parity_Query,
	answer: []u8,
	policy: Parity_Policy,
	rcode: Maybe(dns.Rcode) = nil,
	allocator := context.temp_allocator,
) -> Parity_Compare {
	c := Parity_Compare {
		diffs     = make([dynamic]Parity_Diff, 0, 8, allocator),
		allocator = allocator,
		answer    = answer,
	}
	el := pw_parse(answer, allocator)
	if !el.ok {
		pc_add(&c, .Parse, "elodin's own answer does not parse", "parses", el.err, "")
		return c
	}
	// Nothing upstream to have leaked.
	pc_own(&c, q, {}, el, policy, rcode)
	return c
}

// `up` is the reply the answer stands in for, whose options may not be in it.
@(private = "file")
pc_own :: proc(c: ^Parity_Compare, q: Parity_Query, up, el: Pw_Msg, policy: Parity_Policy, rcode: Maybe(dns.Rcode)) {
	pc_identity(c, q, el)
	pc_flag(c, "qr", true, el.qr, "")
	pc_flag(c, "aa (authoritative answer)", false, el.aa, "")
	pc_flag(c, "rd (recursion desired)", q.rd, el.rd, "")
	pc_flag(c, "ra (recursion available)", true, el.ra, "")
	pc_flag(c, "cd (checking disabled)", q.cd, el.cd, "")
	pc_flag(c, "ad (authenticated data)", false, el.ad, "")
	pc_flag(c, "reserved z bit", false, el.z != 0, "")
	if el.opcode != q.opcode {
		pc_add(c, .Header, "opcode", fmt.aprintf("%d (asked)", q.opcode, allocator = c.allocator), fmt.aprintf("%d", el.opcode, allocator = c.allocator), "")
	}
	if want, owed := rcode.?; owed {
		if el.rcode != u16(want) {
			pc_add(c, .Rcode, "rcode", fmt.aprintf("%s (owed)", pc_rcode_text(u16(want), c.allocator), allocator = c.allocator), pc_rcode_text(el.rcode, c.allocator), "")
		}
		if n := len(el.answer) + len(el.authority) + len(el.additional); n != 0 || el.tc {
			pc_add(c, .Answer, "a refusal carrying records or cut short", "0", fmt.aprintf("%d, tc %v", n, el.tc, allocator = c.allocator), "")
		}
	}
	pc_datagram(c, el, policy)
	if pc_stray_opt(el) {
		pc_add(c, .Edns, "an opt record outside the additional section, or a second one", "-", "present", "")
	}
	// No record dropped to excuse a missing OPT record by.
	pc_edns(c, q, up, el, policy, 0)
	// The client's own options echoed, say: nothing in `up` shows those.
	for o in el.opt.options {
		if !pc_client_mintable(o.code, q, policy) {
			pc_add(c, .Edns, fmt.aprintf("edns option %d, which this server writes to no such client", o.code, allocator = c.allocator), "-", parity_hex(o.data, c.allocator), "")
		}
	}
}

/*
Whether two records are of one RRset: one owner, case aside, type and class,
and for signatures one type covered (RDATA's first two bytes), as the encoder
groups them. With `runs`, as `dns.cap_ttls` reads a run instead: a signature
or an OPT record is never part of one.
*/
@(private = "file")
pc_same_rrset :: proc(a, b: Pw_RR, runs := false) -> bool {
	if runs && (a.type == PC_RRSIG || a.type == PC_OPT) {
		return false
	}
	if a.type != b.type || a.class != b.class {
		return false
	}
	if a.type == PC_RRSIG && (len(a.rdata) < 2 || len(b.rdata) < 2 || a.rdata[0] != b.rdata[0] || a.rdata[1] != b.rdata[1]) {
		return false
	}
	return pw_names_equal_fold(a.name, b.name)
}

// RFC 8767 section 4: a TTL is unsigned, so one with the top bit set is a large
// positive value, held to RFC 2181 section 8's largest, 2^31 - 1.
@(private = "file")
PC_TTL_MAX :: u32(0x7fff_ffff)

// The record types the comparison reads, in the wire's u16.
@(private = "file")
PC_NS :: u16(dns.Type.NS)
@(private = "file")
PC_SOA :: u16(dns.Type.SOA)
@(private = "file")
PC_OPT :: u16(dns.Type.OPT)
@(private = "file")
PC_RRSIG :: u16(dns.Type.RRSIG)

/*
What a record would have cost the message that left it out, in bytes, with
`before` of `el` written.

Its best case - the owner name compressed as far as what stood written allows,
the ten fixed bytes, and the RDATA - because the question every caller is asking
is whether elodin *could* have carried it. Over-estimating would excuse a record
left out with room to spare, which is the thing they are all here to catch.

Both ways, in truth, and the sentence above is the intent rather than a
guarantee.

Under by the owner name, where a record was written with compression already
turned off - which `encode_message` does for the rest of a message once it
has dropped an additional record. That one is not left to the intent:
`pc_missing` charges the full name to a record dropped behind another.

Over by whatever a name inside the RDATA would have compressed to, because
`pw_canonical_rdata` expands those and `w_record` writes them back compressed
for the types that may carry one - NS, MX, PTR, SOA and the rest of
`rdata_name_compressible` - none of which any shape the mock serves puts in an
additional section. Over-charging excuses a record that had room, which is the
quieter way to be wrong and so the one to know about.
*/
@(private = "file")
pc_rr_cost :: proc(rec: Pw_RR, el: Pw_Msg, before := max(int)) -> int {
	return pc_owner_cost(rec.name, el, before) + 10 + len(rec.rdata)
}

/*
A name's labels up to the first suffix already in the message, and a pointer to
that. Glue is where it is more than the pointer: its owner stands in an NS
record ahead of it, or nowhere.
*/
@(private = "file")
pc_owner_cost :: proc(name: []u8, el: Pw_Msg, before: int) -> int {
	for at := 0; at < len(name) && name[at] != 0; at += 1 + int(name[at]) {
		if pc_suffix_written(name[at:], el, before) {
			return at + 2
		}
	}
	return len(name)
}

@(private = "file")
pc_suffix_written :: proc(suffix: []u8, el: Pw_Msg, before: int) -> bool {
	ends :: proc(name, suffix: []u8) -> bool {
		return len(name) >= len(suffix) && pw_names_equal_fold(name[len(name) - len(suffix):], suffix)
	}
	for q in el.question {
		if ends(q.name, suffix) {
			return true
		}
	}
	for section in ([3][]Pw_RR{el.answer, el.authority, el.additional}) {
		for rec in section {
			if rec.start >= before {
				continue
			}
			if ends(rec.name, suffix) {
				return true
			}
			// The types RFC 1035 section 3.3 defines with a name in them, the
			// only ones a name may be compressed in (RFC 3597 section 4).
			switch rec.type {
			case 2, 3, 4, 5, 6, 7, 8, 9, 12, 14, 15:
				// SOA and MINFO hold two, so anywhere rather than at the end.
				for i in 0 ..= len(rec.rdata) - len(suffix) {
					if pw_names_equal_fold(rec.rdata[i:][:len(suffix)], suffix) {
						return true
					}
				}
			}
		}
	}
	return false
}

/*
The first record the upstream sent that elodin did not, in bytes on the wire.

-1 when elodin kept everything. Used to judge a TC bit: truncation is the
protocol working only if there was genuinely no room, and the record that decides
that is this one - the next one that would have been written.

The first rather than the smallest, because a message is truncated by dropping a
tail. Sections come in a fixed order and a record cannot be lifted out of the
middle to make a later one fit, so a small record further down being left out
says nothing; the only question is whether the one at the truncation point would
have gone in.

Costed by `pc_rr_cost`, like every other record whose room is in question.

`with_additional` false leaves the additional section out. `pc_edns` asks it that
way: a missing OPT record is excused only where the answer and authority alone
leave no room for one, and glue left out behind them is judged record by record
in `pc_records`, so counting it here would refuse the excuse to an answer whose
only loss was glue that never fitted either.
*/
@(private = "file")
pc_first_dropped :: proc(c: ^Parity_Compare, up, el: Pw_Msg, with_additional := true) -> int {
	// Matches are consumed as they are found. Without that, a section holding
	// forty copies of one record reads as complete however few of them came
	// back: every upstream copy matches the one elodin kept, and a truncation
	// that dropped thirty-six records looks like a truncation that dropped
	// none.
	next :: proc(c: ^Parity_Compare, el: Pw_Msg, up_recs, el_recs: []Pw_RR) -> int {
		taken := make([]bool, len(el_recs), c.allocator)
		for u in up_recs {
			key := pw_rr_key_folded_no_ttl(u, c.allocator)
			found := false
			for e, i in el_recs {
				if taken[i] {
					continue
				}
				if pw_rr_key_folded_no_ttl(e, c.allocator) == key {
					taken[i] = true
					found = true
					break
				}
			}
			if !found {
				return pc_rr_cost(u, el)
			}
		}
		return -1
	}
	if n := next(c, el, up.answer, el.answer); n >= 0 {
		return n
	}
	if n := next(c, el, up.authority, el.authority); n >= 0 {
		return n
	}
	if !with_additional {
		return -1
	}
	return next(c, el, up.additional, el.additional)
}

@(private = "file")
pc_add :: proc(c: ^Parity_Compare, kind: Parity_Kind, what, upstream, elodin, reason: string) {
	append(
		&c.diffs,
		Parity_Diff {
			kind = kind,
			what = what,
			upstream = upstream,
			elodin = elodin,
			reason = reason,
		},
	)
}

@(private = "file")
pc_parse_diff :: proc(c: ^Parity_Compare, up, el: Pw_Msg) {
	switch {
	case !up.ok && !el.ok:
		// Both unreadable by this walker. Not elodin's doing, and reported so
		// a run full of them is visible rather than counted as agreement.
		pc_add(
			c,
			.Parse,
			"neither message parses",
			up.err,
			el.err,
			"the reference did not parse either, so there is nothing to hold elodin to",
		)
	case !up.ok:
		pc_add(c, .Parse, "the upstream answer does not parse", up.err, "parses", "")
	case:
		pc_add(c, .Parse, "elodin's answer does not parse", "parses", el.err, "")
	}
}

/*
The two properties a client uses to decide an answer is its own.

Not parity - neither is a copy of anything the upstream sent - but checked here
because the parity generator is the only thing in the suite that varies them
together, and a resolver that echoed the question in the wrong case would
otherwise pass every case in this file while every real stub threw its answers
away.
*/
@(private = "file")
pc_identity :: proc(c: ^Parity_Compare, q: Parity_Query, el: Pw_Msg) {
	if el.id != q.id {
		pc_add(
			c,
			.Identity,
			"transaction id",
			fmt.aprintf("%d (asked)", q.id, allocator = c.allocator),
			fmt.aprintf("%d", el.id, allocator = c.allocator),
			"",
		)
	}
	if len(el.question) != 1 {
		pc_add(
			c,
			.Question,
			"question count",
			"1 (asked)",
			fmt.aprintf("%d", len(el.question), allocator = c.allocator),
			"",
		)
		return
	}
	got := el.question[0]
	if !slice.equal(got.name, q.name) {
		pc_add(
			c,
			.Question,
			"question name is not echoed byte for byte",
			pw_name_text(q.name, c.allocator),
			pw_name_text(got.name, c.allocator),
			"",
		)
	}
	if got.type != q.qtype || got.class != q.qclass {
		pc_add(
			c,
			.Question,
			"question type or class",
			fmt.aprintf("TYPE%d CLASS%d", q.qtype, q.qclass, allocator = c.allocator),
			fmt.aprintf("TYPE%d CLASS%d", got.type, got.class, allocator = c.allocator),
			"",
		)
	}
}

@(private = "file")
pc_header :: proc(
	c: ^Parity_Compare,
	q: Parity_Query,
	up, el: Pw_Msg,
	policy: Parity_Policy,
	first_dropped: int,
) {
	pc_flag(c, "qr", true, el.qr, "")
	if up.opcode != el.opcode {
		// Not through `pc_flag`: its two columns are the values, and passing a
		// predicate through them prints "upstream 0, elodin 1" for every
		// mismatch whatever the opcodes were - which is the one thing a reader
		// needs from the line.
		pc_add(
			c,
			.Header,
			"opcode",
			fmt.aprintf("%d", up.opcode, allocator = c.allocator),
			fmt.aprintf("%d", el.opcode, allocator = c.allocator),
			"",
		)
	}

	if up.rcode != el.rcode {
		pc_add(
			c,
			.Rcode,
			"rcode",
			pc_rcode_text(up.rcode, c.allocator),
			pc_rcode_text(el.rcode, c.allocator),
			"",
		)
	}

	// AA and RA are about the responder, so they are judged against this server
	// rather than copied from the upstream (RFC 1035 section 4.1.1): it is never
	// an authority for what it forwards, and it always offers recursion.
	pc_flag(c, "aa (authoritative answer)", false, el.aa, "")
	pc_flag(c, "rd (recursion desired)", q.rd, el.rd, "")
	/*
	CD is judged against the client's query rather than against the upstream's
	answer.

	It is not a field to copy: RFC 4035 section 3.2.2 has a responder echo the
	CD it was asked with, and this server asks its own upstream with CD set when
	it means to validate for itself. So the upstream's CD describes the question
	this server put, and the client's describes the question the client put; the
	only one that belongs in the answer is the client's.
	*/
	pc_flag(c, "cd (checking disabled)", q.cd, el.cd, "")

	if el.z != 0 {
		pc_add(c, .Header, "reserved z bit is set", "0", "1", "")
	}

	if !el.ra && el.rcode != u16(dns.Rcode.Refused) {
		pc_add(c, .Header, "ra (recursion available) is clear", "-", "0", "")
	}

	pc_tc(c, up, el, policy, first_dropped)
	pc_ad(c, q, up, el, policy)
	pc_datagram(c, el, policy)
}

@(private = "file")
pc_datagram :: proc(c: ^Parity_Compare, el: Pw_Msg, policy: Parity_Policy) {
	/*
	A datagram larger than the client can take.

	Not parity - the upstream's answer is as large as it likes - and not
	something any allowance above would notice either: every one of them
	excuses an answer for being *smaller* than the upstream's, and an answer
	that arrived whole in one oversized datagram agrees with the upstream in
	every record. RFC 6891 section 6.2.3 holds a responder to the requestor's
	payload size, and `response_limit` caps it further at
	`server.max_udp_response`; a datagram past either is one the client's
	buffer, or the path to it, drops.
	*/
	if policy.transport == .UDP && el.size > policy.client_udp_limit {
		pc_add(
			c,
			.Header,
			"a udp answer larger than this client's limit",
			fmt.aprintf("%d at most", policy.client_udp_limit, allocator = c.allocator),
			fmt.aprintf("%d", el.size, allocator = c.allocator),
			"",
		)
	}
}

/*
Truncation.

A datagram that will not hold the answer is cut down and marked, which is the
protocol working rather than data being lost: the client retries over TCP and
gets all of it. So TC set here and clear upstream is allowed - but only over UDP,
and only where there was really no room. Anywhere else a set TC bit is an answer
thrown away.

"No room" is judged on what elodin wrote rather than on what arrived, because
the two differ: this server expands the compressed names inside the RDATA of the
older record types (RFC 3597 section 4, and src/dns/rdata_raw.odin), and an
answer that arrived at 1230 bytes can need more than 1232 once those names are
spelled out. So the test is whether the first record left out would have fitted
alongside what was kept. If it would have, the truncation was not forced and the
client is paying for a TCP round trip it did not need.
*/
@(private = "file")
pc_tc :: proc(c: ^Parity_Compare, up, el: Pw_Msg, policy: Parity_Policy, first_dropped: int) {
	if up.tc == el.tc {
		return
	}
	if el.tc && !up.tc {
		if policy.transport == .UDP &&
		   first_dropped >= 0 &&
		   el.size + first_dropped > policy.client_udp_limit {
			// The sizes go in the columns rather than into the reason, so
			// every truncation tallies under one heading in a run's summary
			// instead of each producing a heading of its own.
			pc_add(
				c,
				.Header,
				fmt.aprintf(
					"tc (truncated): %d bytes upstream, %d written, the next record costs %d, and this client's limit is %d",
					up.size,
					el.size,
					first_dropped,
					policy.client_udp_limit,
					allocator = c.allocator,
				),
				"0",
				"1",
				"the answer did not fit the client's datagram, so it is cut and marked for a retry over tcp",
			)
			return
		}
	}
	pc_flag(c, "tc (truncated)", up.tc, el.tc, "")
}

/*
The AD bit.

AD is this server's assertion that it authenticated the data, so like AA and RA
it is a header bit that must not be copied: forwarding an upstream's AD would be
repeating a claim this server did not check. Clearing it is therefore always
allowed and setting it never is.

Two things clear it (`settle_header` in src/server/dnssec.odin): validation being
off, and a client that asked for neither DO nor AD, which RFC 6840 section 5.7
says must not be handed one.
*/
@(private = "file")
pc_ad :: proc(c: ^Parity_Compare, q: Parity_Query, up, el: Pw_Msg, policy: Parity_Policy) {
	// Before the two are held against each other: an upstream's AD copied onto
	// an answer this server did not check agrees with it.
	if el.ad && (!policy.dnssec_validation || q.cd) {
		pc_add(c, .Header, "ad (authenticated data) on an answer this server did not validate", up.ad ? "1" : "0", "1", "")
		return
	}
	if up.ad == el.ad {
		return
	}
	if el.ad && !up.ad {
		/*
		AD is an assertion about work this server did, so setting it where the
		reference did not is not necessarily a copy of anything - in the live
		mode it is this server having validated an answer the reference resolver
		did not vouch for. Both are entitled to their own verdict.

		Only in the live mode, and only with validation on. Against the mock
		there is no validator running, so an AD bit could not have been earned
		and can only have been invented.
		*/
		if policy.mode == .Live && policy.dnssec_validation && (q.do_bit || q.ad) {
			pc_add(
				c,
				.Header,
				"ad (authenticated data)",
				"0",
				"1",
				"this server validated the answer itself; ad is its own verdict and not a copy of the reference resolver's",
			)
			return
		}
		pc_add(c, .Header, "ad (authenticated data)", "0", "1", "")
		return
	}
	reason := "validation is off, so this server has authenticated nothing and may not say it has"
	if policy.dnssec_validation && q.cd {
		/*
		The client disabled checking, so this server validated nothing and
		has no verdict to put in the bit; the upstream's AD is its own claim
		(`settle_header` in src/server/dnssec.odin). A resolver that sets AD
		under CD anyway - AdGuard's does, for data it validated earlier - is
		entitled to, and so is one that does not.
		*/
		reason = "the client set cd, so this server validated nothing and has no verdict of its own to put in the bit (RFC 4035 section 3.2.2)"
	} else if policy.dnssec_validation {
		if q.do_bit || q.ad {
			pc_add(c, .Header, "ad (authenticated data)", "1", "0", "")
			return
		}
		reason = "the client set neither do nor ad, and RFC 6840 section 5.7 says not to hand it an ad bit it did not ask for"
	}
	pc_add(c, .Header, "ad (authenticated data)", "1", "0", reason)
}

@(private = "file")
pc_flag :: proc(c: ^Parity_Compare, what: string, want, got: bool, reason: string) {
	if want == got {
		return
	}
	pc_add(c, .Header, what, want ? "1" : "0", got ? "1" : "0", reason)
}

// --- records ---------------------------------------------------------------

@(private = "file")
pc_records :: proc(
	c: ^Parity_Compare,
	q: Parity_Query,
	up, el: Pw_Msg,
	policy: Parity_Policy,
) {
	pc_section(c, q, .Answer, "answer", up.answer, el.answer, up, el, policy)
	pc_section(c, q, .Authority, "authority", up.authority, el.authority, up, el, policy)
	pc_section(c, q, .Additional, "additional", up.additional, el.additional, up, el, policy)
	// A reply with TC set was cut rather than filled, and a cut may stop inside
	// an RRset: referral glue (RFC 9471 section 3.3) is the case that does.
	if !el.tc {
		pc_whole_rrsets(c, up.additional, el.additional)
	}
}

/*
An RRset in elodin's additional section, in a reply with TC clear, that holds
fewer records than the upstream sent for it: part of a set, which RFC 2181
section 9 has left out whole when it will not fit. The per-record allowance in `pc_missing` excuses a
dropped record that had no room, and a set cut partway drops records that had
none, so it cannot see this; the count can. Never allowed.
*/
@(private = "file")
pc_whole_rrsets :: proc(c: ^Parity_Compare, up_recs, el_recs: []Pw_RR) {
	for rec, i in el_recs {
		// Once per set: at its first record in elodin's section.
		first := true
		for j in 0 ..< i {
			first &&= !pc_same_rrset(el_recs[j], rec)
		}
		if !first {
			continue
		}
		sent, kept := 0, 0
		for u in up_recs {
			sent += 1 if pc_same_rrset(u, rec) else 0
		}
		for e in el_recs {
			kept += 1 if pc_same_rrset(e, rec) else 0
		}
		if kept < sent {
			pc_add(
				c,
				.Additional,
				fmt.aprintf("part of an RRset: %d of its %d records", kept, sent, allocator = c.allocator),
				pw_rr_key(rec, c.allocator),
				"-",
				"",
			)
		}
	}
}

@(private = "file")
pc_section :: proc(
	c: ^Parity_Compare,
	q: Parity_Query,
	kind: Parity_Kind,
	name: string,
	up_recs, el_recs: []Pw_RR,
	up, el: Pw_Msg,
	policy: Parity_Policy,
) {
	taken := make([]bool, len(el_recs), c.allocator)
	/*
	A record and where in the section it was sent.

	The position travels with it because the size arithmetic in `pc_missing`
	is about where in the packing a record would have gone, which its contents
	do not say.
	*/
	Unmatched :: struct {
		rec:   Pw_RR,
		index: int,
	}
	unmatched := make([dynamic]Unmatched, 0, len(up_recs), c.allocator)

	// First pass: records that came back exactly as they were sent, case
	// included. In an untouched answer this is all of them.
	for u, ui in up_recs {
		key := pw_rr_key_no_ttl(u, c.allocator)
		matched := -1
		for e, i in el_recs {
			if taken[i] {
				continue
			}
			if pw_rr_key_no_ttl(e, c.allocator) == key {
				matched = i
				break
			}
		}
		if matched < 0 {
			append(&unmatched, Unmatched{rec = u, index = ui})
			continue
		}
		taken[matched] = true
		pc_ttl(c, kind, name, u, el_recs[matched], up_recs, el_recs, el.ad, policy)
	}

	// Second pass: the same record with a name spelled in a different case.
	// Named rather than folded into the first pass, so a run says how often it
	// happens instead of hiding it.
	for u in unmatched {
		key := pw_rr_key_folded_no_ttl(u.rec, c.allocator)
		matched := -1
		for e, i in el_recs {
			if taken[i] {
				continue
			}
			if pw_rr_key_folded_no_ttl(e, c.allocator) == key {
				matched = i
				break
			}
		}
		if matched < 0 {
			pc_missing(c, q, kind, name, u.rec, u.index, up, el, el_recs, policy)
			continue
		}
		taken[matched] = true
		reason := "the answer was re-encoded and the name compressed against an earlier one, which RFC 1035 section 4.1.4 matches without regard to case, so the earlier spelling is the one written"
		/*
		Served from the cache, the reference is the reply to whichever query
		filled the entry, spelled the way that query spelled its question -
		and the mock writes its names as pointers at the question. The cached
		copy has this client's question written over it, so the same pointers
		now spell this client's case: what the upstream would have sent had it
		been asked this way, which is the reverse of a name being lost.
		*/
		if policy.cache_age > 0 {
			reason = "served from a cache entry another query filled; the names that point at the question follow this client's spelling of it, and names compare without regard to case (RFC 4343)"
		}
		pc_add(
			c,
			kind,
			fmt.aprintf("a name in the %s section came back in a different case", name, allocator = c.allocator),
			pw_rr_key(u.rec, c.allocator),
			pw_rr_key(el_recs[matched], c.allocator),
			reason,
		)
		pc_ttl(c, kind, name, u.rec, el_recs[matched], up_recs, el_recs, el.ad, policy)
	}

	for e, i in el_recs {
		if taken[i] {
			continue
		}
		pc_add(
			c,
			kind,
			fmt.aprintf("a record in the %s section that the upstream did not send", name, allocator = c.allocator),
			"-",
			pw_rr_key(e, c.allocator),
			pc_added_record_allowance(kind, e, policy),
		)
	}
}

/*
A record the upstream sent and elodin did not.

Allowed in exactly six situations, and none of them is "the record looked
unimportant". Their order is not arbitrary: each names a cause, except the last,
which names a consequence and so goes last - see the note on it.
*/
@(private = "file")
pc_missing :: proc(
	c: ^Parity_Compare,
	q: Parity_Query,
	kind: Parity_Kind,
	name: string,
	rec: Pw_RR,
	// Where in the upstream's section this record was sent, which is where in
	// elodin's packing it would have gone.
	index: int,
	up, el: Pw_Msg,
	// What elodin wrote in this same section, for the signature allowance
	// below: a record can only be "the same set signed again" if the set is
	// there to compare it against.
	el_recs: []Pw_RR,
	policy: Parity_Policy,
) {
	what := fmt.aprintf("a record missing from the %s section", name, allocator = c.allocator)

	// Cut to fit a datagram, with TC set so the client comes back over TCP.
	if el.tc && !up.tc && policy.transport == .UDP {
		pc_add(
			c,
			kind,
			what,
			pw_rr_key(rec, c.allocator),
			"-",
			"the answer was cut to fit the client's datagram and tc is set, so the client retries over tcp for the rest",
		)
		return
	}

	// DNSSEC records a client that did not set DO has no use for. Stripped by
	// `strip_dnssec_records` in src/server/dnssec.odin: the validator needed
	// them, this client did not ask for them, and RFC 4035 section 3.2.1 says
	// not to send them unasked.
	if policy.dnssec_validation && !q.do_bit && pc_dnssec_type(rec.type) && rec.type != q.qtype {
		pc_add(
			c,
			kind,
			what,
			pw_rr_key(rec, c.allocator),
			"-",
			"a dnssec record, and this client set neither do nor the type as its question, so RFC 4035 section 3.2.1 says not to send it",
		)
		return
	}

	/*
	A record the validator did not vouch for, on an answer it did vouch for.

	`strip_unauthenticated` in src/dnssec/prune.odin prunes any RRset the
	chain did not cover before the AD bit goes on, so that the bit covers
	everything left. The reference resolver was asked its own question and
	serves what it received; this one serves what it authenticated, and the two
	legitimately differ.

	Live mode only, and only on an answer carrying AD - which is the only
	circumstance in which that pruning runs at all. Against the mock there is no
	validator, so nothing may be pruned and every missing record is a missing
	record.
	*/
	if policy.mode == .Live && policy.dnssec_validation && el.ad {
		pc_add(
			c,
			kind,
			what,
			pw_rr_key(rec, c.allocator),
			"-",
			"this answer carries ad, so what the chain did not cover was pruned before the bit went on it",
		)
		return
	}

	/*
	The upstream signed the same RRset again between the two fetches.

	The same argument the ttl allowance makes, reached by a different road: the
	reference and this answer are two separate fetches, and a zone signed on the
	fly mints a signature per query. Cloudflare's are the ones in reach of the
	generator - `ietf.org` answers with an inception and expiration that move
	with the clock - so the bytes cannot be equal and neither side is wrong.
	Two fetches a second apart came back with windows 53 seconds apart, which is
	what this is.

	Matched on what identifies the RRset rather than on what signs it: the type
	covered, the algorithm, the label count, the original ttl, the key tag and
	the signer are the signature's account of *which set by which key*, and
	those a re-mint keeps. What it is allowed to change is the validity window
	and the signature itself, and nothing else - a record whose covered type or
	signer moved is not the same set signed again, and is still a difference.

	So this cannot hide the thing the section is checked for. An RRSIG elodin
	dropped is still reported: there is nothing in its section carrying the same
	identity for this to find.
	*/
	if policy.mode == .Live && rec.type == PC_RRSIG && pc_signed_again(rec, el_recs) {
		pc_add(
			c,
			kind,
			what,
			pw_rr_key(rec, c.allocator),
			"-",
			"the zone signs on the fly, and the reference and this answer are two separate fetches, so the same rrset came back under a signature minted at a different moment",
		)
		return
	}

	/*
	The zone's serial moved between the two fetches.

	The same two-fetches argument again, for a zone that is edited rather than
	signed on the fly: `com.` bumps its serial every few minutes, and a copy
	this server cached a moment ago carries the serial before the bump. Seen as
	`github.com. DS` with no EDNS, about once in ten live runs.

	Only the serial may differ. The owner, both names and the four timers are
	what a client reads the negative ttl from (RFC 2308 section 5), and a SOA
	whose timers moved is still a difference.
	*/
	if policy.mode == .Live && rec.type == PC_SOA && pc_serial_moved(rec, el_recs) {
		pc_add(
			c,
			kind,
			what,
			pw_rr_key(rec, c.allocator),
			"-",
			"the reference and this answer are two separate fetches, and the zone's serial moved in between",
		)
		return
	}

	/*
	Cut to fit a datagram from the additional section, where no TC bit says so.

	Last of the six, because the others name a cause and this one names a
	consequence. A DNSSEC record a client did not ask for was gone before the
	answer was ever fitted into a datagram, and an answer near the ceiling
	would otherwise tally it here - `parity_tally` groups by reason, and a
	reason that collects other allowances' records is a count nobody can read.

	RFC 2181 section 9: TC is not to be set merely because extra information
	could not be fitted, the results of additional section processing included,
	and the RRSet that will not fit is left out with the bit clear instead.
	`encode_message` in src/dns/encode.odin does exactly that, so unlike the
	allowance above this one has no bit to read and the arithmetic is the whole
	of the evidence.

	Like `pc_tc` it judges on what elodin wrote rather than on what arrived,
	because this server expands the compressed names inside the older types'
	RDATA and an answer that came in under the ceiling can go out over it.
	Unlike `pc_tc` it asks the question of a particular record at a particular
	point, and both halves of that matter, because the additional section is
	not cut but filled as far as it goes: the encoder drops a record that will
	not fit and keeps writing the ones behind it.

	So the cost is this record's RRset's - the encoder leaves an RRset out
	whole, the records of it that fitted with the one that did not - and the
	room is what stood written when that RRset's turn came rather than the
	finished message's length. Not the section's first dropped record:
	`pc_first_dropped`'s figure would judge a whole section by whichever record
	was lost first. The finished length is the high-water mark, and against
	it a record dropped early with room to spare is excused the moment the
	records written after it bring the total near the ceiling. That is the
	data loss this comparison exists to catch, in the one section it is being
	loosened for.

	The ceiling is short of the client's limit by what the OPT record costs,
	which is the room the encoder holds back while it fills the section
	(src/dns/encode.odin, `ceiling = max_size - opt_len`). Without that, a
	record dropped for exactly that reserved room - which is what #281 was
	about - would read as a record dropped for nothing.

	Narrow on four counts, because "additional records may go missing" would
	retire the check on the section glue and the OPT record both live in:

	  - over UDP only, the one transport with a datagram to fit;
	  - only where this record would genuinely not have fitted, so one missing
	    with room to spare is still a finding;
	  - with TC clear, because this reason says "with tc clear" and a message
	    carrying the bit was cut rather than filled. Both sides truncated is
	    the shape that reaches here - one side truncated is the allowance
	    above - and it stays a finding;
	  - not on a referral, which is `omitted_glue_truncates`' exception (RFC
	    9471 section 3.3): glue for a name server inside the zone being
	    delegated is learnable from that reply and nowhere else, so a referral
	    that could not carry it must set TC.

	`pc_referral` is deliberately looser than the encoder's test, which asks
	in addition that the record be an address for a name server named inside
	the zone being delegated. Narrowing it that far would be this comparison
	repeating the rule it is here to check, and a judge that copies the
	implementation cannot catch the implementation being wrong. What the
	looseness costs is a finding on a referral that dropped additional data of
	another kind, which no shape the mock serves produces - and a finding is
	the direction to be wrong in.

	A missing OPT record does not reach here at all: `pw_parse` lifts it out of
	the section into `Pw_Msg.opt`, where `pc_edns` holds it to its own rule.
	*/
	if kind == .Additional && policy.transport == .UDP && !el.tc && !pc_referral(el) {
		// Costed inside the guard rather than beside it: `index` is an index
		// into this section, and `pc_written_before` walks the additional one.
		// From where this record's RRset began, which is where the encoder
		// took it back to.
		start := index
		for start > 0 && pc_same_rrset(up.additional[start - 1], rec) {
			start -= 1
		}
		written, after_a_drop := pc_written_before(c, start, up, el)
		/*
		Costed with its owner name written out where a record ahead of it in
		this section was dropped: `encode_message` turns compression off at
		the first drop and leaves it off, so everything behind that one really
		does carry its name in full. The mock's two glue records are exactly
		that shape - both owned by ns1.parity.test., fifteen bytes apart on
		whether the pointer was available - and charging the second of them a
		pointer it never got would read a record that did not fit as one that
		did, which is a run failing on something nobody did wrong.
		*/
		cost := 0
		for i := start; i < len(up.additional) && pc_same_rrset(up.additional[i], rec); i += 1 {
			member := up.additional[i]
			switch {
			case after_a_drop:
				cost += len(member.name) + 10 + len(member.rdata)
			case i > start:
				// Behind the first of its RRset, which wrote the owner.
				cost += 2 + 10 + len(member.rdata)
			case:
				cost += pc_rr_cost(member, el, written)
			}
		}
		/*
		The room the encoder was holding back at this point, which is the OPT
		record's only while the OPT record is still to come: it reserves that
		room while filling the section and stops once the record is written
		(src/dns/encode.odin, `!opt_written`). An upstream that put its OPT
		record ahead of its glue is re-encoded in that order, and there the
		ceiling for the glue behind it is the whole datagram.
		*/
		owed := 0
		if el.opt.present && el.opt.start >= written {
			owed = pc_opt_cost(el)
		}
		if written + cost > policy.client_udp_limit - owed {
			pc_add(
				c,
				kind,
				fmt.aprintf(
					"%s: %d bytes stood written, the record costs %d, and this client's limit is %d less the %d the opt record is owed",
					what,
					written,
					cost,
					policy.client_udp_limit,
					owed,
					allocator = c.allocator,
				),
				pw_rr_key(rec, c.allocator),
				"-",
				"additional data that did not fit the client's datagram, which RFC 2181 section 9 has left out with tc clear",
			)
			return
		}
	}

	pc_add(c, kind, what, pw_rr_key(rec, c.allocator), "-", "")
}

/*
Whether this answer is a delegation rather than an answer.

The shape RFC 9471 section 3.3 is about, and the encoder's own reading of it
(`omitted_glue_truncates`): nothing in the answer section and a name server
named in the authority section. An answer section with records in it settles
the question, and so does an empty one over a SOA - a NODATA or an NXDOMAIN
is not a delegation, and additional data it could not fit is ordinary
additional data.
*/
@(private = "file")
pc_referral :: proc(m: Pw_Msg) -> bool {
	if len(m.answer) != 0 {
		return false
	}
	for ns in m.authority {
		if ns.type == PC_NS {
			return true
		}
	}
	return false
}

/*
How much of the datagram stood written when a record the upstream sent at
`index` would have been written.

Elodin fills the additional section in the order it was given and leaves out
what will not fit, so its section is the upstream's with records removed, and
the record it wrote next after a drop began exactly where the dropped one
would have. That record's offset is therefore the answer; where nothing was
written after the drop, it is wherever the OPT record itself begins, read off
the wire rather than assumed to be the end of the message - a reply whose
upstream wrote the OPT record ahead of its glue is re-encoded in the order it
was decoded, and taking the message's end for the record's position there
would overstate the room by everything written after it.

One thing makes that reading wrong, and it falls back to the finished length
less the OPT record: a section holding a record elodin minted is not the upstream's
with records removed, so the order says nothing about where anything stood.
The fallback is as if the drop had happened at the very end, the most
permissive reading of it, so a fallback can only ever excuse and never
accuse.
*/
@(private = "file")
pc_written_before :: proc(
	c: ^Parity_Compare,
	index: int,
	up, el: Pw_Msg,
) -> (
	written: int,
	after_a_drop: bool,
) {
	// Walked in order: each of elodin's records is the next upstream record
	// that was not dropped, so the count of matches made before `index` is
	// the count of records it wrote before the drop, and any upstream record
	// before `index` that made no match is a record dropped before this one.
	kept := 0
	seen := 0
	for u, i in up.additional {
		if i >= index && seen >= len(el.additional) {
			break
		}
		if seen < len(el.additional) &&
		   pw_rr_key_folded_no_ttl(u, c.allocator) ==
			   pw_rr_key_folded_no_ttl(el.additional[seen], c.allocator) {
			seen += 1
			if i < index {
				kept += 1
			}
			continue
		}
		if i < index {
			after_a_drop = true
		}
	}
	if seen != len(el.additional) {
		return pc_additional_end(el), after_a_drop
	}
	if kept < len(el.additional) {
		return el.additional[kept].start, after_a_drop
	}
	return pc_additional_end(el), after_a_drop
}

/*
Where elodin's additional section ended.

The OPT record is the landmark only where the encoder left it last, which is
where it appends one of its own - a message that carries the upstream's in
some other position is re-encoded in that position, and there the section
ended at the end of the message like any other.
*/
@(private = "file")
pc_additional_end :: proc(m: Pw_Msg) -> int {
	if m.opt.present && m.opt.start + pc_opt_cost(m) == m.size {
		return m.opt.start
	}
	return m.size
}


/*
What elodin's OPT record costs on the wire, or zero where it has none.

The room `encode_message` holds back while it fills the additional section,
worked out the way `dns.opt_wire_len` works it out for elodin's own record,
which is the root's and holds an option list: the root owner name, the fixed ten
bytes, the RDLENGTH, and four bytes of header per option.
*/
@(private = "file")
pc_opt_cost :: proc(m: Pw_Msg) -> int {
	if !m.opt.present {
		return 0
	}
	n := dns.EMPTY_OPT_SIZE
	for o in m.opt.options {
		n += 4 + len(o.data)
	}
	return n
}

/*
Why a record elodin sent and the reference did not may nonetheless be genuine.

In the mock mode: never. The reference there is the message elodin was handed,
so a record that is not in it is a record from nowhere, and that is the failure
this whole file exists to find.

The live mode cannot be that strict, and the reason is not slack. Its reference
is what the resolver returned to *the client's* query; what elodin asked was its
own question, and a validating resolver asks with DO set for the proof it needs
whether or not the client wanted it. So the proof can be here and absent there.
The allowance is confined to exactly the records a proof is made of - anything
else appearing out of nowhere still fails, in either mode.
*/
@(private = "file")
pc_added_record_allowance :: proc(
	kind: Parity_Kind,
	rec: Pw_RR,
	policy: Parity_Policy,
) -> string {
	// Without validation this server forwards the client's DO as it was, so
	// the proof it would have asked for is not a reason for anything.
	if policy.mode != .Live || !policy.dnssec_validation {
		return ""
	}
	if pc_dnssec_type(rec.type) {
		return "a dnssec record: this server asked its upstream with do set so it could validate, and the reference query did not have to"
	}
	if kind == .Authority && rec.type == PC_SOA {
		return "the soa that anchors a denial of existence, which comes back with the proof this server asked for"
	}
	return ""
}

/*
Whether elodin's own section carries this signature's RRset, signed again.

The identity fields of RFC 4034 section 3.1: type covered, algorithm, labels and
original ttl are the first eight bytes of the RDATA, the key tag is the two at
offset sixteen, and the signer's name follows at eighteen, uncompressed
(section 3.1.7) - so it can be walked and compared where it stands. The eight
bytes between them are the expiration and the inception, and everything past the
signer is the signature; those are what a re-mint is allowed to move.
*/
@(private = "file")
pc_signed_again :: proc(rec: Pw_RR, el_recs: []Pw_RR) -> bool {
	for e in el_recs {
		if e.type != rec.type || e.class != rec.class {
			continue
		}
		if !pw_names_equal_fold(e.name, rec.name) {
			continue
		}
		if pc_same_signed_set(rec.rdata, e.rdata) {
			return true
		}
	}
	return false
}

// Whether elodin's section has this SOA with only the serial changed: RFC 1035
// section 3.3.13 lays it out as two names, then serial and four timers.
@(private = "file")
pc_serial_moved :: proc(rec: Pw_RR, el_recs: []Pw_RR) -> bool {
	a := rec.rdata
	a_mname, a_ok := pw_name_end(a, 0)
	a_end, a_ok2 := pw_name_end(a, a_mname)
	if !a_ok || !a_ok2 || len(a) != a_end + 20 {
		return false
	}
	for e in el_recs {
		b := e.rdata
		if e.type != rec.type || e.class != rec.class || len(b) != len(a) {
			continue
		}
		if !pw_names_equal_fold(e.name, rec.name) {
			continue
		}
		b_mname, b_ok := pw_name_end(b, 0)
		if !b_ok || b_mname != a_mname {
			continue
		}
		if pw_names_equal_fold(a[:a_end], b[:a_end]) && slice.equal(a[a_end + 4:], b[a_end + 4:]) {
			return true
		}
	}
	return false
}

@(private = "file")
pc_same_signed_set :: proc(a, b: []u8) -> bool {
	// Eight fixed bytes, eight of validity, two of key tag, then the signer.
	if len(a) < 18 || len(b) < 18 {
		return false
	}
	/*
	And the same length, which is the whole of what is left to check.

	Everything past the signer is the signature, and a key signing the same set
	again produces one of exactly the same size - the algorithm and the modulus
	decide it, not the moment. Without this the allowance would excuse an RRSIG
	whose signature came back truncated or empty, and `pc_added_record_allowance`
	already excuses every dnssec record on the other side of the comparison, so
	between them a mangled signature would pass through the gate unnamed. What
	this does not check is the signature's content, which no comparison here
	could: two mints over the same set differ in every byte of it.
	*/
	if len(a) != len(b) {
		return false
	}
	if !slice.equal(a[:8], b[:8]) || !slice.equal(a[16:18], b[16:18]) {
		return false
	}
	a_end, a_ok := pw_name_end(a, 18)
	b_end, b_ok := pw_name_end(b, 18)
	if !a_ok || !b_ok {
		return false
	}
	return pw_names_equal_fold(a[18:a_end], b[18:b_end])
}

@(private = "file")
pc_dnssec_type :: proc(t: u16) -> bool {
	#partial switch dns.Type(t) {
	case .RRSIG, .NSEC, .NSEC3, .NSEC3PARAM, .DNSKEY, .DS:
		return true
	}
	return false
}

/*
The lowest TTL among the records of `u`'s RRset in the section `recs` holds,
as `dns.cap_ttls` reads one: the run of records next to each other with one
owner (case aside), type and class, RRSIG and OPT never part of one, each TTL read
as RFC 8767 section 4 reads it (`PC_TTL_MAX`), here rather than through the
server's own `dns.sane_ttl`, which is the code under judgement. `grouped` is false for a record alone in its run. For
an RRSIG, the lowest of the run it follows and covers, which `cap_ttls` holds
it to.
*/
@(private = "file")
pc_rrset_lowest_ttl :: proc(u: Pw_RR, recs: []Pw_RR) -> (lowest: u32, grouped: bool) {
	for r, i in recs {
		if r.start != u.start {
			continue
		}
		first, last := i, i
		for first > 0 && pc_same_rrset(recs[first - 1], r, runs = true) {
			first -= 1
		}
		for last + 1 < len(recs) && pc_same_rrset(recs[last + 1], r, runs = true) {
			last += 1
		}
		// An RRSIG takes the run just before it (past any other RRSIGs) when it
		// covers that run's type on its owner (RFC 4034 section 3).
		if r.type == PC_RRSIG {
			if len(r.rdata) < 2 {
				return 0, false
			}
			covered := u16(r.rdata[0]) << 8 | u16(r.rdata[1])
			k := i - 1
			for k >= 0 && recs[k].type == PC_RRSIG {
				k -= 1
			}
			if k < 0 || recs[k].type != covered || recs[k].class != r.class || !pw_names_equal_fold(recs[k].name, r.name) {
				return 0, false
			}
			first, last = k, k
			for first > 0 && pc_same_rrset(recs[first - 1], recs[k], runs = true) {
				first -= 1
			}
		} else if first == last {
			return 0, false
		}
		lowest = max(u32)
		for k in first ..= last {
			lowest = min(lowest, recs[k].ttl, PC_TTL_MAX)
		}
		return lowest, true
	}
	return 0, false
}

@(private = "file")
pc_ttl :: proc(
	c: ^Parity_Compare,
	kind: Parity_Kind,
	name: string,
	u, e: Pw_RR,
	up_recs, el_recs: []Pw_RR,
	ad: bool,
	policy: Parity_Policy,
) {
	if u.ttl == e.ttl {
		return
	}
	reason := ""
	// The record's RRset as elodin hands it on: every member at the lowest TTL
	// of its run (RFC 2181 section 5.2, `dns.cap_ttls`). Read against that
	// figure from here on, where the run has a lower one than this record.
	// What the checks below read; `u` stays the upstream's own, as reported.
	ref := u
	if lowest, grouped := pc_rrset_lowest_ttl(u, up_recs); grouped && lowest < u.ttl {
		ref.ttl = lowest
		if e.ttl == lowest {
			reason = "an RRset that arrives with TTLs not all equal leaves with its lowest (RFC 2181 section 5.2)"
		}
		if reason == "" && policy.cache {
			if cached := pc_cached_ttl(ref, e, policy); cached != "" {
				reason = fmt.aprintf("its RRset's lowest TTL (RFC 2181 section 5.2), and %s", cached, allocator = c.allocator)
			}
		}
	}
	if reason == "" && policy.dnssec_validation && ad {
		reason = pc_signed_ttl(ref, e, up_recs, el_recs, policy)
	}
	if reason == "" {
		reason = pc_lapsing_ttl(c, ref, e, policy)
	}
	if reason == "" && !policy.cache && ref.ttl > dns.TTL_CAP && e.ttl == dns.TTL_CAP {
		reason = "with the cache off, a ttl is capped at dns.TTL_CAP, seven days (RFC 8767 section 4)"
	}
	if reason == "" {
		if policy.cache {
			reason = pc_cached_ttl(ref, e, policy)
		} else if !policy.ttl_exact {
			// See `Parity_Policy.ttl_exact`.
			reason = "the reference and this answer are two separate fetches, so their ttls have been counting down since two different moments"
		}
	}
	pc_add(
		c,
		kind,
		fmt.aprintf(
			"a ttl in the %s section for %s",
			name,
			pw_name_text(u.name, c.allocator),
			allocator = c.allocator,
		),
		fmt.aprintf("%d", u.ttl, allocator = c.allocator),
		fmt.aprintf("%d", e.ttl, allocator = c.allocator),
		reason,
	)
}

/*
Why a ttl the cache had its hands on may differ from the upstream's, or empty
where it may not.

The ceiling is the upstream's ttl capped by `cache.max_ttl`, which the cache
writes into what it stores. Below that, an answer served from the cache may be
up to `cache_age` seconds lower, and never higher. So a ttl that grew, or one
that fell further than the entry has existed, is still a finding.
*/
@(private = "file")
pc_cached_ttl :: proc(u, e: Pw_RR, policy: Parity_Policy) -> string {
	ceiling := min(u.ttl, PARITY_CACHE_MAX_TTL)
	if e.ttl > ceiling || e.ttl + policy.cache_age < ceiling {
		return ""
	}
	if e.ttl == ceiling {
		return "cache.max_ttl caps how long a client is told to hold a record"
	}
	return "served from the cache, which counts a ttl down by the time the entry has been held"
}

/*
Why a validated RRset may come back with less ttl than the upstream gave it, or
empty where it may not.

RFC 4035 section 5.3.3: a validator serves an authenticated RRset, and its
RRSIG, with no more than the RRSIG's Original TTL or the seconds left before it
expires (`authenticated_only` in src/dnssec/prune.odin). The TTL field is the
one part no signature covers, so an upstream's number above that is one elodin
is required to lower. Bounded like the cache's allowance: the ceiling is the
upstream's ttl under the signature's and `cache.max_ttl`, and the answer may sit
below it by no more than the cache has held it, plus a second either side for
the clock the expiration is read against.

Which signature verified is elodin's to know, not the answer's: a set
mid-rollover carries one per algorithm, each with its own ceiling. So the answer
may sit as high as the most generous of them and as low as the least. And the
whole set goes out as one TTL, the least the upstream gave any of its records or
signatures, so the floor reaches down to that too.
*/
@(private = "file")
pc_signed_ttl :: proc(u, e: Pw_RR, up_recs, el_recs: []Pw_RR, policy: Parity_Policy) -> string {
	covered := e.type
	if e.type == PC_RRSIG && len(e.rdata) >= 2 {
		covered = pw_u16(e.rdata, 0)
	}
	now := u32(time.time_to_unix(time.now())) // lint:allow wall-clock: an RRSIG validity window is an instant on it
	lo, hi := max(u32), u32(0)
	for r in el_recs {
		if r.type != PC_RRSIG || r.class != e.class || len(r.rdata) < 12 || !pw_names_equal_fold(r.name, e.name) {
			continue
		}
		if pw_u16(r.rdata, 0) != covered {
			continue
		}
		expiration := pw_u32(r.rdata, 8)
		signed := min(pw_u32(r.rdata, 4), expiration - now if i32(expiration - now) > 0 else 0)
		lo, hi = min(lo, signed), max(hi, signed)
	}
	// Nothing in elodin's answer signs it, so nothing here explains it.
	if hi == 0 && lo == max(u32) {
		return ""
	}
	received := u.ttl
	for r in up_recs {
		if r.class != e.class || !pw_names_equal_fold(r.name, e.name) {
			continue
		}
		if r.type == covered || (r.type == PC_RRSIG && len(r.rdata) >= 2 && pw_u16(r.rdata, 0) == covered) {
			received = min(received, r.ttl)
		}
	}
	lo = min(lo, received)
	if lo >= u.ttl {
		return ""
	}
	limit := min(u.ttl, PARITY_CACHE_MAX_TTL) if policy.cache else u.ttl
	if e.ttl > min(limit, hi) + 1 || e.ttl + policy.cache_age + 1 < min(limit, lo) {
		return ""
	}
	return "a validated rrset and its rrsig go out with one ttl, no more than any received, the rrsig's original ttl or the time left before it expires (RFC 4035 section 5.3.3)"
}

/*
Why a ttl may come back lower because an RRSIG in the message expires sooner,
or empty where it may not.

RFC 4034 section 3.1.5: an RRSIG "MUST NOT be used for authentication after
the expiration date", and no copy elodin hands out - forwarded, cached or stale
- tells a client to hold the message past its first RRSIG's (issue #165;
`dns.signatures_lapse`, read here off the reference's own bytes). Validated or
not: the generator's signatures carry whatever expiration their RDATA happens
to, which is often one already behind the clock and so a ttl of zero.

Bounded like the cache's allowance. The ceiling is the upstream's ttl under the
time the signatures have left - elodin read that a moment before this did, so
the answer may sit up to two seconds above - and below it by no more than the
cache has held it.
*/
@(private = "file")
pc_lapsing_ttl :: proc(c: ^Parity_Compare, u, e: Pw_RR, policy: Parity_Policy) -> string {
	left, signed := dns.signatures_lapse(c.reference, u32(time.time_to_unix(time.now()))) // lint:allow wall-clock: an RRSIG validity window is an instant on it
	if !signed || left >= u.ttl {
		return ""
	}
	ceiling := min(u.ttl, PARITY_CACHE_MAX_TTL) if policy.cache else min(u.ttl, dns.TTL_CAP)
	ceiling = min(ceiling, left)
	if e.ttl > ceiling + 2 || e.ttl + policy.cache_age + 1 < ceiling {
		return ""
	}
	return "an rrsig in the message expires sooner, and no copy is told to hold it past that (RFC 4034 section 3.1.5)"
}

// --- edns ------------------------------------------------------------------

// A record of type OPT in the answer or authority section, or a second one in
// additional - each a record `find_opt_span` does not see.
pc_stray_opt :: proc(m: Pw_Msg) -> bool {
	for section in ([][]Pw_RR{m.answer, m.authority}) {
		for rec in section {
			if rec.type == PC_OPT {
				return true
			}
		}
	}
	return m.opt.duplicate
}

// An OPT record elodin refuses an upstream reply for: one `pc_stray_opt` finds,
// one whose options do not parse, or one owned by a name other than the root.
pc_opt_refused :: proc(m: Pw_Msg) -> bool {
	return pc_stray_opt(m) || m.opt.malformed || (m.opt.present && !m.opt.root)
}

@(private = "file")
pc_edns :: proc(
	c: ^Parity_Compare,
	q: Parity_Query,
	up, el: Pw_Msg,
	policy: Parity_Policy,
	first_dropped: int,
) {
	if !q.edns {
		// A client that sent no OPT must get none back (RFC 6891 section 6.1.1).
		// The upstream may well have sent one, because this server speaks EDNS
		// upstream whatever the client did.
		if el.opt.present {
			pc_add(c, .Edns, "an opt record for a client that sent none", "-", "present", "")
		}
		return
	}
	if !el.opt.present {
		/*
		An answer with no room for the record, kept whole instead.

		`match_client_opt` in src/server/resolver.odin abandons a mint that will
		not fit rather than dropping records to make room: a client that asked
		with EDNS and gets a complete answer without an OPT record is better off
		than one sent to TCP for the same records plus eleven bytes. Measured
		there, on a 504-byte answer against a 512-byte client.

		Held to exactly that. The record has to have been genuinely impossible -
		a bare OPT is eleven bytes and there is no room even for that - nothing
		may have been dropped from the answer, and the rcode has to be one the
		header can state on its own. An rcode of 16 or more keeps its top half
		in that record and nowhere else (RFC 6891 section 6.1.3), so an answer
		that loses it states a different rcode, and `opt_holds_extended_rcode`
		is what forces the record to stay.
		*/
		if first_dropped < 0 && el.rcode <= 0xf && el.size + dns.EMPTY_OPT_SIZE > policy.client_udp_limit {
			pc_add(
				c,
				.Edns,
				fmt.aprintf(
					"no opt record: %d bytes written and the limit is %d, so the eleven a bare one costs were not there",
					el.size,
					policy.client_udp_limit,
					allocator = c.allocator,
				),
				"present",
				"-",
				"the answer was kept whole rather than cut to make room for an opt record the client would have got instead of its records",
			)
			return
		}
		pc_add(c, .Edns, "no opt record for a client that sent one", "present", "-", "")
		return
	}
	if !el.opt.root {
		pc_add(c, .Edns, "the opt record's owner name is not root", ".", "not .", "")
	}
	if el.opt.version != 0 {
		pc_add(
			c,
			.Edns,
			"opt version",
			"0",
			fmt.aprintf("%d", el.opt.version, allocator = c.allocator),
			"",
		)
	}
	if el.opt.malformed {
		pc_add(c, .Edns, "elodin's opt rdata is not a well-formed option list", "-", "malformed", "")
	}

	// The payload size in a response is this server saying what it can receive,
	// not a copy of what the upstream said it could, so it is not compared.
	pc_opt_flags(c, q, el)
	pc_opt_contents(c, q, up, el, policy)
	pc_client_cookie(c, q, el, policy)
}

/*
The cookie a client is handed, held to the client's side of the exchange.

Not parity: the upstream's cookie belongs to the other hop and `pc_opt_contents`
is what keeps it from crossing. This is the half nothing else checks - that a
client which sent a cookie gets its own eight bytes back at the front of one
(RFC 7873 section 5.2.2), since a cookie with any other client half is one the
client discards along with the answer it came on. With cookies off there is no
cookie to hand out, and one on the answer is a leak `pc_client_mintable` already
reports.
*/
@(private = "file")
pc_client_cookie :: proc(c: ^Parity_Compare, q: Parity_Query, el: Pw_Msg, policy: Parity_Policy) {
	if !policy.client_cookies {
		// `pc_opt_contents` catches the upstream's cookie crossing, but only
		// where the upstream sent one - and with `cookies.upstream` off too it
		// has none to send. A cookie here is then this server minting one it
		// was configured not to.
		if got, found := pw_option(el.opt.options, u16(dns.EDNS_Option_Code.Cookie)); found {
			pc_add(c, .Edns, "a cookie on the answer with cookies off", "-", parity_hex(got, c.allocator), "")
		}
		return
	}
	// No option or a short one alike: nothing to compare a client half against.
	sent, _ := pw_option(q.options, u16(dns.EDNS_Option_Code.Cookie)) // lint:allow absent reads as empty, which the length check refuses
	if len(sent) < PC_COOKIE_CLIENT_LEN {
		return
	}
	got, found := pw_option(el.opt.options, u16(dns.EDNS_Option_Code.Cookie))
	if !found {
		/*
		The one answer a cookie is left off: a datagram without room for the
		twenty-eight bytes it adds (`attach_cookie`, and
		src/server/cookie_fit_test.odin for the argument). Either the answer
		fitted and goes whole rather than cut for the cookie, or it was already
		cut for its own size and the client is on its way to TCP, where it gets
		one. Held to that - over UDP, and a cookie that genuinely would not have
		fitted in what was written.
		*/
		if policy.transport == .UDP && el.size + PC_COOKIE_OPTION > policy.client_udp_limit {
			pc_add(
				c,
				.Edns,
				fmt.aprintf(
					"no cookie: %d bytes written, the cookie costs %d, and this client's limit is %d",
					el.size,
					PC_COOKIE_OPTION,
					policy.client_udp_limit,
					allocator = c.allocator,
				),
				parity_hex(sent[:PC_COOKIE_CLIENT_LEN], c.allocator),
				"-",
				"the cookie did not fit the client's datagram behind what was written, so it was left off rather than records dropped for it",
			)
			return
		}
		pc_add(c, .Edns, "no cookie for a client that sent one", parity_hex(sent[:PC_COOKIE_CLIENT_LEN], c.allocator), "-", "")
		return
	}
	if !pc_cookie_echoes(got, sent) {
		pc_add(
			c,
			.Edns,
			"the cookie does not carry the client's own eight bytes at its front",
			parity_hex(sent[:PC_COOKIE_CLIENT_LEN], c.allocator),
			parity_hex(got, c.allocator),
			"",
		)
	}
}

@(private = "file")
pc_opt_contents :: proc(c: ^Parity_Compare, q: Parity_Query, up, el: Pw_Msg, policy: Parity_Policy) {
	/*
	The one part of the answer that is not held to parity, and is held to the
	opposite.

	RFC 6891 section 6.1.1 forbids caching or forwarding an OPT record, so the
	record the client reads is this server's own statement rather than a copy of
	anything. Everything written inside it describes an exchange the client was
	not part of - an NSID naming the instance that answered upstream, an ECS
	echo of a subnet this server chose on the client's behalf, a cookie
	belonging to the other hop - and none of it may cross.

	So the rule reverses here: an option of the upstream's that reached the
	client is the failure. What elodin wrote for itself - its own cookie, its
	own extended error, the padding an encrypted transport needs - is its own,
	and is not compared against the upstream's list at all.

	`normalise_client_opt` in src/server/resolver.odin is the code this mirrors,
	and the argument for each field is written out there.
	*/
	for u in up.opt.options {
		for e in el.opt.options {
			if e.code != u.code {
				continue
			}
			/*
			A code this server would not have written into *this* answer has no
			business being here at all, whatever it now says.

			Byte equality is not the test: an option can cross
			half-rewritten and still be the upstream's. For a code this server
			never mints, the code appearing on both sides is the finding, and
			comparing the values would only ask whether the leak was tidy.

			Asked of the answer rather than of the code, because two of the
			mintable ones are minted under conditions rather than always - see
			`pc_client_mintable`. A blanket exemption for the code would retire
			the check on every transport where this server writes nothing, which
			is most of them for the keepalive: a leak on a UDP answer would then
			read as this server's own option and pass in silence.
			*/
			if !pc_client_mintable(u.code, q, policy) {
				pc_add(
					c,
					.Edns,
					fmt.aprintf(
						"edns option %d written by the upstream reached the client",
						u.code,
						allocator = c.allocator,
					),
					parity_hex(u.data, c.allocator),
					parity_hex(e.data, c.allocator),
					"",
				)
				break
			}
			/*
			Padding carries no evidence in its value at all.

			RFC 7830 section 3 defines its content as zeros, so the upstream's
			padding and this server's are byte-identical whenever their lengths
			happen to match - which would report a copy on every DoT or DoH
			answer where both hops padded to the same block. There is nothing
			for a comparison to learn from it in either direction.
			*/
			if u.code == u16(dns.EDNS_Option_Code.Padding) {
				break
			}
			/*
			The keepalive timeout carries evidence in one mode and not the
			other, which is the `ttl_exact` split.

			It is two octets of an idle timeout. In the live mode both ends
			chose theirs independently and ten seconds is the way to bet, so the
			same bytes on both sides says nothing - the same coincidence padding
			has, arrived at from the other direction. In the mock mode the
			upstream's value is not a coincidence at all: `pm_opt` states one
			second where `parity_scenario_config` pins ten, so the two can only agree if
			one of them is the other. That is the only reading under which this
			option can be caught crossing on a transport where elodin mints one
			of its own, and it is free.
			*/
			if u.code == u16(dns.EDNS_Option_Code.TCP_Keepalive) && policy.mode != .Mock {
				break
			}
			/*
			For the other two, the same bytes on both sides is a copy rather
			than a coincidence. Two servers can independently reach the same
			extended-error info-code, which is why the text is part of the
			test and the info-code alone is not. The stability check in
			cases_parity.odin goes the other way, for the opposite reason.
			*/
			if slice.equal(e.data, u.data) {
				pc_add(
					c,
					.Edns,
					fmt.aprintf(
						"edns option %d came back with the upstream's own value",
						u.code,
						allocator = c.allocator,
					),
					parity_hex(u.data, c.allocator),
					parity_hex(e.data, c.allocator),
					"",
				)
				break
			}
			/*
			And a cookie is checked a third way, because it is the one that can
			cross in half. RFC 7873 section 5.3 splits it into eight bytes the
			client chose and a server half behind them; this server writes its
			own client half over the upstream's, so the two differ as whole
			values while the upstream's server cookie - the secret half - is
			still sitting behind it.
			*/
			if u.code == u16(dns.EDNS_Option_Code.Cookie) && len(u.data) > PC_COOKIE_CLIENT_LEN && len(e.data) > PC_COOKIE_CLIENT_LEN &&
			   slice.equal(u.data[PC_COOKIE_CLIENT_LEN:], e.data[PC_COOKIE_CLIENT_LEN:]) {
				pc_add(
					c,
					.Edns,
					"the upstream's server cookie reached the client behind a rewritten client half",
					parity_hex(u.data, c.allocator),
					parity_hex(e.data, c.allocator),
					"",
				)
				break
			}
		}
	}
}

/*
Whether this server could have written `code` into the answer to *this* query of
its own accord.

Everything else in a client's OPT record can only have come from the upstream,
which is what makes its presence enough to report without reading its value.
Kept as a list rather than inferred, so that the next one to start being minted
is a line somebody adds here deliberately.

Two of them are hop-by-hop rather than answers to anything the upstream was
asked: the keepalive timeout describes the connection this client holds with
this server, and the padding is sized for that connection's transport. Neither
may be compared against the upstream's value for that reason - but both are also
written only on some answers, so "this server mints this code" is not the same
statement as "this server minted it here". The query and the transport are taken
so it can be the second one: an exemption that held on every answer would retire
the leak check for the codes it names on every transport where this server
writes nothing at all.

The cookie and the extended error are left unconditional. Both are minted on
paths with more conditions than a comparison can restate - a cookie keeper that
may be off, a verdict that may be absent, a validator that may have nothing to
say - and neither is reached at all by an answer this server merely forwarded,
which is where a leak would have to show up.
*/
@(private = "file")
pc_client_mintable :: proc(code: u16, q: Parity_Query, policy: Parity_Policy) -> bool {
	switch code {
	case u16(dns.EDNS_Option_Code.Cookie): // COOKIE, issued to this client (src/server/cookie.odin)
		return policy.client_cookies
	case u16(dns.EDNS_Option_Code.TCP_Keepalive):
		/*
		edns-tcp-keepalive, this connection's idle timeout
		(src/server/keepalive.odin). Written on the two TCP transports, and
		only back to a client that sent the option: RFC 7828 section 3.3.1
		has it ignored on UDP, RFC 8484 section 10 puts it outside DoH, and a
		client that did not ask is told nothing.
		*/
		if policy.transport != .TCP && policy.transport != .DoT {
			return false
		}
		_, sent := pw_option(q.options, u16(dns.EDNS_Option_Code.TCP_Keepalive))
		return sent
	case u16(dns.EDNS_Option_Code.Padding):
		// Padding, sized for this client's transport (src/dns/padding.odin):
		// the encrypted transports, and only for a client that padded its own
		// query (RFC 7830 section 4, RFC 8467 section 5).
		if policy.transport != .DoT && !pg_is_doh(policy.transport) {
			return false
		}
		_, sent := pw_option(q.options, u16(dns.EDNS_Option_Code.Padding))
		return sent
	case u16(dns.EDNS_Option_Code.Ext_Error): // extended DNS error, this server's own (src/server/dnssec.odin)
		return true
	}
	return false
}

/*
The DO bit, and the fifteen bits beside it.

DO is copied from the query and not from the answer: RFC 3225 section 3 makes
echoing the requestor's bit a MUST, and the upstream's copy is its echo of the
question this server asked, which is not the question the client asked. The rest
of the flag field is reserved and must be zero (RFC 6891 section 6.1.4).
*/
@(private = "file")
pc_opt_flags :: proc(c: ^Parity_Compare, q: Parity_Query, el: Pw_Msg) {
	if pw_do(el) != q.do_bit {
		pc_add(
			c,
			.Edns,
			"the do bit does not echo the query's",
			q.do_bit ? "1" : "0",
			pw_do(el) ? "1" : "0",
			"",
		)
	}
	if reserved := el.opt.flags &~ u16(PW_DO); reserved != 0 {
		pc_add(
			c,
			.Edns,
			"reserved opt flag bits are set",
			"0",
			fmt.aprintf("%#04x", reserved, allocator = c.allocator),
			"",
		)
	}
}


// --- helpers ---------------------------------------------------------------

/*
Whether two messages are the same bytes once the transaction ID and the
question's case are set aside.

Not a requirement. A resolver that decoded a message and encoded it again can be
perfectly faithful and byte-different, and one that copies the bytes across can
be unfaithful in the header. It is reported because the proportion is the
cheapest signal there is that the pass-through path is still passing through:
if it falls, something started re-encoding answers that used to be forwarded.
*/
@(private = "file")
pc_same_but_for_id :: proc(a, b: []u8) -> bool {
	if len(a) != len(b) || len(a) < dns.HEADER_SIZE {
		return false
	}
	/*
	Case is folded over the question's name and nowhere else.

	That is the only place it may legitimately differ: the client randomised it
	and the server echoes what it was sent, so the upstream's copy and the
	client's carry different letters for the same name. Folding the whole
	message instead counts two answers as identical when a
	byte inside an RDATA differs in case, and a downcased name inside RDATA is
	exactly the kind of quiet re-encoding this statistic exists to notice.
	*/
	name_end, walked := pw_name_end(a, dns.HEADER_SIZE)
	if !walked {
		// No question to fold: the bytes have to match as they are.
		name_end = dns.HEADER_SIZE
	}
	header_same := slice.equal(a[2:dns.HEADER_SIZE], b[2:dns.HEADER_SIZE])
	return header_same && pw_names_equal_fold(a[dns.HEADER_SIZE:name_end], b[dns.HEADER_SIZE:name_end]) && slice.equal(a[name_end:], b[name_end:])
}

/*
Whether `got` is a whole cookie, client half and server half (RFC 7873 section
4), that starts with the client half `sent` does.
*/
@(private)
pc_cookie_echoes :: proc(got, sent: []u8) -> bool {
	if len(got) < PC_COOKIE_MIN_LEN || len(got) > PC_COOKIE_MAX_LEN || len(sent) < PC_COOKIE_CLIENT_LEN {
		return false
	}
	return slice.equal(got[:PC_COOKIE_CLIENT_LEN], sent[:PC_COOKIE_CLIENT_LEN])
}

// `dns.rcode_name` in lower case, or "rcode<n>" for a number it does not name.
@(private)
pc_rcode_text :: proc(rcode: u16, allocator: mem.Allocator) -> string {
	if name, known := dns.rcode_name(dns.Rcode(rcode)); known {
		return strings.to_lower(name, allocator)
	}
	return fmt.aprintf("rcode%d", rcode, allocator = allocator)
}
