package fuzz_dns

import "core:slice"
import "elodin:dns"
import "elodin:fuzz/harness"

// Every query and every upstream answer arrives through this one entry point,
// so it is the single most exposed parser in the binary.
@(export, link_name = "LLVMFuzzerTestOneInput")
fuzz_one :: proc "c" (data: [^]u8, size: uint) -> i32 {
	f: harness.Fuzz_Arena
	context = harness.setup(&f)
	defer harness.teardown(&f)

	// `decode_message`, and the re-encode `fit_response` runs on what it read.
	reencode(data[:size])
	// And the cut that comes before it, which walks the bytes as they arrived.
	cut_then_fit(data[:size])
	// Reached from the UDP read loop for a rate-limited query, on the bytes as
	// they arrived and without decoding them first, so it is its own parser of
	// hostile input and gets its own turn here.
	_, _ = dns.truncated_response(data[:size], dns.MAX_UDP_SIZE) // lint:allow the driver looks for crashes, not answers
	/*
	The padding writer walks the OPT record of a message this server did not
	write - an upstream's reply on its way out to a DoT or DoH client - and
	splices bytes into it, so the walk and the splice both read hostile input.
	The response block, because that is the direction whose input is hostile:
	the query it pads on the way upstream is one of ours.
	*/
	_, _ = dns.pad_response(data[:size], dns.PAD_RESPONSE_BLOCK, dns.MAX_MESSAGE, dns.EDNS_UDP_SIZE) // lint:allow the driver looks for crashes, not answers
	// Every upstream reply is judged by this on the raw bytes, and its alias
	// branch walks and decodes them on its own (issues #410, #451).
	_ = dns.peek_referral(data[:size])
	// And by this, which walks every record and an OPT record's options (#353).
	_ = dns.peek_opt_unreadable(data[:size])
	// Every forwarded and cached answer is read for its RRSIGs' expirations on
	// the raw bytes, before anything decodes them (issue #165).
	_, _ = dns.signatures_lapse(data[:size], 0)
	edit_in_place(data[:size])
	return 0
}

/*
The road `fit_response` takes with an upstream's answer that is over a client's
limit: decode it, then encode it again with the truncation walk. The limit is the
input's own ID, wrapped into the range from 512 - the size RFC 1035 section
4.2.1 promises every UDP client - to one byte short of the message's own encoded
length, so every ID of a message over 512 bytes puts the cut somewhere inside it.
The encoded length rather than the input's: the decoder ignores bytes past the
last record, and the encoder may compress harder than the input did or leave a
second OPT record out, so the input's length can be well past anything a limit
below it would cut.

A name the decoder wrote and the encoder will not read back is a disagreement
between the two, and `fit_response` turns it into an empty TC answer; so is a
character-string over 255 bytes, which a one-byte length cannot have read. The
other encode errors are refusals the encoder makes on purpose (raw RDATA holding
a pointer, a question over the limit) and are not checked.
*/
reencode :: proc(raw: []u8) {
	m, err := dns.decode_message(raw)
	if err != .None {
		return
	}
	// Where the whole message will not encode, the limited encode below meets the
	// same error and judges it.
	size := len(raw)
	if whole, _, whole_err := dns.encode_message(m); whole_err == .None {
		size = len(whole)
	}
	limit := dns.MAX_UDP_SIZE + int(m.id) % max(1, size - dns.MAX_UDP_SIZE)
	out, truncated, enc_err := dns.encode_message(m, max_size = limit)
	#partial switch enc_err {
	case .None:
	case .Bad_Escape, .Bad_Name, .Label_Too_Long, .Name_Too_Long, .Too_Large:
		panic("a decoded message does not encode")
	case:
		return
	}
	if len(out) > limit {
		panic("a re-encoded message outgrew its limit")
	}
	again, dec_err := dns.decode_message(out)
	if dec_err != .None {
		panic("a re-encoded message does not decode")
	}
	if truncated != again.flags.tc && !m.flags.tc {
		panic("the TC bit disagrees with the cut")
	}
	check_cut(m, again, truncated, limit)
}

/*
The cut `fit_response` and `cache.get` make before anything is read
(`dns.cut_to_fit`), at a limit the input's ID picks between `dns.MAX_UDP_SIZE`
and one byte short of the input's own length. The input's length, not the
encoded one `reencode` uses: the cut works on the input's bytes, so that is the
length a limit has to fall short of to cut anything. A message that
reads whole reads cut - each name reads only bytes before the end of its own
pointer (issue #886) - `kept` says whether anything was cut, and the cut fits to
the answer and authority records and the rcode the whole message fits to: the
records it leaves out are ones no fit to the limit writes.
*/
cut_then_fit :: proc(raw: []u8) {
	m, err := dns.decode_message(raw)
	if err != .None {
		return
	}
	limit := dns.MAX_UDP_SIZE + int(m.id) % max(1, len(raw) - dns.MAX_UDP_SIZE)
	cut, kept := dns.cut_to_fit(raw, limit)
	if kept > len(raw) || (raw_data(cut) == raw_data(raw)) != (kept == len(raw)) {
		panic("the cut misreports what it kept")
	}
	c, cut_err := dns.decode_message(cut)
	if cut_err != .None {
		panic("the cut of a message that reads does not read")
	}
	whole, _, whole_err := dns.encode_message(m, max_size = limit)
	part, _, part_err := dns.encode_message(c, max_size = limit)
	if whole_err != .None {
		return
	}
	if part_err != .None {
		panic("the cut of a message that encodes does not encode")
	}
	a, a_err := dns.decode_message(whole)
	b, b_err := dns.decode_message(part)
	if a_err != .None || b_err != .None {
		return
	}
	if len(a.answer) != len(b.answer) || len(a.authority) != len(b.authority) || dns.rcode_of(a) != dns.rcode_of(b) {
		panic("the cut fits to other records than the whole message")
	}
	if a.flags.tc && !b.flags.tc {
		panic("the cut fits without the TC the whole message fits with")
	}
	check_whole_rrsets(m, b)
}

// Runs of one RRset a message's additional section is checked in.
@(private = "file")
MAX_RUNS :: 256

/*
Each additional RRset the cut's fit writes, it writes whole, where each lies in
one run in the message as servers send them: the fit leaves out an RRset that
does not fit whole (RFC 2181 section 9), and a cut through one would hand it a
part to write as all of it.
*/
@(private = "file")
check_whole_rrsets :: proc(m, fitted: dns.Message) {
	heads, lens: [MAX_RUNS]int
	n := 0
	for rec, i in m.additional {
		if n > 0 && dns.same_rrset(m.additional[heads[n - 1]], rec) {
			lens[n - 1] += 1
			continue
		}
		if n == MAX_RUNS {
			return
		}
		heads[n], lens[n] = i, 1
		n += 1
	}
	for a in 0 ..< n {
		for b in a + 1 ..< n {
			if dns.same_rrset(m.additional[heads[a]], m.additional[heads[b]]) {
				return
			}
		}
	}
	for i := 0; i < len(fitted.additional); {
		rec := fitted.additional[i]
		j := i + 1
		for j < len(fitted.additional) && dns.same_rrset(rec, fitted.additional[j]) {
			j += 1
		}
		for r in 0 ..< n {
			if rec.type != .OPT && dns.same_rrset(m.additional[heads[r]], rec) && lens[r] != j - i {
				panic("an additional RRset went out in part")
			}
		}
		i = j
	}
}

/*
What the encoder promises about a cut, checked from the two messages rather than
from what it reported. Without TC the answer and authority sections come back
whole and the rcode the same, upper bits and all (RFC 6891 section 6.1.3). With
TC something was left out, and the OPT record is still there wherever the
question and the record fit on their own, since it carries the payload size,
cookie and extended error the client asks again with.
*/
check_cut :: proc(m, again: dns.Message, truncated: bool, limit: int) {
	if !truncated {
		if len(again.answer) != len(m.answer) || len(again.authority) != len(m.authority) {
			panic("records were cut without TC")
		}
		if dns.rcode_of(again) != dns.rcode_of(m) {
			panic("the rcode changed without TC")
		}
		return
	}
	// `truncated` is the encoder's own report and the counts are the messages',
	// so an input that already carried TC is judged like any other.
	if records_kept(again) >= records_kept(m) {
		panic("TC on an answer nothing was cut from")
	}
	opt, found := dns.find_opt(m)
	if !found || opt.name != "." {
		return
	}
	if _, raw_rdata := opt.data.(dns.Rdata_Raw); raw_rdata {
		return
	}
	alone := dns.Message{id = m.id, flags = m.flags, question = m.question, additional = {opt}}
	if fits, _, e := dns.encode_message(alone); e == .None && len(fits) <= limit && !dns.edns_present(again) {
		panic("a cut lost the OPT record it had room for")
	}
}

// Records a message carries once encoded: every one, but a second OPT record,
// which RFC 6891 section 6.1.1 forbids and the encoder leaves out.
records_kept :: proc(m: dns.Message) -> int {
	n := len(m.answer) + len(m.authority)
	opt_seen := false
	for rec in m.additional {
		if rec.type == .OPT {
			if opt_seen {
				continue
			}
			opt_seen = true
		}
		n += 1
	}
	return n
}

/*
The walkers the server runs on an upstream's answer as raw bytes, without
decoding it first. The ones that write in place get a copy, since libFuzzer's
input is read-only.
*/
edit_in_place :: proc(raw: []u8) {
	_ = dns.peek_rcode(raw)
	_ = dns.peek_udp_size(raw)
	_, _ = dns.peek_question(raw)
	// The in-place compare a reply is matched to its query with, which has to
	// read either side without running off it and agree with itself both ways.
	@(static) asked := [?]u8{0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	if dns.same_question(raw, asked[:]) != dns.same_question(asked[:], raw) {
		panic("same_question is not symmetric")
	}
	_ = dns.same_question(raw, raw)
	_, _ = dns.peek_alias_target(raw)
	// The two normalisations a client's answer goes through, checked for having
	// left no option behind and no OPT record at all.
	if out, ok := dns.strip_edns_options(raw); ok {
		if m, err := dns.decode_message(out); err == .None {
			for rec in m.additional {
				if opt, is_opt := rec.data.(dns.Rdata_OPT); is_opt && rec.type == .OPT && len(opt.options) > 0 {
					panic("a stripped OPT record still carries an option")
				}
			}
		}
	}
	if out, ok := dns.remove_opt(raw); ok {
		if m, err := dns.decode_message(out); err == .None && dns.edns_present(m) {
			panic("a removed OPT record is still there")
		}
	}
	// The per-client options the server takes out of a forwarded answer and
	// puts into one on its way back (cookie, extended error, keepalive), each
	// checked for having done it.
	if out, ok := dns.remove_edns_option(raw, .Cookie); ok {
		if _, found := dns.peek_edns_option(out, .Cookie); found {
			panic("a removed option is still there")
		}
	}
	if out, ok := dns.ensure_edns_option(raw, .Ext_Error, {0, 0}, dns.EDNS_UDP_SIZE); ok {
		if _, found := dns.peek_edns_option(out, .Ext_Error); !found {
			panic("an ensured option is not there")
		}
	}
	// A minted OPT record is appended to the bytes where it can be (issue
	// #598), so what decoded before still decodes, with its records and the
	// one OPT record. Appended, every byte ahead of it but ARCOUNT is the
	// input's; that ARCOUNT changes nothing a name reads is the decoder's
	// refusal of a pointer into the header (issue #605).
	if m, err := dns.decode_message(raw); err == .None && !dns.edns_present(m) {
		if out, ok := dns.ensure_opt(raw, dns.EDNS_UDP_SIZE); ok {
			after, aerr := dns.decode_message(out)
			if aerr != .None || !dns.edns_present(after) || len(after.answer) != len(m.answer) {
				panic("a minted OPT record broke a message that decoded")
			}
			appended := len(out) == len(raw) + 11 && string(out[:10]) == string(raw[:10]) && string(out[12:len(raw)]) == string(raw[12:])
			if appended && (dns.peek_rcode(out) != dns.peek_rcode(raw) || !dns.set_edns_udp_size(out, dns.MAX_UDP_SIZE)) {
				panic("an appended OPT record is not the one the readers find")
			}
		}
	}

	// The cache's walk: where the TTLs are, what they say, and the rewrite of
	// each one as the entry ages.
	if offsets, ok := dns.scan_ttl_offsets(raw); ok {
		ttls := dns.read_ttls(raw, offsets)
		dns.patch_ttls(copy_of(raw), offsets, ttls, 60, 5)
	}
	dns.cap_ttls(copy_of(raw), 300)
	ttls_alone_change(raw)
	// Against the input itself, so the question names match and the copy runs,
	// and against its second half, a different query as the cache meets one.
	dns.copy_question_case(copy_of(raw), raw)
	dns.copy_question_case(copy_of(raw), raw[len(raw) / 2:])
	_ = dns.set_edns_udp_size(copy_of(raw), dns.EDNS_UDP_SIZE) // lint:allow the edit has to run, whatever it finds
	_ = dns.set_edns_version_and_flags(copy_of(raw), 0, true) // lint:allow the edit has to run, whatever it finds
}

/*
A message the cache would keep says the same after its TTLs are written, TTLs
aside: no name in it is read out of one (issue #892).
*/
ttls_alone_change :: proc(raw: []u8) {
	before, err := dns.decode_message(raw)
	offsets, scanned := dns.scan_ttl_offsets(raw)
	if err != .None || !scanned || dns.holds_unread_name(before) {
		return
	}
	aged := copy_of(raw)
	for off in offsets {
		dns.write_ttl_at(aged, int(off), 0x01610161)
	}
	after, aerr := dns.decode_message(aged)
	if aerr != .None {
		panic("a message that decoded does not once its TTLs are written")
	}
	for m in ([2]dns.Message{before, after}) {
		for section in ([3][]dns.Record{m.answer, m.authority, m.additional}) {
			for &rec in section {
				if rec.type != .OPT {
					rec.ttl = 0
				}
			}
		}
	}
	was, was_cut, werr := dns.encode_message(before)
	is, is_cut, ierr := dns.encode_message(after)
	if werr != ierr || was_cut != is_cut || string(was) != string(is) {
		panic("writing a message's TTLs changed more than its TTLs")
	}
}

// A copy of `raw` for an editor that writes in place. A fuzz run that cannot
// allocate one has nothing to report.
copy_of :: proc(raw: []u8) -> []u8 {
	out, err := slice.clone(raw)
	if err != nil {
		panic("the fuzz input could not be copied")
	}
	return out
}
