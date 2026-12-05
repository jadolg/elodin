package server

import "core:mem"
import "core:net"
import "core:slice"
import "core:testing"
import "core:time"
import "elodin:config"
import "elodin:dns"
import "elodin:dnssec"
import "elodin:filter"
import "elodin:testkit"

/*
Issue #620: an answer built in a request arena that cannot grow fails on its
own, and never traps. The arena runs dry when the process is out of memory, an
`RLIMIT_AS` is hit, or `vm.max_map_count` is reached; one query must not take
the server down with it.
*/

@(private = "file")
oom_query :: proc(t: ^testing.T) -> (wire: []u8, msg: dns.Message, ok: bool) {
	msg = dns.Message {
		id         = 0x620,
		flags      = {rd = true},
		question   = []dns.Question{{name = "Example.COM.", type = .A, class = .IN}},
		additional = []dns.Record{opt_record()},
	}
	err: dns.Encode_Error
	wire, _, err = dns.encode_message(msg, context.temp_allocator)
	if !testing.expect_value(t, err, dns.Encode_Error.None) {
		return nil, {}, false
	}
	// Read back, so the message outlives the literals above.
	derr: dns.Decode_Error
	msg, derr = dns.decode_message(wire, context.temp_allocator)
	return wire, msg, testing.expect_value(t, derr, dns.Decode_Error.None)
}

/*
`shape_forwarded`'s failure branch: the outgoing query could not be built. A
detached refresh reports `unanswered` and counts nothing, as `judge_reply`'s
does; a client's query is counted failed. Neither traps on the SERVFAIL it
then cannot build either.
*/
@(test)
test_a_forward_that_cannot_be_built_fails_on_its_own :: proc(t: ^testing.T) {
	cfg: config.Config
	s := local_server(&cfg)
	_, msg, ok := oom_query(t)
	if !ok {
		return
	}
	defer free_all(context.temp_allocator)
	spent: int

	for refresh in ([]bool{true, false}) {
		before := s.stats.failed
		st := stage_state(&s, msg, &spent, mem.nil_allocator())
		st.refresh = refresh
		testing.expect(t, shape_forwarded(&st), "a query with nothing to forward was handed on")
		testing.expect_value(t, st.outcome, Outcome.Failed)
		testing.expectf(t, !st.ok, "refresh=%v: an answer was reported built with no memory to build it", refresh)
		testing.expect_value(t, len(st.forwarded), 0)
		if refresh {
			testing.expect(t, st.unanswered, "a detached refresh that built nothing did not say so")
			testing.expect_value(t, s.stats.failed, before)
		} else {
			testing.expect(t, !st.unanswered, "a client's query was reported as a refresh's")
			testing.expect_value(t, s.stats.failed, before + 1)
		}
	}
}

/*
A query this server had no memory to read is not malformed. FORMERR would say
it was (RFC 1035 section 4.1.1) and send a stub back without EDNS (RFC 6891
section 7); what it gets is SERVFAIL, where there is room to build one, and
nothing where there is not.
*/
@(test)
test_a_query_read_without_memory_is_not_a_format_error :: proc(t: ^testing.T) {
	cfg: config.Config
	s := local_server(&cfg)
	wire, _, ok := oom_query(t)
	if !ok {
		return
	}
	defer free_all(context.temp_allocator)

	backing := make([]u8, 4096)
	defer delete(backing)
	servfails := 0
	for size in 0 ..< len(backing) {
		// Only arenas the query itself does not fit in: past that, the request
		// is read and goes on to be answered, which is not this test's business.
		probe: mem.Arena
		mem.arena_init(&probe, backing[:size])
		if _, derr := dns.decode_message(wire, mem.arena_allocator(&probe)); derr == .None {
			break
		}
		arena: mem.Arena
		mem.arena_init(&arena, backing[:size])
		out, _, built := handle_query(&s, wire, .UDP, TEST_CLIENT, mem.arena_allocator(&arena))
		if !built {
			continue
		}
		rcode := dns.peek_rcode(out)
		if !testing.expectf(t, rcode == .Serv_Fail, "a %d-byte arena answered %v", size, rcode) {
			return
		}
		servfails += 1
	}
	testing.expect(t, servfails > 0, "no arena was large enough to answer SERVFAIL, so the rcode went untested")
}

// The answers this server builds for itself, each with nothing to build from.
@(test)
test_local_answers_with_no_memory :: proc(t: ^testing.T) {
	cfg: config.Config
	s := local_server(&cfg)
	query_wire, msg, ok := oom_query(t)
	if !ok {
		return
	}
	defer free_all(context.temp_allocator)
	none := mem.nil_allocator()

	// Ours to answer whether or not it could be built, so not refused as a class.
	chaos_msg := msg
	chaos_msg.question = []dns.Question{{name = "version.bind.", type = .TXT, class = .CH}}
	spent: int
	chaos := stage_state(&s, chaos_msg, &spent, none)
	testing.expect(t, answer_chaos(&chaos), "a CHAOS name was handed on for want of memory to answer it")
	testing.expect(t, len(chaos.response) == 0 && !chaos.ok, "a CHAOS answer was built with no memory to build it")
	testing.expect_value(t, chaos.outcome, Outcome.Local)

	_, failed_built := dnssec_failure_response(msg, dnssec.Result{status = .Bogus}, none, dns.MAX_UDP_SIZE)
	testing.expect(t, !failed_built, "a DNSSEC failure was reported built with no memory to build it")

	// The fast block answer is not reported built empty, so the encoder gets its turn.
	_, block_built := block_wire(&s, msg, msg.question[0], context.temp_allocator, dns.MAX_UDP_SIZE, false)
	testing.expect(t, block_built, "the fast block answer did not take this query, so the dry case proves nothing")
	_, block_dry_built := block_wire(&s, msg, msg.question[0], none, dns.MAX_UDP_SIZE, false)
	testing.expect(t, !block_dry_built, "a fast block answer was reported built with no memory to build it")

	_, refusal_built := upstream_refusal(query_wire, msg, "test", dns.MAX_UDP_SIZE, none)
	testing.expect(t, !refusal_built, "a refusal was reported built with no memory to build it")

	// The extended error is advice; the OPT record it would go in is left as it was.
	resp := dns.make_response(msg, .Serv_Fail, context.temp_allocator)
	attach_extended_error(&resp, dns.EDE_NO_REACHABLE_AUTHORITY, "why", none)
	testing.expect_value(t, len(resp.additional), 1)
	_, has_options := resp.additional[0].data.(dns.Rdata_OPT)
	testing.expect(t, !has_options, "an extended error was attached with no memory to attach it")
}

// The budget is the query's own doing, so it stays FORMERR; only memory is ours.
@(test)
test_a_query_over_its_budget_is_still_a_format_error :: proc(t: ^testing.T) {
	testing.expect_value(t, query_decode_rcode(.Out_Of_Memory), dns.Rcode.Serv_Fail)
	testing.expect_value(t, query_decode_rcode(.Request_Budget), dns.Rcode.Form_Err)
	testing.expect_value(t, query_decode_rcode(.Name_Budget), dns.Rcode.Form_Err)
	testing.expect_value(t, query_decode_rcode(.Short_Buffer), dns.Rcode.Form_Err)
}

// A TCP or DoT answer that cannot be framed is not sent, rather than trapping.
@(test)
test_a_stream_answer_with_no_memory_to_frame_it :: proc(t: ^testing.T) {
	answer := []u8{1, 2, 3}
	_, built := stream_frame(answer, mem.nil_allocator())
	testing.expect(t, !built, "an answer was framed with no memory to frame it")

	framed, framed_built := stream_frame(answer, context.temp_allocator)
	defer free_all(context.temp_allocator)
	testing.expect(t, framed_built, "an answer was not framed with all the memory it wanted")
	testing.expect_value(t, len(framed), 5)
	if len(framed) == 5 {
		testing.expect_value(t, framed[1], 3)
		testing.expect_value(t, framed[4], 3)
	}
}

/*
With only the OPT record refused, and room for everything after it: an answer
built without the record would state SERVFAIL with none of the client's EDNS,
so it is not built - or, for a refusal, built whole by `error_response`.
*/
@(test)
test_local_answers_with_their_opt_record_refused :: proc(t: ^testing.T) {
	query_wire, msg, ok := oom_query(t)
	if !ok {
		return
	}
	defer free_all(context.temp_allocator)
	f := testkit.Fail_Nth{fail_at = 1, fail_for = 1}
	first := testkit.fail_nth(&f)
	_, first_built := dnssec_failure_response(msg, dnssec.Result{status = .Bogus}, first, dns.MAX_UDP_SIZE)
	testing.expect(t, f.seen >= 1, "the allocator was never asked for anything")
	testing.expect(t, !first_built, "a DNSSEC failure was built without the client's OPT record")

	// A refusal falls back to `error_response`, which builds it whole.
	f = testkit.Fail_Nth{fail_at = 1, fail_for = 1}
	refusal, refusal_first_built := upstream_refusal(query_wire, msg, "test", dns.MAX_UDP_SIZE, first)
	testing.expect(t, f.seen >= 1, "the allocator was never asked for anything")
	if testing.expect(t, refusal_first_built, "a refusal was not built once there was memory for it") {
		testing.expect_value(t, dns.peek_rcode(refusal), dns.Rcode.Serv_Fail)
		read, rerr := dns.decode_message(refusal, context.temp_allocator)
		testing.expect_value(t, rerr, dns.Decode_Error.None)
		testing.expect(t, dns.edns_present(read), "a refusal was built without the client's OPT record")
	}
}

/*
The question goes upstream folded, and a fold that could not be allocated is a
query not built - not one for the empty name, which the encoder would write as
the root.
*/
@(test)
test_an_upstream_query_whose_name_cannot_be_folded_is_not_built :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	f := testkit.Fail_Nth{fail_at = 1, fail_for = 1}
	first := testkit.fail_nth(&f)
	q := dns.Question{name = "Example.COM.", type = .A, class = .IN}
	wire, built := upstream_query(q, false, false, first)
	testing.expect(t, f.seen >= 1, "the allocator was never asked for anything")
	testing.expectf(t, !built, "a query was built without its name: %v", wire)
}

/*
A DDR answer keeps the client's OPT record whichever of its allocations is
refused: the designated resolvers' addresses are the optional part (RFC 9462
section 4), and an answer that went out without the record would lose the
client's EDNS without a word. And its designation is whole or not sent: a lost
record would be a NODATA the client caches, and a lost param a designation it
cannot use.
*/
@(test)
test_a_ddr_answer_keeps_its_opt_record_whatever_runs_dry :: proc(t: ^testing.T) {
	cfg: config.Config
	s := local_server(&cfg)
	// One designation, so the addresses are concatenated behind the OPT record.
	cfg.ddr.name = "dns.example."
	s.ddr.dot = true
	s.ddr.doh = true
	defer free_all(context.temp_allocator)
	query := dns.Message {
		id         = 0x620,
		question   = []dns.Question{{name = DDR_QNAME, type = .SVCB, class = .IN}},
		additional = []dns.Record{opt_record()},
	}
	q := query.question[0]
	want, want_err := dns.decode_message(build_resolver_arpa_response(&s, query, q, context.temp_allocator, config.DEFAULT_MAX_UDP_RESPONSE), context.temp_allocator)
	if !testing.expect_value(t, want_err, dns.Decode_Error.None) || !testing.expect_value(t, len(want.answer), 2) {
		return
	}
	built_once := false
	// Runs as well as single refusals: a reserve refused alone is made up by
	// the next append's grow.
	for run in ([]int{1, 2, 3}) do for n := 1; ; n += 1 {
		f := testkit.Fail_Nth{fail_at = n, fail_for = run}
		one := testkit.fail_nth(&f)
		out := build_resolver_arpa_response(&s, query, q, one, config.DEFAULT_MAX_UDP_RESPONSE)
		if f.seen < n {
			break
		}
		if len(out) == 0 {
			continue
		}
		built_once = true
		read, err := dns.decode_message(out, context.temp_allocator)
		if !testing.expect_value(t, err, dns.Decode_Error.None) {
			return
		}
		if !testing.expectf(t, dns.edns_present(read), "refusing allocation %d sent the answer without its OPT record", n) {
			return
		}
		if !testing.expectf(t, len(read.answer) == len(want.answer), "refusing allocation %d sent %d of %d designations", n, len(read.answer), len(want.answer)) {
			return
		}
		if !designations_whole(t, n, read, want) {
			return
		}
	}
	testing.expect(t, built_once, "no refusal left room for an answer, so the record went untested")
}

// Whether each SVCB designation in `read` carries `want`'s params whole, the
// failure reported against refused allocation `n`.
@(private = "file")
designations_whole :: proc(t: ^testing.T, n: int, read, want: dns.Message) -> bool {
	for rec, i in read.answer {
		got, is_svcb := rec.data.(dns.Rdata_SVCB)
		full, was_svcb := want.answer[i].data.(dns.Rdata_SVCB)
		if !testing.expectf(t, is_svcb && was_svcb, "refusing allocation %d made designation %d something other than SVCB", n, i) {
			return false
		}
		if !testing.expectf(t, string(got.params) == string(full.params), "refusing allocation %d cut designation %d's params", n, i) {
			return false
		}
	}
	return true
}

/*
The loopback answer is the address or nothing: the header fallback with any of
its allocations refused would be a NODATA for `localhost.`.
*/
@(test)
test_a_loopback_answer_that_runs_dry_is_never_nodata :: proc(t: ^testing.T) {
	query := dns.Message {
		id         = 0x620,
		question   = []dns.Question{{name = "localhost.", type = .A, class = .IN}},
		additional = []dns.Record{opt_record()},
	}
	q := query.question[0]
	defer free_all(context.temp_allocator)
	built_once := false
	for n := 1; ; n += 1 {
		f := testkit.Fail_Nth{fail_at = n, fail_for = 1}
		one := testkit.fail_nth(&f)
		out := answer_special_use(query, q, config.LOCALHOST_ZONE, .Loopback, one, config.DEFAULT_MAX_UDP_RESPONSE)
		if f.seen < n {
			break
		}
		if len(out) == 0 {
			continue
		}
		built_once = true
		read, err := dns.decode_message(out, context.temp_allocator)
		if !testing.expect_value(t, err, dns.Decode_Error.None) {
			return
		}
		if !testing.expectf(t, len(read.answer) == 1, "refusing allocation %d answered localhost with %d records", n, len(read.answer)) {
			return
		}
	}
	testing.expect(t, built_once, "no refusal left room for an answer")
}

/*
The DNSSEC strip either strips the answer whole or hands back the answer as it
arrived: a record lost to a failed append would be a NODATA, and a lost OPT
record a different rcode (RFC 6891 section 6.1.3).
*/
@(test)
test_a_dnssec_strip_that_runs_dry_is_whole_or_untouched :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	_, query, ok := oom_query(t)
	if !ok {
		return
	}
	reply := dns.Message {
		id         = query.id,
		flags      = {qr = true, rd = true, ra = true},
		question   = query.question,
		answer     = []dns.Record {
			{name = "example.com.", type = .A, class = .IN, ttl = 60, data = dns.Rdata_A{addr = {192, 0, 2, 1}}},
			{name = "example.com.", type = .RRSIG, class = .IN, ttl = 60, data = dns.Rdata_Raw{data = make([]u8, 24, context.temp_allocator)}},
		},
		additional = []dns.Record{opt_record(do_bit = true)},
	}
	wire, _, err := dns.encode_message(reply, context.temp_allocator)
	if !testing.expect_value(t, err, dns.Encode_Error.None) {
		return
	}
	whole := strip_dnssec_records(wire, query, .A, nil, context.temp_allocator)
	if !testing.expect(t, string(whole) != string(wire), "the strip took nothing out, so the sweep proves nothing") {
		return
	}
	for run in ([]int{1, 2, 3}) do for n := 1; ; n += 1 {
		f := testkit.Fail_Nth{fail_at = n, fail_for = run}
		dry := testkit.fail_nth(&f)
		out := strip_dnssec_records(wire, query, .A, nil, dry)
		if f.seen < n {
			break
		}
		if !testing.expectf(t, string(out) == string(whole) || string(out) == string(wire), "refusing %d from %d stripped part of the answer", run, n) {
			return
		}
	}
}

// A local answer that built nothing is counted failed and not reported built.
@(test)
test_a_special_use_answer_that_built_nothing_is_counted_failed :: proc(t: ^testing.T) {
	cfg: config.Config
	s := local_server(&cfg)
	defer free_all(context.temp_allocator)
	// And a blocked name, which is answered locally as well.
	cfg.blocking.enabled = true
	engine, listed := test_filters(t, "||ads.example^\n", .Adblock)
	defer filter.engine_destroy(engine)
	if !listed {
		return
	}
	s.filters = engine
	Asked :: struct {
		name:  string,
		type:  dns.Type,
		class: dns.Class,
	}
	for a in ([]Asked{{"localhost.", .A, .IN}, {"_dns.resolver.arpa.", .SVCB, .IN}, {"version.bind.", .TXT, .CH}, {"ads.example.", .A, .IN}}) {
		name := a.name
		questions := make([]dns.Question, 1, context.temp_allocator)
		questions[0] = dns.Question{name = name, type = a.type, class = a.class}
		spent: int
		st := stage_state(&s, dns.Message{id = 0x620, question = questions}, &spent, mem.nil_allocator())
		before := s.stats.failed
		testing.expectf(t, answer_locally(&st), "%s was not answered locally", name)
		testing.expectf(t, !st.ok, "%s: an answer was reported built with nothing to build it", name)
		testing.expect_value(t, s.stats.failed, before + 1)
	}
}

/*
An upstream's EDNS options never reach the client, even where the answer they are
in cannot be rebuilt without them: that would be its OPT record forwarded, which
RFC 6891 section 6.1.1 says MUST NOT happen. SERVFAIL, or nothing, instead.
*/
@(test)
test_an_upstream_option_that_cannot_be_stripped_is_not_forwarded :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	_, query, ok := oom_query(t)
	if !ok {
		return
	}
	marker := []u8{0xde, 0xad, 0xbe, 0xef, 0x62, 0x00}
	opt := opt_record()
	opt.data = dns.Rdata_OPT{options = []dns.EDNS_Option{{code = u16(dns.EDNS_Option_Code.NSID), data = marker}}}
	// The OPT record ahead of a glue record, so the strip has to rebuild.
	reply := dns.Message {
		id         = query.id,
		flags      = {qr = true, rd = true, ra = true},
		question   = query.question,
		answer     = []dns.Record{{name = "example.com.", type = .A, class = .IN, ttl = 60, data = dns.Rdata_A{addr = {192, 0, 2, 1}}}},
		additional = []dns.Record{opt, {name = "ns.example.com.", type = .A, class = .IN, ttl = 60, data = dns.Rdata_A{addr = {192, 0, 2, 2}}}},
	}
	wire, _, err := dns.encode_message(reply, context.temp_allocator)
	if !testing.expect_value(t, err, dns.Encode_Error.None) {
		return
	}
	// The baseline: with memory to spare the answer comes back, with an OPT
	// record of its own and without the upstream's option.
	whole_spent := 0
	whole := normalise_client_opt(wire, query, .Forwarded, &whole_spent, context.temp_allocator)
	read, rerr := dns.decode_message(whole, context.temp_allocator)
	if !testing.expect(t, len(whole) > 0 && rerr == .None && dns.edns_present(read), "with memory to spare the answer did not come back with an OPT record") {
		return
	}
	_, forwarded := dns.find_edns_option(read, .NSID)
	testing.expect(t, !forwarded, "with memory to spare the upstream's option was forwarded")
	for run in ([]int{1, 2, 3, 8}) do for n := 1; ; n += 1 {
		f := testkit.Fail_Nth{fail_at = n, fail_for = run}
		dry := testkit.fail_nth(&f)
		spent := 0
		out := normalise_client_opt(wire, query, .Forwarded, &spent, dry)
		if f.seen < n {
			break
		}
		for i in 0 ..< max(0, len(out) - len(marker) + 1) {
			if !testing.expectf(t, string(out[i:][:len(marker)]) != string(marker), "refusing %d from %d forwarded the upstream's option", run, n) {
				return
			}
		}
	}
}

/*
A Bogus verdict remembered for a client that sent no OPT record is built with
one of this server's own, and that record is not an allocation: a dry arena
would hand back an empty list and the index into it would trap.
*/
@(test)
test_a_bogus_verdict_remembered_without_memory_does_not_trap :: proc(t: ^testing.T) {
	cfg: config.Config
	s := local_server(&cfg)
	cfg.cache.enabled = true
	msg := dns.Message {
		id       = 0x620,
		flags    = {rd = true},
		question = []dns.Question{{name = "example.com.", type = .A, class = .IN}},
	}
	result := dnssec.Result{status = .Bogus, reason = "test"}
	spent := 0
	stored := remember_bogus_verdict(&s, "example.com./A", msg, result, false, &spent, mem.nil_allocator())
	testing.expect(t, !stored, "a verdict built without memory was stored")
}

/*
The rebinding guard's refusal of an answer it could not read is about the bytes.
One this server declined to read - its memory, or the request's budget - is
SERVFAIL, not the NODATA a client caches, and not counted as a rebind.
*/
@(test)
test_a_rebind_check_read_without_memory_is_servfail_not_nodata :: proc(t: ^testing.T) {
	cfg: config.Config
	s := local_server(&cfg)
	cfg.rebind.enabled = true
	defer free_all(context.temp_allocator)
	_, msg, ok := oom_query(t)
	if !ok {
		return
	}
	for err, i in ([]dns.Decode_Error{.Out_Of_Memory, .Request_Budget}) {
		decoded := Decoded_Answer{full_err = err, partial_err = err}
		out, detail, refused := rebind_refusal(&s, msg, msg.question[0], decoded, dns.MAX_UDP_SIZE, context.temp_allocator)
		testing.expect(t, refused)
		testing.expect_value(t, detail, REBIND_UNREAD)
		testing.expect_value(t, s.stats.rebind, 0)
		testing.expect_value(t, s.stats.failed, u64(i + 1))
		if testing.expect(t, len(out) >= dns.HEADER_SIZE, "no SERVFAIL was built") {
			testing.expect_value(t, dns.peek_rcode(out), dns.Rcode.Serv_Fail)
		}
	}
}

/*
A validation this server gave up on for itself is not counted as bogus: not its
shedding, and not a reply it would not read for want of memory or budget.
*/
@(test)
test_a_reading_this_server_refused_is_not_counted_bogus :: proc(t: ^testing.T) {
	testing.expect(t, counts_as_bogus(dnssec.Result{status = .Bogus}))
	testing.expect(t, counts_as_bogus(dnssec.Result{status = .Indeterminate, reason = dnssec.CHAIN_UNAVAILABLE}))
	testing.expect(t, !counts_as_bogus(dnssec.Result{status = .Indeterminate, shed = true}))
	testing.expect(t, !counts_as_bogus(dnssec.Result{status = .Indeterminate, reason = dnssec.READING_OVER_BUDGET}))
}

// The verdict whose log line leaves the upstream out.
@(test)
test_a_refused_reading_is_told_apart_from_a_failed_validation :: proc(t: ^testing.T) {
	testing.expect(t, reading_refused_verdict(dnssec.Result{status = .Indeterminate, reason = dnssec.READING_OVER_BUDGET}))
	testing.expect(t, !reading_refused_verdict(dnssec.Result{status = .Indeterminate, reason = dnssec.CHAIN_UNAVAILABLE}))
	testing.expect(t, !reading_refused_verdict(dnssec.Result{status = .Bogus, reason = dnssec.READING_OVER_BUDGET}))
}

/*
A refresh whose answer cannot be copied into the request's arena is not taken.
The client is then served the expired entry it was holding, where a copy that
came back empty and `taken` would be served as the answer: no datagram at all.
*/
@(test)
test_a_refreshed_answer_that_cannot_be_copied_is_not_taken :: proc(t: ^testing.T) {
	r := Refresh {
		done     = true,
		ok       = true,
		response = []u8{0x06, 0x20, 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0},
		outcome  = .Forwarded,
	}
	out, _, _, taken := refresh_take(&r, 0, mem.nil_allocator())
	testing.expect(t, !taken, "a refreshed answer copied into nothing was taken")
	testing.expect_value(t, len(out), 0)
}

/*
Issue #636: a stream message this server has no room to read ends the
connection. Handed back empty, the message's bytes would be read as the next
length prefix, and every message after it out of frame.
*/
@(test)
test_a_stream_message_without_room_ends_the_connection :: proc(t: ^testing.T) {
	client, accepted, paired := loopback_tcp_pair(t)
	if !paired {
		return
	}
	defer net.close(client)
	defer net.close(accepted)
	if oerr := net.set_option(accepted, .Receive_Timeout, 5 * time.Second); !testing.expect_value(t, oerr, nil) {
		return
	}
	// Two, each longer than the read-ahead, so each is read into the temp
	// allocator rather than viewed in the reader.
	LONG :: STREAM_READ_AHEAD + 100
	wire := make([]u8, 2 * (2 + LONG), context.allocator)
	defer delete(wire)
	for at in ([]int{0, 2 + LONG}) {
		wire[at], wire[at + 1] = u8(LONG >> 8), u8(LONG & 0xff)
	}
	if _, serr := net.send_tcp(client, wire); !testing.expect_value(t, serr, nil) {
		return
	}
	conn := Conn {
		socket = accepted,
	}
	reader: Stream_Reader
	budget := Read_Budget {
		idle = 5 * time.Second,
	}
	first, first_ok := stream_read_message(conn, &reader, &budget)
	testing.expect(t, first_ok, "the first message was not read")
	testing.expect_value(t, len(first), LONG)

	budget.deadline = {}
	temp := context.temp_allocator
	context.temp_allocator = mem.nil_allocator()
	second, second_ok := stream_read_message(conn, &reader, &budget)
	context.temp_allocator = temp
	testing.expectf(t, !second_ok, "a message with no room to read it was read as %d bytes", len(second))
	free_all(context.temp_allocator)
}

// An HTTP/2 error this server has no room to write the text of still goes out
// with its status.
@(test)
test_an_h2_error_without_room_keeps_its_status :: proc(t: ^testing.T) {
	temp := context.temp_allocator
	context.temp_allocator = mem.nil_allocator()
	dry := h2_error(415, "unsupported media type")
	context.temp_allocator = temp
	testing.expect_value(t, dry.status, 415)
	testing.expect_value(t, len(dry.body), 0)

	whole := h2_error(415, "unsupported media type")
	defer free_all(context.temp_allocator)
	testing.expect_value(t, whole.status, 415)
	testing.expect_value(t, string(whole.body), "unsupported media type\n")
}

/*
An HTTP/1.1 request whose fields this server has no room to keep ends
unanswered, rather than reading as a request with an empty path, query or
content type: those draw a 404 or a 415 the client did not earn.
*/
@(test)
test_an_http_request_without_room_is_not_read_short :: proc(t: ^testing.T) {
	RAW :: "GET /dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE HTTP/1.1\r\nHost: dns.example\r\n\r\n"
	for dry in ([]bool{false, true}) {
		client, accepted, paired := loopback_tcp_pair(t)
		if !paired {
			return
		}
		defer net.close(accepted)
		_, serr := net.send_tcp(client, transmute([]u8)string(RAW))
		net.close(client)
		if !testing.expect_value(t, serr, nil) {
			return
		}
		if oerr := net.set_option(accepted, .Receive_Timeout, 3 * time.Second); !testing.expect_value(t, oerr, nil) {
			return
		}
		// On the heap, sized for the whole request: only the fields are refused.
		buf, buf_err := make([dynamic]u8, 0, HTTP_BUF_SIZE, context.allocator)
		if !testing.expect_value(t, buf_err, nil) {
			return
		}
		defer delete(buf)
		r := Http_Reader {
			conn = Conn{socket = accepted, peer = net.Endpoint{address = net.IP4_Loopback, port = 1}},
			buf  = buf,
		}
		temp := context.temp_allocator
		context.temp_allocator = mem.nil_allocator() if dry else temp
		req, status, ok := read_http_request(&r)
		context.temp_allocator = temp
		buf = r.buf
		if dry {
			testing.expectf(t, !ok, "read with no room as %s %q, status %d", req.method, req.path, status)
		} else {
			testing.expect(t, ok, "the request was not read")
			testing.expect_value(t, req.path, "/dns-query")
		}
		free_all(context.temp_allocator)
	}
}

/*
A refresh the heap has no room for - the refresh, or its copy of the key, the
query or the client - is declined, as a full table declines one: started, it
would ask the upstream an empty query and be charged for the answer.
*/
@(test)
test_a_refresh_without_room_is_declined :: proc(t: ^testing.T) {
	f: Stale_Fixture
	if !stale_fixture_start(t, &f, time.Second, looped = true) {
		return
	}
	defer stale_fixture_stop(&f)
	query := stale_query(true)
	for n in 1 ..= 4 {
		fail := testkit.Fail_Nth{fail_at = n, fail_for = 1}
		heap := context.allocator
		context.allocator = testkit.fail_nth(&fail)
		r := start_refresh(&f.srv, "refresh.example.", query, .UDP, "192.0.2.1", dns.MAX_UDP_SIZE, time.tick_now())
		context.allocator = heap
		if !testing.expectf(t, r == nil, "allocation %d refused: a refresh was started", n) {
			// The caller's reference, so the job can finish and the loop stop.
			refresh_release(r)
			return
		}
		testing.expectf(t, fail.seen >= n, "allocation %d refused, of %d", n, fail.seen)
		for slot in f.srv.refreshes.slots {
			testing.expectf(t, slot == nil, "allocation %d refused: a refresh holds a slot", n)
		}
	}
	free_all(context.temp_allocator)
}

/*
A DoH connection over HTTP/2 there is no room to serve ends before anything is
read from it or written to it: the connection is the server's first allocation,
and nothing else is touched without it.
*/
@(test)
test_a_doh2_connection_without_room_is_not_served :: proc(t: ^testing.T) {
	cfg: config.Config
	s := local_server(&cfg)
	defer free_all(context.temp_allocator)
	f := testkit.Fail_Nth {
		fail_at  = 1,
		fail_for = 1,
	}
	{
		context.allocator = testkit.fail_nth(&f)
		// No TLS connection: one touched before the refusal would trap.
		serve_doh2(&s, nil, "dry", {})
	}
	testing.expect_value(t, f.seen, 1)
}

/*
Upstreams with no room to build them, or to copy a route's domains, are not
built, so a reload keeps the running ones. A route short a domain would send
that domain's names to the public upstream.
*/
@(test)
test_upstreams_without_room_are_not_built :: proc(t: ^testing.T) {
	cfg: config.Config
	cfg.upstream = config.Upstream_Config {
		servers = {{name = "public", kind = .UDP, address = "192.0.2.1", port = 53}},
		timeout = time.Second,
		zones = {
			{
				domains = {"corp.example.", "home.arpa."},
				upstream = {servers = {{name = "corp", kind = .UDP, address = "192.0.2.2", port = 53}}, timeout = time.Second},
			},
		},
	}
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)
	refused := 0
	for at := 1; ; at += 1 {
		f := testkit.Fail_Nth {
			backing  = mem.tracking_allocator(&track),
			fail_at  = at,
			fail_for = 1,
		}
		s := Server {
			cfg = &cfg,
		}
		built: bool
		{
			context.allocator = testkit.fail_nth(&f)
			built = build_upstreams(&s, &s, resolve = false)
		}
		if f.seen < at {
			// Nothing was refused: the default group and the whole route.
			if testing.expect(t, built, "built nothing with nothing refused") &&
			   testing.expect_value(t, len(s.routes), 1) {
				testing.expectf(t, slice.equal(s.routes[0].domains, cfg.upstream.zones[0].domains), "the route claims %v", s.routes[0].domains)
			}
			context.allocator = mem.tracking_allocator(&track)
			release_parts(&s, {.Upstreams})
			break
		}
		refused += 1
		if !testing.expectf(t, !built && s.group == nil && s.routes == nil, "allocation %d refused: built %v, with %d routes", at, built, len(s.routes)) {
			context.allocator = mem.tracking_allocator(&track)
			release_parts(&s, {.Upstreams})
		}
	}
	// Each group and its servers, the routes, and each domain.
	testing.expectf(t, refused >= 6, "only %d allocations were refused", refused)
	testkit.expect_no_leaks(t, &track, "upstreams refused an allocation")
}
