package server

import "core:testing"
import "elodin:cache"
import "elodin:config"
import "elodin:dns"
import "elodin:filter"

/*
Issue #798: with the cache on, an upstream answer whose names run past
`dns.NAME_BUDGET` is refused on every road that reads it, and the refusal is
remembered under a key of its own (`cache.Key_Kind.Over_Budget`), so a repeat of
the question is answered from that memory instead of fetching and reading the
same reply again. A question the rebinding check reads gets its NODATA instead
of the SERVFAIL.
*/

// Which of the answer's readers are on, and the reply they read.
@(private = "file")
Road :: struct {
	name:     string,
	rebind:   bool,
	blocking: bool,
	type:     dns.Type,
	// The budget spent in the additional section, after a one-record answer
	// the answer-section reading alone could read.
	cheap:    bool,
}

@(private = "file")
ROADS := [?]Road {
	{name = "the cache alone", type = .MX},
	{name = "the rebinding check", rebind = true, type = .A},
	{name = "the chain walk", blocking = true, type = .MX},
	{name = "the rebinding check, cheap answer", rebind = true, type = .A, cheap = true},
	{name = "the chain walk, cheap answer", blocking = true, type = .MX, cheap = true},
}

// The bomb for `road`, with its answer count moved to the additional section
// but one where `road.cheap`. Allocated with `context.allocator`.
@(private = "file")
road_bomb :: proc(road: Road, records := 0) -> []u8 {
	bomb := name_budget_bomb(records = records, type = road.type)
	if road.cheap {
		rest := (int(bomb[6]) << 8 | int(bomb[7])) - 1
		bomb[6], bomb[7] = 0, 1
		bomb[10], bomb[11] = u8(rest >> 8), u8(rest)
	}
	return bomb
}

// The client's question for `bomb`, with an OPT record so a refusal can carry
// its extended error.
@(private = "file")
bomb_query :: proc(t: ^testing.T, bomb: []u8, type: dns.Type) -> (query: []u8, msg: dns.Message, ok: bool) {
	name, _, nerr := dns.decode_name(bomb, dns.HEADER_SIZE, context.temp_allocator)
	if !testing.expectf(t, nerr == .None, "the bomb's question does not decode: %v", nerr) {
		return
	}
	query = test_query(name, type = type, opt = dns.make_opt(config.DEFAULT_MAX_UDP_RESPONSE, false))
	derr: dns.Decode_Error
	msg, derr = dns.decode_message(query, context.temp_allocator)
	if !testing.expectf(t, derr == .None, "the client's query does not decode: %v", derr) {
		return
	}
	return query, msg, true
}

// A server with a mock upstream, and a cache unless `uncached`, with `road`'s
// readers on. The caller keeps `h` where it declared it and stops it, and
// destroys `engine`.
@(private = "file")
road_start :: proc(t: ^testing.T, h: ^Harness, road: Road, uncached := false) -> (engine: ^filter.Engine, ok: bool) {
	if !harness_start(t, h, caching = !uncached) {
		return
	}
	h.cfg.rebind.enabled = road.rebind
	h.cfg.blocking.enabled = road.blocking
	if road.blocking {
		engine = make_engine(t, nil, nil)
		h.srv.filters = engine
	}
	return engine, true
}

/*
Whether `response` is the refusal of a reply over the budget `road` gets: the
rebinding check's NODATA where it reads the question, the SERVFAIL with its
extended error elsewhere.
*/
@(private = "file")
expect_refusal :: proc(t: ^testing.T, road: Road, response: []u8, outcome: Outcome, what: string) {
	code, text := extended_error(response)
	if road.rebind {
		testing.expectf(t, outcome == .Blocked, "%s: %s outcome %v", road.name, what, outcome)
		testing.expectf(t, dns.peek_rcode(response) == .No_Error, "%s: %s answered %v", road.name, what, dns.peek_rcode(response))
		testing.expectf(t, code == EDE_BLOCKED && text == "rebind", "%s: %s extended error %d %q", road.name, what, code, text)
		return
	}
	testing.expectf(t, outcome == .Failed, "%s: %s outcome %v", road.name, what, outcome)
	testing.expectf(t, dns.peek_rcode(response) == .Serv_Fail, "%s: %s answered %v", road.name, what, dns.peek_rcode(response))
	testing.expectf(t, code == EDE_OTHER && text == OVER_BUDGET_TEXT, "%s: %s extended error %d %q", road.name, what, code, text)
}

// `bomb` handed to `finish_answer` as the upstream's reply to the question
// `msg` asks, the way `resolve_query` hands it over after a miss.
@(private = "file")
answer_with :: proc(t: ^testing.T, s: ^Server, msg: dns.Message, bomb: []u8, spent: ^int) -> (st: Query_State, ok: bool) {
	st = stage_state(s, msg, spent, context.temp_allocator)
	if !testing.expect(t, !answer_from_cache(&st), "the question was answered before it was forwarded") {
		return
	}
	st.resp = bomb
	finish_answer(&st)
	return st, true
}

@(test)
test_an_answer_over_the_name_budget_is_refused_and_remembered :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	for road in ROADS {
		h: Harness
		engine, started := road_start(t, &h, road)
		if !started {
			return
		}
		defer harness_stop(&h)
		defer if engine != nil {filter.engine_destroy(engine)}

		bomb := road_bomb(road)
		defer delete(bomb)
		query, msg, built := bomb_query(t, bomb, road.type)
		if !built {
			return
		}
		// The premise: the reply runs past the budget, and with `cheap` its
		// answer section reads on its own.
		whole := decode_answer(bomb, answer_section = false, spent = nil, allocator = context.temp_allocator)
		testing.expectf(t, whole.full_err == .Name_Budget, "%s: the reply is not over the budget: %v", road.name, whole.full_err)
		if road.cheap {
			_, aerr := dns.decode_through_answer(bomb, context.temp_allocator)
			testing.expectf(t, aerr == .None, "%s: the cheap answer section does not read: %v", road.name, aerr)
		}

		spent: int
		st, staged := answer_with(t, &h.srv, msg, bomb, &spent)
		if !staged {
			return
		}
		testing.expectf(t, st.ok, "%s: nothing was answered", road.name)
		expect_refusal(t, road, st.response, st.outcome, "the first answer")

		stored, _, found := cache.get(h.answers, st.over_budget_key, context.temp_allocator, probe = true)
		if testing.expectf(t, found, "%s: the refusal was not remembered", road.name) {
			testing.expectf(t, dns.peek_rcode(stored) == .Serv_Fail, "%s: the memory holds %v", road.name, dns.peek_rcode(stored))
		}
		// Nothing under the question's own key: the reply is not an answer.
		_, _, answer_kept := cache.get(h.answers, st.key, context.temp_allocator, probe = true)
		testing.expectf(t, !answer_kept, "%s: the reply was stored as an answer", road.name)

		// The repeat, asked of the whole server: answered from the memory,
		// with nothing sent upstream.
		rebind_before := h.srv.stats.rebind
		again, outcome, served := handle_query(&h.srv, query, .UDP, TEST_CLIENT, context.temp_allocator)
		testing.expectf(t, served, "%s: the repeat was not answered", road.name)
		expect_refusal(t, road, again, outcome, "the repeat")
		if road.rebind {
			testing.expectf(t, h.srv.stats.rebind == rebind_before + 1, "%s: the repeat counted %d in rebind=", road.name, h.srv.stats.rebind - rebind_before)
		}
		again_id, has_id := dns.peek_id(again)
		testing.expectf(t, has_id && again_id == 0x4242, "%s: the repeat carries transaction ID %04x", road.name, again_id)
		testing.expectf(t, mock_untouched(h.socket, query), "%s: the repeat was forwarded", road.name)
	}
}

/*
The other side of the bound: a reply one record short of the budget is an answer,
stored under the question's own key, with nothing remembered as a refusal.
*/
@(test)
test_an_answer_within_the_name_budget_is_stored :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	road := Road {
		name = "within",
		type = .MX,
	}
	h: Harness
	if _, started := road_start(t, &h, road); !started {
		return
	}
	defer harness_stop(&h)

	// What the bomb's name costs once escaped, read rather than written down:
	// the question's copy, then two a record, so one record past `within` is
	// past the budget.
	one := road_bomb(road, records = 1)
	defer delete(one)
	name, _, nerr := dns.decode_name(one, dns.HEADER_SIZE, context.temp_allocator)
	if !testing.expectf(t, nerr == .None, "the bomb's question does not decode: %v", nerr) {
		return
	}
	within := (dns.NAME_BUDGET - len(name)) / (2 * len(name))
	bomb := road_bomb(road, records = within)
	defer delete(bomb)
	over := road_bomb(road, records = within + 1)
	defer delete(over)
	// The premise, at both ends of the bound.
	testing.expect_value(t, decode_answer(bomb, answer_section = false, spent = nil, allocator = context.temp_allocator).full_err, dns.Decode_Error.None)
	testing.expect_value(t, decode_answer(over, answer_section = false, spent = nil, allocator = context.temp_allocator).full_err, dns.Decode_Error.Name_Budget)

	_, msg, built := bomb_query(t, bomb, road.type)
	if !built {
		return
	}
	spent: int
	st, staged := answer_with(t, &h.srv, msg, bomb, &spent)
	if !staged {
		return
	}
	testing.expectf(t, st.ok && st.outcome == .Forwarded, "ok=%v outcome=%v", st.ok, st.outcome)
	_, _, answer_kept := cache.get(h.answers, st.key, context.temp_allocator, probe = true)
	testing.expect(t, answer_kept, "the answer was not stored")
	_, _, refused := cache.get(h.answers, st.over_budget_key, context.temp_allocator, probe = true)
	testing.expect(t, !refused, "an answer within the budget was remembered as a refusal")
}

// The answer, the Bogus verdict and the refusal over the budget are three
// keys, so none of them replaces another.
@(test)
test_the_memory_is_a_key_of_its_own :: proc(t: ^testing.T) {
	buf: [3][cache.KEY_MAX]u8
	answer := cache.make_key(buf[0][:], "example.com.", .A, .IN, false)
	bogus := cache.make_key(buf[1][:], "example.com.", .A, .IN, false, kind = .Bogus)
	over := cache.make_key(buf[2][:], "example.com.", .A, .IN, false, kind = .Over_Budget)
	testing.expect(t, answer != bogus && answer != over && bogus != over, "two kinds of entry share a key")
}

/*
A question that is validated is refused by the validator first, which reads the
same bytes as unparseable and Bogus, and that verdict is remembered under its
own key as any Bogus one is; the memory of a refusal over the budget is not
written.
*/
@(test)
test_a_validated_answer_over_the_budget_is_remembered_as_bogus :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	h: Harness
	if !harness_start(t, &h, caching = true, validating = true) {
		return
	}
	defer harness_stop(&h)

	bomb := name_budget_bomb(type = .A)
	defer delete(bomb)
	query, msg, built := bomb_query(t, bomb, .A)
	if !built {
		return
	}
	spent: int
	st := stage_state(&h.srv, msg, &spent, context.temp_allocator)
	if !testing.expect(t, !answer_from_cache(&st), "the question was answered before it was forwarded") {
		return
	}
	if !testing.expect(t, st.validating, "the premise: the question is not validated") {
		return
	}
	st.resp = bomb
	if !judge_reply(&st) && !validate_reply(&st) {
		finish_answer(&st)
	}
	testing.expectf(t, st.ok && st.outcome == .Failed, "ok=%v outcome=%v", st.ok, st.outcome)
	_, _, bogus := cache.get(h.answers, st.verdict_key, context.temp_allocator, probe = true)
	testing.expect(t, bogus, "the Bogus verdict was not remembered")
	_, _, over := cache.get(h.answers, st.over_budget_key, context.temp_allocator, probe = true)
	testing.expect(t, !over, "the refusal over the budget was remembered beside the verdict")

	_, outcome, served := handle_query(&h.srv, query, .UDP, TEST_CLIENT, context.temp_allocator)
	testing.expectf(t, served && outcome == .Failed, "repeat served=%v outcome=%v", served, outcome)
	testing.expect(t, mock_untouched(h.socket, query), "the repeat was forwarded")
}

/*
A routed apex `DS` the route answered in the parent's place is never stored, so
a reply over the budget is not refused there either: its readers decide, and
with the cache the only one it is forwarded unread.
*/
@(test)
test_an_unproven_apex_ds_over_the_budget_is_not_remembered :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	road := Road {
		name = "apex",
		type = .MX,
	}
	h: Harness
	if _, started := road_start(t, &h, road); !started {
		return
	}
	defer harness_stop(&h)

	bomb := road_bomb(road)
	defer delete(bomb)
	_, msg, built := bomb_query(t, bomb, road.type)
	if !built {
		return
	}
	spent: int
	st := stage_state(&h.srv, msg, &spent, context.temp_allocator)
	if !testing.expect(t, !answer_from_cache(&st), "the question was answered before it was forwarded") {
		return
	}
	st.resp = bomb
	st.unproven_apex_ds = true
	finish_answer(&st)
	testing.expectf(t, st.ok && st.outcome == .Forwarded, "ok=%v outcome=%v", st.ok, st.outcome)
	_, _, over := cache.get(h.answers, st.over_budget_key, context.temp_allocator, probe = true)
	testing.expect(t, !over, "the refusal of an unproven apex DS was remembered")
}

/*
With the cache off a reply over the budget is not refused, because nothing could
remember it: an answer section the walk or the rebinding check reads on its own
is served, as for a reply with a malformed tail.
*/
@(test)
test_with_the_cache_off_a_cheap_answer_over_the_budget_is_served :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	for road in ROADS {
		if !road.cheap {
			continue
		}
		h: Harness
		engine, started := road_start(t, &h, road, uncached = true)
		if !started {
			return
		}
		defer harness_stop(&h)
		defer if engine != nil {filter.engine_destroy(engine)}

		bomb := road_bomb(road)
		defer delete(bomb)
		_, msg, built := bomb_query(t, bomb, road.type)
		if !built {
			return
		}
		spent: int
		st, staged := answer_with(t, &h.srv, msg, bomb, &spent)
		if !staged {
			return
		}
		testing.expectf(t, st.ok && st.outcome == .Forwarded, "%s: ok=%v outcome=%v", road.name, st.ok, st.outcome)
		testing.expectf(t, dns.peek_rcode(st.response) == .No_Error, "%s: answered %v", road.name, dns.peek_rcode(st.response))
		testing.expectf(t, int(st.response[6]) << 8 | int(st.response[7]) >= 1, "%s: the answer section was not served", road.name)
	}
}

/*
A refusal the cache declines to keep saves nothing, so the reply is not refused:
its readers decide, and with the cache the only one it is forwarded unread.
*/
@(test)
test_a_refusal_the_cache_declines_leaves_the_reply_to_its_readers :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	road := Road {
		name = "declined",
		type = .MX,
	}
	h: Harness
	if _, started := road_start(t, &h, road); !started {
		return
	}
	defer harness_stop(&h)
	// No entry fits in a byte, the refusal included.
	cache.reconfigure(h.answers, cache.Options{max_entries = 8, max_bytes = 1})

	bomb := road_bomb(road)
	defer delete(bomb)
	_, msg, built := bomb_query(t, bomb, road.type)
	if !built {
		return
	}
	spent: int
	st, staged := answer_with(t, &h.srv, msg, bomb, &spent)
	if !staged {
		return
	}
	testing.expectf(t, st.ok && st.outcome == .Forwarded, "ok=%v outcome=%v", st.ok, st.outcome)
	_, _, over := cache.get(h.answers, st.over_budget_key, context.temp_allocator, probe = true)
	testing.expect(t, !over, "the premise: the cache kept the refusal")
}

/*
A prefetch is not a client, so a refusal the rebinding check reaches for one -
over the budget, unreadable, or a private address - counts nothing in `rebind=`;
the same refusals for a client count one each.
*/
@(test)
test_a_prefetch_counts_no_rebind_refusal :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	road := Road {
		name = "prefetch",
		rebind = true,
		type = .A,
	}
	h: Harness
	if _, started := road_start(t, &h, road); !started {
		return
	}
	defer harness_stop(&h)
	bomb := road_bomb(road, records = 1)
	defer delete(bomb)
	_, msg, built := bomb_query(t, bomb, road.type)
	if !built {
		return
	}
	q := msg.question[0]
	unreadable := Decoded_Answer {
		full_err    = .Short_Buffer,
		partial_err = .Short_Buffer,
	}
	private := Decoded_Answer {
		msg  = dns.Message{question = msg.question, answer = []dns.Record{a_record(q.name, {192, 168, 1, 1})}},
		full = true,
	}
	refuse_all :: proc(t: ^testing.T, s: ^Server, msg: dns.Message, decoded: []Decoded_Answer, spent: ^int) {
		st := stage_state(s, msg, spent, context.temp_allocator)
		over_budget_nodata(&st)
		for d in decoded {
			_, _, refused := rebind_refusal(s, msg, msg.question[0], d, dns.MAX_UDP_SIZE, context.temp_allocator)
			testing.expect(t, refused, "the premise: the rebinding check passed the answer")
		}
	}
	spent: int
	{
		prefetching = true
		defer prefetching = false
		refuse_all(t, &h.srv, msg, {unreadable, private}, &spent)
	}
	testing.expect_value(t, h.srv.stats.rebind, 0)
	refuse_all(t, &h.srv, msg, {unreadable, private}, &spent)
	testing.expect_value(t, h.srv.stats.rebind, 3)
}
