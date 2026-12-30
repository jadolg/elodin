package itest

import "base:runtime"
import "core:slice"
import "core:strings"
import "core:time"

/*
The upstreams a mock-mode scenario runs against: one mock per entry in the
scenario's `kinds`, every one answering from the same synthetic zone.

The same zone is what lets several of them stand in for one. The mock's answer is
a function of the question and nothing else about the exchange - not which mock,
not which transport - so whichever of them a strategy picks, raced or rotated or
routed, the reply it sent is this query's reference.
*/
Parity_Upstreams :: struct {
	// Parallel: entry `i` is a plain mock or, for an HTTPS upstream, a DoH one.
	mocks: [dynamic]^Mock,
	doh:   [dynamic]^Doh2_Mock,
	ports: [dynamic]int,
}

parity_upstreams_start :: proc(r: ^Runner, s: Parity_Scenario) -> (ups: Parity_Upstreams, ok: bool) {
	ups.mocks = make([dynamic]^Mock, 0, len(s.kinds))
	ups.doh = make([dynamic]^Doh2_Mock, 0, len(s.kinds))
	ups.ports = make([dynamic]int, 0, len(s.kinds))
	for kind in s.kinds {
		port := next_port(r)
		append(&ups.ports, port)
		if kind == .HTTPS {
			d := doh2_mock_make(port, "/dns-query", nil)
			d.parity, d.wide = true, s.wide
			append(&ups.mocks, nil)
			append(&ups.doh, d)
			if !doh2_mock_start(d, r.cert_file, r.key_file) {
				fail(r, "the parity doh mock did not start on port %d", port)
				return ups, false
			}
			continue
		}
		m := mock_make("parity", port)
		mock_parity_all(m, wide = s.wide)
		append(&ups.mocks, m)
		append(&ups.doh, nil)
		started := kind == .TLS ? mock_start(m, r.cert_file, r.key_file) : mock_start(m)
		if !started {
			fail(r, "the parity mock did not start on port %d", port)
			return ups, false
		}
	}
	return ups, true
}

parity_upstreams_stop :: proc(ups: ^Parity_Upstreams) {
	for m in ups.mocks {
		if m != nil {
			mock_stop(m)
		}
	}
	for d in ups.doh {
		if d != nil {
			doh2_mock_stop(d)
		}
	}
	delete(ups.mocks)
	delete(ups.doh)
	delete(ups.ports)
}

parity_upstreams_reset :: proc(ups: ^Parity_Upstreams) {
	for m, i in ups.mocks {
		if m != nil {
			mock_reset_replies(m)
		} else {
			doh2_mock_reset_replies(ups.doh[i])
		}
	}
}

/*
The reply this query was answered from, and which upstream sent it.

`asked` is false when no upstream answered this question since the last reset,
which is the server having answered from its own mouth.

Each member's latest reply to this query's question since the reset is the one
read (`parity_upstream_latest`): a reply to an earlier query that lands after
the reset would otherwise be the reference for a question it never answered, and
a lookup the server makes on its own can reach a member after its answer did. Under the race strategy
`parity_upstreams_drain` keeps a loser from landing after the reset at all; the
check is for the asks nothing drains. Where several upstreams answered - the
race again - any whole reply will do, because the zone is the same zone; one cut
short for a datagram is only taken if there is nothing better, which there
always is once the retry over TCP has come back.
*/
parity_upstreams_reference :: proc(
	ups: ^Parity_Upstreams,
	q: Parity_Query,
) -> (
	reference: []u8,
	from: int,
	asked: bool,
) {
	from = -1
	for _, i in ups.mocks {
		reply := parity_upstream_latest(ups, i, q) or_continue
		whole := parity_whole(reply)
		if reference == nil || whole {
			reference, from = reply, i
		}
		asked = true
		if whole {
			break
		}
	}
	return
}

/*
Wait until every upstream has sent a whole reply to `q`, or `deadline` passes,
and say which.

Under `strategy: race` the server answers from the first reply and leaves the
losers running (`Race_State` in src/upstream/group.odin). A loser that lands
after the next reset is read as a reply to the next ask - with the cache on,
the next ask is usually the same question served from the cache, and nothing
in a reply tells the two asks apart: the server sends the question folded to
lower case under a fresh ID (`upstream_query` in src/server/resolver.odin). So
the ask is not over until the race is: every member asked, and every member's
replies since the reset holding a whole answer to `q`, a stub's retry over TCP
included (issue #573). A mock records a reply before it sends it, so that is
the event. The latest reply to `q`, not the last reply: a lookup the server
makes on its own - a refresh running on past the client it answered - can reach
the member after the race's leg did, with another question.

The mocks answer every query, so this ends on the event. `deadline` is a guard
against a hang: a leg lives at most the upstream timeout, so once that has
passed since the answer, nothing is left to land.
*/
parity_upstreams_drain :: proc(ups: ^Parity_Upstreams, q: Parity_Query, deadline: time.Tick) -> (drained: bool) {
	for i in 0 ..< len(ups.mocks) {
		for {
			// Each poll copies and parses a reply; handed back every time
			// rather than piling up to the deadline's worth.
			runtime.DEFAULT_TEMP_ALLOCATOR_TEMP_GUARD()
			if parity_upstream_answered(ups, i, q) {
				break
			}
			if time.tick_diff(time.tick_now(), deadline) <= 0 {
				return false
			}
			time.sleep(time.Millisecond) // lint:allow a poll `deadline` bounds: no mock signals a reply recorded, and whether it answers `q` takes a parse
		}
	}
	return true
}

// Upstream `i`'s latest reply to `q` since the reset, among the replies it
// kept: false where none of them answers `q`.
parity_upstream_latest :: proc(ups: ^Parity_Upstreams, i: int, q: Parity_Query) -> (reply: []u8, found: bool) {
	kept := mock_kept_replies(ups.mocks[i]) if ups.mocks[i] != nil else doh2_mock_kept_replies(ups.doh[i])
	#reverse for r in kept {
		if parity_answers_question(r, q) {
			return r, true
		}
	}
	return nil, false
}

// Whether upstream `i`'s latest reply to `q` since the reset is a whole one: a
// stub behind a whole answer still has its retry over TCP to come.
parity_upstream_answered :: proc(ups: ^Parity_Upstreams, i: int, q: Parity_Query) -> bool {
	reply, found := parity_upstream_latest(ups, i, q)
	return found && parity_whole(reply)
}

// Upstream `i`'s last reply and its count since the reset, mock or DoH alike.
parity_upstream_last_reply :: proc(ups: ^Parity_Upstreams, i: int) -> (reply: []u8, count: int) {
	if ups.mocks[i] != nil {
		return mock_last_reply(ups.mocks[i])
	}
	return doh2_mock_last_reply(ups.doh[i])
}

// Whether `reply` is a whole reply: long enough for its flags, and TC clear.
parity_whole :: proc(reply: []u8) -> bool {
	return len(reply) > 2 && reply[2] & 0x02 == 0
}

// Whether `reply` is an answer to `q`'s question, name compared without case.
parity_answers_question :: proc(reply: []u8, q: Parity_Query) -> bool {
	m := pw_parse(reply, context.temp_allocator)
	if !m.ok || len(m.question) != 1 {
		return false
	}
	got := m.question[0]
	return got.type == q.qtype && got.class == q.qclass && pw_names_equal_fold(got.name, q.name)
}

/*
A cached answer's reference: the reply the upstream gave the last time this
question was put to it, and when.

A cached answer is served without asking anybody, so there is no reply of this
query's own to hold it against. The mock's answer is a function of the question,
though, so the reply it gave the query that filled the entry is the reply the
entry was made from - and the entry's age is how far its ttls may have counted
down since.
*/
Parity_Cached :: struct {
	reply: []u8,
	at:    time.Tick,
}

/*
Keyed the way the server's cache is (`cache.make_key`): the question folded to
lower case, its type and class, and the DO and CD bits.

The mock's answer does not depend on either bit, so a coarser key would find
the right records - and the wrong moment. The server holds one entry per
DO/CD pair, filled at different times, and an entry's age is what a cached ttl
is judged by; keyed without them, the reference's time is whichever pair was
forwarded last, and an older entry's countdown reads as a ttl that fell further
than it had any right to.
*/
parity_cache_key :: proc(q: Parity_Query, allocator := context.temp_allocator) -> string {
	n := len(q.name)
	key := make([]u8, n + 6, allocator)
	copy(key, q.name)
	pw_lower_name(key[:n])
	key[n] = u8(q.qtype >> 8)
	key[n + 1] = u8(q.qtype)
	key[n + 2] = u8(q.qclass >> 8)
	key[n + 3] = u8(q.qclass)
	key[n + 4] = u8(q.do_bit)
	key[n + 5] = u8(q.cd)
	return string(key)
}

parity_cache_store :: proc(store: ^map[string]Parity_Cached, q: Parity_Query, reply: []u8, at: time.Tick) {
	key := parity_cache_key(q)
	if old, found := store[key]; found {
		delete(old.reply)
		store[key] = Parity_Cached{reply = slice.clone(reply), at = at}
		return
	}
	store[strings.clone(key)] = Parity_Cached{reply = slice.clone(reply), at = at}
}

parity_cache_destroy :: proc(store: ^map[string]Parity_Cached) {
	for key, v in store {
		delete(key)
		delete(v.reply)
	}
	delete(store^)
}
