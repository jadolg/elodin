package server

import "core:sync"
import "core:time"
import "elodin:config"
import "elodin:dns"
import "elodin:logx"
import "elodin:loop"

/*
Queries answered on fibers of their own: every UDP datagram, every DoH request
over HTTP/2, every TCP or DoT query beside its connection's own place, every
refresh of an expired or expiring entry.

A query that waits on an upstream parks its fiber and the loop runs others, so
how many can be in flight at once is not a count of threads. What bounds it is
`server.max_pending`, counted here: a query is counted from the moment it is
admitted until its answer is built, the time its stack, its scratch and the
buffers it reads its answers into are at work. An answer left waiting on its
client holds only its copy (`answer_off_scratch`). Past the bound
a datagram is dropped, an HTTP/2 request answered 503, and a TCP or DoT query
waits for its connection's own place (see `max_pending` in `docs/sizing.md`).

A connection's own place is not counted: one query per TCP or DoT connection
(see `Stream_Session`) and every HTTP/1.1 one, which answers on its
connection's fiber. `server.max_connections` already bounds those; counting them
here as well would let a few slow connections turn away datagrams they were
never competing with.
*/

Submit_Result :: enum u8 {
	Accepted,
	// `max_pending` queries are already in flight.
	Full,
	// The server is shutting down and starts no more.
	Stopped,
}

/*
Start `fn(data)` on a fiber of the calling fiber's loop, counted against `limit`
in flight. A limit of zero or less is none. `fn` calls `query_done` as the last
thing it does, whatever happens.

Decided and counted in one step: the readers and connections asking are on
several loops at once, so a check followed by a spawn is a gap every one of them
can pass through together.

On the caller's own loop because the query will answer on the caller's socket or
stream, which lives there; off a loop - a test driving the resolver from a
thread of its own - on the server's first loop, or nowhere when it has none.
*/
submit_query :: proc(s: ^Server, fn: proc(data: rawptr), data: rawptr, limit: int) -> Submit_Result {
	if !take_place(&s.pending, limit) {
		return .Full
	}
	l := loop.current_loop()
	if l == nil && len(s.loops) > 0 {
		l = s.loops[0]
	}
	if l != nil {
		if _, ok := loop.spawn(l, fn, data); ok {
			return .Accepted
		}
	}
	query_done(s)
	return .Stopped
}

/*
How many of the queries counted in `server.max_pending` may be waiting on an
upstream at once: everything but a reserved quarter, never fewer than two, the
reservation `config.derive_chain_walks` keeps from the chain walks (issue #356)
and for the same reason - the reserved places are never held for an upstream's
timeout, so they turn over at the speed of the cache (issue #623). Never fewer
than one place to wait in either, so a `max_pending` of two reserves one and of
one reserves none. Zero, which is no bound, where `max_pending` sets none.
*/
upstream_wait_ceiling :: proc(s: ^Server) -> int {
	limit := live(s).cfg.server.max_pending
	if limit <= 0 {
		return 0
	}
	return config.derive_chain_walks(limit)
}

/*
Take a place among the queries waiting on an upstream, or report there is none
under `ceiling`; zero or less is no bound. Decided and counted in one step, as
`submit_query` is and for its reason.
*/
upstream_wait_begin :: proc(s: ^Server, ceiling: int) -> bool {
	return take_place(&s.upstream_waits, ceiling)
}

// `n` more on `counter` unless that takes it past `limit`, zero or less being no
// limit: `submit_query`'s, `upstream_wait_begin`'s and `answer_off_scratch`'s
// check-and-count.
@(private)
take_place :: proc(counter: ^int, limit: int, n := 1) -> bool {
	for {
		held := sync.atomic_load(counter)
		if limit > 0 && held + n > limit {
			return false
		}
		if _, taken := sync.atomic_compare_exchange_weak(counter, held, held + n); taken {
			return true
		}
	}
}

// The end of a wait `upstream_wait_begin` started.
upstream_wait_end :: proc(s: ^Server) {
	sync.atomic_sub(&s.upstream_waits, 1)
}

// The end of a query `submit_query` started.
query_done :: proc(s: ^Server) {
	sync.atomic_sub(&s.pending, 1)
}

// What `answer_off_scratch` made of an answer.
Off_Scratch :: enum {
	Moved,
	// No room on the heap for the copy.
	No_Room,
	// Neither the connection's `STREAM_MAX_ANSWER_BYTES` nor the server's
	// `answer_pool_size` has room for it.
	Over_Budget,
}

/*
Copy `parts` into one block of the heap, point each at its copy, and free the
calling fiber's scratch, for an answer that is built and has only to wait on its
client: what the wait holds is then the answer, not every byte it took to work it
out (#792). The copy is charged to `waiting`, the answer bytes the connection has
waiting on its client (`answer_charge`); once the answer is written the caller
gives the charge back (`answer_discharge`) and frees `owned`.

Anything but `.Moved` changes nothing: `.No_Room` with no room for the block,
`.Over_Budget` where `answer_charge` refuses it.

Only where nothing on the calling fiber's scratch but `parts` is needed after.
*/
answer_off_scratch :: proc(s: ^Server, waiting: ^int, parts: ..^[]u8) -> (owned: []u8, result: Off_Scratch) {
	total := 0
	for part in parts {
		total += len(part^)
	}
	if !answer_charge(s, waiting, total) {
		return nil, .Over_Budget
	}
	built: bool
	if owned, built = dns.alloc_slice([]u8, total, context.allocator); !built {
		answer_discharge(s, waiting, total)
		return nil, .No_Room
	}
	at := 0
	for part in parts {
		n := copy(owned[at:], part^)
		part^ = owned[at:][:n]
		at += n
	}
	free_all(context.temp_allocator)
	return owned, .Moved
}

/*
The bytes of answers waiting on their clients the server holds past every
connection's own `STREAM_MAX_ANSWER_BYTES`: one answer at its largest,
`MAX_ANSWER_COPY`, for each place in `server.max_pending`, the room such an
answer had there while it held its place (#792). At the smallest derived
`max_pending` that is 4 MiB, the default of Unbound's `stream-wait-size`,
which bounds the same answers server-wide. None where `max_pending` is zero.
*/
answer_pool_size :: proc(s: ^Server) -> int {
	places: int
	{
		pin_scope(s)
		places = live(s).cfg.server.max_pending
	}
	if places > max(int) / MAX_ANSWER_COPY {
		return max(int)
	}
	return max(places, 0) * MAX_ANSWER_COPY
}

// What of `held` bytes waiting on one connection lies past its own
// `STREAM_MAX_ANSWER_BYTES`, and so in the server's pool.
@(private)
answer_overflow :: #force_inline proc(held: int) -> int {
	return max(held - STREAM_MAX_ANSWER_BYTES, 0)
}

/*
Charge `n` bytes of answer to a connection that has `waiting` bytes waiting on
its client: what fits in `STREAM_MAX_ANSWER_BYTES` is the connection's, and
what does not is taken from the server's `answer_pool`, up to
`answer_pool_size`. False, with nothing charged, where the pool has no room for
it: RFC 7766 section 6.2.4 lets a server end a connection "defending against an
attack or system failure", and a client that reads, however slowly, is closed
only when the pool is full, its own answers past its share counted in it.

Each charge moves the pool by what it moves the connection's overflow, and
`answer_discharge` does the same, so the pool is always at least the sum of
every connection's overflow, and never past its size.
*/
@(private)
answer_charge :: proc(s: ^Server, waiting: ^int, n: int) -> bool {
	for {
		held := sync.atomic_load(waiting)
		over := answer_overflow(held + n) - answer_overflow(held)
		if over > 0 {
			// `take_place` reads a limit of zero as none.
			limit := answer_pool_size(s)
			if limit <= 0 || !take_place(&s.answer_pool, limit, n = over) {
				return false
			}
		}
		if _, taken := sync.atomic_compare_exchange_weak(waiting, held, held + n); taken {
			return true
		}
		sync.atomic_sub(&s.answer_pool, over)
	}
}

// Give back an `answer_charge` of `n` bytes, the connection's and the pool's.
answer_discharge :: proc(s: ^Server, waiting: ^int, n: int) {
	held := sync.atomic_sub(waiting, n)
	if over := answer_overflow(held) - answer_overflow(held - n); over > 0 {
		sync.atomic_sub(&s.answer_pool, over)
	}
}

// Whether an answer `answer_charge` refused has been reported, by transport.
@(private)
answer_budget_reported: [Protocol]bool

/*
Say that an answer of `size` bytes was refused because its connection already
had `waiting` bytes of answers waiting, the two would pass
`STREAM_MAX_ANSWER_BYTES`, and the server's `answer_pool` had no room for the
rest: the first time per transport at `warn`,
since nothing else shows it, and at `debug` after that, since the client
decides how often.
*/
@(private)
report_answer_budget :: proc(s: ^Server, proto: Protocol, client: string, waiting, size: int) {
	say, first := report_once(&answer_budget_reported[proto], logx.enabled(.Debug))
	if !say {
		return
	}
	refusal := "answering 503" if proto == .DoH else "closing the connection"
	if first {
		logx.warnf(
			"%s: %s to %s instead of a %d-byte answer: %d bytes of answers already wait for it to read them; one connection may have %d waiting, and the %d bytes the server holds for answers past that are taken; further ones are logged at debug level",
			proto_name(proto),
			refusal,
			client,
			size,
			waiting,
			STREAM_MAX_ANSWER_BYTES,
			answer_pool_size(s),
		)
	} else {
		logx.debugf(
			"%s: %s to %s instead of a %d-byte answer: %d bytes of answers already wait for it to read them, and the server's pool is taken",
			proto_name(proto),
			refusal,
			client,
			size,
			waiting,
		)
	}
}

// Queries in flight on fibers of their own, for the metrics endpoint and `max_pending`.
queries_pending :: proc(s: ^Server) -> int {
	return sync.atomic_load(&s.pending)
}

/*
Wait until every query `submit_query` started has finished, so that at shutdown
an answer already being worked on still goes out, and nothing it reaches for is
torn down under it.

Polled rather than signalled, as `conn_manager_shutdown` is: this runs once, at
the end of the process, and the queries it waits for end on their own clocks.
*/
drain_queries :: proc(s: ^Server) {
	for queries_pending(s) > 0 {
		time.sleep(SHUTDOWN_POLL)
	}
}

/*
The loop the `i`th of something runs on, wrapping round the server's loops; nil
for a server with none, which `conn_spawn` reads as "a thread of its own".
*/
server_loop :: proc(s: ^Server, i: int) -> ^loop.Loop {
	if len(s.loops) == 0 {
		return nil
	}
	return s.loops[i % len(s.loops)]
}

/*
The loop the next accepted connection goes to: each in turn.

Round robin rather than the least loaded, because a connection's cost is decided
after it is placed - an idle keep-alive and a client pipelining a hundred queries
look the same at the accept - and every loop already shares the one table of
connections the limits are counted on.
*/
next_loop :: proc(s: ^Server) -> ^loop.Loop {
	return server_loop(s, int(sync.atomic_add(&s.next_loop, 1)))
}

/*
Whether this server can start a query nobody waits on, such as a refresh: on a
loop, or with loops of its own to put one on. A `Server` built as a literal and
driven from a test's own thread has neither, and serves what it has.
*/
can_detach :: proc(s: ^Server) -> bool {
	return loop.current_loop() != nil || len(s.loops) > 0
}
