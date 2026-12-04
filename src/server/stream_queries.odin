package server

import "core:net"
import "core:sync"
import "core:time"
import "elodin:dns"
import "elodin:dnssec"
import "elodin:loop"

/*
The queries one TCP or DoT connection has in flight at once.

RFC 7766 section 6.2.1.1: "The server SHOULD process TCP queries concurrently,
just as it would for UDP"; section 7: "recursive resolvers SHOULD process TCP
queries in parallel and return individual responses as soon as they are
available, possibly out of order". A client that pipelines - Android's
Private DNS sends all of a device's queries down one DoT connection - would
otherwise have a cache hit wait out the upstream round trip of the miss in
front of it.

A connection has one place of its own, which `server.max_pending` does not
count and `server.max_connections` bounds, as it bounds the connection; the
queries beside it are counted in `max_pending`, as an HTTP/2 stream's are, so a
flood of pipelined queries is shed with the datagrams rather than beside them.
Past this many on one connection the reader stops reading until one is answered,
so one connection cannot take every place in `max_pending` for itself.

A counted query gives its place back once its answer is built, before the answer
waits on the client to read it (#792): a client that stops reading holds this
many fibers on its own connection, and no place anyone else needs. An HTTP/2
connection writes at most this many answers at once for the same reason; see
`h2_take_writer`.
*/
STREAM_MAX_IN_FLIGHT :: 16

/*
The most a TCP, DoT or HTTP/2 answer's copy off the scratch can come to: the
message, and what is moved beside it - TCP's two-byte length, or HTTP/2's
`cache-control`, which is `max-age=` and a u32 (`doh_cache_control`). An HTTP/1.1
response moves its header block with its body (`send_http_ok`), which can come
to more; it is charged alone, one response at a time, against
`STREAM_MAX_ANSWER_BYTES`.
*/
MAX_ANSWER_COPY :: dns.MAX_MESSAGE + len("max-age=") + len("4294967295")

/*
Bytes of answers one TCP, DoT or HTTP/2 connection may have waiting on its
client to read them, held apart from the scratch they were built in; see
`answer_off_scratch`.

What holds an answer on a connection is its client, and an answer is up to
`dns.MAX_MESSAGE`, of a name the client chose: without this, a client that
stops reading would hold one of the largest it can find for every query it has
in flight. Two of the largest, as `h2.MAX_CONN_REQUEST` is two of the largest
requests, so any one answer fits on a connection with nothing waiting. What
counts is every answer the client has not taken yet, those queued behind the
ones being written included. What a connection's answers come to past it is
charged to the server's `answer_pool` (`answer_charge`), so a client reading
slowly that asks for several large answers at once is answered; only where
that is full as well is an HTTP/2 answer replaced by a 503 and a TCP or DoT
connection closed.
*/
STREAM_MAX_ANSWER_BYTES :: 2 * MAX_ANSWER_COPY

/*
One connection's queries in flight, shared between its reader fiber and the
fibers answering its queries. It lives in the reader's frame, which waits for
every query to finish (`stream_settle`) before it returns.
*/
@(private)
Stream_Session :: struct {
	server:    ^Server,
	conn:      Conn,
	proto:     Protocol,
	client:    string,
	// Guards `in_flight` and `own_busy`, and is never held across a wait.
	mu:        sync.Mutex,
	// Signalled whenever a query finishes.
	done:      loop.Cond,
	in_flight: int,
	// Whether the connection's own place - see `STREAM_MAX_IN_FLIGHT` - is taken.
	own_busy:  bool,
	// Held across one whole answer, prefix and body, so two never interleave.
	write_mu:  loop.Mutex,
	// Read by the reader, both atomic. Whether nothing more is written - a write
	// failed, or the client has too much unread - set by `stream_end` from any
	// fiber; and when the last answer went out, set under `write_mu` and zero
	// before the first (`stream_answered`), the tick by `_nsec`.
	broken:      bool,
	last_answer: time.Tick,
	// Bytes of answers waiting on the client; see `STREAM_MAX_ANSWER_BYTES`. Atomic.
	answer_bytes: int,
}

// A query and its message in one block (`new_with_bytes`).
@(private)
Stream_Query :: struct {
	session: ^Stream_Session,
	// In the connection's own place rather than counted in `max_pending`.
	own:     bool,
	message: []u8,
}

/*
Answer `message` on a fiber of its own, once the connection has room for it.

Waits while `STREAM_MAX_IN_FLIGHT` are in flight. Takes the connection's own
place when it is free and a place counted in `max_pending` otherwise; with
neither to be had - `max_pending` reached, no stack or no loop to start a fiber
on - waits for the own place and answers on the calling reader, one at a time
and in order, as a connection with no room to spare is answered.
*/
@(private)
stream_dispatch :: proc(session: ^Stream_Session, message: []u8) {
	own := stream_take_place(session)
	if q, copied := new_with_bytes(Stream_Query, message); q != nil {
		q.message = copied
		q.session = session
		q.own = own
		if stream_start(session, q) {
			return
		}
		free(q)
	}
	if !own {
		stream_release(session, false)
		own = stream_take_place(session, own_only = true)
	}
	stream_answer(session, message, .Connection)
	stream_release(session, own)
}

// A place for one more query: the connection's own when free, unless `own_only`
// waits for that one alone; true when it is the own place.
@(private)
stream_take_place :: proc(session: ^Stream_Session, own_only := false) -> (own: bool) {
	sync.mutex_lock(&session.mu)
	defer sync.mutex_unlock(&session.mu)
	for session.in_flight >= STREAM_MAX_IN_FLIGHT || (own_only && session.own_busy) {
		loop.cond_wait(&session.done, &session.mu)
	}
	own = !session.own_busy
	if own {
		session.own_busy = true
	}
	session.in_flight += 1
	return own
}

// Give back a place `stream_take_place` took. The last use of `session`: the
// reader may return once it is signalled.
@(private)
stream_release :: proc(session: ^Stream_Session, own: bool) {
	sync.mutex_lock(&session.mu)
	defer sync.mutex_unlock(&session.mu)
	session.in_flight -= 1
	if own {
		session.own_busy = false
	}
	loop.cond_broadcast(&session.done)
}

// Start `q` on a fiber of the reader's loop; false leaves it the caller's.
@(private)
stream_start :: proc(session: ^Stream_Session, q: ^Stream_Query) -> bool {
	s := session.server
	if !q.own {
		max_pending: int
		{
			pin_scope(s)
			max_pending = live(s).cfg.server.max_pending
		}
		return submit_query(s, stream_query_job, q, max_pending) == .Accepted
	}
	l := loop.current_loop()
	if l == nil {
		return false
	}
	_, started := loop.spawn(l, stream_query_job, q)
	return started
}

@(private)
stream_query_job :: proc(data: rawptr) {
	q := cast(^Stream_Query)data
	session := q.session
	own := q.own
	stream_answer(session, q.message, .Connection if own else .Shared, counted = !own)
	free(q)
	free_all(context.temp_allocator)
	stream_release(session, own)
}

/*
Answer one query on `session`, writing it behind its length prefix once it is
moved off the fiber's scratch (`answer_off_scratch`): what waits on a client
that does not read is the answer, charged to the connection and past its
`STREAM_MAX_ANSWER_BYTES` to the server's pool (`answer_charge`), and not the
scratch and stack it took to work out (#801). An answer there is no room to
frame or move, or that `answer_charge` refuses, ends the connection
(`stream_end`) instead.

With `counted`, the query holds a place in `max_pending`, given back once the
answer is moved or refused: what is left is waiting on the client, which is not
work the bound is for.

Frees the calling fiber's scratch.
*/
@(private)
stream_answer :: proc(session: ^Stream_Session, message: []u8, pool: dnssec.Walk_Pool, counted := false) {
	response, _, ok := handle_query(
		session.server,
		message,
		session.proto,
		session.client,
		context.temp_allocator,
		pool = pool,
	)
	if !ok || len(response) == 0 {
		free_all(context.temp_allocator)
		if counted {
			query_done(session.server)
		}
		return
	}
	// Framed before it is moved, so the copy that waits is the one charged.
	framed, built := stream_frame(response, context.temp_allocator)
	owned: []u8
	moved := Off_Scratch.No_Room
	if built {
		owned, moved = answer_off_scratch(session.server, &session.answer_bytes, &framed)
	}
	defer delete(owned)
	if counted {
		query_done(session.server)
	}
	if moved != .Moved {
		size := len(response) + size_of(u16)
		free_all(context.temp_allocator)
		if moved == .Over_Budget {
			report_answer_budget(session.server, session.proto, session.client, waiting = sync.atomic_load(&session.answer_bytes), size = size)
		}
		stream_end(session)
		return
	}
	// A write the client does not read waits for it; see `h2_write_answer`.
	loop.set_idle(true)
	stream_write(session, framed)
	loop.set_idle(false)
	answer_discharge(session.server, &session.answer_bytes, len(owned))
}

/*
Write `bytes` under the connection's write lock, so answers written from several
fibers never interleave. A write that fails ends the connection (`stream_end`):
every answer after it is dropped, and the reader ends the connection at once.
*/
@(private)
stream_write :: proc(session: ^Stream_Session, bytes: []u8) {
	loop.lock(&session.write_mu)
	defer loop.unlock(&session.write_mu)
	if sync.atomic_load(&session.broken) {
		return
	}
	if !conn_write_all(session.conn, bytes) {
		stream_end(session)
		return
	}
	sync.atomic_store(&session.last_answer._nsec, loop.tick_now()._nsec)
}

/*
Start no more writes on `session`, and read nothing more: the reader, parked on
the client's next message, sees the end of the stream at once rather than at the
end of its idle wait. Answers waiting for the write lock are dropped; one already
being written finishes, or fails at the write timeout, so the client never gets
an answer cut short.
*/
@(private)
stream_end :: proc(session: ^Stream_Session) {
	sync.atomic_store(&session.broken, true)
	net.shutdown(session.conn.socket, .Receive)
}

// Whether an answer has gone out on the connection.
@(private)
stream_answered :: proc(session: ^Stream_Session) -> bool {
	return sync.atomic_load(&session.last_answer._nsec) != 0
}

/*
Whether a reader whose idle wait has just run out should wait again: a query
still in flight, or an answer written within the last `idle`, and no write
failed.
*/
@(private)
stream_awaited :: proc(session: ^Stream_Session, idle: time.Duration) -> bool {
	if sync.atomic_load(&session.broken) {
		return false
	}
	sync.mutex_lock(&session.mu)
	in_flight := session.in_flight
	sync.mutex_unlock(&session.mu)
	last := time.Tick{sync.atomic_load(&session.last_answer._nsec)}
	return in_flight > 0 || (stream_answered(session) && loop.tick_since(last) < idle)
}

/*
Wait until every query `stream_dispatch` started has been answered.
*/
@(private)
stream_settle :: proc(session: ^Stream_Session) {
	sync.mutex_lock(&session.mu)
	defer sync.mutex_unlock(&session.mu)
	for session.in_flight > 0 {
		loop.cond_wait(&session.done, &session.mu)
	}
}
