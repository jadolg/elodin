package server

import "core:mem"
import "core:net"
import "core:sync"
import "core:time"
import "elodin:config"
import "elodin:dnssec"
import "elodin:logx"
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
queries beside it are counted in `max_pending` until their answers are built,
as an HTTP/2 stream's are, so a flood of pipelined queries is shed with the
datagrams rather than beside them. Past this many on one connection the reader
stops reading until one is answered, so one connection cannot take every place
in `max_pending` for itself.
*/
STREAM_MAX_IN_FLIGHT :: 16

/*
The bytes of built answers waiting on clients - being written or queued behind
the one that is - that the server holds past each connection's share
(`config.CONNECTION_ANSWER_BYTES`), for every connection together.

An answer waiting on its client holds no `max_pending` place: one would let a
client that stops reading park the places every other client's datagrams need.
Its bytes come from the connection's share, which the connection's memory
estimate counts, and past it from here. `limit` is one answer at its largest per
`max_pending` place (`stream_pool_limit`), the room those answers would have had
in it. An answer neither has room for ends its connection: its client has asked
for more than it reads while the server is short (RFC 7766 section 6.2.4 lets
either end close a connection to defend against an attack), and the queries it
has left unanswered are its to ask again. A client that reads is closed only
when other connections hold the whole pool.
*/
Stream_Answer_Pool :: struct {
	held:  int,
	limit: int,
}

// `Stream_Answer_Pool.limit` for `max_pending`: one answer at its largest per
// place, held at the largest int where the product would wrap.
stream_pool_limit :: proc(max_pending: int) -> int {
	largest :: config.CONNECTION_ANSWER_BYTES
	if max_pending > max(int) / largest {
		return max(int)
	}
	return max(max_pending, 0) * largest
}

/*
One connection's queries in flight, shared between its reader fiber and the
fibers answering its queries. It lives in the reader's frame, which waits for
every query to finish (`stream_settle`) before it returns.
*/
@(private)
Stream_Session :: struct {
	server:    ^Server,
	// Where an answer past `held` gets its bytes; nil is nowhere.
	pool:      ^Stream_Answer_Pool,
	conn:      Conn,
	proto:     Protocol,
	client:    string,
	// Guards `in_flight`, `own_busy` and the writer's turn and queue, and is
	// never held across a wait.
	mu:          sync.Mutex,
	// Signalled whenever a query finishes.
	done:        loop.Cond,
	in_flight:   int,
	// Whether the connection's own place - see `STREAM_MAX_IN_FLIGHT` - is taken.
	own_busy:    bool,
	// Whether a fiber is writing, which it goes on doing until `queue` is
	// empty, so one answer is written at a time, whole. An answer keeps its
	// query in flight until it is written, so `stream_settle` waits for the
	// queue too.
	writing:     bool,
	// Answers waiting for the writer, oldest first.
	queue:       ^Stream_Answer,
	queue_tail:  ^Stream_Answer,
	// The bytes of the answers held in the connection's share, at most
	// `config.CONNECTION_ANSWER_BYTES`; see `Stream_Answer_Pool`.
	held:        int,
	// Whether nothing more is to be written: a write failed, or the connection
	// was ended (`stream_end`). And when the last answer went out - zero before
	// the first (`stream_answered`). Atomic, the tick by `_nsec`.
	broken:      bool,
	last_answer: time.Tick,
}

/*
An answer behind its two-byte length (RFC 1035 section 4.2.2), the bytes
trailing the struct in one block, as `new_with_bytes` lays a query out: a plain
`free` releases both.
*/
@(private)
Stream_Answer :: struct {
	next:   ^Stream_Answer,
	wire:   []u8,
	// Its bytes come from `Stream_Session.pool` rather than the share.
	pooled: bool,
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
	stream_send(session, stream_build(session, message, .Connection), own)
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

// Give back a place `stream_take_place` took for a query that is not going to be
// sent. The last use of `session`: the reader may return once it is signalled.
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
	answer := stream_build(session, q.message, .Connection if own else .Shared)
	free(q)
	free_all(context.temp_allocator)
	if !own {
		// Everything after this waits on the client; see `Stream_Answer_Pool`.
		query_done(session.server)
	}
	stream_send(session, answer, own)
}

/*
The answer to `message` on `session`, held on the heap so that it outlives the
request's scratch, which the caller may free; nil where there is none to send.
*/
@(private)
stream_build :: proc(session: ^Stream_Session, message: []u8, pool: dnssec.Walk_Pool) -> ^Stream_Answer {
	response, _, ok := handle_query(
		session.server,
		message,
		session.proto,
		session.client,
		context.temp_allocator,
		pool = pool,
	)
	if !ok || len(response) == 0 {
		return nil
	}
	return stream_hold(session, response)
}

/*
`response` framed in a `Stream_Answer` from `context.allocator`. Where there is
no room for it the connection is ended and nil comes back: a client left without
an answer it is owed would wait on it until its own timeout.
*/
@(private)
stream_hold :: proc(session: ^Stream_Session, response: []u8) -> ^Stream_Answer {
	raw, err := mem.alloc(size_of(Stream_Answer) + 2 + len(response), align_of(Stream_Answer))
	if err != .None || raw == nil {
		stream_end(session)
		return nil
	}
	answer := cast(^Stream_Answer)raw
	answer.wire = ([^]u8)(raw)[size_of(Stream_Answer):][:2 + len(response)]
	answer.wire[0] = u8(len(response) >> 8)
	answer.wire[1] = u8(len(response))
	copy(answer.wire[2:], response)
	return answer
}

/*
Send the answer to a query `stream_take_place` gave a place, and give the place
back: `own` at once, and its place among `STREAM_MAX_IN_FLIGHT` once the answer
is written or dropped, so a client that does not read has no more than that many
answered and unread. Nil is nothing to send.

Writes `answer` and frees it, or queues it for the fiber already writing to the
connection, which writes it in turn and frees it. One fiber writes at a time, so
answers from several never interleave, and an answer that waits holds its bytes
and no fiber. An answer with no room in the connection's share or the pool
(`Stream_Answer_Pool`) ends the connection, and one sent once it has ended is
dropped.
*/
@(private)
stream_send :: proc(session: ^Stream_Session, answer: ^Stream_Answer, own: bool) {
	sync.mutex_lock(&session.mu)
	if own {
		session.own_busy = false
		loop.cond_broadcast(&session.done)
	}
	switch {
	case answer == nil:
	case sync.atomic_load(&session.broken):
		free(answer)
	case !stream_charge(session, answer):
		// Unlocked for the log and the shutdown; the place this answer holds
		// keeps the session alive until it is given back below.
		sync.mutex_unlock(&session.mu)
		free(answer)
		// At debug: a peer can make one of these per connection it opens.
		logx.debugf("%s: ending the connection from %s: no room for the answers it has not read", proto_name(session.proto), session.client)
		stream_end(session)
		sync.mutex_lock(&session.mu)
	case !session.writing:
		session.writing = true
		sync.mutex_unlock(&session.mu)
		for next := answer; next != nil; next = stream_next_queued(session, next) {
			stream_write(session, next.wire)
		}
		return
	case:
		if session.queue_tail == nil {
			session.queue = answer
		} else {
			session.queue_tail.next = answer
		}
		session.queue_tail = answer
		sync.mutex_unlock(&session.mu)
		return
	}
	session.in_flight -= 1
	loop.cond_broadcast(&session.done)
	sync.mutex_unlock(&session.mu)
}

/*
Charge `answer`'s bytes to the connection's share, or past it to the pool;
false where neither has room. Called holding `session.mu`.
*/
@(private)
stream_charge :: proc(session: ^Stream_Session, answer: ^Stream_Answer) -> bool {
	n := len(answer.wire)
	if session.held + n <= config.CONNECTION_ANSWER_BYTES {
		session.held += n
		return true
	}
	pool := session.pool
	if pool == nil {
		return false
	}
	for {
		held := sync.atomic_load(&pool.held)
		if n > sync.atomic_load(&pool.limit) - held {
			return false
		}
		if _, taken := sync.atomic_compare_exchange_weak(&pool.held, held, held + n); taken {
			answer.pooled = true
			return true
		}
	}
}

/*
Free `done`, the answer the writer has just written or dropped, give back its
bytes and its place, and take the oldest answer waiting off the queue; nil, with
the writer's turn over, when none is. The last use of `session` when that is
nil: the reader may return once it is signalled.
*/
@(private)
stream_next_queued :: proc(session: ^Stream_Session, done: ^Stream_Answer) -> ^Stream_Answer {
	sync.mutex_lock(&session.mu)
	defer sync.mutex_unlock(&session.mu)
	if done.pooled {
		sync.atomic_sub(&session.pool.held, len(done.wire))
	} else {
		session.held -= len(done.wire)
	}
	free(done)
	session.in_flight -= 1
	loop.cond_broadcast(&session.done)
	answer := session.queue
	if answer == nil {
		session.writing = false
		return nil
	}
	session.queue = answer.next
	if session.queue == nil {
		session.queue_tail = nil
	}
	return answer
}

/*
Write `wire` unless nothing more is to be written. A write that fails marks the
connection broken and shuts the read side, so the reader ends the connection at
once.
*/
@(private)
stream_write :: proc(session: ^Stream_Session, wire: []u8) {
	if sync.atomic_load(&session.broken) {
		return
	}
	if conn_write_all(session.conn, wire) {
		sync.atomic_store(&session.last_answer._nsec, loop.tick_now()._nsec)
		return
	}
	sync.atomic_store(&session.broken, true)
	// Nothing more can be written, so nothing more is read: the reader, parked
	// on the client's next message, sees the end of the stream at once rather than
	// at the end of its idle wait.
	net.shutdown(session.conn.socket, .Receive)
}

/*
End the connection: nothing more is written to it or read from it. Shuts both
sides, so a write parked on a client that does not read fails at once, as the
reader's wait does, rather than at the end of its timeout.
*/
@(private)
stream_end :: proc(session: ^Stream_Session) {
	sync.atomic_store(&session.broken, true)
	net.shutdown(session.conn.socket, .Both)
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
