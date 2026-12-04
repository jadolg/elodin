package server

import "core:net"
import "core:strings"
import "core:sync"
import "core:time"
import "elodin:dns"
import "elodin:dnssec"
import "elodin:h2"
import "elodin:logx"
import "elodin:loop"
import "elodin:tlsx"

/*
The DoH endpoint over HTTP/2 (RFC 8484 with RFC 9113 transport).

This is the path browsers take: Firefox and Chrome will only speak HTTP/2 to a
DoH resolver. It accepts the same two request forms as the HTTP/1.1 endpoint,
POST with an application/dns-message body and GET with a base64url `dns`
parameter.

Each request is answered on a fiber of its own rather than on the connection's
reader fiber, so the two lookups a browser issues for one name run at the same
time instead of one behind the other. Responses are written back under the
connection's write lock and may complete in any order.

Past `server.max_pending` a request is answered 503 here instead of adding to the
queries the server is already behind on: the reader cannot stop to answer it
itself, since it reads the WINDOW_UPDATEs the requests' bodies wait on. See
`h2_start`.

A request's place in `max_pending` is held while its answer is worked out, not
while it is written: a body waits on the client's flow-control window, and a
client that never opens it would hold the place for the write timeout (#792).
Nor does that wait hold a fiber: a body the window has no room for is left on
its stream for the connection's reader to write as the window opens (#806).
What a client can hold is the bytes of its answers, `STREAM_MAX_ANSWER_BYTES`
of its own connection's and past that what the server's `answer_pool` has room
for (`answer_charge`), and at most `STREAM_MAX_IN_FLIGHT` answers being
written at once, each on its fiber while the socket takes its frames, the rest
built and waiting their turn in the order they were built, holding no fiber.
*/

@(private)
H2_Context :: struct {
	server:        ^Server,
	conn:          ^tlsx.Conn,
	client:        string,
	// The endpoint `client` was formatted from, which is what the rate limiter
	// needs: a prefix cannot be hashed back out of the printed form. See `Conn`,
	// where the other stream transports carry the same thing.
	peer:          net.Endpoint,
	path:          string,
	/*
	What the frame being read may take, reset by `h2_begin` where each one starts.

	The other transports bound a message this way and this one needs it for the
	same reason - see `Read_Budget`. An h2 connection is long-lived by design and
	nothing here shortens that: the wait for the next frame to start is the whole
	of `client_timeout`. What it ends is the peer that trickles one byte inside
	every wait and so is never waited out at all, which before any stream exists -
	over the preface, or a frame header - would hold a connection with no request
	ever made.

	It is what one frame may take and not what one connection may. A peer that
	keeps completing frames would keep its connection, and a frame is not charged
	to `stream_rate_check` the way a DNS message is: SETTINGS, PING and an unknown
	type are no request at all. How long a connection may go without asking a
	question is `last_question`'s bound, and `doh_question_overdue` says why.
	*/
	budget:        Read_Budget,
	/*
	When this connection last asked a question or had one answered - or opened,
	before it has - for `doh_question_overdue`. Stamped once more when the answer
	is handed to its stream, as over HTTP/1.1 when it is written: the time a
	question takes is not time the connection asked nothing. A body the client's
	window has no room for is written after, within `client_timeout`, which is
	short of the overdue bound. The requests' fibers write it too, hence atomic.
	*/
	last_question: time.Tick,
	// Questions started on fibers of their own and not yet answered. A connection
	// waiting on one is not asking nothing, however slow the upstream.
	pending:       int,
	// Set by the reader when `server.allow_from` no longer admits the peer and the
	// connection is being ended; see `serve_doh2`.
	refused:       bool,
	// Guards `writing` and the queue, and is never held across a wait.
	jobs_mu:       sync.Mutex,
	// Fibers writing an answer, at most `STREAM_MAX_IN_FLIGHT`; see `h2_take_writer`.
	writing:       int,
	// Answers built and waiting for one of those to finish, oldest first; only
	// ever non-empty while `writing` is at its bound.
	queue_head:    ^H2_Job,
	queue_tail:    ^H2_Job,
	// Bytes of answers waiting on the client; see `STREAM_MAX_ANSWER_BYTES`. Atomic.
	answer_bytes:  int,
}

@(private)
H2_Job :: struct {
	ctx:       ^H2_Context,
	h2conn:    ^h2.Conn,
	req:       ^h2.Request,
	// Counted in `H2_Context.pending`, and stamps `last_question` once answered.
	asked:     bool,
	// Filled by `h2_build`. Its `owned` is the heap block its parts were moved
	// to, charged to `H2_Context.answer_bytes` until `h2_release_answer`; see
	// `answer_off_scratch`.
	resp:      h2.Response,
	// The next in `H2_Context`'s queue.
	next:      ^H2_Job,
}

// Called by `h2.io_read_exact` where the preface, a frame header or a frame payload
// starts; `h2_read` then spends this budget across however many reads the peer
// splits that into.
@(private)
h2_begin :: proc(user: rawptr, starts_frame: bool) {
	ctx := cast(^H2_Context)user
	ctx.budget = Read_Budget {
		idle = client_timeout(ctx.server),
	}
	// A deadline that has already passed is a budget with nothing left, so the
	// read this begins fails and `h2.serve` ends the connection. Only where a
	// frame starts: a payload whose header is already read may be the question
	// that would have kept the connection, and cutting it there loses it.
	// `pending` first: the request's fiber stamps before it lets go of it.
	if !starts_frame || sync.atomic_load(&ctx.pending) != 0 {
		return
	}
	now := loop.tick_now()
	if doh_question_overdue(ctx.server, {sync.atomic_load(&ctx.last_question._nsec)}, now) {
		ctx.budget.deadline = now
	}
}

@(private)
h2_read :: proc(user: rawptr, buf: []u8) -> (n: int, ok: bool) {
	ctx := cast(^H2_Context)user
	return conn_read_budgeted(Conn{tls = ctx.conn, peer = ctx.peer}, buf, &ctx.budget)
}

@(private)
h2_write :: proc(user: rawptr, buf: []u8) -> bool {
	ctx := cast(^H2_Context)user
	_, err := tlsx.write(ctx.conn, buf)
	return err == .None
}

@(private)
serve_doh2 :: proc(s: ^Server, conn: Conn, client: string) {
	ctx := H2_Context {
		server        = s,
		conn          = conn.tls,
		client        = client,
		peer          = conn.peer,
		path          = startup_config(s).listeners.doh.path,
		last_question = loop.tick_now(),
	}

	io := h2.IO {
		user  = &ctx,
		read  = h2_read,
		write = h2_write,
		begin = h2_begin,
	}
	hc := h2_make_conn(io, &ctx)
	if hc == nil {
		return
	}
	// A response waits no longer for flow-control credit than the connection
	// waits for anything else, so a client that stops reading cannot hold a
	// query in flight past its welcome.
	hc.write_timeout = client_timeout(s)
	// At shutdown the reader says GOAWAY and answers what it has handed on; see `h2.drain`.
	hc.stop = conn.stop

	h2.serve(hc)
	// `ctx` and the TLS connection live in this frame, so every handler must be
	// finished with them before it returns.
	h2.conn_wait_idle(hc)
	h2.conn_unref(hc)
	// A refused connection, or one closed for a shutdown, ends with the frames
	// the peer sent after its last request unread, and the close would take the
	// answers and the GOAWAY back with them: drained first, as over HTTP/1.1 -
	// see `http_linger`.
	if ctx.refused || conn_stopping(conn) {
		http_linger(conn, STREAM_LINGER_IDLE)
	}
}

@(private)
h2_handler :: proc(hc: ^h2.Conn, req: ^h2.Request) {
	ctx := cast(^H2_Context)hc.user

	// The access list in effect, which a reload may have narrowed since this
	// connection was accepted; see `stream_source_allowed`.
	if !stream_source_allowed(ctx.server, ctx.peer, .DoH) {
		h2_respond(ctx, hc, req.stream_id, h2.Response{status = 403})
		h2.request_destroy(hc, req)
		// Then closed, as over HTTP/1.1 and as the accept loop would have: a
		// source outside the list does not keep one of `max_connections`. On the
		// reader, which `serve_doh2` reads it back on once `h2.serve` returns.
		ctx.refused = true
		h2.shutdown(hc)
		return
	}

	/*
	Charged before the request's query is started, which is the order the UDP
	loop charges in and for the same reason: a request that is not going to be
	answered is work not worth doing, and starting it is work.

	Only requests that are questions, as `h2_shed`'s counter is: the budget is
	denominated in answers to questions, and a .mobileconfig download, a scanner's
	404 and a POST that names the wrong content type are none of them one - see the
	note in `serve_doh_request`, which charges at the same point for the same
	reason. `h2_charged` is what says which is which.

	The limiter is looked at before `h2_charged` is asked, rather than left to
	`stream_rate_check` to shrug off: deciding whether a request is a query means
	decoding a GET's `dns` parameter, and with the budget switched off that is a
	base64 decode per request, on the connection's reader fiber, for an answer
	nothing then reads.

	A question is also what keeps the connection - see `doh_question_overdue` -
	and with no limiter every request counts as one. Nothing is charged for
	anything then, so a 404 holds a connection no more cheaply than a query does,
	and telling them apart would be the base64 decode the note above avoids.
	*/
	now := loop.tick_now()
	asked, limited: bool
	max_pending: int
	{
		/*
		Pinned for the charge and the in-flight bound, and let go before anything
		below writes to the client. A 429 or a 503 is a HEADERS frame written on
		this fiber, which waits on a client that is not reading for up to the
		write timeout, and a generation pinned across that wait is one a reload
		cannot release - for as long as the client keeps it up.
		*/
		pin_scope(ctx.server)
		limiter := live(ctx.server).limiter
		asked = limiter == nil || h2_charged(ctx, req)
		if asked {
			sync.atomic_store(&ctx.last_question._nsec, now._nsec)
		}
		limited = limiter != nil && asked && !stream_rate_check(limiter, ctx.peer, now)
		max_pending = live(ctx.server).cfg.server.max_pending
	}
	if limited {
		h2_rate_limited(ctx, hc, req)
		return
	}

	h2_start(ctx, hc, req, asked, max_pending)
}

/*
Start `req`'s query on a fiber of its own, `asked` saying whether it counts as a
question, or shed it once `max_pending` queries are in flight.
*/
@(private)
h2_start :: proc(ctx: ^H2_Context, hc: ^h2.Conn, req: ^h2.Request, asked: bool, max_pending: int) {
	job := new(H2_Job)
	job.ctx = ctx
	job.h2conn = hc
	job.req = req
	job.asked = asked
	if asked {
		sync.atomic_add(&ctx.pending, 1)
	}

	// The job outlives this call, so it needs its own reference; its fiber may
	// still be running it after the reader has gone.
	h2.conn_ref(hc)
	/*
	Shed rather than start once `max_pending` queries are in flight, the same
	bound the UDP read loop applies before it starts one.

	Without this the operator's bound sheds UDP at a few hundred while HTTP/2
	runs up to `max_connections` x `MAX_HELD_STREAMS` queries, each holding its
	buffered body, beside it. TCP and DoT count their queries past a connection's
	own place the same way; see `Stream_Session`.

	`submit_query` decides and counts in one step: there is a reader per
	connection here, on every loop, and a check followed by a start is a gap all
	of them can pass through at once.
	*/
	switch submit_query(ctx.server, h2_job, job, max_pending) {
	case .Accepted:
	case .Full:
		h2_job_shed(job, max_pending)
		h2_job_free(job)
	case .Stopped:
		if can_detach(ctx.server) {
			/*
			A server with loops stops its connections before its loops, so what
			refused this start is a stack that could not be mapped. Shed, as at
			`max_pending`: answered here instead, the reader would stop reading
			for an upstream round trip, and a body past the client's window would
			park on a WINDOW_UPDATE only this reader could read.
			*/
			h2_job_shed(job, max_pending, spawn_failed = true)
			h2_job_free(job)
			report_query_spawn_failure(.DoH)
			return
		}
		// No loop to start it on - a `Server` built as a literal, driven from a
		// test's own thread: answered inline, on the connection's own fiber, as a
		// query `max_pending` does not count, and so one of the connections' for
		// the chain-walk bound too.
		h2_build(job, .Connection)
		h2_write_answer(job)
		h2_job_free(job)
	}
}

/*
Count `job`'s fiber among those writing an answer on `ctx`, true, for it to
write now; or queue `job`, built, behind them, false, when
`STREAM_MAX_IN_FLIGHT` are, for one of them to write once it is done.

What is bounded is the answers being written to the client, not the questions
being worked out: those hold places in `max_pending`, and a cache hit on a
connection does not wait out the slow lookups beside it. A writer holds a fiber
until its frames are on the socket - a body the client's window has no room for
is left on the stream instead (`h2.Response.owned`) - and a client that stops
reading the socket would otherwise hold one for every stream it opened; the
bound is what it can hold instead. A queued answer holds no fiber: its bytes are
charged by `answer_charge`, its stream and request to
`h2.MAX_HELD_STREAMS` and `h2.MAX_CONN_REQUEST`.
*/
@(private)
h2_take_writer :: proc(ctx: ^H2_Context, job: ^H2_Job) -> (now: bool) {
	sync.mutex_lock(&ctx.jobs_mu)
	defer sync.mutex_unlock(&ctx.jobs_mu)
	if ctx.writing < STREAM_MAX_IN_FLIGHT {
		ctx.writing += 1
		return true
	}
	if ctx.queue_tail == nil {
		ctx.queue_head = job
	} else {
		ctx.queue_tail.next = job
	}
	ctx.queue_tail = job
	return false
}

/*
The oldest queued answer, which the caller writes as one of `ctx`'s writers;
nil, with none queued, gives the caller's place among them back.

Called before the caller lets go of its own job's reference to the connection,
which may be what keeps `ctx` alive.
*/
@(private)
h2_next_answer :: proc(ctx: ^H2_Context) -> ^H2_Job {
	sync.mutex_lock(&ctx.jobs_mu)
	defer sync.mutex_unlock(&ctx.jobs_mu)
	job := ctx.queue_head
	if job == nil {
		ctx.writing -= 1
		return nil
	}
	ctx.queue_head = job.next
	if ctx.queue_head == nil {
		ctx.queue_tail = nil
	}
	return job
}

// Turn `job` away as `h2_shed` does, and stop counting its question as awaited.
@(private)
h2_job_shed :: proc(job: ^H2_Job, max_pending: int, spawn_failed := false) {
	if job.asked {
		sync.atomic_sub(&job.ctx.pending, 1)
	}
	h2_shed(job.ctx, job.h2conn, job.req, max_pending, spawn_failed = spawn_failed)
}

// The end of `job`, answered or shed: its reference to the connection goes.
@(private)
h2_job_free :: proc(job: ^H2_Job) {
	h2.conn_unref(job.h2conn)
	free(job)
}

/*
Turn one request away, on the connection's reader fiber.

Answered rather than dropped: unlike a datagram, the stream is a client sitting
on an open connection, and a status tells it to come back later instead of
leaving it to time out.

Answered with no body, which is the part that matters. A body goes out through
`h2.write_body`, which parks on flow-control credit until the write timeout when
the client is not reading - and this is the fiber that would have read the
WINDOW_UPDATE releasing it. Parking here stops the connection reading anything,
including the WINDOW_UPDATEs that release the requests already writing to it, so
a shed that can stall the reader deepens the overload it exists to relieve.
HEADERS are not flow-controlled, so a status on its own cannot park.

Nothing is freed here beyond the request: on the reader this runs on the arena
`h2.serve` is still working through.
*/
@(private)
h2_shed :: proc(
	ctx: ^H2_Context,
	hc: ^h2.Conn,
	req: ^h2.Request,
	max_pending: int,
	// Whether the bound was not what refused it: a stack that could not be
	// mapped, which raising `max_pending` would only make more of.
	spawn_failed := false,
) {
	// Counted as a query the server dropped only when it was going to be one. A
	// request for some other path was never going to reach the resolver, and
	// `dropped` counts refused queries rather than turned-away streams.
	endpoint, _ := h2_split_path(req.path)
	if endpoint == ctx.path {
		sync.atomic_add(&ctx.server.stats.dropped, 1)
	}
	/*
	Logged whatever the path, which the counter above is not: dropped= is a
	figure about queries, and this is the line that says a 503 came from the
	in-flight bound, or from a stack the OS would not map, rather than from a
	broken endpoint - and which, since the two want opposite remedies. Without it
	a shed off the DoH path leaves no trace anywhere at all.

	Nothing is released after it: `h2.serve` resets the reader's arena between
	frames.
	*/
	if spawn_failed {
		logx.debugf(
			"doh/h2: shedding a request from %s, the OS would not map a stack for it; check the memory limits and vm.max_map_count",
			ctx.client,
		)
	} else {
		logx.debugf(
			"doh/h2: shedding a request from %s, server.max_pending (%d) is reached",
			ctx.client,
			max_pending,
		)
	}
	h2_respond(ctx, hc, req.stream_id, h2.Response{status = 503})
	h2.request_destroy(hc, req)
}

/*
Turn one request away for being over the response budget.

The shape is `h2_shed`'s and for the same reasons: on the connection's reader
fiber, a status and no body. A body goes out through `h2.write_body`, which parks
on flow-control credit that this fiber is the one that would read the
WINDOW_UPDATE for - and this path is reached by precisely the client that is
sending faster than it is being answered, so a refusal that can stall the reader
would deepen what it exists to relieve.

Not counted here. `stream_rate_check` has already counted it as limited=, which
is the figure that says the budget is what turned the request away; dropped= is
about queries this server could not keep up with, and `h2_shed` is where that is
counted.

The stream is refused rather than the connection closed, which is where this
parts company with the length-prefixed transports. There is no way to say "this
connection is over its budget" in HTTP/2 short of GOAWAY, and one over-limit
stream is not a reason to take the requests in flight beside it down as well: a
browser has a handful open on one connection, and they were not all sent by
whatever is flooding. A client that keeps asking keeps being answered 429, which
costs it a stream and this server a HEADERS frame. `serve_doh_request` keeps its
connection for the second half of that reason, having been measured paying a TLS
handshake per refusal for the want of it.
*/
@(private)
h2_rate_limited :: proc(ctx: ^H2_Context, hc: ^h2.Conn, req: ^h2.Request) {
	// Nothing is released after the line, as in `h2_shed`: `h2.serve` resets this
	// arena between frames.
	//
	// The setting is named with the same caveat `report_rate_limited` carries:
	// with `server.rate_limit.overrides` in the file, the figure that refused
	// this client is the top-level one only where no entry names its network.
	logx.debugf(
		"doh/h2: refusing a request from %s, its prefix is over server.rate_limit.responses_per_second - or, where server.rate_limit.overrides names this client's network, over that entry's figure",
		ctx.client,
	)
	h2_respond(ctx, hc, req.stream_id, h2.Response{status = 429})
	h2.request_destroy(hc, req)
}

/*
Answer the request `submit_query` started this fiber for: work it out in its
place in `max_pending`, then write it - here, as one of the connection's
writers, and then each answer queued behind them in turn - or queue it, built,
for one of them to write, and end.
*/
@(private)
h2_job :: proc(data: rawptr) {
	job := cast(^H2_Job)data
	h2_build(job, counted = true)
	if !h2_take_writer(job.ctx, job) {
		return
	}
	for job != nil {
		// One that outlived its stream or its connection is retired by
		// `h2.respond`, which writes nothing for it.
		h2_write_answer(job)
		free_all(context.temp_allocator)
		next := h2_next_answer(job.ctx)
		h2_job_free(job)
		job = next
	}
}

/*
Work out the response to `job`'s request into `job.resp`.

With `counted`, the request holds a place in `max_pending`, given back once the
answer is built and moved off the fiber's scratch into `job.resp.owned`
(`answer_off_scratch`): what is left to do is wait on the client, which is not
work the bound is for. An answer there is no room to move, or that
`answer_charge` refuses, is replaced by a 503, as a shed
is: a status and no body, so nothing waits on the window and nothing holds the
place.

Not `counted` on the no-loop path in `h2_start` (a `Server` built as a
literal, in tests), which runs it inline on the connection's reader fiber, whose
scratch holds the frame `h2.serve` is still working through — resetting it
there would free the ground from under it.
*/
@(private)
h2_build :: proc(job: ^H2_Job, pool := dnssec.Walk_Pool.Shared, counted := false) {
	ctx := job.ctx
	defer if counted {
		query_done(ctx.server)
	}
	resp := build_h2_response(ctx, job.req, pool)
	resp.head = job.req.method == "HEAD"
	// `h2.respond` sends no body for HEAD, so none is kept or charged for one.
	if resp.head {
		resp.body = nil
	}
	job.resp = resp
	if !counted {
		return
	}
	// The body and the `cache-control` are what of `resp` may be on the scratch.
	owned, moved := answer_off_scratch(ctx.server, &ctx.answer_bytes, &job.resp.body, cast(^[]u8)&job.resp.cache_control)
	if moved == .Moved {
		job.resp.owned = owned
		return
	}
	size := len(resp.body) + len(resp.cache_control)
	free_all(context.temp_allocator)
	if moved == .Over_Budget {
		report_answer_budget(ctx.server, .DoH, ctx.client, waiting = sync.atomic_load(&ctx.answer_bytes), size = size)
	}
	job.resp = h2.Response{status = 503}
}

/*
Write `job`'s response, and finish its request: its question and its request go
back, and its answer's bytes go to `h2.respond`, which gives them back through
`h2_release_answer` once they are written or given up on. The caller frees the
job.

What the client's flow-control window has no room for is left on the stream, so
a client that keeps its window shut holds the answer's bytes and not this fiber.
One that stops reading the socket holds the fiber while a frame waits to go out,
one of its connection's `STREAM_MAX_IN_FLIGHT` writers - and of the fiber, once
the wait has lasted `loop.IDLE_TRIM_AFTER`, not the stack the answer took to
work out.
*/
@(private)
h2_write_answer :: proc(job: ^H2_Job) {
	ctx := job.ctx
	loop.set_idle(true)
	h2_respond(ctx, job.h2conn, job.req.stream_id, job.resp)
	loop.set_idle(false)
	if job.asked {
		sync.atomic_store(&ctx.last_question._nsec, loop.tick_now()._nsec)
		sync.atomic_sub(&ctx.pending, 1)
	}
	h2.request_destroy(job.h2conn, job.req)
}

// A connection served by `h2_handler`, whose answers `h2_release_answer` gives
// back; nil when it cannot be made.
h2_make_conn :: proc(io: h2.IO, ctx: ^H2_Context) -> ^h2.Conn {
	hc := h2.make_conn(io, h2_handler, ctx)
	if hc != nil {
		hc.release = h2_release_answer
	}
	return hc
}

// `h2.Conn.release`: an answer's block, written or given up on, and its charge
// (`answer_charge`) go back.
@(private)
h2_release_answer :: proc(hc: ^h2.Conn, owned: []u8) {
	ctx := cast(^H2_Context)hc.user
	answer_discharge(ctx.server, &ctx.answer_bytes, len(owned))
	delete(owned)
}

/*
`h2.respond`, with the `server` field `server.identity` decides: `H2_SERVER_FIELD`
on every response under `version`, and none under any other setting. Every
response carries a `date`, which RFC 9110 6.6.1 requires on a 2xx, 3xx or 4xx
from a server with a clock.
*/
@(private)
h2_respond :: proc(ctx: ^H2_Context, hc: ^h2.Conn, stream_id: u32, resp: h2.Response) {
	resp := resp
	// On the heap, as `h2.respond` takes nothing from the scratch: a write the
	// client does not read would hold the scratch the date is on (#801).
	resp.date = now_http_date(context.allocator)
	defer delete(resp.date)
	if server_field(ctx.server) != "" {
		resp.server = H2_SERVER_FIELD
	}
	h2.respond(hc, stream_id, resp)
}

/*
Whether this request is one the response budget is denominated in.

Answered on the connection's reader fiber, because that is where the charge is,
and answerable there because none of it is a lookup: the endpoint is a string
compare and the rest is the request as it arrived. Without it the budget would be
spent by anything at all addressed to the DNS path - a POST with the wrong content type,
a `dns` parameter that is not base64, twelve bytes short of a header - none of
which reach the resolver, the cache or an upstream, and all of which could
therefore starve the clients sharing their prefix while costing this server
nothing it needed a budget for. The HTTP/1.1 endpoint charges after these same
checks; this is that, one fiber earlier.

`build_h2_response` asks `doh_query_message` again on the request's fiber, so a
query is checked twice. What the second call costs is a base64 decode of a
`:path` that HPACK's `MAX_HEADER_LIST` already bounds at 32 KiB, which is cheaper
than the alternative: the decode lands in `context.temp_allocator`, and on the
reader fiber that is the scratch `h2.serve` resets between frames, so carrying
it across to the request's fiber would mean copying every message out to the
heap - a cost on every query, to save a decode on the ones a browser sends by
GET.
*/
@(private)
h2_charged :: proc(ctx: ^H2_Context, req: ^h2.Request) -> bool {
	endpoint, query := h2_split_path(req.path)
	if endpoint != ctx.path {
		return false
	}
	_, _, _, is_query := doh_query_message(req.method, req.content_type, req.body, query)
	return is_query
}

@(private)
build_h2_response :: proc(
	ctx: ^H2_Context,
	req: ^h2.Request,
	// Which queries this one is among; see `handle_query`'s `pool`.
	pool := dnssec.Walk_Pool.Shared,
) -> h2.Response {
	path, query := h2_split_path(req.path)

	mc_path := startup_config(ctx.server).listeners.doh.mobileconfig_path
	if mc_path != "" && path == mc_path {
		return h2_profile_response(ctx, req)
	}
	if path != ctx.path {
		return h2_error(404, "not found")
	}

	// The status is built here rather than by the check, so that the refusal is
	// logged and formatted once - on the request's fiber, by the call that wants
	// the message - and not again by `h2_charged` on the reader fiber.
	message, status, why, is_query := doh_query_message(req.method, req.content_type, req.body, query)
	if !is_query {
		if why == DOH_NOT_A_QUERY {
			sync.atomic_add(&ctx.server.stats.dropped, 1)
		}
		return h2_error(status, why, DOH_METHODS if status == 405 else "")
	}

	max_age: u32
	answer, _, handled := handle_query(
		ctx.server,
		message,
		.DoH,
		ctx.client,
		context.temp_allocator,
		pool = pool,
		max_age = &max_age,
	)
	if !handled || len(answer) == 0 {
		return h2_error(500, "no response")
	}

	return h2.Response {
			status = 200,
			content_type = DOH_CONTENT_TYPE,
			cache_control = doh_cache_control(max_age),
			body = answer,
		}
}

/*
The answer to a request for the .mobileconfig profile: the HTTP/1.1 endpoint's
twin, the host read from `:authority`, the HTTP/2 spelling of `Host`. See
`doh_profile`.
*/
@(private)
h2_profile_response :: proc(ctx: ^H2_Context, req: ^h2.Request) -> h2.Response {
	profile, status, why, is_profile := doh_profile(ctx.server, req.method, req.authority, "missing or invalid :authority")
	if !is_profile {
		return h2_error(status, why, MOBILECONFIG_METHODS if status == 405 else "")
	}
	return h2.Response {
		status = 200,
		content_type = DOH_MOBILECONFIG_CONTENT_TYPE,
		content_disposition = PROFILE_DISPOSITION,
		body = profile,
	}
}

// The :path pseudo-header carries the query string too.
@(private)
h2_split_path :: proc(path: string) -> (endpoint: string, query: string) {
	if idx := strings.index_byte(path, '?'); idx >= 0 {
		return path[:idx], path[idx + 1:]
	}
	return path, ""
}

@(private)
h2_error :: proc(status: int, message: string, allow := "") -> h2.Response {
	logx.debugf("doh/h2: replying %d %s", status, message)
	// Without room for the text, the status alone says it.
	body, built := dns.alloc_slice([]u8, len(message) + 1, context.temp_allocator)
	if !built {
		return h2.Response{status = status, allow = allow}
	}
	copy(body, transmute([]u8)message)
	body[len(message)] = '\n'
	return h2.Response{status = status, content_type = "text/plain", allow = allow, body = body}
}
