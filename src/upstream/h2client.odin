package upstream

import "core:net"
import "core:sync"
import "core:time"
import "elodin:h2"
import "elodin:loop"
import "elodin:tlsx"

/*
The shared HTTP/2 connection an HTTPS upstream uses once ALPN has shown it
speaks h2.

Every concurrent DoH query against an h2 upstream multiplexes onto the *same*
connection: h2.client_request opens its own stream and waits on it, while
h2.client_serve — running on a fiber of its own — reads frames for every stream
at once. See src/h2/client.odin for that machinery; this file only wires it to a
real socket and to `Upstream`'s lifecycle.

pipeline.odin does the same for TCP and DoT, demultiplexing on the DNS message
ID instead of a stream ID and without a thread of its own. The HTTP/1.1 path is
the one left pooling a connection per request in flight, because HTTP/1.1 has
no way to do anything else.
*/

// How long the reader's read waits before it gets a chance to notice
// `H2_Conn.stopping`. Idle time between queries is normal on a
// long-lived shared connection, so this is a polling interval, not a request
// deadline — a plain read timeout is not treated as a connection failure.
@(private)
H2_POLL_INTERVAL :: time.Second

@(private)
h2_io_read :: proc(user: rawptr, buf: []u8) -> (n: int, ok: bool) {
	hc := cast(^H2_Conn)user
	for {
		// Cancelled is the server stopping: every wait from here on returns at
		// once, so retrying would spin rather than poll.
		if sync.atomic_load(&hc.stopping) || loop.cancelled() {
			return 0, false
		}
		// A timeout is an idle poll tick, not a close. Read as a close, every
		// tick would tear down a healthy connection once per H2_POLL_INTERVAL.
		// A close is nothing read, which `h2.io_read_exact` takes as the end.
		got, err := stream_read(&hc.stream, buf)
		if err == .Timeout {
			continue
		}
		return got, err == .None
	}
}

@(private)
h2_io_write :: proc(user: rawptr, buf: []u8) -> bool {
	hc := cast(^H2_Conn)user
	return stream_write(&hc.stream, buf) == .None
}

/*
Dial and TLS-handshake `u`'s endpoint, and read off which protocol ALPN chose.

The stream is returned either way: on an HTTP/1.1 result the caller has a
handshake it would otherwise have to throw away and repeat.
*/
@(private)
negotiate_https :: proc(u: ^Upstream, deadline: time.Tick) -> (stream: Stream, proto: Protocol, err: Error) {
	endpoint, epoch := endpoint_of(u) or_return
	stream, err = open_stream(endpoint, u.tls_ctx, u.spec.hostname, deadline, u, epoch = epoch)
	if err != .None {
		return {}, .Unknown, err
	}
	if stream.tls != nil && tlsx.alpn_protocol(stream.tls) == "h2" {
		return stream, .H2, .None
	}
	return stream, .H1, .None
}

/*
Get the shared h2 connection for `u`, (re)connecting if there is none or the
last one died.

Only one caller dials at a time: a burst of concurrent first queries against a
freshly started upstream shares a single handshake rather than each opening —
and then discarding all but one of — a connection of its own. Callers that
lose the race wait on `u.conn_cond` and pick up the winner's result.

`ok` is false either when `err` is set or when the upstream turned out to
speak HTTP/1.1; in the latter case the caller falls back to the pooled
HTTP/1.1 path, and the connection this negotiated is already sitting in that
pool.
*/
@(private)
get_h2_conn :: proc(
	u: ^Upstream,
	// The upstream's own, which the connection keeps for its life, for the
	// reason `Pipe_Conn.timeout` gives.
	timeout: time.Duration,
	// This caller's, which bounds the wait and the dial.
	deadline: time.Tick,
) -> (
	conn: ^h2.Client,
	ok: bool,
	err: Error,
) {
	sync.mutex_lock(&u.mu)
	for {
		if shared, h2_ok, found := shared_h2_conn_locked(u); found {
			sync.mutex_unlock(&u.mu)
			return shared, h2_ok, .None
		}
		// Bounded by this caller's own deadline, for the reason `get_pipe`
		// gives: a dial against an upstream that is not answering takes the
		// whole timeout and fails, and unbounded, the callers queued behind it
		// dial one after another and the last returns at a multiple of the
		// budget it was given. Above the break as well as the wait, since a
		// caller that wakes to a finished dial goes on to start one of its own.
		if time.tick_diff(loop.tick_now(), deadline) <= 0 {
			sync.mutex_unlock(&u.mu)
			return nil, false, .Timeout
		}
		if !u.connecting {
			break
		}
		wait_for_dial_locked(u, deadline)
	}
	u.connecting = true
	stale := take_stale_h2_locked(u)
	sync.mutex_unlock(&u.mu)

	// Handed to its reader rather than joined here (#454): the reader only
	// notices `stopping` when its poll ticks, and waiting for that would put up
	// to H2_POLL_INTERVAL on this caller, outside the deadline its exchange is
	// held to.
	if stale != nil {
		retire_h2_conn(stale)
	}

	// This caller's deadline rather than the whole timeout, so the caller that
	// came out of the queue does not add a full dial to what it already spent
	// waiting for the one in front of it. `dial_pipe` splits the two for the
	// same reason.
	stream, proto, derr := negotiate_https(u, deadline)

	/*
	An h2 connection is built here, before `u.mu` is taken again: building it
	writes the connection preface, and a write may park, which no fiber may do
	holding a plain lock - the next fiber of its loop to reach for `u.mu` would
	block the loop thread under the writer that holds it.
	*/
	hc: ^H2_Conn
	if derr == .None && proto == .H2 {
		hc, derr = build_h2_conn(u, &stream, timeout)
	}
	return finish_h2_dial(u, stream, proto, hc, derr, timeout)
}

/*
What `get_h2_conn` can answer without dialling, under `u.mu`: `found` with `ok`
false for an upstream known to speak HTTP/1.1, and with a new reference to the
shared connection where that is still usable - open, not going away, and dialled
to the current address.
*/
@(private)
shared_h2_conn_locked :: proc(u: ^Upstream) -> (conn: ^h2.Client, ok: bool, found: bool) {
	if u.proto == .H1 {
		return nil, false, true
	}
	if u.h2 == nil || h2.client_closed(u.h2.client) || h2.client_going_away(u.h2.client) || !dialled_current_locked(u, u.h2.stream) {
		return nil, false, false
	}
	conn = u.h2.client
	h2.client_ref(conn)
	return conn, true, true
}

/*
Take the shared connection out of `u` for a new dial, under `u.mu`. One from
before a move, or one the peer sent GOAWAY on, still carrying streams is left to
finish them on `u.h2_draining`; anything else is returned for the caller to
retire, outside the lock. With no room on the list it is retired at once.
*/
@(private)
take_stale_h2_locked :: proc(u: ^Upstream) -> (stale: ^H2_Conn) {
	stale = u.h2
	u.h2 = nil
	if stale == nil || h2.client_closed(stale.client) {
		return
	}
	if !h2.client_going_away(stale.client) && dialled_current_locked(u, stale.stream) {
		return
	}
	if _, busy := h2.client_idle_for(stale.client); !busy {
		return
	}
	if u.h2_draining == nil {
		u.h2_draining = make([dynamic]^H2_Conn, u.allocator)
	}
	if _, aerr := append(&u.h2_draining, stale); aerr == nil {
		stale = nil
	}
	return
}

/*
The shared connection over `stream`, which ALPN made h2, with the poll and
write timeouts its reader keeps for the connection's life. `stream` is closed
where there is no room for it. Not under `u.mu`: building it writes the preface.
*/
@(private)
build_h2_conn :: proc(u: ^Upstream, stream: ^Stream, timeout: time.Duration) -> (hc: ^H2_Conn, err: Error) {
	// Overrides the connect/handshake timeout `open_stream` applied: the
	// reader now lives for as long as the connection does, and normal
	// idle time between queries must not look like a read failure.
	_ = net.set_option(stream.socket, .Receive_Timeout, H2_POLL_INTERVAL) // lint:allow a poll interval, not a deadline
	if stream.tls != nil {
		// A TLS connection stops taking its deadlines from the socket once the
		// handshake is done - it waits outside the lock rather than in the
		// kernel, so that a reader between queries does not hold the lock a
		// writer needs - and has to be told separately.
		tlsx.set_timeouts(stream.tls, H2_POLL_INTERVAL, timeout) // lint:allow a poll interval and the connection's figure, not a deadline
	}
	hc = make_h2_conn(u, stream^)
	if hc == nil {
		stream_close(stream)
		return nil, .Out_Of_Memory
	}
	return hc, .None
}

/*
End a dial `get_h2_conn` started: wake the callers queued behind it, and record
what ALPN chose. An h2 connection `hc` becomes the shared one, and the caller
gets a reference to it; an HTTP/1.1 `stream` goes in the pool, and `ok` is
false.
*/
@(private)
finish_h2_dial :: proc(
	u: ^Upstream,
	stream: Stream,
	proto: Protocol,
	hc: ^H2_Conn,
	derr: Error,
	timeout: time.Duration,
) -> (
	conn: ^h2.Client,
	ok: bool,
	err: Error,
) {
	sync.mutex_lock(&u.mu)
	u.connecting = false
	if derr != .None {
		loop.cond_broadcast(&u.conn_cond)
		sync.mutex_unlock(&u.mu)
		return nil, false, derr
	}
	// Not from a dial that started before a move: that was the old
	// address's choice, and the new one is to be asked.
	if stream.epoch == u.epoch {
		u.proto = proto
	}
	if proto != .H2 {
		loop.cond_broadcast(&u.conn_cond)
		sync.mutex_unlock(&u.mu)
		pool_h1_stream(u, stream, timeout)
		return nil, false, .None
	}

	start_h2_reader(u, hc)
	u.h2 = hc

	h2.client_ref(hc.client)
	conn = hc.client
	loop.cond_broadcast(&u.conn_cond)
	sync.mutex_unlock(&u.mu)
	return conn, true, .None
}

/*
Put a stream ALPN made HTTP/1.1 in the pool, back on the configured timeout.

The dial was held to its caller's deadline, which may be a sliver away, and
`open_stream` puts what was left of it on the socket. A pooled connection
carrying it would give every later request on it a deadline belonging to the
query that happened to open it - the same confusion `Pipe_Conn.timeout` exists
to avoid. `build_h2_conn` overrides both for an h2 connection, for its own
reasons.
*/
@(private)
pool_h1_stream :: proc(u: ^Upstream, stream: Stream, timeout: time.Duration) {
	set_socket_timeouts(stream.socket, timeout) // lint:allow the connection's own figure, which per-wait deadlines override
	if stream.tls != nil {
		tlsx.set_timeouts(stream.tls, timeout, timeout) // lint:allow the connection's own figure, which per-wait deadlines override
	}
	put_idle(u, stream)
}

// The connection and its client, which writes the preface, or nil where there
// is no room for them. Not under `u.mu`.
@(private)
make_h2_conn :: proc(u: ^Upstream, stream: Stream) -> ^H2_Conn {
	hc := new(H2_Conn, u.allocator)
	if hc == nil {
		return nil
	}
	hc.stream = stream
	hc.allocator = u.allocator
	hc.refs = 2
	hc.upstream = u
	hc.client = h2.client_make(h2.IO{user = hc, read = h2_io_read, write = h2_io_write}, u.allocator)
	if hc.client == nil {
		free(hc, u.allocator)
		return nil
	}
	return hc
}

/*
Start the reader of a connection `make_h2_conn` built. Under `u.mu`, which
`h2_readers` is counted under. Starting a fiber does not park.

The reader is a fiber of the loop the dialling query runs on - a thread of its
own off a loop, which is the tests - and it reads every stream's frames for as
long as the connection lives. The connection has two owners, `u.h2` and the
reader, and whichever lets go last frees it (`release_h2_conn`). The reader is
counted in `u.h2_readers` until its last touch of `u`, which `teardown_h2` waits
for.
*/
@(private)
start_h2_reader :: proc(u: ^Upstream, hc: ^H2_Conn) {
	u.h2_readers += 1
	if !loop.go(h2_reader, hc) {
		// Nothing to run a reader on: nothing would ever read this connection's
		// answers, so it goes out already closed, the next caller dials
		// afresh, and the reader's share is let go here instead. Nobody else
		// has the client yet, so its flag needs no lock of its own.
		u.h2_readers -= 1
		sync.atomic_store(&hc.client.closed, true)
		release_h2_conn(hc)
	}
}

/*
The h2 half of `close_idle`, under `u.mu`: take `u.h2` off the upstream if the
peer has closed it, or nobody has used it for `idle_timeout`, or it is going
away (`h2.client_going_away`) with nothing on it, or whatever its age if `all`,
for the caller to retire once the lock is let go.

A connection somebody holds is left alone even when `all`, as a busy pipe is:
retiring it would cut short the requests on it, and a retired generation is
groomed again at the next tick. A closed one is taken whatever holds it, since
nothing more can be asked on it. No caller can take a reference between the
check and the take, because `get_h2_conn` hands the connection out under
`u.mu` too.
*/
@(private)
take_idle_h2_locked :: proc(u: ^Upstream, all: bool) -> (stale: ^H2_Conn) {
	if u.h2 == nil {
		return nil
	}
	if !h2.client_closed(u.h2.client) {
		idle, busy := h2.client_idle_for(u.h2.client)
		if busy || (!all && idle < u.idle_timeout && !h2.client_going_away(u.h2.client)) {
			return nil
		}
	}
	stale = u.h2
	u.h2 = nil
	return
}

@(private)
h2_reader :: proc(data: rawptr) {
	hc := (^H2_Conn)(data)
	// Taken first: the release below may free `hc`.
	u := hc.upstream
	h2.client_serve(hc.client)
	release_h2_conn(hc)
	// The last touch of `u`, which `teardown_h2` may free once this is done.
	sync.mutex_lock(&u.mu)
	u.h2_readers -= 1
	if u.h2_readers == 0 {
		loop.cond_broadcast(&u.h2_readers_done)
	}
	sync.mutex_unlock(&u.mu)
}

/*
Let go of `u.h2`'s share of a connection, without waiting for its reader.

The reader frees the connection on its way out, or this does, if it has already
gone. It is woken with a shutdown rather than left to notice `stopping` at its
next poll: nothing waits for it, so replacements are only as far apart as a
dial, and a reader sitting out its poll would hold a fiber and a socket for each.
Shutdown, not close, because close would race a thread that might still be
reading from the descriptor; this caller's share keeps it open until then.
A connection still open says GOAWAY first, as RFC 9113 section 6.8 asks of an
endpoint closing one, and a TLS session then sends its close_notify, for the
reason `send_close_notify` gives.
*/
@(private)
retire_h2_conn :: proc(hc: ^H2_Conn) {
	h2.client_goaway(hc.client, .No_Error)
	sync.atomic_store(&hc.stopping, true)
	tlsx.send_close_notify(hc.stream.tls)
	_ = net.shutdown(hc.stream.socket, .Both)
	release_h2_conn(hc)
}

/*
Free the connection once both owners are done with it.

Safe against a caller still holding a reference to `hc.client` mid-request:
the reader is always one of the two, and `client_serve` marks the client closed
before it returns, so every write after this finds it closed without touching
`hc`.
*/
@(private)
release_h2_conn :: proc(hc: ^H2_Conn) {
	if sync.atomic_sub(&hc.refs, 1) != 1 {
		return
	}
	stream_close(&hc.stream)
	h2.client_unref(hc.client)
	free(hc, hc.allocator)
}

// Shutdown's, which unlike a replacement has nobody's deadline on it and waits
// out every reader: they free into `u.allocator`, and TLS ones use `u.tls_ctx`.
@(private)
teardown_h2 :: proc(u: ^Upstream) {
	sync.mutex_lock(&u.mu)
	hc, draining := u.h2, u.h2_draining
	u.h2, u.h2_draining = nil, nil
	sync.mutex_unlock(&u.mu)
	if hc != nil {
		retire_h2_conn(hc)
	}
	for d in draining {
		retire_h2_conn(d)
	}
	delete(draining)
	sync.mutex_lock(&u.mu)
	for u.h2_readers > 0 {
		loop.cond_wait(&u.h2_readers_done, &u.mu)
	}
	sync.mutex_unlock(&u.mu)
}
