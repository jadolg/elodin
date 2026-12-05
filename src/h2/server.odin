package h2

import "core:mem"
import "core:strconv"
import "core:strings"
import "core:sync"
import "core:time"
import "elodin:dns"
import "elodin:loop"
import "elodin:netx"

/*
A server-side HTTP/2 connection, scoped to what a DoH endpoint needs.

Requests are delivered to a handler which may answer inline or hand the work to
another fiber and call `respond` later; the connection is reference counted so
a late responder cannot outlive it. Writes are serialised, so responses may be
produced concurrently and interleave on the wire in any order — which is the
point of running HTTP/2 at all, since a browser resolving a name sends its A and
AAAA queries at the same time.

Not implemented, because a DoH endpoint never needs them: server push (refused
in SETTINGS), stream priority (parsed and ignored, as RFC 9113 permits), and
the extended CONNECT protocol.
*/

/*
Transport, so this package does not depend on the TLS layer.

`begin` is called where a read that has to complete as a whole starts - the
preface, a frame header, a frame payload - and is what lets the transport bound
one of those as a whole rather than bounding each read of it. Without it a peer
trickling a byte at a time restarts the transport's wait with every byte and is
never given up on, which on a DoH server is a connection and its fiber held for
nothing before any stream exists. Optional: a transport with nothing to bound
leaves it nil.

`starts_frame` is false for a frame's payload, which is the rest of a frame whose
header has already been read, and true for everything else: a transport that
decides to stop reading should decide it where a frame starts, not between the
halves of one it has already begun to take.

Both halves of this package call it, though only the server has a transport that
sets one today. A hook that fired on one path and not the other would hand a
client transport that set it a bound it never got, which is the failure it exists
to prevent.
*/
IO :: struct {
	user:  rawptr,
	read:  proc(user: rawptr, buf: []u8) -> (n: int, ok: bool),
	write: proc(user: rawptr, buf: []u8) -> bool,
	begin: proc(user: rawptr, starts_frame: bool),
}

Request :: struct {
	stream_id:    u32,
	method:       string,
	path:         string,
	authority:    string,
	scheme:       string,
	content_type: string,
	accept:       string,
	body:         []u8,
	// Scratch owning every string and slice above; released with the stream.
	allocator:    mem.Allocator,
}

Response :: struct {
	status:        int,
	content_type:  string,
	cache_control: string,
	// RFC 6266: how a client stores the body, for a download such as a profile.
	content_disposition: string,
	// The methods the target supports, which RFC 9110 15.5.6 requires on a 405.
	allow:         string,
	// The `server` field (RFC 9110 10.2.4); empty sends none.
	server:        string,
	// The `date` field (RFC 9110 6.6.1), an IMF-fixdate; empty sends none.
	date:          string,
	// A reply to HEAD: no content (RFC 9110 9.3.2), and no content-length,
	// which RFC 9110 8.6 allows only when it is what GET would have sent.
	head:          bool,
	body:          []u8,
	/*
	The heap block `body` lies in, which `respond` takes over and gives to
	`Conn.release` once nothing needs it, sent or not; nil for a body the caller
	keeps. Only on a connection with `release` set. With it, what of the body
	the peer's flow-control window has no room for is left on the stream for the
	reader to write as the window opens (`send_deferred`), and `respond` returns
	without waiting for it.
	*/
	owned:         []u8,
}

Handler :: #type proc(conn: ^Conn, req: ^Request)

MAX_CONCURRENT :: 128
/*
Streams one connection may hold in its table, open or not.

Two counts, because the peer and this end disagree about a stream that is
over for the peer - it reset it, or its END_STREAM has gone out - but whose
handler is still running: the peer is right to count it closed and open
another (RFC 9113 5.1.2), while the slot here is only freed once the handler
lets go. So a stream is admitted while the peer has fewer than MAX_CONCURRENT
open by its own count (Conn.closed_held marks the difference), and never past
this many held. Every refusal is charged to MAX_CONTROL_FRAMES_PER_SECOND:
- A client within the limit it was told is never refused on the first count,
  so a well-behaved one replacing cancelled queries costs nothing and is not
  dropped.
- Charging only on the peer's count would leave a free RST_STREAM per HEADERS
  for as long as a peer kept MAX_CONCURRENT reset queries running; this cap is
  what stops that, and a peer past it is refused on the budget like any other.
The work behind the extra slots is bounded where it is started, by the server's
max_pending, and their bytes by MAX_CONN_REQUEST.
*/
MAX_HELD_STREAMS :: 2 * MAX_CONCURRENT
// See Conn.closed_stream_rst_budget.
MAX_CLOSED_STREAM_RST :: 16
// See Conn.reset_ids: the most resets it remembers that can land within a
// moment - a full control window either side of the second rolling over.
RESET_IDS :: 2 * MAX_CONTROL_FRAMES_PER_SECOND
/*
PINGs, non-ACK SETTINGS and stream errors (a malformed or refused request) a
peer may cause per second, each of which draws a frame back. Writes here are
synchronous, so there is no outbound queue for a flood to grow (the actual
CVE-2019-9512 / 9515); this only stops a peer turning a connection slot into a
1:1 echo for as long as it keeps sending. (Go's net/http2 bounds the queue
instead, at 10000 unwritten control frames, which a peer that reads its replies
never reaches.) A real client sends a handful per connection, and never a
malformed request or one past the MAX_CONCURRENT it was told (see
MAX_HELD_STREAMS), so 100 a second leaves ample room.
*/
MAX_CONTROL_FRAMES_PER_SECOND :: 100
/*
How long a response may wait for the peer to open its flow-control window.

A client that advertises a zero window and then goes quiet is otherwise
indistinguishable from a slow one, and waiting on it forever hands over a
query in flight per stream. Long enough that a genuinely slow reader is not cut
off, short enough that a deliberate one cannot accumulate them.
*/
DEFAULT_WRITE_TIMEOUT :: 10 * time.Second
// Connection credit is owed until this much has built up, so a peer sending
// 1-byte DATA frames does not draw a WINDOW_UPDATE back for each one. Far
// below RECV_WINDOW, so the peer never waits on it.
CREDIT_BATCH :: 16 * 1024

Stream_State :: enum u8 {
	Open,
	Half_Closed_Remote,
	Closed,
}

Stream :: struct {
	id:           u32,
	state:        Stream_State,
	body:         [dynamic]u8,
	end_stream:   bool,
	// Set when the peer resets the stream, so a response in flight is dropped.
	cancelled:    bool,
	// Set when the stream is over the concurrency limit: its block is still
	// decoded to keep HPACK in step, then the stream is reset without being
	// served. See `handle_headers`.
	refused:      bool,
	send_window:  int,
	// Request parked between its headers and the end of its body.
	pending:      ^Request,
	/*
	Whether a handler holds this stream, which decides who retires it.

	A dispatched stream is `respond`'s to close, and it has to still be in the
	table when that runs so the cancellation above is seen and the answer
	skipped. One that was never dispatched, or whose body `respond` left in
	`out`, has nobody to do that, so a reset has to close it there and then or
	nothing ever will.
	*/
	dispatched:   bool,
	// The rest of a response body waiting on the peer's window, in `owned`, for
	// the reader to write by `deadline`; see `send_deferred`.
	out:          []u8,
	owned:        []u8,
	deadline:     time.Tick,
	// What this stream has added to Conn.request_bytes, given back when it goes.
	charged:      int,
	// DATA payload taken on this stream, padding included: what it has spent of
	// its flow-control window. See RECV_WINDOW.
	received:     int,
	// The request's `content-length`, which its DATA has to add up to (RFC
	// 9113 8.1.1), saturated at MAX_BODY + 1; `has_length` false for none.
	declared:     int,
	has_length:   bool,
}

Conn :: struct {
	io:                  IO,
	handler:             Handler,
	user:                rawptr,

	mu:                  loop.Mutex,
	cond:                loop.Cond,
	refs:                int,
	closed:              bool,

	// Peer settings that govern what we may send.
	peer_max_frame:      int,
	peer_initial_window: int,
	send_window:         int,

	decoder:        Dynamic_Table,
	streams:        map[u32]^Stream,
	last_stream_id: u32,
	// The highest stream a handler has been given: what a GOAWAY for this
	// end's own memory names as the last stream it may have acted on.
	last_dispatched: u32,
	// Written under `mu`, atomically, so `serve` can ask it after every frame
	// without the lock.
	goaway_sent:    bool,
	// The peer sent GOAWAY: the connection ends once its streams are answered.
	// Under `mu`.
	peer_goaway:    bool,
	// The last stream id this end's GOAWAY names, and whether that GOAWAY is
	// claimed but not yet written, which `serve` waits out before it closes the
	// connection under the writer. Both under `mu`.
	goaway_last:    u32,
	goaway_writing: bool,
	/*
	How many more DATA frames for a stream that was opened and has since
	closed still draw a courteous RST_STREAM(STREAM_CLOSED), rather than just
	their connection credit back in silence. Bounded so a peer that keeps a
	stream id alive purely to make this end answer it forever cannot turn a
	handful of genuinely in-flight frames - the case RFC 9113 5.1 asks for
	tolerance on - into an unbounded run of extra writes; see `handle_data`.
	*/
	closed_stream_rst_budget: int,
	/*
	Streams this end reset and retired while the peer was still sending on
	them, the oldest overwritten first; see `close_stream`. RFC 9113 5.1 has
	frames that follow our own RST_STREAM ignored, since the peer may have sent
	them before the reset reached it - and the stream is gone from `streams` by
	then, so this is what still knows (#390).

	Only those resets: one on a stream the peer had already ended or reset
	leaves nothing legitimately in flight, and remembering it would let a peer
	that drew one have its next header block taken quietly.

	Every reset remembered goes through `stream_error`, which spends
	MAX_CONTROL_FRAMES_PER_SECOND (the server's own budget has no `earned`
	credit to stretch it). The window is fixed, so a full one either side of
	it rolling over can land together; RESET_IDS holds both, so a slot lasts at
	least a second at the fastest a peer can reset. In flight means sent before
	our reset arrived - a round trip, which is well inside that on any link a
	resolver serves. On one slower than a second, an id overwritten early has
	DATA on it fall back to `closed_stream_rst_budget` and trailers on it to
	the connection error every other reused id gets.

	An id is struck off once the peer ends or resets the stream, or its
	trailers arrive: nothing more can be in flight on it after that.
	*/
	reset_ids:                [RESET_IDS]u32,
	reset_next:               int,
	// Request bytes held by this connection's streams; see MAX_CONN_REQUEST.
	request_bytes:            int,

	allocator:           mem.Allocator,
	/*
	A header block open across CONTINUATION frames, held here rather than on
	its stream: nothing may come between a HEADERS and its CONTINUATION frames
	(RFC 9113 6.10), so there is one at a time, and a block on a stream past
	taking one still has to be decoded after a handler may have retired the
	stream. Freed once decoded; a block whole in its HEADERS frame is decoded
	from the frame and never held. `block_stream` is the stream it opens or
	ends, nil for one decoded only to keep HPACK in step; see `handle_headers`.
	*/
	header_block:        [dynamic]u8,
	block_stream:        ^Stream,
	// The stream whose header block is open across CONTINUATION frames, or 0.
	continuation_on:     u32,
	// How many of them have arrived for the block currently open.
	continuation_frames: int,
	// How long a response may wait for the peer to grant flow-control credit
	// before the stream is given up on.
	write_timeout:       time.Duration,
	// Answered control frames and stream errors; see Control_Budget.
	control:             Control_Budget,
	// Connection credit not yet returned; see CREDIT_BATCH. Reader only.
	credit_owed:         int,
	// Streams in `streams` marked Closed, which the peer no longer counts; see
	// MAX_HELD_STREAMS and set_state.
	closed_held:         int,
	// Takes back a `Response.owned`. May be called with `mu` held, so it takes no
	// lock of the connection's and does not block.
	release:             proc(c: ^Conn, owned: []u8),
	// Streams with a body in `Stream.out`, and the earliest of their deadlines
	// as last seen, before which `send_deferred` has nothing to reset.
	deferred:            int,
	deferred_due:        time.Tick,
	/*
	The owner's flag for a shutdown, read atomically, or nil for none. Set, the
	reader takes up no further request - it asks before each frame, and after a
	read that failed - and drains the connection (`drain`).
	*/
	stop:                ^bool,
}

// A connection on `io` for `serve` to run, or nil where `allocator` has no room
// for the connection itself; its tables are grown as they are used.
make_conn :: proc(io: IO, handler: Handler, user: rawptr, allocator := context.allocator) -> ^Conn {
	c := new(Conn, allocator)
	if c == nil {
		return nil
	}
	c.io = io
	c.handler = handler
	c.user = user
	c.allocator = allocator
	c.refs = 1
	c.peer_max_frame = DEFAULT_MAX_FRAME
	c.peer_initial_window = DEFAULT_WINDOW
	c.send_window = DEFAULT_WINDOW
	c.closed_stream_rst_budget = MAX_CLOSED_STREAM_RST
	c.write_timeout = DEFAULT_WRITE_TIMEOUT
	// Sized here and grown where they are used, as in `client_make`.
	c.streams = make(map[u32]^Stream, 16, allocator)
	dynamic_table_init(&c.decoder, DEFAULT_HEADER_TABLE_SIZE, allocator)
	return c
}

// Take a reference before handing the connection to another thread.
conn_ref :: proc(c: ^Conn) {
	loop.lock(&c.mu)
	c.refs += 1
	loop.unlock(&c.mu)
}

conn_unref :: proc(c: ^Conn) {
	loop.lock(&c.mu)
	c.refs -= 1
	last := c.refs == 0
	// Wakes anyone in conn_wait_idle.
	loop.cond_broadcast(&c.cond)
	loop.unlock(&c.mu)
	if !last {
		return
	}

	for _, s in c.streams {
		stream_destroy(c, s)
	}
	delete(c.streams)
	delete(c.header_block)
	dynamic_table_destroy(&c.decoder)
	free(c, c.allocator)
}

@(private)
stream_destroy :: proc(c: ^Conn, s: ^Stream) {
	// A request parked between its headers and a body that never arrived is
	// owned by the stream, not by a handler; only a dispatched one is released
	// by whoever answered it.
	request_destroy(c, s.pending)
	c.request_bytes -= s.charged
	if s.owned != nil {
		c.deferred -= 1
		c.release(c, s.owned)
	}
	delete(s.body)
	free(s, c.allocator)
}

/*
Wait until every handler has finished, leaving only the caller's reference.

Serving code calls this after `serve` returns and before dropping its own
reference, so a handler still running on another fiber cannot reach for a
transport its owner has already torn down. Handlers waiting on flow control are
released by the close that `serve` performs on its way out, and give up on their
own deadline in any case, so this cannot wait indefinitely on a peer that has
stopped reading. `drain` calls it before that close, where only the deadline
releases them.
*/
conn_wait_idle :: proc(c: ^Conn) {
	loop.lock(&c.mu)
	for c.refs > 1 {
		loop.cond_wait(&c.cond, &c.mu)
	}
	loop.unlock(&c.mu)
}

/*
Run the connection until the peer goes away or the protocol is violated.

Returns once no more frames will be read. In-flight handlers may still be
running; they hold their own references.
*/
serve :: proc(c: ^Conn) {
	defer {
		loop.lock(&c.mu)
		// A GOAWAY claimed on a handler's fiber goes out before the close would
		// refuse it, bounded as any write is.
		for c.goaway_writing {
			if !loop.cond_wait_with_timeout(&c.cond, &c.mu, c.write_timeout) {
				break
			}
		}
		c.closed = true
		loop.cond_broadcast(&c.cond)
		loop.unlock(&c.mu)
	}

	if stopping(c) || !read_preface(c) {
		// Nothing read, so nothing to answer. At a stop the client is still told
		// so, by SETTINGS and a GOAWAY naming no stream (RFC 9113 6.8: SHOULD
		// before closing), and may send its requests again elsewhere.
		if stopping(c) && send_initial_settings(c) {
			drain(c)
		}
		return
	}
	if !send_initial_settings(c) {
		return
	}

	for first := true; ; first = false {
		if stopping(c) {
			drain(c)
			return
		}
		torn := false
		h, payload, refuse, ok := read_frame(c.io, c.continuation_on, &torn)
		if !ok {
			if code, bad := refuse.?; bad {
				goaway(c, code)
			} else if stopping(c) {
				drain(c, framed = !torn)
			}
			return
		}
		if first && !opens_connection(h) {
			goaway(c, .Protocol_Error)
			return
		}
		/*
		Nothing is acted on past a GOAWAY this end has sent (RFC 9113 6.8), asked
		on both sides of the frame: before it, for one sent from a handler's own
		fiber while this read was waiting, and after it, for one this frame drew.
		*/
		if sync.atomic_load(&c.goaway_sent) || !handle_frame(c, h, payload) || sync.atomic_load(&c.goaway_sent) {
			return
		}
		// Only these two grant credit (RFC 9113 6.9); any frame may come after a
		// deadline. The last left body written can end a drain, as a frame can.
		if !send_deferred(c, credit = h.type == .Window_Update || h.type == .Settings) || sync.atomic_load(&c.goaway_sent) {
			return
		}
		free_all(context.temp_allocator)
	}
}

@(private)
stopping :: proc(c: ^Conn) -> bool {
	return c.stop != nil && sync.atomic_load(c.stop)
}

/*
End the connection for a shutdown, as RFC 9113 section 6.8 has a server do:
GOAWAY(NO_ERROR) naming the last stream a handler was given, then every
handler answers before `serve` closes, as `conn_wait_idle` waits for them
after it anyway. A stream read but never given to a handler - its body or
header block still to come - is reset as REFUSED_STREAM (section 8.7), so the
peer may send it again elsewhere.

The streams the GOAWAY names may still complete (section 6.8), so while a body
is left on a stream for the peer's window, frames are read for its credit and
`send_deferred` writes it, holding it to its deadline. A stream the peer opens
meanwhile is past the GOAWAY and ignored (`dispatch`). The shutdown's interrupt
is for the read that brought the stop, so it ends none of these. Not `framed`, a
read the stop cut short partway through a frame has left the next one's start
unknown, and nothing more is read. A connection error in what is read is said
with a second GOAWAY carrying its code (`goaway`).

Nothing is read until every handler is done, so one that waits on the window in
`write_body` - a body given without `Response.owned` - holds the drain until its
deadline and is then reset. A body given with `owned` never waits there.
*/
@(private)
drain :: proc(c: ^Conn, framed := true) {
	refused := make([dynamic]^Stream, context.temp_allocator)
	loop.lock(&c.mu)
	frame, claimed := goaway_claim_locked(c, .No_Error, acted_only = true)
	// Only this fiber gives a stream to a handler or retires one never given,
	// so these stay as they are once the lock goes.
	for _, s in c.streams {
		// A body left in `owned` is a stream that was answered.
		if !s.dispatched && s.owned == nil && s.state != .Closed {
			append(&refused, s)
			// A block it has open is still decoded, keeping HPACK in step, for
			// no stream; see `finish_headers`.
			if s == c.block_stream {
				c.block_stream = nil
			}
		}
	}
	loop.unlock(&c.mu)
	if claimed {
		goaway_write(c, frame[:])
	}
	for s in refused {
		if !refuse_stream(c, s) {
			break
		}
	}
	conn_wait_idle(c)
	if !framed || !has_deferred(c) {
		return
	}
	loop.interrupts_off()
	for has_deferred(c) {
		free_all(context.temp_allocator)
		h, payload, refuse, ok := read_frame(c.io, c.continuation_on)
		if code, bad := refuse.?; bad {
			goaway(c, code)
		}
		if !ok || !handle_frame(c, h, payload) || !send_deferred(c, credit = h.type == .Window_Update || h.type == .Settings) {
			return
		}
	}
}

@(private)
has_deferred :: proc(c: ^Conn) -> bool {
	loop.lock(&c.mu)
	defer loop.unlock(&c.mu)
	return c.deferred > 0
}

@(private)
read_preface :: proc(c: ^Conn) -> bool {
	buf: [len(PREFACE)]u8
	if !io_read_exact(c.io, buf[:]) {
		return false
	}
	return string(buf[:]) == PREFACE
}

@(private)
write_all :: proc(c: ^Conn, buf: []u8) -> bool {
	return io_write_locked(c.io, &c.mu, &c.closed, buf)
}

@(private)
send_initial_settings :: proc(c: ^Conn) -> bool {
	// HEADER_TABLE_SIZE, ENABLE_PUSH=0, MAX_CONCURRENT_STREAMS,
	// INITIAL_WINDOW_SIZE and MAX_HEADER_LIST_SIZE - the bounds stated rather
	// than left for a peer to discover as a connection error. The table size is
	// the RFC 9113 6.5.2 default, which would apply anyway; sending it puts the
	// number `decode` holds a peer to on the wire where the peer can read it.
	settings := [?]Setting_Value {
		{.Header_Table_Size, DEFAULT_HEADER_TABLE_SIZE},
		{.Enable_Push, 0},
		{.Max_Concurrent_Streams, MAX_CONCURRENT},
		{.Initial_Window_Size, RECV_WINDOW},
		{.Max_Header_List_Size, MAX_HEADER_LIST},
	}
	buf: [2 * FRAME_HEADER_SIZE + SETTING_SIZE * len(settings) + 4]u8
	return write_all(c, opening_frames(buf[:], "", settings[:]))
}

@(private)
handle_frame :: proc(c: ^Conn, h: Frame_Header, payload: []u8) -> bool {
	if code, bad := frame_shape_error(h); bad {
		goaway(c, code)
		return false
	}
	if (h.type == .Ping || h.type == .Settings) && h.flags & FLAG_ACK == 0 && !spend_control_budget(c) {
		return false
	}
	#partial switch h.type {
	case .Settings:
		return handle_settings(c, h, payload)

	case .Ping:
		if h.flags & FLAG_ACK != 0 {
			return true
		}
		ack := ping_ack_frame(payload)
		return write_all(c, ack[:])

	case .Window_Update:
		return handle_window_update(c, h, payload)

	case .Headers:
		return handle_headers(c, h, payload)

	case .Continuation:
		return handle_continuation(c, h, payload)

	case .Data:
		return handle_data(c, h, payload)

	case .Rst_Stream:
		loop.lock(&c.mu)
		if stream_is_idle(c, h.stream_id) {
			loop.unlock(&c.mu)
			goaway(c, .Protocol_Error)
			return false
		}
		orphaned := false
		if s, found := c.streams[h.stream_id]; found {
			s.cancelled = true
			set_state(c, s, .Closed)
			// Nobody is coming for this one. See `Stream.dispatched`.
			orphaned = !s.dispatched
			// Wakes a handler parked in write_body's no-credit wait; without this
			// it sleeps out the full write_timeout on a stream already known
			// dead. Inside `found`, unlike the already_ended path in handle_data:
			// there is no stream here for an unmatched id to have parked anyone
			// on, so broadcasting for one would only wake every other handler on
			// the connection to recheck a state that has not changed for them.
			loop.cond_broadcast(&c.cond)
		} else {
			// Over for the peer too, so nothing more is in flight on it.
			was_reset_here(c, h.stream_id, forget = true)
		}
		loop.unlock(&c.mu)
		if orphaned {
			close_stream(c, h.stream_id)
		}
		return true

	case .Priority:
		// Its shape checked and its values ignored: RFC 9113 deprecates the
		// scheme and a resolver has nothing useful to do with it.
		return true

	case .Goaway:
		/*
		RFC 9113 6.8: a GOAWAY stops the streams its receiver would open, which
		on this end is none, and "activity on streams numbered lower than or
		equal to the last stream identifier might still complete". So the
		requests the peer has sent are still read and answered, and this end
		says GOAWAY(NO_ERROR) once the last of them is (`close_stream`).
		*/
		// One with an error code is the peer closing (6.8): answered, and ended.
		if Error_Code(read_u32(payload[4:])) != .No_Error {
			goaway(c, .No_Error)
			return false
		}
		loop.lock(&c.mu)
		c.peer_goaway = true
		frame: [FRAME_HEADER_SIZE + GOAWAY_FIXED_SIZE]u8
		drained := len(c.streams) == 0
		if drained {
			frame, drained = goaway_claim_locked(c, .No_Error)
		}
		loop.unlock(&c.mu)
		if drained {
			goaway_write(c, frame[:])
		}
		return !drained

	case .Push_Promise:
		// A client may not push.
		goaway(c, .Protocol_Error)
		return false
	}
	// Unknown frame types must be ignored (RFC 9113 section 4.1).
	return true
}

/*
Frames a peer drew out of this end, held to MAX_CONTROL_FRAMES_PER_SECOND plus
whatever it has earned: `frames` counts the second starting at `window`, and
`earned` is frames paid for by work this end asked for (the client's answers;
the server earns nothing). One per connection; reader only.

`earned` is not reset with the window. A PING may trail the answer that paid
for it by any lag, across a second boundary, and a busy pooled connection
answers far more than the budget a second, so credit that expired with the
window would drop exactly that connection. It is not capped either: it only
grows by answering this end's own requests, one frame each, so what a peer can
bank is a 1:1 echo of queries already sent, never a rate it raises itself.
*/
Control_Budget :: struct {
	frames: int,
	window: time.Tick,
	earned: int,
}

// Charges one frame; false once this second's budget is spent.
@(private)
control_budget_spend :: proc(b: ^Control_Budget) -> bool {
	if b.earned > 0 {
		b.earned -= 1
		return true
	}
	now := loop.tick_now()
	// A zero window is long past, so the first frame opens one.
	if time.tick_diff(b.window, now) >= time.Second {
		b.window = now
		b.frames = 0
	}
	b.frames += 1
	return b.frames <= MAX_CONTROL_FRAMES_PER_SECOND
}

// Credits one frame, for work the peer did that this end asked for.
@(private)
control_budget_refund :: proc(b: ^Control_Budget) {
	b.earned += 1
}

// Charges one frame against MAX_CONTROL_FRAMES_PER_SECOND. Past it, the peer is
// sent GOAWAY(ENHANCE_YOUR_CALM) and false says to drop the connection.
@(private)
spend_control_budget :: proc(c: ^Conn) -> bool {
	if !control_budget_spend(&c.control) {
		goaway(c, .Enhance_Your_Calm)
		return false
	}
	return true
}

/*
Every change to a stream's state once it is in the table goes through here, so
Conn.closed_held stays the number of held streams marked Closed. Closed is
terminal (RFC 9113 5.1): a write that would reopen one is dropped rather than
left to undercount, which would loosen admission for the rest of the
connection. Caller holds c.mu.
*/
@(private)
set_state :: proc(c: ^Conn, s: ^Stream, state: Stream_State) {
	if s.state == .Closed {
		return
	}
	if state == .Closed {
		c.closed_held += 1
	}
	s.state = state
}

/*
RFC 9113 5.1: a stream id past the highest the peer has opened is idle, and so
is any even one, which only a push could open and this end never pushes. Idle
accepts only HEADERS and PRIORITY; anything else on one is a connection error
of type PROTOCOL_ERROR. Caller holds c.mu; stream 0 is the connection, not a
stream, and is the caller's to rule out.
*/
@(private)
stream_is_idle :: proc(c: ^Conn, stream_id: u32) -> bool {
	return stream_id > c.last_stream_id || stream_id % 2 == 0
}

@(private)
handle_settings :: proc(c: ^Conn, h: Frame_Header, payload: []u8) -> bool {
	// The shape is `frame_shape_error`'s.
	if h.flags & FLAG_ACK != 0 {
		return true
	}

	loop.lock(&c.mu)
	for i := 0; i + SETTING_SIZE <= len(payload); i += SETTING_SIZE {
		id := Setting(read_u16(payload[i:]))
		value := read_u32(payload[i + 2:])
		if code, bad := setting_error(id, value); bad {
			loop.unlock(&c.mu)
			goaway(c, code)
			return false
		}
		#partial switch id {
		case .Enable_Push:
			// RFC 9113 6.5.2: anything but 0 or 1 is a PROTOCOL_ERROR. This
			// end never pushes, so a legal value changes nothing.
			if value > 1 {
				loop.unlock(&c.mu)
				goaway(c, .Protocol_Error)
				return false
			}
		case .Max_Frame_Size:
			c.peer_max_frame = int(value)
		case .Initial_Window_Size:
			overflow := apply_initial_window(&c.peer_initial_window, value, c.streams)
			loop.cond_broadcast(&c.cond)
			if overflow {
				loop.unlock(&c.mu)
				goaway(c, .Flow_Control_Error)
				return false
			}
		}
	}
	loop.unlock(&c.mu)
	ack := settings_ack_frame()
	return write_all(c, ack[:])
}

@(private)
handle_window_update :: proc(c: ^Conn, h: Frame_Header, payload: []u8) -> bool {
	increment, code, ok := window_increment(payload)
	if !ok {
		goaway(c, code)
		return false
	}

	loop.lock(&c.mu)
	if h.stream_id != 0 && stream_is_idle(c, h.stream_id) {
		loop.unlock(&c.mu)
		goaway(c, .Protocol_Error)
		return false
	}
	overflow := false
	if h.stream_id == 0 {
		c.send_window += increment
		overflow = c.send_window > MAX_WINDOW
	} else if s, found := c.streams[h.stream_id]; found {
		s.send_window += increment
		overflow = s.send_window > MAX_WINDOW
	}
	loop.cond_broadcast(&c.cond)
	loop.unlock(&c.mu)

	if overflow {
		goaway(c, .Flow_Control_Error)
		return false
	}
	return true
}

@(private)
handle_headers :: proc(c: ^Conn, h: Frame_Header, payload: []u8) -> bool {
	if h.stream_id == 0 || h.stream_id % 2 == 0 {
		goaway(c, .Protocol_Error)
		return false
	}

	block, code, ok := header_fragment(payload, h.flags)
	if !ok {
		goaway(c, code)
		return false
	}

	loop.lock(&c.mu)
	c.block_stream = nil
	stream_closed, past_taking, orphaned := false, false, false
	if h.stream_id <= c.last_stream_id {
		s, found := c.streams[h.stream_id]
		switch {
		case found && s.state == .Open && s.pending != nil:
			/*
			RFC 9113 8.1: a request may end with a trailer section, a block on
			the stream it opened, after the body. Nothing is done with the fields,
			but the block is decoded, checked and only then ends the request; see
			`finish_trailers`. A parked request has no handler, so nothing but
			this reader can retire the stream while the block is open.
			*/
			s.end_stream = h.flags & FLAG_END_STREAM != 0
			c.block_stream = s
		case found:
			/*
			RFC 9113 5.1: the peer has ended this stream, or one end has reset it,
			so it takes no more blocks: a stream error of type STREAM_CLOSED,
			answered once and skipped on one the peer reset itself (5.4.2), as
			DATA is in `handle_data`. The stream stays its handler's to retire,
			so the block is decoded on its own. A block draws no reply after the
			first but still costs a decode, so each is charged to
			MAX_CONTROL_FRAMES_PER_SECOND: a peer repeating them on a stream a
			slow handler holds is held to the rate any other is.
			*/
			stream_closed = mark_stream_closed(c, s)
			past_taking = true
			// Nobody is coming for this one. See `Stream.dispatched`.
			orphaned = !s.dispatched
		case was_reset_here(c, h.stream_id, forget = true) && h.flags & FLAG_END_STREAM != 0:
		/*
		A stream this end reset and retired while the peer was still sending
		(Conn.reset_ids): trailers the peer sent before it saw that reset are in
		flight, which RFC 9113 5.1 has ignored, not punished (#390). Decoded on
		its own, then dropped. Once: trailers end the stream, so the id is
		struck off, and a second block is a connection error again.
		*/
		case:
			// Already in use or closed, which is a connection error. Trailers end
			// the stream (RFC 9113 8.1); a block that does not is an id reused.
			loop.unlock(&c.mu)
			goaway(c, .Protocol_Error)
			return false
		}
	} else {
		c.last_stream_id = h.stream_id

		/*
		A stream over the concurrency limit is refused, but not here. HPACK
		state is per connection and order-dependent, so the block must still be
		decoded to keep the decoder in step with the peer's encoder - RFC 9113
		4.3 makes a block left undecoded a COMPRESSION_ERROR, whatever the
		stream's fate. The stream is carried like any other through the block
		(and its CONTINUATION frames), then reset in `finish_headers` instead of
		served. Advancing `last_stream_id` above and setting `continuation_on`
		below both happen on this path exactly as on the accepted one.
		*/
		// See MAX_HELD_STREAMS.
		refused := len(c.streams) - c.closed_held >= MAX_CONCURRENT || len(c.streams) >= MAX_HELD_STREAMS

		s := new(Stream, c.allocator)
		// No room to track the stream, and its header block still has to be
		// decoded in step with the peer's encoder: the connection ends.
		if s == nil || map_insert(&c.streams, h.stream_id, s) == nil {
			free(s, c.allocator)
			loop.unlock(&c.mu)
			goaway(c, .Internal_Error)
			return false
		}
		s.id = h.stream_id
		s.state = .Open
		s.refused = refused
		s.send_window = c.peer_initial_window
		// Nothing allocated until DATA arrives, where `handle_data` charges it.
		s.body = make([dynamic]u8, 0, 0, c.allocator)
		s.end_stream = h.flags & FLAG_END_STREAM != 0
		c.block_stream = s
	}
	loop.unlock(&c.mu)

	// Not the stream its block is decoded for: that is nil past taking.
	if orphaned {
		close_stream(c, h.stream_id)
	}
	if stream_closed && !stream_error(c, h.stream_id, .Stream_Closed) {
		return false
	}
	if past_taking && !stream_closed && !spend_control_budget(c) {
		return false
	}
	if h.flags & FLAG_END_HEADERS == 0 {
		// Held for the CONTINUATION frames that bring the rest of it.
		delete(c.header_block)
		c.header_block = make([dynamic]u8, 0, len(block), c.allocator)
		if !append_whole(&c.header_block, block) {
			goaway(c, .Internal_Error)
			return false
		}
		c.continuation_on = h.stream_id
		c.continuation_frames = 0
		return true
	}
	return finish_headers(c, c.block_stream, block)
}

@(private)
handle_continuation :: proc(c: ^Conn, h: Frame_Header, payload: []u8) -> bool {
	complete, refuse := continue_header_block(&c.continuation_on, &c.continuation_frames, &c.header_block, h, payload)
	if code, bad := refuse.?; bad {
		goaway(c, code)
		return false
	}
	if !complete {
		return true
	}
	return finish_headers(c, c.block_stream, c.header_block[:])
}

/*
Whether a decoded request header list is malformed under RFC 9113 8.2 and 8.3.

One pass over the list, no allocation. `finish_headers` keeps six fields and
drops the rest, so without this the checks the specification asks for would be
made against the six that survived - and a `transfer-encoding` this end never
looks at would be dropped in silence rather than refused.

Silence is safe only for as long as elodin is the last hop. It terminates every
request it accepts and reflects no field onward, so none of this is a smuggling
primitive here today; it becomes one the moment another hop sits in front of or
behind this endpoint, an h2-to-h1 front end that downgrades a request carrying
`transfer-encoding` being the classic h2.TE desync. The HTTP/1.1 side of this
codebase already refuses the same shapes, and the two should not disagree about
what a request is.
*/
@(private)
request_is_malformed :: proc(headers: []Header_Field) -> bool {
	shape: Request_Shape
	for f in headers {
		if len(f.name) == 0 {
			return true
		}
		if f.name[0] == ':' {
			if take_pseudo(&shape, f) {
				return true
			}
			continue
		}
		shape.seen_regular = true
		if take_field(&shape, f) {
			return true
		}
	}
	return shape_is_malformed(shape)
}

// What `request_is_malformed` gathers of a request's header section on its way
// through it.
@(private = "file")
Request_Shape :: struct {
	method, scheme, path, authority: string,
	have_method, have_scheme, have_path, have_authority: bool,
	// Set by the first ordinary field, which is where the pseudo-headers end.
	seen_regular: bool,
	have_content_type: bool,
	have_content_length: bool,
	host: string,
	have_host: bool,
}

// One pseudo-header taken into `r`; true where it makes the request malformed.
@(private = "file")
take_pseudo :: proc(r: ^Request_Shape, f: Header_Field) -> bool {
	// An ordinary field's value is `field_is_malformed`'s to check.
	if !field_value_is_valid(f.value) {
		return true
	}
	// 8.3: every pseudo-header comes before the ordinary fields.
	if r.seen_regular {
		return true
	}
	/*
	A repeat is malformed, and it is worth being explicit about why the
	check is here rather than left to `take`. That procedure keeps the
	first value and frees the rest, which is right for memory and wrong
	for the protocol: two `:path` fields would be answered from the
	first, and a hop that resolved the same request the other way round
	would answer from the second.
	*/
	switch f.name {
	case ":method":
		if r.have_method {
			return true
		}
		r.have_method, r.method = true, f.value
	case ":scheme":
		if r.have_scheme {
			return true
		}
		r.have_scheme, r.scheme = true, f.value
	case ":path":
		if r.have_path {
			return true
		}
		r.have_path, r.path = true, f.value
	case ":authority":
		if r.have_authority {
			return true
		}
		r.have_authority, r.authority = true, f.value
	case:
		// 8.3 again: a request has those four and no others. `:protocol`
		// lands here too, which is the answer this end wants - extended
		// CONNECT is not implemented.
		return true
	}
	return false
}

// One ordinary field taken into `r`; true where it makes the request malformed.
@(private = "file")
take_field :: proc(r: ^Request_Shape, f: Header_Field) -> bool {
	if field_is_malformed(f) {
		return true
	}
	switch f.name {
	case "host":
		// 8.3.1 lets a request carry `Host` in place of `:authority`, and an
		// h2-to-h1 hop writes it out as the one it gets: the same rule (#438).
		// Once only, as on HTTP/1.1, and checked against `:authority` in
		// `shape_is_malformed`.
		if r.have_host || !authority_is_valid(f.value) {
			return true
		}
		r.have_host, r.host = true, f.value
	case "content-type":
		/*
		RFC 9110 5.3: a singleton field, and a recipient may treat a repeat
		as an error. The `:path` argument in `take_pseudo` applies: `take`
		keeps the first non-empty value, a hop in front may have judged
		another, and the media type is what decides whether the body is taken
		for a DNS message. Counted here, so an empty first one is a repeat too.
		*/
		if r.have_content_type {
			return true
		}
		r.have_content_type = true
	case "content-length":
		/*
		RFC 9113 8.1.1 frames the content by DATA, and holds this field to
		it; RFC 9110 8.6 makes it digits alone. A repeat, even an equal
		one, or a value that is not a length is malformed, as on HTTP/1.1:
		a hop in front may have framed the body by whichever it read.
		*/
		if r.have_content_length {
			return true
		}
		r.have_content_length = true
		if _, ok := parse_content_length(f.value, MAX_BODY); !ok {
			return true
		}
	}
	return false
}

// Whether the request `r` describes, read whole, is malformed.
@(private = "file")
shape_is_malformed :: proc(r: Request_Shape) -> bool {
	/*
	`:authority` is the target of CONNECT's request line and the `Host` of every
	other request's, so it is held to what a host may hold, for the reason
	given for `:path` below (#438) - see `authority_is_valid`.
	*/
	if !authority_is_valid(r.authority) {
		return true
	}
	// 8.3.1: a Host naming another entity than `:authority` is malformed. This
	// end routes by `:authority`, a hop behind it may route by `host`. ASCII
	// case is the only normalising done, so `a:443` and `a` are refused as two
	// entities: stricter than the RFC asks, and nothing sends both that way.
	if r.have_host && r.have_authority && !dns.name_equal_fold(r.host, r.authority) {
		return true
	}
	/*
	8.5: CONNECT carries `:authority` and neither `:scheme` nor `:path`. Not
	implemented here, but a conformant one still has to be recognised as
	conformant - turning it away is the handler's job, and not this procedure's
	under the name of malformed. It carries no `:path`, so what the handler
	matches it against is the empty one and what it answers is a 404.
	*/
	if r.method == "CONNECT" {
		return !r.have_authority || r.have_scheme || r.have_path
	}

	// 8.3.1: the three every other request must carry.
	if !r.have_method || !r.have_scheme || !r.have_path {
		return true
	}
	/*
	One valid value each, which 8.3.1 asks for and which an empty string is not:
	`:method` is a token and `:scheme` is a scheme, and neither grammar admits
	nothing at all. `:scheme` is worth more than tidiness here - it is what
	selects the `:path` checks below, so an empty one carried any `:path` at all
	straight past them.

	And a token, not merely something (RFC 9110 9.1): `GE(T`, `GET\x0b` and
	`POST\t/allowed` were requests, and the last is a request line that an
	h2-to-h1 hop writes out for a lenient reader to split on the tab (#438).
	The HTTP/1.1 side refuses the same methods. `:path` is held to what a
	request target may hold for the same reason.
	*/
	if !is_token(r.method) || len(r.scheme) == 0 || !target_is_valid(r.path) {
		return true
	}
	/*
	And what `:path` may hold: for http and https it is origin-form, non-empty
	and rooted, with asterisk-form reserved to OPTIONS. Any other scheme's path
	is not this specification's to constrain, and is nothing this endpoint would
	match in any case.

	An absent `:path` is refused above rather than left to arrive as "", which
	would fail the comparison in `build_h2_response` and 404 - safe by accident
	rather than by check, and only for as long as that comparison is what the
	path is used for.

	Folded, because RFC 3986 section 3.1 makes scheme names case-insensitive and
	8.3.1 puts no case restriction on `:scheme` - it is an ordinary field value,
	not a token a receiver may fold on the sender's behalf. Compared as it
	arrives, `HTTPS` names a scheme this specification is silent about and so
	carried any `:path` past these checks, which is the empty-`:scheme` hole
	again with a capital letter in place of nothing at all.

	And a scheme at all first: RFC 3986 3.1 writes it in ASCII letters, digits,
	`+`, `-` and `.`, beginning with a letter. Anything else names no scheme and
	would carry any `:path` past these checks as surely as an empty one did. And
	folded in ASCII only: `strings.equal_fold` folds Unicode, where the long s
	(U+017F) is an `s`, so `http\u017f` read as https (#432).
	*/
	if !netx.is_scheme(r.scheme) {
		return true
	}
	if dns.name_equal_fold(r.scheme, "http") || dns.name_equal_fold(r.scheme, "https") {
		if r.path == "*" {
			return r.method != "OPTIONS"
		}
		if len(r.path) == 0 || r.path[0] != '/' {
			return true
		}
	}
	return false
}

/*
What makes an ordinary field malformed wherever it is, in a request's header
section or its trailers: a name or value RFC 9113 8.2.1 refuses, or one of the
connection-specific fields 8.2.2 does, which have no meaning in HTTP/2, where
the connection is shared by every stream on it.
*/
@(private)
field_is_malformed :: proc(f: Header_Field) -> bool {
	if !field_name_is_valid(f.name) || !field_value_is_valid(f.value) {
		return true
	}
	switch f.name {
	case "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade":
		return true
	case "te":
		// The one exception 8.2.2 makes, and only for this value.
		return f.value != "trailers"
	}
	return false
}

/*
RFC 9113 8.1: a trailer section ends its stream and carries no pseudo-header
field, and 8.2 refuses in it what it refuses anywhere; a section that breaks
either is malformed, a request's or a response's. A pseudo-header's name is no
token, so `field_is_malformed` refuses those too.
*/
@(private)
trailers_are_malformed :: proc(trailers: []Header_Field, end_stream: bool) -> bool {
	if !end_stream {
		return true
	}
	for f in trailers {
		if field_is_malformed(f) {
			return true
		}
	}
	return false
}

/*
Decode a completed header block and, if the request is already complete,
dispatch it.

HPACK state is per connection and order-dependent, so the block must be decoded
here on the reader even when the request body has yet to arrive.
*/
@(private)
finish_headers :: proc(c: ^Conn, s: ^Stream, block: []u8) -> bool {
	/*
	Into the reader's per-frame arena, which `serve` resets after this frame:
	up to MAX_HEADER_COUNT fields are decoded and a request keeps six of them,
	so those six are cloned out below (`take`) and the rest go with the arena
	rather than one heap allocation and free apiece.
	*/
	headers, err := decode(&c.decoder, block, context.temp_allocator)
	// The block is decoded; keep only the fields. Freed rather than cleared, or
	// a connection keeps up to MAX_HEADER_LIST of buffer for as long as it lasts
	// (#303).
	delete(c.header_block)
	c.header_block = nil
	c.block_stream = nil
	if err != .None {
		goaway(c, .Internal_Error if err == .Out_Of_Memory else .Compression_Error)
		return false
	}

	// A block decoded only for its HPACK side effects; see `handle_headers`.
	if s == nil {
		return true
	}
	// A refused stream has had its HPACK side effects applied by the decode
	// above, which is the whole reason it was carried this far. Reset it and let
	// it go without ever handing it to a handler.
	if s.refused {
		return refuse_stream(c, s)
	}
	// Only a request parked for its body has one, so this block is its trailers.
	if s.pending != nil {
		return finish_trailers(c, s, headers)
	}

	/*
	RFC 9113 8.1.1 makes a malformed request a stream error of type
	PROTOCOL_ERROR: the stream is reset and the connection carries on, so the
	streams around it are not punished for one peer's bad request. Checked here
	rather than in the DoH handler because none of it is about DNS - it is what
	the HTTP/2 layer promises the layers above it about the request it hands
	over, and the field that would break the promise is dropped by the loop
	below before anyone above could see it.
	*/
	if request_is_malformed(headers) {
		sent := stream_error(c, s.id, .Protocol_Error)
		close_stream(c, s.id, peer_sending = !s.end_stream)
		return sent
	}

	req := new(Request, c.allocator)
	if req == nil {
		return refuse_stream(c, s)
	}
	req.stream_id = s.id
	req.allocator = c.allocator
	// The first of a repeated field is the one kept, and only it is cloned, so
	// a peer repeating one holds no more of the connection's memory than one.
	// `dry` where a clone was refused, which leaves the field empty.
	take :: proc(dst: ^string, value: string, allocator: mem.Allocator, dry: ^bool) {
		if dst^ != "" {
			return
		}
		dst^ = strings.clone(value, allocator)
		dry^ ||= len(dst^) != len(value)
	}
	dry := false
	expect_continue := false

	for f in headers {
		switch f.name {
		case "expect":
			expect_continue ||= list_has_token(f.value, "100-continue")
		case ":method":
			take(&req.method, f.value, c.allocator, &dry)
		case ":path":
			take(&req.path, f.value, c.allocator, &dry)
		case ":authority", "host":
			// 8.3.1: `host` stands in for an absent `:authority`. Both present
			// means they agree (`request_is_malformed`), and the pseudo-header,
			// coming first, is the one kept.
			take(&req.authority, f.value, c.allocator, &dry)
		case ":scheme":
			take(&req.scheme, f.value, c.allocator, &dry)
		case "content-type":
			take(&req.content_type, f.value, c.allocator, &dry)
		case "accept":
			take(&req.accept, f.value, c.allocator, &dry)
		case "content-length":
			// One, and a length: `request_is_malformed` has seen to both.
			s.declared, s.has_length = parse_content_length(f.value, MAX_BODY)
		}
	}
	if dry {
		request_destroy(c, req)
		return refuse_stream(c, s)
	}

	// Charged like body bytes: a stream parked for its body holds its fields as
	// long as it holds the body, and a :path near MAX_HEADER_LIST on every
	// stream pins as much as the bodies MAX_CONN_REQUEST exists to bound.
	fields := len(req.method) + len(req.path) + len(req.authority) + len(req.scheme) + len(req.content_type) + len(req.accept)
	loop.lock(&c.mu)
	over := c.request_bytes + fields > MAX_CONN_REQUEST
	if !over {
		s.charged = fields
		c.request_bytes += fields
		set_state(c, s, .Half_Closed_Remote if s.end_stream else .Open)
	}
	complete := s.end_stream
	loop.unlock(&c.mu)
	if over {
		request_destroy(c, req)
		return refuse_stream(c, s)
	}

	if !complete {
		// Park the request until the body arrives.
		s.pending = req
		/*
		RFC 9110 10.1.1: a server "MUST NOT wait for the content before sending
		the 100 (Continue) response", on HTTP/2 an interim HEADERS without
		END_STREAM (RFC 9113 8.1). A client that waits for it before its DATA
		would otherwise stall for its own timeout.
		*/
		if expect_continue {
			return send_continue(c, s.id)
		}
		return true
	}
	return dispatch(c, s, req)
}

// The interim 100 (Continue) response, as a HEADERS frame of its own.
@(private)
send_continue :: proc(c: ^Conn, stream_id: u32) -> bool {
	block := make([dynamic]u8, 0, 8, context.temp_allocator)
	// Not through `status_text`, which holds a final response to 2xx-5xx.
	encode_header(&block, ":status", "100")
	frame := headers_frame(stream_id, block[:], end_stream = false) if len(block) > 0 else nil
	// With no room for it, no 100: a client waiting on one sends its body when
	// its own wait ends, and the other streams on the connection go on.
	if frame == nil {
		return true
	}
	return write_all(c, frame)
}

/*
End a parked request with its trailers. RFC 9113 8.1: they carry END_STREAM and
no pseudo-header field, and a request whose do not is malformed - as is one
whose trailers carry a field 8.2 refuses anywhere - which 8.1.1 makes a stream
error of type PROTOCOL_ERROR. The fields themselves are dropped: nothing this
end serves reads a trailer.
*/
@(private)
finish_trailers :: proc(c: ^Conn, s: ^Stream, trailers: []Header_Field) -> bool {
	if trailers_are_malformed(trailers, s.end_stream) {
		sent := stream_error(c, s.id, .Protocol_Error)
		close_stream(c, s.id, peer_sending = !s.end_stream)
		return sent
	}
	// Parked, so no handler holds it and the pointer is still good.
	loop.lock(&c.mu)
	set_state(c, s, .Half_Closed_Remote)
	req := s.pending
	s.pending = nil
	loop.unlock(&c.mu)
	return dispatch(c, s, req)
}

@(private)
handle_data :: proc(c: ^Conn, h: Frame_Header, payload: []u8) -> bool {
	if h.stream_id == 0 {
		goaway(c, .Protocol_Error)
		return false
	}

	data, ok := strip_padding(payload, h.flags)
	if !ok {
		goaway(c, .Protocol_Error)
		return false
	}

	loop.lock(&c.mu)
	/*
	RFC 9113 5.1: a stream id past the highest one this connection has ever
	opened is idle, and idle only accepts HEADERS or PRIORITY - DATA on one
	is a connection error of type PROTOCOL_ERROR, the same as stream 0. Left
	unchecked, a peer can drive an unbounded run of connection WINDOW_UPDATE
	writes with DATA on stream ids that were never opened.

	An even id is idle too, whatever `last_stream_id` is: `handle_headers`
	rejects one outright, so this server can never have opened one, and
	without this half a DATA frame on one below `last_stream_id` would fall
	through to the closed-stream path instead - a connection error misanswered
	as a stream error, and one that spent the closed-stream budget doing it.
	*/
	if stream_is_idle(c, h.stream_id) {
		loop.unlock(&c.mu)
		goaway(c, .Protocol_Error)
		return false
	}
	s, found := c.streams[h.stream_id]
	/*
	The idle check above already ruled out a stream id past `last_stream_id`,
	so `!found` here can only mean one that was opened and has since closed -
	RFC 9113 5.1 answers that with a stream error of type STREAM_CLOSED.
	Budgeted rather than answered every time, unlike the two cases below that
	cap their own RST_STREAM through `cancelled`: this stream is already gone,
	so there is nothing here to hold a one-shot flag on. RFC 9113 5.1 also
	asks endpoints to tolerate frames that were genuinely in flight when a
	stream closed, and a peer that just keeps a dead id around otherwise draws
	an unbounded run of RST_STREAM writes out of this end. Once the budget is
spent, this falls back to returning the credit with no RST: silently
ignored.

	A stream this end reset while the peer was still sending is not asked
	about at all: RFC 9113 5.1 has frames that follow our own RST_STREAM
	ignored, and these are the in-flight case, not a violation - a body behind
	a refused HEADERS, or the rest of one over MAX_BODY (#390). See
	Conn.reset_ids.
	*/
	// Ended by the peer, so nothing more is in flight on it; see handle_headers.
	reset_here := !found && was_reset_here(c, h.stream_id, forget = h.flags & FLAG_END_STREAM != 0)
	send_closed_rst := !found && !reset_here && c.closed_stream_rst_budget > 0
	if send_closed_rst {
		c.closed_stream_rst_budget -= 1
	}
	/*
	RFC 9113 5.1: half-closed (remote) and closed both allow WINDOW_UPDATE,
	PRIORITY, and RST_STREAM from the peer and nothing else. A stream in
	either state already has, or is getting, a handler's full attention - so
	this is refused rather than retired: retiring it here would race whoever
	answers it.

	`cancelled` already gates `respond` and `write_body` (set there by an
	inbound RST_STREAM), so setting it here too - under the same lock that
	makes the check, not after - narrows the race between this and a handler
	mid-`respond` without a second flag, though it does not close it: `respond`
	and `write_body` both read `cancelled`, drop the lock, and only then write,
	so a handler that reads it as false just before this runs can still write
	one HEADERS frame after the RST_STREAM this sends. `cancelled` is already
	true by the time that RST_STREAM goes out, so `write_body`'s first
	per-chunk check catches it before any DATA follows - only the HEADERS frame
	can escape. Closing that outright would mean holding `c.mu` across a
	blocking write, which is the worse trade. Setting `cancelled` here also
	means a stream the peer already reset draws no RST_STREAM of ours in
	answer, since it is already true by the time DATA gets here - avoiding the
	loop RFC 9113 5.4.2 warns against - and a peer that repeats the violation
	on a stream we reset first just draws its credit back without a second one.
	*/
	already_ended := found && (s.state == .Half_Closed_Remote || s.state == .Closed)
	need_rst := already_ended && mark_stream_closed(c, s)
	// Nobody is coming for this one. See `Stream.dispatched`.
	orphaned := already_ended && !s.dispatched
	if found && !already_ended {
		if code, refused := store_data(c, s, data, len(payload)); refused {
			loop.unlock(&c.mu)
			// No handler behind this reset either, so it is budgeted like a refused
			// HEADERS: see stream_error.
			sent := stream_error(c, h.stream_id, code)
			// The stream is over. Without this it would hold its body, its parked
			// request and one of MAX_HELD_STREAMS slots until the connection went.
			close_stream(c, h.stream_id, peer_sending = h.flags & FLAG_END_STREAM == 0)
			/*
			The stream is finished with, but the connection is not. These bytes
			came off it and count against a receive window every stream shares,
			and nothing replenishes that on its own - so refusing the body
			without returning the credit costs the connection that much room for
			good.
			*/
			return sent && give_connection_credit(c, len(payload))
		}
	}
	loop.unlock(&c.mu)

	if already_ended {
		if orphaned {
			close_stream(c, h.stream_id)
		}
		// Budgeted: the stream was just marked closed above, so the peer may open
		// a replacement at once and repeat this for a reset per HEADERS.
		return (!need_rst || stream_error(c, h.stream_id, .Stream_Closed)) && give_connection_credit(c, len(payload))
	}
	if send_closed_rst {
		return rst_stream(c, h.stream_id, .Stream_Closed) && give_connection_credit(c, len(payload))
	}

	// Give the credit back; we buffer whole requests anyway. The stream's own
	// window needs none: see RECV_WINDOW.
	if !give_connection_credit(c, len(payload)) {
		return false
	}

	if !found || h.flags & FLAG_END_STREAM == 0 {
		return true
	}
	return end_data(c, h.stream_id)
}

/*
Take an open stream's DATA (`data`, of a frame `frame_len` long with its
padding) into its body, charged to the connection; or refuse it, with the code
its RST_STREAM carries: past `MAX_BODY` or the receive window, past its own
`content-length`, or past the connection's request budget or its room. The
caller holds `c.mu`.
*/
@(private = "file")
store_data :: proc(c: ^Conn, s: ^Stream, data: []u8, frame_len: int) -> (code: Error_Code, refused: bool) {
	// Checked before appending, so an oversized body is refused rather than
	// buffered first. Over the connection's share rather than the stream's,
	// nothing of it reached a handler, so the client may retry it (RFC 9113
	// 8.7).
	//
	// Charged by capacity, not length: left to `append`, a 64 KiB body in
	// 16 KiB frames grows a 116 KiB buffer. Grown here instead, doubling but
	// never past MAX_BODY, so what is charged is what is allocated.
	need := len(s.body) + len(data)
	s.received += frame_len
	// The second bound is on the window, not the body: see RECV_WINDOW.
	oversized := need > MAX_BODY || s.received > RECV_WINDOW / 2
	// Past its own `content-length`: malformed already (RFC 9113 8.1.1),
	// so refused now rather than buffered to its end.
	past := s.has_length && need > s.declared
	grow := 0
	if need > cap(s.body) {
		grow = min(max(need, 2 * cap(s.body)), MAX_BODY) - cap(s.body)
	}
	refused = c.request_bytes + grow > MAX_CONN_REQUEST
	// A body there is no room for is refused as one over the budget is.
	if !oversized && !past && !refused && grow > 0 {
		refused = reserve(&s.body, cap(s.body) + grow) != nil
	}
	if oversized || past || refused {
		return .Protocol_Error if past else .Enhance_Your_Calm if oversized else .Refused_Stream, true
	}
	append(&s.body, ..data)
	s.charged += grow
	c.request_bytes += grow
	return .No_Error, false
}

// A stream's END_STREAM: its parked request dispatched, or the connection
// failed where none was parked.
@(private = "file")
end_data :: proc(c: ^Conn, stream_id: u32) -> bool {
	/*
	Looked up again rather than reusing the pointer from the top of
	`handle_data`. The lock was released in between, and a handler answering this
	stream retires it through `close_stream`, which frees it - so the earlier
	pointer may by now refer to memory that is gone. A peer is free to send
	DATA on a stream it has already ended, which is all it takes to be here at
	the same moment as the handler.
	*/
	loop.lock(&c.mu)
	live, still_open := c.streams[stream_id]
	if !still_open {
		loop.unlock(&c.mu)
		return true
	}
	set_state(c, live, .Half_Closed_Remote)
	req := live.pending
	live.pending = nil
	loop.unlock(&c.mu)

	if req == nil {
		// DATA before HEADERS completed.
		goaway(c, .Protocol_Error)
		return false
	}
	// Safe to use outside the lock: a parked request means no handler has been
	// given this stream yet, so nothing else is in a position to retire it.
	return dispatch(c, live, req)
}

/*
A frame the peer may not send on `s` any more, a stream it has ended or one end
has reset (RFC 9113 5.1): the stream is cancelled, and Closed since it is reset
for the peer too (see MAX_HELD_STREAMS), but stays its handler's to retire.
Returns whether a STREAM_CLOSED is still owed: not on a stream already
cancelled, so one the peer reset draws none (5.4.2) and a repeat draws no
second. Caller holds c.mu.
*/
@(private)
mark_stream_closed :: proc(c: ^Conn, s: ^Stream) -> (need_rst: bool) {
	need_rst = !s.cancelled
	s.cancelled = true
	set_state(c, s, .Closed)
	// Wakes a handler parked in write_body's no-credit wait; without this it
	// sleeps out the full write_timeout on a stream already known dead.
	loop.cond_broadcast(&c.cond)
	return
}

/*
Reset a stream no handler has been given, as safe to retry (RFC 9113 8.7), and
retire it: a request over the concurrency limit, or one this connection has
no room or no budget for.
*/
@(private)
refuse_stream :: proc(c: ^Conn, s: ^Stream) -> bool {
	sent := stream_error(c, s.id, .Refused_Stream)
	close_stream(c, s.id, peer_sending = !s.end_stream)
	return sent
}

@(private)
dispatch :: proc(c: ^Conn, s: ^Stream, req: ^Request) -> bool {
	/*
	RFC 9113 8.1.1: a request whose `content-length` is not the sum of its
	DATA is malformed, a stream error of type PROTOCOL_ERROR. Checked here, the
	one place every request's content is complete - HEADERS ending the stream,
	the DATA that ends it, or trailers - and before a handler is given it.
	*/
	if s.has_length && s.declared != len(s.body) {
		request_destroy(c, req)
		sent := stream_error(c, s.id, .Protocol_Error)
		close_stream(c, s.id)
		return sent
	}
	// Handed over rather than copied, so it is held once; the stream keeps the
	// charge until it goes. Both use c.allocator.
	if len(s.body) > 0 {
		req.body = s.body[:]
		s.body = nil
	}
	// Marked before the handler runs, not after: it may answer inline and retire
	// the stream, and a reset arriving for an answered stream must not be read
	// as one nobody was ever given.
	loop.lock(&c.mu)
	// Nothing above this end's GOAWAY is acted on (RFC 9113 6.8), including a
	// stream read before a drain claimed on another fiber named its last.
	past := c.goaway_sent && s.id > c.goaway_last
	if !past {
		s.dispatched = true
		c.last_dispatched = max(c.last_dispatched, s.id)
	}
	loop.unlock(&c.mu)
	// Ignored, and not the end of the connection: `serve` stops at the GOAWAY in
	// any case, and `drain` reads on past it for credit.
	if past {
		request_destroy(c, req)
		close_stream(c, s.id)
		return true
	}
	c.handler(c, req)
	// A handler can end the connection too, through `shutdown`. `serve` asks the
	// same after every frame; this tells the frame handler that dispatched it.
	loop.lock(&c.mu)
	defer loop.unlock(&c.mu)
	return !c.goaway_sent
}

// Release a request once its handler is finished with it.
request_destroy :: proc(c: ^Conn, req: ^Request) {
	if req == nil {
		return
	}
	delete(req.method, req.allocator)
	delete(req.path, req.allocator)
	delete(req.authority, req.allocator)
	delete(req.scheme, req.allocator)
	delete(req.content_type, req.allocator)
	delete(req.accept, req.allocator)
	if req.body != nil {
		delete(req.body, req.allocator)
	}
	free(req, req.allocator)
}

/*
Request bytes - decoded header fields and body - one connection may hold across
all its streams at once.

MAX_BODY alone bounds a stream, not a connection: connection credit goes back
as DATA arrives, and receive windows are not enforced against a peer anyway, so
MAX_CONCURRENT streams each parked at MAX_BODY pinned 8 MiB a connection
(#303), and a long :path on each does as much without any body. Charged as the
fields are decoded and the body buffered, released only when the stream is
destroyed, so a request handed to a handler still counts until it is answered.
Two maximal requests at once, where real DoH queries are a few hundred bytes. A
stream that would take the connection past it is refused with REFUSED_STREAM,
which a client may retry (RFC 9113 8.7).
*/
MAX_CONN_REQUEST :: 2 * (MAX_BODY + MAX_HEADER_LIST)

// Owe connection-level receive window for bytes that have been read off the
// wire, whatever became of the stream they belonged to, and hand it back once
// CREDIT_BATCH has built up.
@(private)
give_connection_credit :: proc(c: ^Conn, n: int) -> bool {
	frame, due := owe_connection_credit(&c.credit_owed, n)
	return !due || write_all(c, frame[:])
}

// Adds `n` to `owed` and, once CREDIT_BATCH has built up, is `due` with the
// connection WINDOW_UPDATE that pays it all back. Server and client alike.
@(private)
owe_connection_credit :: proc(owed: ^int, n: int) -> (frame: [FRAME_HEADER_SIZE + 4]u8, due: bool) {
	owed^ += n
	if owed^ < CREDIT_BATCH {
		return {}, false
	}
	frame = window_update_frame(owed^)
	owed^ = 0
	return frame, true
}

// A RST_STREAM the peer drew without a handler behind it, charged against
// MAX_CONTROL_FRAMES_PER_SECOND like a PING.
@(private)
stream_error :: proc(c: ^Conn, stream_id: u32, code: Error_Code) -> bool {
	if !spend_control_budget(c) {
		return false
	}
	return rst_stream(c, stream_id, code)
}

@(private)
rst_stream :: proc(c: ^Conn, stream_id: u32, code: Error_Code) -> bool {
	frame := rst_stream_frame(stream_id, code)
	return write_all(c, frame[:])
}

// Whether `stream_id` is in Conn.reset_ids, struck off as well with `forget`.
// Caller holds `c.mu`.
@(private)
was_reset_here :: proc(c: ^Conn, stream_id: u32, forget := false) -> bool {
	// 0 marks an empty slot.
	if stream_id == 0 {
		return false
	}
	for &id in c.reset_ids {
		if id == stream_id {
			if forget {
				id = 0
			}
			return true
		}
	}
	return false
}

@(private)
goaway :: proc(c: ^Conn, code: Error_Code) {
	loop.lock(&c.mu)
	frame, claimed := goaway_claim_locked(c, code)
	// One already sent: a connection error is still said with its code, under
	// the last stream id that one named (RFC 9113 5.4.1, 6.8).
	again := !claimed && code != .No_Error
	if again {
		frame = goaway_frame(c.goaway_last, code)
	}
	loop.unlock(&c.mu)
	if claimed {
		goaway_write(c, frame[:])
	} else if again {
		_ = write_all(c, frame[:])
	}
}

/*
The GOAWAY this end sends, claimed under `c.mu`: false when one already was.
Another follows it only to give a connection error its code (`goaway`).
Its last stream id is read in the same hold, so a caller that decided under the
lock to send it names no stream the reader opened after that decision.
*/
@(private)
goaway_claim_locked :: proc(
	c: ^Conn,
	code: Error_Code,
	acted_only := false,
) -> (
	frame: [FRAME_HEADER_SIZE + GOAWAY_FIXED_SIZE]u8,
	claimed: bool,
) {
	if c.goaway_sent {
		return
	}
	sync.atomic_store(&c.goaway_sent, true)
	/*
	INTERNAL_ERROR is this end with no room to go on, and `acted_only` one that
	takes up no further request: a stream that was only read, or parked for its body, was
	not acted on, and the last stream id leaves it out so the client may retry
	it (RFC 9113 6.8).
	*/
	c.goaway_last = c.last_dispatched if code == .Internal_Error || acted_only else c.last_stream_id
	c.goaway_writing = true
	return goaway_frame(c.goaway_last, code), true
}

// Write the GOAWAY `goaway_claim_locked` claimed, and let `serve` close.
@(private)
goaway_write :: proc(c: ^Conn, frame: []u8) {
	_ = write_all(c, frame)
	loop.lock(&c.mu)
	c.goaway_writing = false
	loop.cond_broadcast(&c.cond)
	loop.unlock(&c.mu)
}

/*
End the connection from a handler: GOAWAY(NO_ERROR), which RFC 9113 6.8 says an
endpoint SHOULD send before closing. `serve` stops once the frame it is handling
when the GOAWAY goes out is done: for a handler called inline from `dispatch`,
the request's own; from a fiber of the handler's own, whichever frame the reader
is on or reads next, of any type. Streams already started are not waited for:
once `serve` returns their writes are refused. 6.8 says such streams "might still
complete", which does not oblige them to, and the peer is told only that they may
have been processed.
*/
shutdown :: proc(c: ^Conn) {
	goaway(c, .No_Error)
}

/*
Send a response and close the stream.

Safe to call from any thread. Where the peer's flow-control window has no room
for the body, blocks until a WINDOW_UPDATE arrives or the connection closes;
with `resp.owned`, leaves the rest of the body on the stream instead, which the
reader then writes and closes (`send_deferred`).

Allocates nothing on `context.temp_allocator`: the header block and the frames
are the heap's, freed once written, so a caller whose scratch is empty waits on
a peer that stops reading with no scratch to hold (#801).
*/
respond :: proc(c: ^Conn, stream_id: u32, resp: Response) -> bool {
	assert(resp.owned == nil || c.release != nil, "h2.respond: Response.owned on a connection with no release")
	resp := resp
	owned := resp.owned
	defer if owned != nil {
		c.release(c, owned)
	}
	if resp.head {
		resp.body = nil
	}
	loop.lock(&c.mu)
	s, found := c.streams[stream_id]
	cancelled := found && s.cancelled
	if found && len(resp.body) == 0 {
		// Its END_STREAM rides on the HEADERS below; see MAX_HELD_STREAMS.
		set_state(c, s, .Closed)
	}
	loop.unlock(&c.mu)
	if cancelled {
		close_stream(c, stream_id)
		return true
	}

	dry := false
	watch := dns.Dry_Watch {
		backing = context.allocator,
		dry     = &dry,
	}
	block := make([dynamic]u8, 0, 128, dns.dry_watch_allocator(&watch))
	defer delete(block)
	status: [3]u8
	encode_header(&block, ":status", status_text(&status, resp.status))
	if resp.content_type != "" {
		encode_header(&block, "content-type", resp.content_type)
	}
	if resp.cache_control != "" {
		encode_header(&block, "cache-control", resp.cache_control)
	}
	if resp.content_disposition != "" {
		encode_header(&block, "content-disposition", resp.content_disposition)
	}
	if resp.allow != "" {
		encode_header(&block, "allow", resp.allow)
	}
	if !resp.head {
		digits: [20]u8
		encode_header(&block, "content-length", strconv.write_int(digits[:], i64(len(resp.body)), 10))
	}
	if resp.server != "" {
		encode_header(&block, "server", resp.server)
	}
	if resp.date != "" {
		encode_header(&block, "date", resp.date)
	}

	frame := headers_frame(stream_id, block[:], end_stream = len(resp.body) == 0, allocator = context.allocator)
	defer delete(frame)
	if dry || frame == nil {
		abandon_response(c, stream_id)
		close_stream(c, stream_id)
		return false
	}
	if !write_all(c, frame) {
		close_stream(c, stream_id)
		return false
	}

	if len(resp.body) > 0 {
		switch write_body(c, stream_id, resp.body, owned) {
		case .Written:
		case .Left:
			owned = nil
			return true
		case .Failed:
			close_stream(c, stream_id)
			return false
		}
	}
	close_stream(c, stream_id)
	return true
}

// What `write_body` did with a body.
@(private)
Body_Outcome :: enum u8 {
	// Sent whole, or nothing more to do: the stream was reset or is gone.
	Written,
	// Left on the stream with its `owned` block, for the reader to write.
	Left,
	Failed,
}

/*
Write a response body, honouring flow control and the peer's frame size limit.
With `owned`, the heap block `body` lies in, the rest is left on the stream the
first time the window has no room for it, rather than waited for.
*/
@(private)
write_body :: proc(c: ^Conn, stream_id: u32, body: []u8, owned: []u8 = nil) -> Body_Outcome {
	// On the tick clock: a step of the wall clock must not cut every pending
	// write off at once, nor hold a fiber for the length of the step.
	deadline := time.tick_add(loop.tick_now(), c.write_timeout)
	sent := 0
	for sent < len(body) {
		remaining := len(body) - sent

		loop.lock(&c.mu)
		chunk := 0
		for {
			if c.closed {
				loop.unlock(&c.mu)
				return .Failed
			}
			s, found := c.streams[stream_id]
			if !found || s.cancelled {
				loop.unlock(&c.mu)
				return .Written
			}
			chunk = take_send_credit(&c.send_window, &s.send_window, c.peer_max_frame, remaining)
			if chunk > 0 {
				if chunk == remaining {
					// This chunk carries END_STREAM; see MAX_HELD_STREAMS.
					set_state(c, s, .Closed)
				}
				break
			}
			/*
			Left rather than waited for, so a peer that keeps its window shut holds
			the bytes and not the caller's fiber. The reader is what reads the
			credit, so it writes the rest; what it holds is the deadline, which
			the reader enforces between frames.
			*/
			if owned != nil {
				s.out = body[sent:]
				s.owned = owned
				s.deadline = deadline
				s.dispatched = false
				if c.deferred == 0 || time.tick_diff(deadline, c.deferred_due) > 0 {
					c.deferred_due = deadline
				}
				c.deferred += 1
				loop.unlock(&c.mu)
				return .Left
			}
			/*
			No credit. A WINDOW_UPDATE or a close will wake us; the deadline is
			what handles the peer that sends neither. Its reader stays perfectly
			healthy, so nothing else would ever mark this connection dead, and
			the wait would keep the query and its fiber for as long as the peer
			felt like holding it.
			*/
			left := time.tick_diff(loop.tick_now(), deadline)
			if left <= 0 {
				// Marked here, under the same lock, for the same reason
				// handle_data's already_ended path marks it before sending its
				// own RST_STREAM: a DATA frame landing in the gap between this
				// and respond's close_stream must find a stream already known
				// dead, not send a second RST_STREAM onto one this end just reset.
				s.cancelled = true
				set_state(c, s, .Closed)
				loop.cond_broadcast(&c.cond)
				loop.unlock(&c.mu)
				rst_stream(c, stream_id, .Cancel)
				return .Failed
			}
			loop.cond_wait_with_timeout(&c.cond, &c.mu, left)
		}
		loop.unlock(&c.mu)

		switch io_write_data_locked(c.io, &c.mu, &c.closed, stream_id, body[sent:sent + chunk], end_stream = sent + chunk >= len(body)) {
		case .Written:
		case .No_Room:
			unspend_credit(c, stream_id, chunk)
			abandon_response(c, stream_id)
			return .Failed
		case .Failed:
			return .Failed
		}
		sent += chunk
	}
	return .Written
}

/*
Give back `n` of send credit taken for a DATA frame there was no room to build.
Not sent, so not spent (RFC 9113 6.9.1): the window is the connection's, and
every other stream on it would be short of it.
*/
@(private)
unspend_credit :: proc(c: ^Conn, stream_id: u32, n: int) {
	loop.lock(&c.mu)
	c.send_window += n
	if s, found := c.streams[stream_id]; found {
		s.send_window += n
	}
	loop.cond_broadcast(&c.cond)
	loop.unlock(&c.mu)
}

/*
Write what the peer's flow-control window has room for of the bodies `respond`
left on their streams (`Stream.out`), and retire each stream once its body is
through. One past its deadline is reset CANCEL and retired, as `write_body`
resets one it waited out. Without `credit`, the frame just read granted none,
and nothing is scanned before `Conn.deferred_due`.

Reader only: it retires streams no handler holds, and the slices it writes from
outside the lock are freed by nothing else while the reader runs. False once the
connection cannot be written.

A deadline is seen once a frame is read after it, so a stream may outlast it by
the reader's wait for the next frame, which ends the connection in any case.
*/
@(private)
send_deferred :: proc(c: ^Conn, credit: bool) -> bool {
	loop.lock(&c.mu)
	idle := c.deferred == 0 || !credit && time.tick_diff(loop.tick_now(), c.deferred_due) > 0
	loop.unlock(&c.mu)
	if idle {
		return true
	}
	for {
		loop.lock(&c.mu)
		s, chunk, expired := next_deferred(c, loop.tick_now())
		if s == nil {
			loop.unlock(&c.mu)
			return true
		}
		id := s.id
		if expired {
			// Marked before the RST goes out, as `write_body` marks it: DATA
			// landing behind it then draws no second one.
			s.cancelled = true
			set_state(c, s, .Closed)
			loop.unlock(&c.mu)
			if !rst_stream(c, id, .Cancel) {
				return false
			}
			close_stream(c, id)
			continue
		}
		body := s.out[:chunk]
		s.out = s.out[chunk:]
		last := len(s.out) == 0
		if last {
			// This chunk carries END_STREAM; see MAX_HELD_STREAMS.
			set_state(c, s, .Closed)
		}
		loop.unlock(&c.mu)

		switch io_write_data_locked(c.io, &c.mu, &c.closed, id, body, end_stream = last) {
		case .Written:
		case .No_Room:
			unspend_credit(c, id, chunk)
			abandon_response(c, id)
			close_stream(c, id)
			continue
		case .Failed:
			return false
		}
		if last {
			close_stream(c, id)
		}
	}
}

/*
A stream with a body in `Stream.out` that the windows now have room for, with
the credit taken for its next frame; or one past its deadline, `expired`; or nil
for neither, with `Conn.deferred_due` set to the earliest deadline left. Caller
holds `c.mu`.
*/
@(private = "file")
next_deferred :: proc(c: ^Conn, now: time.Tick) -> (s: ^Stream, chunk: int, expired: bool) {
	due_set := false
	for _, d in c.streams {
		if len(d.out) == 0 {
			continue
		}
		if chunk = take_send_credit(&c.send_window, &d.send_window, c.peer_max_frame, len(d.out)); chunk > 0 {
			return d, chunk, false
		}
		if time.tick_diff(d.deadline, now) >= 0 {
			return d, 0, true
		}
		if !due_set || time.tick_diff(d.deadline, c.deferred_due) > 0 {
			c.deferred_due = d.deadline
			due_set = true
		}
	}
	return nil, 0, false
}

/*
Reset a stream whose response this end has no room to build: INTERNAL_ERROR
(RFC 9113 7), so the peer is not left waiting on a response that never comes,
and nothing short of it goes out. The caller retires the stream.
*/
@(private)
abandon_response :: proc(c: ^Conn, stream_id: u32) {
	loop.lock(&c.mu)
	s, found := c.streams[stream_id]
	need_rst := found && mark_stream_closed(c, s)
	loop.unlock(&c.mu)
	if need_rst {
		rst_stream(c, stream_id, .Internal_Error)
	}
}

/*
Retire a stream and release it.

The free happens under the lock, not after it. The reader looks streams
up while holding `c.mu` and acts on what it finds; releasing one outside the
lock would let this run between that lookup and the use, leaving the reader
writing into memory that has already gone back to the allocator. Nothing done
under it does I/O or takes another lock, so holding `c.mu` across it costs
nothing. The last stream of a connection the peer has sent GOAWAY on is followed
by this end's GOAWAY(NO_ERROR), outside the lock.
*/
@(private)
close_stream :: proc(c: ^Conn, stream_id: u32, peer_sending := false) {
	loop.lock(&c.mu)
	s, found := c.streams[stream_id]
	if !found {
		loop.unlock(&c.mu)
		return
	}
	// Reset by this end with the peer still sending: see Conn.reset_ids.
	if peer_sending {
		c.reset_ids[c.reset_next] = stream_id
		c.reset_next = (c.reset_next + 1) % len(c.reset_ids)
	}
	delete_key(&c.streams, stream_id)
	if s.state == .Closed {
		c.closed_held -= 1
	}
	stream_destroy(c, s)
	// Claimed in this hold: see `goaway_claim_locked`.
	frame: [FRAME_HEADER_SIZE + GOAWAY_FIXED_SIZE]u8
	drained := false
	if c.peer_goaway && len(c.streams) == 0 {
		frame, drained = goaway_claim_locked(c, .No_Error)
	}
	loop.unlock(&c.mu)
	if drained {
		goaway_write(c, frame[:])
	}
}

/*
The `:status` value as HPACK wants it: the code's three digits (RFC 9113 8.3.2).

Converted rather than looked up, so that no status a caller sends can be missing
from a table. RFC 9110 15 puts every valid code in 100 to 599, and `respond`
sends a final response, which 15.2 says a 1xx is not (RFC 9113 8.6 forbids 101
outright). Anything outside 200 to 599 is a caller's mistake - a Response left at
its zero status - and goes out as 500 rather than as a field no client can use.
*/
@(private)
status_text :: proc(buf: ^[3]u8, status: int) -> string {
	if status < 200 || status > 599 {
		return "500"
	}
	return strconv.write_int(buf[:], i64(status), 10)
}
