package h2

import "core:mem"
import "core:strconv"
import "core:sync"
import "core:time"
import "elodin:dns"
import "elodin:loop"
import "elodin:netx"

/*
A multiplexed HTTP/2 client connection (RFC 9113), for talking to upstream DoH
servers.

One connection is shared by every concurrent caller: `client_request` opens a
new stream, writes it, and waits until that stream's response arrives, while
a single background reader (`client_serve`, meant to run on a fiber or thread
of its own)
demultiplexes frames for every open stream at once. That is the point of
running HTTP/2 on the upstream side rather than the HTTP/1.1
request-per-connection pool the plain client uses: concurrent DNS queries to
the same resolver share one TCP connection instead of tying up one each.

Not implemented, because a DNS client never needs them: server push (refused
via SETTINGS_ENABLE_PUSH=0; a peer that sends one anyway is treated as a
protocol violation) and splitting our own header blocks across CONTINUATION
frames (a DoH request is a handful of short headers, always one frame). A
response's headers may still arrive split, and that direction is handled.
*/

Client :: struct {
	io: IO,

	mu:        loop.Mutex,
	cond:      loop.Cond,
	// Requests waiting for a stream slot, apart from `cond` so that every
	// frame answering some other stream does not wake the whole queue.
	slot_cond: loop.Cond,
	/*
	Read without `mu` by `client_ref`, `client_unref`, `client_closed` and
	`client_idle_for`, so all four are atomic and `closed` is only ever written
	atomically (under `mu` too, which the other readers hold). `mu` is held across
	socket writes, which park; the upstream asks these four under a plain lock of
	its own, and a fiber that parked on `mu` while holding that one would block
	every fiber of its loop that reached for it next - the writer holding `mu`
	among them, if it is on the same loop.
	*/
	refs:      int,
	closed:    bool,
	// No new request goes on the connection, after the peer's GOAWAY or once its
	// stream ids are used up; it closes once those on it are done. Atomic, as
	// `closed` is.
	going_away: bool,
	// The connection ended with INTERNAL_ERROR, for want of memory on this
	// end: what a request it cut short reports. Under `mu`.
	dry:       bool,
	// When a reference was last let go of, which is when a request on the
	// connection last ended; see `client_idle_for`. A `loop.Moment`, so neither
	// a step of the wall clock nor a suspend keeps an idle connection or
	// retires a fresh one.
	released:  loop.Moment,

	next_stream_id:      u32,
	peer_max_frame:      int,
	peer_initial_window: int,
	send_window:         int,
	// SETTINGS_MAX_CONCURRENT_STREAMS; unlimited until the peer says (RFC 9113
	// 6.5.2). `client_request` waits for a slot rather than go past it.
	peer_max_streams:    int,

	decoder:             Dynamic_Table,
	streams:             map[u32]^Client_Stream,
	// Scratch for a response header block spanning CONTINUATION frames. Only
	// the reader touches this, so it needs no lock.
	header_scratch:      [dynamic]u8,
	continuation_on:     u32,
	// How many CONTINUATION frames have arrived for the block currently open.
	continuation_frames: int,
	// PINGs and SETTINGS answered; see Control_Budget. Reader only.
	control:             Control_Budget,
	// Connection credit not yet returned; see CREDIT_BATCH. Reader only.
	credit_owed:         int,

	allocator: mem.Allocator,
}

Client_Stream :: struct {
	id:          u32,
	status:      int,
	body:        [dynamic]u8,
	end_stream:  bool,
	// Set once the response is complete (headers with END_STREAM, or the DATA
	// frame that carries it).
	done:        bool,
	// Set when either end resets the stream, which fails the request;
	// `refused` when the peer did so with REFUSED_STREAM, which says the
	// request was never processed.
	reset:       bool,
	refused:     bool,
	send_window: int,
	/*
	Set once a stream-error RST_STREAM has answered a frame that arrived after
	the stream was already done or reset, so a peer that keeps sending draws
	its connection credit back without a fresh RST_STREAM every time.

	Deliberately not folded into `reset`: that field also tells the waiter in
	`client_request` to report the request as failed, and a stray frame after
	an otherwise-successful response finishing must not turn into one.
	*/
	rst_sent:    bool,
	// DATA payload taken on this stream, padding included: what it has spent of
	// its flow-control window. See RECV_WINDOW.
	received:    int,
	// Whether this stream's answer has refunded its control frame; see
	// client_finish_headers. Not `status != 0`: a malformed :status reads as 0.
	refunded:    bool,
	// This end reset the stream for sending too much; see Client_Error.Too_Large.
	oversized:   bool,
	// This end reset the stream for want of room for its request or response;
	// see Client_Error.Out_Of_Memory.
	dry:         bool,
	// A final (non-1xx) header section has been taken, so the next block is
	// the trailers; see client_finish_headers.
	final:       bool,
	// The `retry-after` of the section that set `status`; see Client_Response.
	retry_after: u32,
	// The `age` of the section that set `status`; see Client_Response.
	age:         u32,
	// This end failed the response's head as malformed (RFC 9113 8.1.1), so it
	// has no status a caller may act on; see client_finish_headers.
	malformed:   bool,
	// The final head's `content-length`, which its DATA has to add up to (RFC
	// 9113 8.1.1), saturated at MAX_BODY + 1; `has_length` false for none.
	declared:    int,
	has_length:  bool,
	// The request was a HEAD, whose response has no content whatever its
	// `content-length` says (RFC 9110 9.3.2).
	head:        bool,
}

Client_Request :: struct {
	method:       string,
	scheme:       string,
	authority:    string,
	path:         string,
	content_type: string,
	accept:       string,
	body:         []u8,
}

/*
What `client_request` hands back. `status` and `retry_after` are the final
response head's whenever one arrived, with `.None`, `.Too_Large`, `.Reset`,
`.Timeout` and `.Closed` alike, so a caller can tell a server that answered 429 and then
stopped from one that never answered; the body only with `.None`.
*/
Client_Response :: struct {
	status:      int,
	body:        []u8,
	// The final response's `retry-after` (RFC 9110 10.2.3) in seconds from its
	// arrival, when its status is one `status_asks_to_wait` names; zero for none,
	// or one that did not parse. See `parse_retry_after`.
	retry_after: u32,
	// The final response's `age` (RFC 9111 5.1) in seconds; zero for none, or
	// one that did not parse. See `age_of`.
	age:         u32,
}

Client_Error :: enum u8 {
	None,
	// The connection is dead - a read/write failure or a protocol violation -
	// or takes no new request after the peer's GOAWAY. The caller should dial
	// a fresh connection.
	Closed,
	// The peer reset our stream.
	Reset,
	// The peer reset it with REFUSED_STREAM, or it was above the last stream
	// id of the peer's GOAWAY: not processed, and safe to ask again (RFC 9113
	// 8.7, 6.8).
	Refused,
	Timeout,
	// This end reset the stream: the response ran past MAX_BODY, or
	// spent half the receive window. What the peer sent, not a reset it chose,
	// so the caller can report it as the HTTP/1.1 client does. The response
	// carries the status, and no body.
	Too_Large,
	// This end had no room for the request, the response, or the connection's
	// own state: a statement about this end, not the peer.
	Out_Of_Memory,
}

// A client on `io`, its preface sent, or nil where `allocator` has no room for
// the client itself; its tables are grown as they are used.
client_make :: proc(io: IO, allocator := context.allocator) -> ^Client {
	c := new(Client, allocator)
	if c == nil {
		return nil
	}
	c.io = io
	c.allocator = allocator
	c.refs = 1
	c.released = loop.moment_now()
	c.next_stream_id = 1
	c.peer_max_frame = DEFAULT_MAX_FRAME
	c.peer_initial_window = DEFAULT_WINDOW
	c.send_window = DEFAULT_WINDOW
	c.peer_max_streams = max(int)
	// Sized here and grown where they are used: one this allocator had no room
	// for starts empty, and the request that needs it fails then as
	// `Out_Of_Memory`.
	c.streams = make(map[u32]^Client_Stream, 16, allocator)
	c.header_scratch = make([dynamic]u8, 0, 256, allocator)
	dynamic_table_init(&c.decoder, DEFAULT_HEADER_TABLE_SIZE, allocator)

	// Sent here rather than from client_serve so it happens before this
	// procedure returns: client_serve only starts once the caller has spawned
	// it on its own fiber, by which point a concurrent client_request could
	// otherwise have already written a HEADERS frame as the connection's first
	// bytes, corrupting the preface.
	if !client_send_preface(c) {
		sync.atomic_store(&c.closed, true)
	}
	return c
}

// Take a reference before handing the connection to another caller.
// `client_request` takes its own for the length of the call, so this is only
// needed by code that keeps a pointer to `c` around between calls.
client_ref :: proc(c: ^Client) {
	sync.atomic_add(&c.refs, 1)
}

client_unref :: proc(c: ^Client) {
	// The time before the count, so a reader that sees the count drop sees the
	// time it dropped at; see `client_idle_for`.
	sync.atomic_store(&c.released, loop.moment_now())
	last := sync.atomic_sub(&c.refs, 1) == 1
	if !last {
		return
	}
	for _, s in c.streams {
		client_stream_destroy(c, s)
	}
	delete(c.streams)
	delete(c.header_scratch)
	dynamic_table_destroy(&c.decoder)
	free(c, c.allocator)
}

@(private)
client_stream_destroy :: proc(c: ^Client, s: ^Client_Stream) {
	delete(s.body)
	free(s, c.allocator)
}

// Whether the connection is known dead. Callers check this before reusing a
// cached connection and dial a fresh one instead of reusing this one.
client_closed :: proc(c: ^Client) -> bool {
	return sync.atomic_load(&c.closed)
}

// The connection takes no new request - after the peer's GOAWAY, or once its
// stream ids are used up - though those already on it may still be answered.
client_going_away :: proc(c: ^Client) -> bool {
	return sync.atomic_load(&c.going_away)
}

/*
How long the connection has gone unused, and whether anybody besides its owner -
the reference `client_make` returns - holds it now. Every request holds one for
its length, and so does a caller between taking the connection and making the
request, so a connection is only idle once all of them have let go.
*/
client_idle_for :: proc(c: ^Client) -> (idle: time.Duration, busy: bool) {
	busy = sync.atomic_load(&c.refs) > 1
	idle = loop.moment_since(sync.atomic_load(&c.released))
	return
}

/*
Run the connection until the peer goes away or the protocol is violated.

Meant to run on a fiber or thread of its own, started by the caller right after
`client_make` (which has already sent the preface). Returns once no more
frames will be read; callers blocked in `client_request` are released by the
close this performs on its way out.
*/
client_serve :: proc(c: ^Client) {
	defer {
		loop.lock(&c.mu)
		sync.atomic_store(&c.closed, true)
		loop.cond_broadcast(&c.cond)
		loop.cond_broadcast(&c.slot_cond)
		loop.unlock(&c.mu)
	}

	for first := true; ; first = false {
		h, payload, refuse, ok := read_frame(c.io, c.continuation_on)
		if !ok {
			if code, bad := refuse.?; bad {
				client_goaway(c, code)
			}
			return
		}
		if first && !opens_connection(h) {
			client_goaway(c, .Protocol_Error)
			return
		}
		if !client_handle_frame(c, h, payload) {
			return
		}
		free_all(context.temp_allocator)
		// RFC 9113 6.8: a GOAWAY before closing, once the peer's own is honoured.
		if sync.atomic_load(&c.going_away) && !client_in_flight(c) {
			client_goaway(c, .No_Error)
			return
		}
	}
}

@(private)
client_write_all :: proc(c: ^Client, buf: []u8) -> bool {
	return io_write_locked(c.io, &c.mu, &c.closed, buf)
}

@(private)
client_send_preface :: proc(c: ^Client) -> bool {
	// ENABLE_PUSH=0: a DNS client has no use for server push, and disabling it
	// up front turns a PUSH_PROMISE we then see into a clear protocol violation
	// rather than something to handle. INITIAL_WINDOW_SIZE matches the
	// connection window, so the peer is never throttled sending us a response.
	// HEADER_TABLE_SIZE states the size this end's decoder was built with,
	// which is the ceiling `decode` holds an upstream's table size updates to.
	// MAX_HEADER_LIST_SIZE, so an upstream is told the header bound rather than
	// discovering it as a connection error.
	settings := [?]Setting_Value {
		{.Header_Table_Size, DEFAULT_HEADER_TABLE_SIZE},
		{.Enable_Push, 0},
		{.Initial_Window_Size, RECV_WINDOW},
		{.Max_Header_List_Size, MAX_HEADER_LIST},
	}
	buf: [len(PREFACE) + 2 * FRAME_HEADER_SIZE + SETTING_SIZE * len(settings) + 4]u8
	return client_write_all(c, opening_frames(buf[:], PREFACE, settings[:]))
}

@(private)
client_handle_frame :: proc(c: ^Client, h: Frame_Header, payload: []u8) -> bool {
	if code, bad := frame_shape_error(h); bad {
		client_goaway(c, code)
		return false
	}
	// The server's rule, for the same reason: see MAX_CONTROL_FRAMES_PER_SECOND.
	if (h.type == .Ping || h.type == .Settings) && h.flags & FLAG_ACK == 0 && !control_budget_spend(&c.control) {
		client_goaway(c, .Enhance_Your_Calm)
		return false
	}
	#partial switch h.type {
	case .Settings:
		return client_handle_settings(c, h, payload)

	case .Ping:
		if h.flags & FLAG_ACK != 0 {
			return true
		}
		ack := ping_ack_frame(payload)
		return client_write_all(c, ack[:])

	case .Window_Update:
		return client_handle_window_update(c, h, payload)

	case .Headers:
		return client_handle_headers(c, h, payload)

	case .Continuation:
		return client_handle_continuation(c, h, payload)

	case .Data:
		return client_handle_data(c, h, payload)

	case .Rst_Stream:
		loop.lock(&c.mu)
		if client_stream_is_idle(c, h.stream_id) {
			loop.unlock(&c.mu)
			client_goaway(c, .Protocol_Error)
			return false
		}
		// A stream already reset, by either end, keeps the reason it was: a
		// REFUSED_STREAM behind this end's own reset is no word that the request
		// went unprocessed and may be retried.
		if s, found := c.streams[h.stream_id]; found && !s.reset {
			s.reset = true
			s.refused = Error_Code(read_u32(payload)) == .Refused_Stream
			loop.cond_broadcast(&c.cond)
		}
		loop.unlock(&c.mu)
		return true

	case .Priority:
		// Its shape checked and its values ignored: RFC 9113 deprecates the
		// scheme and a DNS client has nothing useful to do with it.
		return true

	case .Goaway:
		return client_handle_goaway(c, payload)

	case .Push_Promise:
		client_goaway(c, .Protocol_Error)
		return false
	}
	// Unknown frame types must be ignored (RFC 9113 section 4.1).
	return true
}

/*
RFC 9113 5.1: an id this client never allocated is idle - at or past
`next_stream_id`, or even, since this end allocates odd ids and refuses push.
Idle accepts only HEADERS and PRIORITY; anything else on one is a connection
error of type PROTOCOL_ERROR. A tracked stream is never idle: every id in
c.streams is odd and below `next_stream_id`. Caller holds c.mu.
*/
@(private)
client_stream_is_idle :: proc(c: ^Client, stream_id: u32) -> bool {
	return stream_id >= c.next_stream_id || stream_id % 2 == 0
}

/*
RFC 9113 6.8: the peer took no action on streams above the GOAWAY's last stream
id, so those fail as `Refused`, safe to ask again elsewhere; "activity on streams
numbered lower than or equal to the last stream identifier might still complete
successfully", so those are read to their end. No new request is taken, and
`client_serve` closes the connection once nothing is left in flight.
*/
@(private)
client_handle_goaway :: proc(c: ^Client, payload: []u8) -> bool {
	// One with an error code is the peer closing (6.8): answered, and ended, so
	// every request on it fails at once as `Closed` and is asked again.
	if Error_Code(read_u32(payload[4:])) != .No_Error {
		client_goaway(c, .No_Error)
		return false
	}
	last := read_u32(payload) & 0x7fff_ffff
	loop.lock(&c.mu)
	defer loop.unlock(&c.mu)
	sync.atomic_store(&c.going_away, true)
	for id, s in c.streams {
		if id > last && !s.done && !s.reset {
			s.reset, s.refused = true, true
		}
	}
	loop.cond_broadcast(&c.cond)
	loop.cond_broadcast(&c.slot_cond)
	return true
}

// A stream still waiting on the peer: not done, and reset by neither end.
@(private)
client_in_flight :: proc(c: ^Client) -> bool {
	loop.lock(&c.mu)
	defer loop.unlock(&c.mu)
	for _, s in c.streams {
		if !s.done && !s.reset && !s.rst_sent {
			return true
		}
	}
	return false
}

@(private)
client_handle_settings :: proc(c: ^Client, h: Frame_Header, payload: []u8) -> bool {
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
			client_goaway(c, code)
			return false
		}
		#partial switch id {
		case .Enable_Push:
			// RFC 9113 6.5.2: a server MUST NOT set it to 1, and a client
			// treats 1 as a PROTOCOL_ERROR - as it does any value but 0 or 1.
			if value != 0 {
				loop.unlock(&c.mu)
				client_goaway(c, .Protocol_Error)
				return false
			}
		case .Max_Frame_Size:
			c.peer_max_frame = int(value)
		case .Max_Concurrent_Streams:
			c.peer_max_streams = int(value)
			// A raised limit lets a waiting request in.
			loop.cond_broadcast(&c.slot_cond)
		case .Initial_Window_Size:
			overflow := apply_initial_window(&c.peer_initial_window, value, c.streams)
			loop.cond_broadcast(&c.cond)
			if overflow {
				loop.unlock(&c.mu)
				client_goaway(c, .Flow_Control_Error)
				return false
			}
		}
	}
	loop.unlock(&c.mu)
	ack := settings_ack_frame()
	return client_write_all(c, ack[:])
}

@(private)
client_handle_window_update :: proc(c: ^Client, h: Frame_Header, payload: []u8) -> bool {
	increment, code, ok := window_increment(payload)
	if !ok {
		client_goaway(c, code)
		return false
	}

	loop.lock(&c.mu)
	overflow := false
	if h.stream_id == 0 {
		c.send_window += increment
		overflow = c.send_window > MAX_WINDOW
	} else if s, found := c.streams[h.stream_id]; found {
		s.send_window += increment
		overflow = s.send_window > MAX_WINDOW
	} else if client_stream_is_idle(c, h.stream_id) {
		loop.unlock(&c.mu)
		client_goaway(c, .Protocol_Error)
		return false
	}
	loop.cond_broadcast(&c.cond)
	loop.unlock(&c.mu)

	if overflow {
		client_goaway(c, .Flow_Control_Error)
		return false
	}
	return true
}

@(private)
client_handle_headers :: proc(c: ^Client, h: Frame_Header, payload: []u8) -> bool {
	if h.stream_id == 0 {
		client_goaway(c, .Protocol_Error)
		return false
	}

	/*
	Same idle-stream rule as client_handle_data, and safe to answer before
	HPACK decode for the same reason a connection error always is: a rejection
	here ends the connection, so there is no later frame left that would need
	the decoder still in step with the peer's encoder.
	*/
	loop.lock(&c.mu)
	idle := client_stream_is_idle(c, h.stream_id)
	loop.unlock(&c.mu)
	if idle {
		client_goaway(c, .Protocol_Error)
		return false
	}

	block, code, ok := header_fragment(payload, h.flags)
	if !ok {
		client_goaway(c, code)
		return false
	}

	clear(&c.header_scratch)
	if !append_whole(&c.header_scratch, block) {
		client_goaway(c, .Internal_Error)
		return false
	}

	loop.lock(&c.mu)
	// A stream already done or reset only takes the already_ended path in
	// `client_finish_headers` below; `end_stream` recorded here is what that
	// path would otherwise read to decide whether to (re-)mark it done, so
	// leaving it untouched keeps this frame from resurrecting one.
	if s, found := c.streams[h.stream_id]; found && !s.done && !s.reset {
		s.end_stream = h.flags & FLAG_END_STREAM != 0
	}
	loop.unlock(&c.mu)

	if h.flags & FLAG_END_HEADERS == 0 {
		c.continuation_on = h.stream_id
		c.continuation_frames = 0
		return true
	}
	return client_finish_headers(c, h.stream_id)
}

@(private)
client_handle_continuation :: proc(c: ^Client, h: Frame_Header, payload: []u8) -> bool {
	complete, refuse := continue_header_block(&c.continuation_on, &c.continuation_frames, &c.header_scratch, h, payload)
	if code, bad := refuse.?; bad {
		client_goaway(c, code)
		return false
	}
	if !complete {
		return true
	}
	return client_finish_headers(c, h.stream_id)
}

/*
The `:status` value, which RFC 9113 8.3.2 says is exactly three digits.

`strconv.parse_int` with its default base read more than that: `0x1` came back
as 1, `0b11001000` as 200, `1_0` as 10, and a fourth digit was accepted rather
than noticed. A peer's word for how its answer went then differs here from what
it says anywhere else, which is a poor thing to hang a `== 200` on. Anything
that is not three digits is not a status, and 0 is how a missing one is already
reported.
*/
parse_status :: proc(value: string) -> int {
	if len(value) != 3 {
		return 0
	}
	v, ok := netx.parse_decimal(value, 999)
	return int(v) if ok else 0
}

/*
What a failed request hands back of `s`'s response: the final head's status and
`retry-after`, or nothing for a response this end failed as malformed, which is
not one (RFC 9113 8.1.1). The caller holds `c.mu`.
*/
@(private = "file")
stream_head :: proc(s: ^Client_Stream) -> Client_Response {
	if s.malformed {
		return {}
	}
	return Client_Response{status = s.status, retry_after = s.retry_after}
}

/*
The `retry-after` a header section carries, in seconds, when its `:status` -
first, as RFC 9113 8.3 has it - is one `status_asks_to_wait` names; zero
otherwise. Not a list (RFC 9110 10.2.3), so the first one is the one.
*/
@(private = "file")
section_retry_after :: proc(headers: []Header_Field) -> u32 {
	if len(headers) == 0 || headers[0].name != ":status" {
		return 0
	}
	status := parse_status(headers[0].value)
	if !status_asks_to_wait(status) {
		return 0
	}
	for f in headers[1:] {
		if f.name == "retry-after" {
			return retry_after_of(status, f.value)
		}
	}
	return 0
}

// The first `age` a header section carries, in seconds, or zero.
@(private = "file")
section_age :: proc(headers: []Header_Field) -> u32 {
	for f in headers {
		if f.name == "age" {
			// One that does not parse is ignored (RFC 9111 5.1).
			if seconds, ok := age_of(f.value); ok {
				return seconds
			}
			return 0
		}
	}
	return 0
}

/*
Decode a completed response header block and, if the stream is still tracked,
record its status and completion.

HPACK state is per connection and order-dependent, so the block is decoded
here regardless of whether anyone is still waiting on it — a stream we gave up
on locally (a timeout) must not desynchronise the decoder from the peer's
encoder, or every header block after it would fail to decode too.
*/
@(private)
client_finish_headers :: proc(c: ^Client, stream_id: u32) -> bool {
	// Into the reader's per-frame arena: `:status`, `retry-after` and `age` are
	// all that is read of it, and each is parsed before the frame ends.
	headers, err := decode(&c.decoder, c.header_scratch[:], context.temp_allocator)
	clear(&c.header_scratch)
	if err != .None {
		// INTERNAL_ERROR where this end had no room to decode it, which is no
		// fault of the peer's (RFC 9113 7); COMPRESSION_ERROR for the peer's
		// block (RFC 9113 4.3).
		client_goaway(c, .Internal_Error if err == .Out_Of_Memory else .Compression_Error)
		return false
	}

	// Read before the lock every stream on the connection waits on.
	retry_after := section_retry_after(headers)
	age := section_age(headers)

	loop.lock(&c.mu)
	s, found := c.streams[stream_id]
	/*
	RFC 9113 5.1: once a stream is done, the peer has reset it, or this end
	has itself reset it (`rst_sent` - see client_send_body), only
	WINDOW_UPDATE, PRIORITY, and RST_STREAM are still allowed from it - a
	second HEADERS block must not overwrite `s.status` out from under a
	waiter that may already be reading it. Same one-shot RST_STREAM rule as
	`client_handle_data`: skipped if the peer reset the stream itself (would
	loop, RFC 9113 5.4.2), one-shot via `rst_sent` otherwise - already true
	when `rst_sent` is what got this to `already_ended` in the first place.
	*/
	already_ended := found && (s.done || s.reset || s.rst_sent)
	need_rst := already_ended && !s.reset && !s.rst_sent
	if already_ended {
		s.rst_sent = true
	}
	/*
	RFC 9113 8.1: after any number of interim (1xx) responses comes one final
	one, and a block after that is the trailers, which end the stream and carry
	no pseudo-header field; an interim response does not end it. Anything else
	is malformed, which 8.1.1 makes a stream error of type PROTOCOL_ERROR, and a
	client MUST NOT accept it - so it fails like a stream this end reset, rather
	than a trailer's `:status` being read as the answer's.
	*/
	malformed := false
	if found && !already_ended {
		// Whether this block is the trailers, after a final head already taken.
		trailing := s.final
		if trailing {
			// What the server refuses in a request's trailers.
			malformed = trailers_are_malformed(headers, s.end_stream)
		} else {
			/*
			Each section carries its own `:status`: one missing after an
			interim response is not that response's again. And one `:status`,
			ahead of the ordinary fields and with no other pseudo-header (8.3):
			a second one would be read as the answer's over the first. The
			ordinary fields are held to 8.2 as the trailers are.
			*/
			s.status = 0
			s.has_length = false
			seen_status, seen_regular := false, false
			for f in headers {
				if len(f.name) > 0 && f.name[0] == ':' {
					if f.name != ":status" || seen_status || seen_regular {
						malformed = true
						continue
					}
					seen_status = true
					s.status = parse_status(f.value)
				} else {
					seen_regular = true
					if field_is_malformed(f) {
						malformed = true
					}
					// One, and a length (RFC 9110 8.6), as a request's is.
					if f.name == "content-length" {
						n, ok := parse_content_length(f.value, MAX_BODY)
						malformed ||= !ok || s.has_length
						s.declared, s.has_length = n, true
					}
				}
			}
			s.retry_after = retry_after
			s.age = age
			// A missing or malformed `:status` reads as 0, which is no interim
			// response; nor is a 101, which HTTP/2 has no use for (8.6). Final,
			// so no later block supplies the status, and malformed (8.3.2).
			s.final = s.status < 100 || s.status > 199 || s.status == 101
			malformed ||= s.status == 0 || !s.final && s.end_stream
		}
		if malformed {
			// Trailers that fail the stream leave the head it already had
			// standing: a refusal's status was the server's whole word.
			s.malformed ||= !trailing
			s.reset = true
			loop.cond_broadcast(&c.cond)
		} else {
			/*
			An upstream may PING about as often as it answers - keepalive, or
			probing bandwidth - and one busy pooled connection answers far more
			than MAX_CONTROL_FRAMES_PER_SECOND queries, so a flat budget would drop
			every query in flight on it. Each response to a request of ours earns
			one frame back instead: an upstream is held to our own query rate plus
			the budget, never to a rate it can raise by itself. Once per stream,
			and a stream id is only ever ours to open.
			*/
			if !s.refunded {
				s.refunded = true
				control_budget_refund(&c.control)
			}
			if s.end_stream {
				if client_content_matches(s) {
					s.done = true
				} else {
					// The head stands, as it does under failed trailers.
					malformed = true
					s.reset = true
				}
				loop.cond_broadcast(&c.cond)
			}
		}
	}
	loop.unlock(&c.mu)

	if malformed {
		return client_rst_stream(c, stream_id, .Protocol_Error)
	}
	if need_rst {
		return client_rst_stream(c, stream_id, .Stream_Closed)
	}
	return true
}

@(private)
client_handle_data :: proc(c: ^Client, h: Frame_Header, payload: []u8) -> bool {
	if h.stream_id == 0 {
		client_goaway(c, .Protocol_Error)
		return false
	}

	data, ok := strip_padding(payload, h.flags)
	if !ok {
		client_goaway(c, .Protocol_Error)
		return false
	}

	loop.lock(&c.mu)
	s, found := c.streams[h.stream_id]
	/*
	RFC 9113 5.1: a stream id this end never allocated is idle, and idle only
	accepts HEADERS or PRIORITY - DATA on one is a connection error of type
	PROTOCOL_ERROR, the same as stream 0. Left unchecked, an upstream can
	drive an unbounded run of connection WINDOW_UPDATE writes with DATA on
	stream ids this client never opened. Gated on `!found` rather than
	checked outright: a tracked stream is proof this end knows about it
	regardless of where `next_stream_id` currently sits, and `found` is
	needed below in any case.

	This client allocates odd ids exclusively, and push is refused, so an
	even id can never be legitimate here whatever `next_stream_id` is - the
	`>= next_stream_id` half alone would miss stream 2 once a single request
	has moved that bound past it.
	*/
	if !found && client_stream_is_idle(c, h.stream_id) {
		loop.unlock(&c.mu)
		client_goaway(c, .Protocol_Error)
		return false
	}
	/*
	RFC 9113 5.1: once a stream is done, the peer has reset it, or this end
	has itself reset it (`rst_sent` - see client_send_body), only
	WINDOW_UPDATE, PRIORITY, and RST_STREAM are still allowed from it. The
	caller may already be reading `s.body` as a finished response, so this is
	refused rather than appended to it.

	`need_rst` stays false once the peer has reset the stream itself -
	answering their RST_STREAM with one of ours would loop (RFC 9113 5.4.2) -
	and once `rst_sent` is set, so a peer that keeps sending after a `done`
	violation, or after this end reset the stream itself, draws its credit
	back without a fresh RST_STREAM each time.
	*/
	already_ended := found && (s.done || s.reset || s.rst_sent)
	need_rst := already_ended && !s.reset && !s.rst_sent
	if already_ended {
		s.rst_sent = true
	}
	early, oversized, dry: bool
	if found && !already_ended {
		early, oversized, dry = client_store_data(c, s, data, len(payload))
	}
	loop.unlock(&c.mu)

	/*
	A stream failed here - no room for the body, DATA it may not take, or more
	than is held - is over as far as we are concerned, and the connection
	carries on. The connection is a different matter for credit: these bytes
	came off it and count against a receive window shared by every stream on
	it, so the credit goes back even though the stream-level update does not.
	*/
	if dry || early || oversized {
		code := Error_Code.Internal_Error if dry else .Protocol_Error if early else .Enhance_Your_Calm
		return client_rst_stream(c, h.stream_id, code) && client_give_connection_credit(c, len(payload))
	}

	if already_ended {
		sent := true
		if need_rst {
			sent = client_rst_stream(c, h.stream_id, .Stream_Closed)
		}
		return sent && client_give_connection_credit(c, len(payload))
	}

	// Give the credit back; we buffer whole responses anyway. The stream's own
	// window needs none: see RECV_WINDOW.
	if !client_give_connection_credit(c, len(payload)) {
		return false
	}

	if !found || h.flags & FLAG_END_STREAM == 0 {
		return true
	}
	return client_end_data(c, h.stream_id)
}

/*
Take a live stream's DATA (`data`, of a frame `frame_len` long with its
padding) into its body, or fail the stream: `early` for DATA ahead of the final
head or past its `content-length`, `oversized` past what is held, `dry` where the
body had no room. The caller holds `c.mu`.
*/
@(private = "file")
client_store_data :: proc(c: ^Client, s: ^Client_Stream, data: []u8, frame_len: int) -> (early, oversized, dry: bool) {
	// RFC 9113 8.1: DATA follows the final header section, so DATA ahead of it -
	// before any response, or behind an interim (1xx) one - is malformed, a
	// stream error of type PROTOCOL_ERROR the client MUST NOT accept.
	early = !s.final
	// Past the response's own `content-length`: malformed already (RFC 9113
	// 8.1.1), so failed now rather than buffered to its end.
	early ||= s.has_length && client_content_defined(s) && len(s.body) + len(data) > s.declared
	if early {
		s.reset = true
		loop.cond_broadcast(&c.cond)
		return
	}
	s.received += frame_len
	// The second bound is on the window, not the body: see RECV_WINDOW.
	if len(s.body) + len(data) > MAX_BODY || s.received > RECV_WINDOW / 2 {
		oversized = true
		s.reset = true
		s.oversized = true
	} else {
		// Doubled, but never past MAX_BODY: left to `append`, a
		// 65535-byte body in 16 KiB frames is held in a 116 KiB buffer.
		if need := len(s.body) + len(data); need > cap(s.body) {
			dry = reserve(&s.body, min(max(2 * cap(s.body), need), MAX_BODY)) != nil
		}
		if dry {
			s.reset = true
			s.rst_sent = true
			s.dry = true
		} else {
			append(&s.body, ..data)
		}
	}
	if oversized || dry {
		loop.cond_broadcast(&c.cond)
	}
	return
}

// A stream's END_STREAM: its response done, or failed where the DATA did not
// add up to its `content-length`.
@(private = "file")
client_end_data :: proc(c: ^Client, stream_id: u32) -> bool {
	/*
	Looked up again rather than reusing the pointer from the top of
	`client_handle_data`. The lock was released in between, and a caller that gives up on
	its stream - a timeout, or a reset - frees it in the deferred cleanup of
	`client_request`, so the earlier pointer may refer to memory that is gone
	by now. A response landing at the same moment the caller stops waiting for
	it is all this needs.
	*/
	loop.lock(&c.mu)
	live, still_open := c.streams[stream_id]
	if !still_open {
		loop.unlock(&c.mu)
		return true
	}
	// A stream already reset has had its RST_STREAM, and is failed already.
	matches := live.reset || client_content_matches(live)
	if matches {
		live.done = true
	} else {
		// The head stands: a 503's `retry-after` is still the server's word.
		live.reset = true
	}
	loop.cond_broadcast(&c.cond)
	loop.unlock(&c.mu)
	if !matches {
		return client_rst_stream(c, stream_id, .Protocol_Error)
	}
	return true
}

/*
Whether a response's DATA adds up to its `content-length`, at its end (RFC 9113
8.1.1): a response that defines no content - to a HEAD, or a 204 or 304 (RFC
9110 6.4.1) - is not held to it, nor is one without the field. The caller holds
`c.mu`.
*/
@(private)
client_content_matches :: proc(s: ^Client_Stream) -> bool {
	if !s.has_length || !client_content_defined(s) {
		return true
	}
	return s.declared == len(s.body)
}

// Whether a response has content to be held to its `content-length`: not one
// to a HEAD, nor a 204 or 304 (RFC 9110 9.3.2, 6.4.1). The caller holds `c.mu`.
@(private)
client_content_defined :: proc(s: ^Client_Stream) -> bool {
	return !s.head && s.status != 204 && s.status != 304
}

// Owe connection-level receive window for bytes already read, whatever became
// of the stream they belonged to, and hand it back once CREDIT_BATCH has built
// up.
@(private)
client_give_connection_credit :: proc(c: ^Client, n: int) -> bool {
	frame, due := owe_connection_credit(&c.credit_owed, n)
	return !due || client_write_all(c, frame[:])
}

@(private)
client_rst_stream :: proc(c: ^Client, stream_id: u32, code: Error_Code) -> bool {
	frame := rst_stream_frame(stream_id, code)
	return client_write_all(c, frame[:])
}

// Nothing is sent on a connection already closed. INTERNAL_ERROR is what this
// end sends where it has no room to go on, and `dry` records it for the
// requests the close cuts short.
client_goaway :: proc(c: ^Client, code: Error_Code) {
	if code == .Internal_Error {
		loop.lock(&c.mu)
		c.dry = true
		loop.unlock(&c.mu)
	}
	// Streams are always client-initiated and push is refused, so we never
	// process a peer-initiated stream; the last-stream-id field is vestigial.
	frame := goaway_frame(0, code)
	_ = client_write_all(c, frame[:])
}

/*
Send one request and wait for its response.

Opens a new stream on `c`, writes it, and waits until the response completes,
the connection dies, or `timeout` passes. Safe to call from many fibers at
once, on any loop — that concurrency is the reason this client exists rather than the
HTTP/1.1 request-per-connection pool.
*/
client_request :: proc(
	c: ^Client,
	req: Client_Request,
	timeout: time.Duration,
	allocator := context.allocator,
) -> (
	resp: Client_Response,
	err: Client_Error,
) {
	// Built before any lock is taken: it does not depend on the stream id.
	block, built := request_header_block(req)
	if !built {
		return {}, .Out_Of_Memory
	}
	// A `Tick`, not a `Time`: this bounds waiting, and the wall clock steps.
	deadline := time.tick_add(loop.tick_now(), timeout)

	s, sent, open_err := open_stream(c, req, block, deadline)
	if open_err != .None {
		return {}, open_err
	}
	stream_id := s.id

	/*
	The stream is released under the lock, not after it. The reader
	looks streams up while holding `c.mu` and acts on what it finds; freeing
	one outside the lock would let this cleanup run between that lookup and
	the use, leaving the reader writing into memory already handed back.
	`client_unref` stays outside: the last reference frees `c`, lock and all.
	*/
	defer {
		loop.lock(&c.mu)
		delete_key(&c.streams, stream_id)
		client_stream_destroy(c, s)
		// One slot is free: wake one request waiting on the peer's stream
		// limit, not the whole queue to fight over it. Whoever wakes rechecks
		// the table before its deadline, so the wake is never spent without
		// the slot being taken. Only a table that was at the limit can have
		// one waiting.
		if len(c.streams) + 1 >= c.peer_max_streams {
			loop.cond_signal(&c.slot_cond)
		}
		loop.unlock(&c.mu)
		client_unref(c)
	}

	if !sent || (len(req.body) > 0 && !client_send_body(c, s, req.body, deadline)) {
		return send_failure(c, s)
	}
	return await_response(c, s, deadline, allocator)
}

// `req`'s HEADERS block, HPACK-encoded into the temp arena; false where it had
// no room to be built whole.
@(private = "file")
request_header_block :: proc(req: Client_Request) -> (block: []u8, ok: bool) {
	block_dry := false
	watch := dns.Dry_Watch {
		backing = context.temp_allocator,
		dry     = &block_dry,
	}
	out := make([dynamic]u8, 0, 128, dns.dry_watch_allocator(&watch))
	encode_header(&out, ":method", req.method)
	encode_header(&out, ":scheme", req.scheme)
	encode_header(&out, ":authority", req.authority)
	encode_header(&out, ":path", req.path)
	if req.content_type != "" {
		encode_header(&out, "content-type", req.content_type)
	}
	if req.accept != "" {
		encode_header(&out, "accept", req.accept)
	}
	/*
	Optional in HTTP/2 (RFC 9113 section 8.1.1), and sent anyway: Cloudflare's
	DoH endpoint answers 400 to a POST without it, which made it unusable as an
	upstream. RFC 8484's own example POST carries it.
	*/
	if len(req.body) > 0 {
		digits: [20]u8
		encode_header(&out, "content-length", strconv.write_int(digits[:], i64(len(req.body)), 10))
	}
	return out[:], !block_dry
}

/*
A stream of `c`'s for `req`, opened and its HEADERS (`block`) written: `sent`
is whether that write went out. A stream comes back holding a reference on `c`
the caller's cleanup gives back; with an error there is no stream and no
reference. Takes and releases `c.mu`.
*/
@(private = "file")
open_stream :: proc(c: ^Client, req: Client_Request, block: []u8, deadline: time.Tick) -> (s: ^Client_Stream, sent: bool, err: Client_Error) {
	loop.lock(&c.mu)
	if err = wait_for_slot(c, deadline); err != .None {
		loop.unlock(&c.mu)
		return nil, false, err
	}
	stream_id := c.next_stream_id
	s = new(Client_Stream, c.allocator)
	if s == nil || map_insert(&c.streams, stream_id, s) == nil {
		free(s, c.allocator)
		// Leaving without the slot, so the wake that may have let this request
		// through goes to the next waiter rather than with it.
		loop.cond_signal(&c.slot_cond)
		loop.unlock(&c.mu)
		return nil, false, .Out_Of_Memory
	}
	sync.atomic_add(&c.refs, 1)
	c.next_stream_id += 2
	s.id = stream_id
	s.head = req.method == "HEAD"
	s.send_window = c.peer_initial_window
	s.body = make([dynamic]u8, 0, 512, c.allocator)

	/*
	The HEADERS write happens in the same critical section as the id
	allocation above, rather than going through client_write_all after
	releasing the lock. RFC 9113 requires a peer to see stream ids used in
	increasing order; releasing the lock between assigning stream_id and
	writing its HEADERS frame would let a second caller — assigned a higher
	id — win the race to the socket, and the peer sees that as a protocol
	violation and kills the whole connection out from under every stream on
	it, not just the two that raced.
	*/
	frame := headers_frame(stream_id, block, end_stream = len(req.body) == 0)
	s.dry = frame == nil
	sent = !s.dry && c.io.write(c.io.user, frame)
	loop.unlock(&c.mu)
	return s, sent, .None
}

// Wait, until `deadline`, for room for one more stream on `c`, and for an id
// to give it. Called and left with `c.mu` held.
@(private = "file")
wait_for_slot :: proc(c: ^Client, deadline: time.Tick) -> Client_Error {
	/*
	RFC 9113 5.1.2: no more open streams than the peer allows. Every query to
	this upstream shares the one connection, so past the limit a request waits
	for a slot - on its own deadline - rather than have the peer refuse it.
	Streams still in the table count, done or not: one is only freed by its
	caller's cleanup (`client_request`'s), and waiting that little longer is the
	safe side.
	*/
	for len(c.streams) >= c.peer_max_streams && !c.closed && !c.going_away {
		/*
		A limit of zero with nothing open frees no slot: only another SETTINGS
		would, and nothing says one is coming. Give the connection up, as on id
		exhaustion below, so the next request dials afresh instead of every
		query waiting out its timeout here.

		The trade, settled so it is not reargued: RFC 9113 6.5.2 says zero
		SHOULD NOT be special, and in the same paragraph that a server should
		only advertise it briefly and close a connection it wants no requests
		on. What a brief zero costs here is one handshake; what waiting costs is
		every query's whole timeout, charged to the upstream as silence. Zero
		with streams still open is not special: those free slots as usual.
		*/
		if len(c.streams) == 0 {
			sync.atomic_store(&c.closed, true)
			loop.cond_broadcast(&c.slot_cond)
			break
		}
		remaining := time.tick_diff(loop.tick_now(), deadline)
		if remaining <= 0 {
			return .Timeout
		}
		loop.cond_wait_with_timeout(&c.slot_cond, &c.mu, remaining)
	}
	// RFC 9113 6.8: no new stream after the peer's GOAWAY.
	if c.closed || c.going_away {
		return .Closed
	}
	// RFC 9113 §5.1.1: an endpoint that has exhausted the stream id space must
	// not open further streams on this connection. It goes away as after a
	// peer's GOAWAY: `get_h2_conn` dials a fresh one instead of wrapping the id
	// and colliding with a stream still keyed on the unmasked value in
	// c.streams, and the streams already open finish.
	if c.next_stream_id > 0x7fff_ffff {
		sync.atomic_store(&c.going_away, true)
		loop.cond_broadcast(&c.slot_cond)
		return .Closed
	}
	return .None
}

// What a request whose HEADERS or body did not go out comes to, read off `s`
// and `c` under `c.mu`.
@(private = "file")
send_failure :: proc(c: ^Client, s: ^Client_Stream) -> (Client_Response, Client_Error) {
	loop.lock(&c.mu)
	dead := c.closed
	reset := s.reset
	refused := s.refused
	oversized := s.oversized
	head := stream_head(s)
	dry := s.dry || c.dry
	loop.unlock(&c.mu)
	switch {
	// A response that overran while the body was still going up is the
	// same `Too_Large` as one that overran after it; see `await_response`.
	case oversized:
		return head, .Too_Large
	case dry:
		return {}, .Out_Of_Memory
	case dead:
		return head, .Closed
	case refused:
		return {}, .Refused
	case reset:
		return head, .Reset
	case:
		return head, .Timeout
	}
}

// Wait, until `deadline`, for `s`'s response, and hand it back with its body
// copied into `allocator`; a stream cut short reports why.
@(private = "file")
await_response :: proc(c: ^Client, s: ^Client_Stream, deadline: time.Tick, allocator: mem.Allocator) -> (Client_Response, Client_Error) {
	loop.lock(&c.mu)
	for !s.done && !s.reset && !c.closed {
		remaining := time.tick_diff(loop.tick_now(), deadline)
		if remaining <= 0 {
			// A final response's head may have come without its body.
			head := stream_head(s)
			loop.unlock(&c.mu)
			client_rst_stream(c, s.id, .Cancel)
			return head, .Timeout
		}
		loop.cond_wait_with_timeout(&c.cond, &c.mu, remaining)
	}

	switch {
	// A reset after a complete response is the peer ending the upload early
	// (RFC 9113 8.1), and the client MUST NOT discard that response.
	case s.reset && !s.done:
		refused, oversized, dry, head := s.refused, s.oversized, s.dry, stream_head(s)
		loop.unlock(&c.mu)
		switch {
		case oversized:
			return head, .Too_Large
		case dry:
			return {}, .Out_Of_Memory
		case refused:
			return {}, .Refused
		}
		return head, .Reset
	case c.closed && !s.done:
		dry, head := c.dry, stream_head(s)
		loop.unlock(&c.mu)
		if dry {
			return {}, .Out_Of_Memory
		}
		return head, .Closed
	}

	status, retry_after, age := s.status, s.retry_after, s.age
	body, room := dns.alloc_slice([]u8, len(s.body), allocator)
	if room {
		copy(body, s.body[:])
	}
	loop.unlock(&c.mu)
	if !room {
		return {}, .Out_Of_Memory
	}
	return Client_Response{status = status, body = body, retry_after = retry_after, age = age}, .None
}

// Write a request body, honouring flow control and the peer's frame size
// limit (`take_send_credit`), as the server's `write_body` does, bounded
// additionally by the caller's deadline since nothing else here would notice
// a peer that simply never grants window.
@(private)
client_send_body :: proc(c: ^Client, s: ^Client_Stream, body: []u8, deadline: time.Tick) -> bool {
	sent := 0
	for sent < len(body) {
		remaining := len(body) - sent

		loop.lock(&c.mu)
		chunk := 0
		for {
			/*
			RFC 9113 8.1 lets a server answer before the request finishes
			uploading, if the answer does not depend on the rest of it - a 413
			on a body too large, a 401, a redirect. That response is already
			sitting in `s.status`/`s.body`, so stopping here is success, not
			failure: the caller in `client_request` goes straight to the wait
			loop and returns it. RFC 9113 8.1 also asks the client to send
			RST_STREAM(NO_ERROR) when it does this, so the peer is not left
			holding the stream half-open - and one of its MAX_CONCURRENT_STREAMS
			slots - for the rest of the connection's life waiting for a body
			this end has already decided not to send.
			*/
			if s.done {
				// RFC 9113 5.1 forbids sending anything but PRIORITY on a stream
				// already closed with RST_STREAM - so if `rst_sent` is already
				// true, the RST_STREAM(STREAM_CLOSED) that set it stands in for
				// this one and a second RST_STREAM must not follow it. Set here
				// regardless, not just when `rst_needed`: this is the point this
				// stream becomes reset from our side either way, and DATA still
				// in flight from the peer must route through `already_ended` in
				// client_handle_data/client_finish_headers instead of the
				// ordinary append path, on a stream this end just closed.
				rst_needed := !s.rst_sent
				s.rst_sent = true
				loop.unlock(&c.mu)
				if rst_needed {
					client_rst_stream(c, s.id, .No_Error)
				}
				return true
			}
			// `rst_sent`: this connection has already answered a stream
			// violation on this id with an RST_STREAM of its own - writing DATA
			// after that is a frame on a stream we just reset.
			if c.closed || s.reset || s.rst_sent {
				loop.unlock(&c.mu)
				return false
			}
			chunk = take_send_credit(&c.send_window, &s.send_window, c.peer_max_frame, remaining)
			if chunk > 0 {
				break
			}
			left := time.tick_diff(loop.tick_now(), deadline)
			if left <= 0 {
				// Marked before the write, same as the s.done branch above: DATA
				// the peer already had in flight must find this stream already
				// reset from our side, not take the ordinary append path.
				s.rst_sent = true
				loop.unlock(&c.mu)
				// Matches the response-wait timeout below: a peer that stops
				// granting window and says nothing else is given up on the same
				// way, and left the same courtesy RST_STREAM rather than holding
				// the stream open at the peer for the rest of the connection.
				client_rst_stream(c, s.id, .Cancel)
				return false
			}
			loop.cond_wait_with_timeout(&c.cond, &c.mu, left)
		}
		loop.unlock(&c.mu)

		switch io_write_data_locked(c.io, &c.mu, &c.closed, s.id, body[sent:sent + chunk], end_stream = sent + chunk >= len(body)) {
		case .Written:
		case .No_Room:
			// No room for the rest of the body: reset rather than leave the
			// peer waiting on it, and marked first, as the timeout above is.
			// The credit was not spent (RFC 9113 6.9.1), and goes back to
			// whoever is waiting for it.
			loop.lock(&c.mu)
			c.send_window += chunk
			s.send_window += chunk
			loop.cond_broadcast(&c.cond)
			// Answered or reset while the lock was let go: settled at the top
			// of the loop, as between any two chunks.
			if s.done || s.reset || s.rst_sent {
				loop.unlock(&c.mu)
				continue
			}
			s.dry = true
			s.rst_sent = true
			loop.unlock(&c.mu)
			client_rst_stream(c, s.id, .Internal_Error)
			return false
		case .Failed:
			return false
		}
		sent += chunk
	}
	return true
}
