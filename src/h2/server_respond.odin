package h2

import "core:strconv"
import "core:time"
import "elodin:dns"
import "elodin:loop"

/*
The server's response side: a response's HEADERS and DATA frames, held to the
peer's flow control, the bodies left on their streams for the reader to write as
the window opens, and the retiring of a stream once it is done with.
*/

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

	frame := response_headers_frame(stream_id, resp)
	defer delete(frame)
	if frame == nil {
		abandon_response(c, stream_id)
		close_stream(c, stream_id)
		return false
	}
	if !io_write_locked(c, frame) {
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

/*
The HEADERS frame that starts `resp` on `stream_id`, with END_STREAM where it has
no body, on the heap. Nil where there is no room to build it.
*/
@(private = "file")
response_headers_frame :: proc(stream_id: u32, resp: Response) -> []u8 {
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
	if dry {
		delete(frame)
		return nil
	}
	return frame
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
		chunk, outcome := take_body_credit(c, stream_id, body[sent:], owned, deadline)
		if chunk == 0 {
			return outcome
		}

		switch io_write_data_locked(c, stream_id, body[sent:sent + chunk], end_stream = sent + chunk >= len(body)) {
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
Take send credit for the next DATA frame of `rest`, the part of a body
`write_body` has yet to send, waiting until `deadline` for the window to have
room, and mark the stream closed where that frame ends it. Returns the credit
taken; or 0 with what `write_body` returns, for a stream reset or gone, for the
rest left on the stream with `owned`, or for a closed connection or a stream past
`deadline`, which is reset CANCEL. Takes and lets go of `c.mu`.
*/
@(private = "file")
take_body_credit :: proc(c: ^Conn, stream_id: u32, rest: []u8, owned: []u8, deadline: time.Tick) -> (chunk: int, outcome: Body_Outcome) {
	loop.lock(&c.mu)
	for {
		if c.closed {
			loop.unlock(&c.mu)
			return 0, .Failed
		}
		s, found := c.streams[stream_id]
		if !found || s.cancelled {
			loop.unlock(&c.mu)
			return 0, .Written
		}
		chunk = take_send_credit(&c.send_window, &s.send_window, c.peer_max_frame, len(rest))
		if chunk > 0 {
			if chunk == len(rest) {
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
			s.out = rest
			s.owned = owned
			s.deadline = deadline
			s.dispatched = false
			if c.deferred == 0 || time.tick_diff(deadline, c.deferred_due) > 0 {
				c.deferred_due = deadline
			}
			c.deferred += 1
			loop.unlock(&c.mu)
			return 0, .Left
		}
		/*
		No credit. A WINDOW_UPDATE or a close will wake us; the deadline is
		what handles the peer that sends neither. Its reader stays perfectly
		healthy, so nothing else would ever mark this connection dead, and
		the wait would keep the query and its fiber for as long as the peer
		felt like holding it.
		*/
		if time.tick_diff(loop.tick_now(), deadline) <= 0 {
			// Marked here, under the same lock, for the same reason
			// handle_data's already_ended path marks it before sending its
			// own RST_STREAM: a DATA frame landing in the gap between this
			// and respond's close_stream must find a stream already known
			// dead, not send a second RST_STREAM onto one this end just reset.
			_ = mark_stream_closed(c, s) // lint:allow not cancelled, checked above: the RST below is owed
			loop.unlock(&c.mu)
			rst_stream(c, stream_id, .Cancel)
			return 0, .Failed
		}
		_ = loop.cond_wait_until(&c.cond, &c.mu, deadline)
	}
	loop.unlock(&c.mu)
	return chunk, .Written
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
			_ = mark_stream_closed(c, s) // lint:allow not cancelled: a peer reset retires a deferred stream (`handle_rst_stream`)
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

		switch io_write_data_locked(c, id, body, end_stream = last) {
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
	return io_write_locked(c, frame)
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
