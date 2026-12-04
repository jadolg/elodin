package h2

import "core:mem"
import "core:testing"
import "core:time"

/*
A body `respond` is given with `Response.owned` and the peer's window has no
room for is left on its stream for the reader to write (#806), so the fiber that
answered is not held for the window. These follow such a body from `respond` to
each way its stream ends, and count the block handed back through
`Conn.release`.
*/

/*
The write timeout where the body is not to be given up on: what a `respond` that
waited on the window, as one without `owned` does, would hold the test for
before failing it, rather than hang it.
*/
@(private = "file")
REGRESSION_WAIT :: 10 * time.Second

// What `Conn.release` was handed.
@(private = "file")
Released :: struct {
	calls: int,
	bytes: int,
}

@(private = "file")
count_release :: proc(c: ^Conn, owned: []u8) {
	r := cast(^Released)c.user
	r.calls += 1
	r.bytes += len(owned)
	delete(owned, c.allocator)
}

// A logged connection whose stream 1 has a request dispatched and is waiting on
// an answer, with no window for one.
@(private = "file")
waiting_conn :: proc(t: ^testing.T, log: ^Frame_Log, released: ^Released, allocator: mem.Allocator) -> ^Conn {
	c := logged_conn(log, destroying_handler, allocator)
	c.user = released
	c.release = count_release
	c.peer_initial_window = 0
	block := request_block()
	testing.expect(
		t,
		handle_headers(c, Frame_Header{length = len(block), type = .Headers, flags = FLAG_END_HEADERS | FLAG_END_STREAM, stream_id = 1}, block),
		"a frame the case builds on was refused",
	)
	return c
}

// `respond` on stream 1 with a heap body of `n` bytes, the stream taking it over.
@(private = "file")
respond_owned :: proc(t: ^testing.T, c: ^Conn, n: int) -> bool {
	owned := make([]u8, n, c.allocator)
	return respond(c, 1, Response{status = 200, body = owned, owned = owned})
}

// Bytes of DATA written on `stream_id`, and whether the last of them ended it.
@(private = "file")
data_written :: proc(log: ^Frame_Log, stream_id: u32) -> (bytes: int, ended: bool) {
	for f in log.frames {
		if f.type == .Data && f.stream_id == stream_id {
			bytes += f.length
			ended = f.flags & FLAG_END_STREAM != 0
		}
	}
	return
}

@(test)
test_a_body_with_no_window_is_left_on_its_stream :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	allocator := track_allocations(&track)
	log: Frame_Log
	released: Released
	c := waiting_conn(t, &log, &released, allocator)
	c.write_timeout = REGRESSION_WAIT
	testing.expect(t, respond_owned(t, c, 10), "respond failed")

	s, held := c.streams[1]
	testing.expect(t, held, "the stream was retired with its body unsent")
	if held {
		testing.expect_value(t, len(s.out), 10)
		testing.expect(t, !s.dispatched, "the stream is still marked as its handler's")
	}
	testing.expect_value(t, c.deferred, 1)
	testing.expect_value(t, count_frames(&log, .Headers, 1), 1)
	testing.expect_value(t, count_frames(&log, .Data, 1), 0)
	testing.expect_value(t, released.calls, 0)

	// Credit for part of it: that part goes out, the stream stays.
	clear(&log.frames)
	testing.expect(t, handle_window_update(c, Frame_Header{length = 4, type = .Window_Update, stream_id = 1}, []u8{0, 0, 0, 4}), "a frame the case builds on was refused")
	testing.expect(t, send_deferred(c, credit = true), "send_deferred failed")
	bytes, ended := data_written(&log, 1)
	testing.expect_value(t, bytes, 4)
	testing.expect(t, !ended, "END_STREAM went out with the body unsent")
	testing.expect_value(t, released.calls, 0)

	// The rest: the body is through, the stream retired and its block released.
	clear(&log.frames)
	testing.expect(t, handle_window_update(c, Frame_Header{length = 4, type = .Window_Update, stream_id = 1}, []u8{0, 0, 1, 0}), "a frame the case builds on was refused")
	testing.expect(t, send_deferred(c, credit = true), "send_deferred failed")
	bytes, ended = data_written(&log, 1)
	testing.expect_value(t, bytes, 6)
	testing.expect(t, ended, "the last of the body did not end the stream")
	_, held = c.streams[1]
	testing.expect(t, !held, "the stream was not retired once its body was through")
	testing.expect_value(t, c.deferred, 0)
	testing.expect_value(t, released.calls, 1)
	testing.expect_value(t, released.bytes, 10)

	conn_done(t, c, &track, "left body written", &log)
}

/*
`serve` hands every frame that may grant credit to `send_deferred`: a
connection-level WINDOW_UPDATE, which every left body shares, and a
SETTINGS_INITIAL_WINDOW_SIZE, which raises every stream's window at once (RFC
9113 6.9.2). The stream's window is opened first on the first row, so the
connection's is the frame that lets the body out.
*/
@(test)
test_a_left_body_goes_out_as_serve_reads_credit :: proc(t: ^testing.T) {
	increment := [4]u8{0, 0, 1, 0}
	shut := [6]u8{0, u8(Setting.Initial_Window_Size), 0, 0, 0, 0}
	opened := [6]u8{0, u8(Setting.Initial_Window_Size), 0, 0, 1, 0}
	Row :: struct {
		name:        string,
		// The connection's send window when `serve` starts.
		conn_window: int,
	}
	rows := [?]Row{{name = "WINDOW_UPDATE", conn_window = 0}, {name = "SETTINGS", conn_window = DEFAULT_WINDOW}}
	for row in rows {
		track: mem.Tracking_Allocator
		allocator := track_allocations(&track)
		released: Released
		// Built here: each row's `conn_done` resets the temp allocator.
		credit := frame_bytes(.Settings, 0, 0, opened[:])
		if row.conn_window == 0 {
			credit = concat(frame_bytes(.Window_Update, 0, 1, increment[:]), frame_bytes(.Window_Update, 0, 0, increment[:]))
		}

		// Off the temp allocator, which `serve` resets between frames.
		input := concat(
			transmute([]u8)string(PREFACE),
			frame_bytes(.Settings, 0, 0, shut[:]),
			frame_bytes(.Headers, FLAG_END_HEADERS | FLAG_END_STREAM, 1, request_block()),
			credit,
			allocator = context.allocator,
		)
		defer delete(input)
		harness := Serve_Harness {
			in_data = input,
		}
		c := make_conn(IO{user = &harness, read = serve_harness_read, write = serve_harness_write}, answer_owned, &released, allocator)
		c.release = count_release
		c.send_window = row.conn_window
		c.write_timeout = REGRESSION_WAIT

		serve(c)

		bytes, ended := 0, false
		pos := 0
		for fh in next_frame(harness.written[:], &pos) {
			if fh.type == .Data && fh.stream_id == 1 {
				bytes += fh.length
				ended = fh.flags & FLAG_END_STREAM != 0
			}
		}
		testing.expectf(t, bytes == ANSWER_SIZE && ended, "%s: %d bytes of DATA, ended %v", row.name, bytes, ended)
		testing.expectf(t, released.calls == 1, "%s: the block was released %d times", row.name, released.calls)
		testing.expectf(t, !harness.saw_goaway, "%s: GOAWAY %v", row.name, harness.code)
		delete(harness.written)
		conn_done(t, c, &track, row.name)
	}
}

/*
A drain that ends with a left body ends the connection there: once `serve` has
written the last body, and the GOAWAY with it, it reads nothing more of the
peer's (RFC 9113 6.8), as it reads nothing past a GOAWAY a frame drew.
*/
@(test)
test_a_drain_ended_by_a_left_body_reads_no_further :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	allocator := track_allocations(&track)
	released: Released
	shut := [6]u8{0, u8(Setting.Initial_Window_Size), 0, 0, 0, 0}
	increment := [4]u8{0, 0, 1, 0}
	goaway_payload := [8]u8{0, 0, 0, 1, 0, 0, 0, 0}
	ping := [8]u8{}
	trailing := frame_bytes(.Ping, 0, 0, ping[:])
	// Off the temp allocator, which `serve` resets between frames.
	input := concat(
		transmute([]u8)string(PREFACE),
		frame_bytes(.Settings, 0, 0, shut[:]),
		frame_bytes(.Headers, FLAG_END_HEADERS | FLAG_END_STREAM, 1, request_block()),
		frame_bytes(.Goaway, 0, 0, goaway_payload[:]),
		frame_bytes(.Window_Update, 0, 1, increment[:]),
		trailing,
		allocator = context.allocator,
	)
	defer delete(input)
	harness := Serve_Harness {
		in_data = input,
	}
	c := make_conn(IO{user = &harness, read = serve_harness_read, write = serve_harness_write}, answer_owned, &released, allocator)
	c.release = count_release
	c.write_timeout = REGRESSION_WAIT

	serve(c)

	// The premise: the body went out through the drain, and the GOAWAY after it.
	bytes, ended := 0, false
	pos := 0
	for fh in next_frame(harness.written[:], &pos) {
		if fh.type == .Data && fh.stream_id == 1 {
			bytes += fh.length
			ended = fh.flags & FLAG_END_STREAM != 0
		}
	}
	testing.expectf(t, bytes == ANSWER_SIZE && ended, "%d bytes of DATA, ended %v", bytes, ended)
	testing.expect(t, harness.saw_goaway, "no GOAWAY once the last stream was answered")
	testing.expect_value(t, harness.code, Error_Code.No_Error)
	testing.expectf(
		t,
		harness.in_pos == len(input) - len(trailing),
		"read %d bytes of %d: the frame after the drain ended was read",
		harness.in_pos,
		len(input),
	)
	delete(harness.written)
	conn_done(t, c, &track, "drain ended by a left body")
}

// `parts` end to end.
@(private = "file")
concat :: proc(parts: ..[]u8, allocator := context.temp_allocator) -> []u8 {
	out := make([dynamic]u8, allocator)
	for part in parts {
		append(&out, ..part)
	}
	return out[:]
}

@(private = "file")
ANSWER_SIZE :: 100

// Answers inline with an owned body, on the reader, as a handler with no loop does.
@(private = "file")
answer_owned :: proc(c: ^Conn, req: ^Request) {
	request_destroy(c, req)
	owned := make([]u8, ANSWER_SIZE, c.allocator)
	respond(c, 1, Response{status = 200, body = owned, owned = owned})
}

// A left body is held to `write_timeout` as a waiting `write_body` is: reset
// CANCEL once a frame is read past it, and not before.
@(test)
test_a_left_body_past_its_deadline_is_reset :: proc(t: ^testing.T) {
	Row :: struct {
		timeout: time.Duration,
		expired: bool,
	}
	for row in ([]Row{{timeout = 0, expired = true}, {timeout = REGRESSION_WAIT, expired = false}}) {
		track: mem.Tracking_Allocator
		allocator := track_allocations(&track)
		log: Frame_Log
		released: Released
		c := waiting_conn(t, &log, &released, allocator)
		c.write_timeout = row.timeout
		testing.expect(t, respond_owned(t, c, 10), "respond failed")
		testing.expect_value(t, c.deferred, 1)

		clear(&log.frames)
		testing.expect(t, send_deferred(c, credit = false), "send_deferred failed")
		_, held := c.streams[1]
		testing.expectf(t, held != row.expired, "timeout %v: stream held %v", row.timeout, held)
		testing.expectf(t, saw_frame(&log, .Rst_Stream, 1) == row.expired, "timeout %v: RST_STREAM %v", row.timeout, saw_frame(&log, .Rst_Stream, 1))
		if row.expired {
			testing.expect_value(t, log.rst_code, Error_Code.Cancel)
		}
		testing.expectf(t, released.calls == int(row.expired), "timeout %v: released %d times", row.timeout, released.calls)
		testing.expect_value(t, count_frames(&log, .Data), 0)
		// Scanned, as a frame that grants credit has it: still not before the deadline.
		testing.expect(t, send_deferred(c, credit = true), "send_deferred failed")
		_, held = c.streams[1]
		testing.expectf(t, held != row.expired, "timeout %v: stream held %v once scanned", row.timeout, held)

		conn_done(t, c, &track, "left body deadline", &log)
		// A body still left when the connection goes is released with it.
		testing.expect_value(t, released.calls, 1)
	}
}

/*
A stream whose body is left has no handler to retire it, so whatever ends it
from the peer's side retires it on the reader: RST_STREAM, and a DATA or HEADERS
frame on a stream the peer has ended (RFC 9113 5.1), each answered as before.
*/
@(test)
test_a_left_body_is_retired_by_the_peer_ending_its_stream :: proc(t: ^testing.T) {
	cancel := RST_CANCEL
	x := [1]u8{'x'}
	trailer := TRAILER
	Row :: struct {
		name:     string,
		type:     Frame_Type,
		flags:    u8,
		payload:  []u8,
		// The RST_STREAM this end sends in answer, if any.
		answered: bool,
	}
	rows := [?]Row {
		{name = "RST_STREAM", type = .Rst_Stream, payload = cancel[:], answered = false},
		{name = "DATA", type = .Data, payload = x[:], answered = true},
		{name = "HEADERS", type = .Headers, flags = FLAG_END_HEADERS | FLAG_END_STREAM, payload = trailer[:], answered = true},
	}
	for row in rows {
		track: mem.Tracking_Allocator
		allocator := track_allocations(&track)
		log: Frame_Log
		released: Released
		c := waiting_conn(t, &log, &released, allocator)
		c.write_timeout = REGRESSION_WAIT
		testing.expect(t, respond_owned(t, c, 10), "respond failed")
		testing.expect_value(t, c.deferred, 1)

		clear(&log.frames)
		ok := handle_frame(c, Frame_Header{length = len(row.payload), type = row.type, flags = row.flags, stream_id = 1}, row.payload)
		testing.expectf(t, ok, "%s: the connection failed", row.name)
		_, held := c.streams[1]
		testing.expectf(t, !held, "%s: the stream was not retired", row.name)
		testing.expectf(t, released.calls == 1, "%s: released %d times", row.name, released.calls)
		testing.expectf(t, saw_frame(&log, .Rst_Stream, 1) == row.answered, "%s: RST_STREAM sent %v", row.name, !row.answered)
		testing.expectf(t, c.deferred == 0, "%s: %d left bodies counted", row.name, c.deferred)

		conn_done(t, c, &track, row.name, &log)
	}
}

// Without `owned` the caller keeps its body, and `respond` waits on the window
// as it always has: nothing is left on the stream, and nothing released.
@(test)
test_a_body_without_owned_is_not_left :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	allocator := track_allocations(&track)
	log: Frame_Log
	released: Released
	c := waiting_conn(t, &log, &released, allocator)
	c.write_timeout = 0
	body := [4]u8{1, 2, 3, 4}
	testing.expect(t, !respond(c, 1, Response{status = 200, body = body[:]}), "respond sent a body no window had room for")
	testing.expect_value(t, c.deferred, 0)
	testing.expect_value(t, released.calls, 0)
	_, held := c.streams[1]
	testing.expect(t, !held, "respond left the stream behind")
	testing.expect_value(t, log.rst_code, Error_Code.Cancel)
	conn_done(t, c, &track, "body kept by the caller", &log)
}

/*
After the peer's GOAWAY a connection ends once its last stream is answered (RFC
9113 6.8), and a stream with a left body is not answered until the reader has
written it: the GOAWAY(NO_ERROR) that ends the connection follows that write.
*/
@(test)
test_a_left_body_holds_the_drain_until_it_is_written :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	allocator := track_allocations(&track)
	log: Frame_Log
	released: Released
	c := waiting_conn(t, &log, &released, allocator)
	c.write_timeout = REGRESSION_WAIT
	testing.expect(t, respond_owned(t, c, 10), "respond failed")

	clear(&log.frames)
	goaway_payload := [8]u8{0, 0, 0, 1, 0, 0, 0, 0}
	testing.expect(t, handle_frame(c, Frame_Header{length = 8, type = .Goaway}, goaway_payload[:]), "the peer's GOAWAY ended the connection with a body unsent")
	testing.expect(t, !saw_frame(&log, .Goaway), "GOAWAY went out with a body unsent")

	increment := [4]u8{0, 0, 1, 0}
	testing.expect(t, handle_frame(c, Frame_Header{length = 4, type = .Window_Update, stream_id = 1}, increment[:]), "a frame the case builds on was refused")
	testing.expect(t, send_deferred(c, credit = true), "send_deferred failed")
	bytes, ended := data_written(&log, 1)
	testing.expectf(t, bytes == 10 && ended, "%d bytes of DATA, ended %v", bytes, ended)
	testing.expect(t, saw_frame(&log, .Goaway), "no GOAWAY once the last stream was answered")
	testing.expect_value(t, log.goaway_code, Error_Code.No_Error)
	testing.expect_value(t, released.calls, 1)

	conn_done(t, c, &track, "drain behind a left body", &log)
}

/*
A shutdown's drain refuses only streams no handler was given. One whose answer
went out with its body left on the stream was acted on: it is named by the
GOAWAY and is not reset as REFUSED_STREAM, which RFC 9113 8.7 keeps for a
stream not processed at all.
*/
@(test)
test_a_drain_refuses_no_stream_with_its_body_left :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	allocator := track_allocations(&track)
	log: Frame_Log
	released: Released
	c := waiting_conn(t, &log, &released, allocator)
	c.write_timeout = REGRESSION_WAIT
	testing.expect(t, respond_owned(t, c, 10), "respond failed")
	// The premise: the body is left on the stream, which is no longer marked as
	// its handler's.
	testing.expect_value(t, c.deferred, 1)

	drain(c)

	testing.expect_value(t, count_frames(&log, .Goaway, 0), 1)
	testing.expect_value(t, log.goaway_code, Error_Code.No_Error)
	testing.expect_value(t, log.goaway_last, 1)
	testing.expect_value(t, count_frames(&log, .Rst_Stream, 1), 0)
	conn_done(t, c, &track, "drain with a left body", &log)
}
