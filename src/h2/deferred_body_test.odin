package h2

import "core:bytes"
import "core:mem"
import "core:sync"
import "core:sys/linux"
import "core:testing"
import "core:thread"
import "core:time"
import "elodin:loop"
import "elodin:testkit"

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

// What `Conn.release` was handed, and how many of `answer_owned`'s answers
// `respond` took.
@(private = "file")
Released :: struct {
	calls:     int,
	bytes:     int,
	responded: int,
}

@(private = "file")
count_release :: proc(c: ^Conn, owned: []u8) {
	r := cast(^Released)c.user
	r.calls += 1
	r.bytes += len(owned)
	delete(owned, c.allocator)
}

/*
A logged connection whose stream 1 has a request dispatched and is waiting on
an answer, with no window for one; false, with the case failed, where the
request was refused. The connection is the caller's either way.
*/
@(private = "file")
waiting_conn :: proc(t: ^testing.T, log: ^Frame_Log, released: ^Released, allocator: mem.Allocator, loc := #caller_location) -> (^Conn, bool) {
	c := logged_conn(log, destroying_handler, allocator)
	c.user = released
	c.release = count_release
	c.peer_initial_window = 0
	return c, open_request(t, c, 1, flags = FLAG_END_HEADERS | FLAG_END_STREAM, loc = loc)
}

// `respond` on stream 1 with a heap body of `n` bytes, the stream taking it over.
@(private = "file")
respond_owned :: proc(c: ^Conn, n: int) -> bool {
	owned := make([]u8, n, c.allocator)
	return respond(c, 1, Response{status = 200, body = owned, owned = owned})
}

@(test)
test_a_body_with_no_window_is_left_on_its_stream :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	allocator := track_allocations(&track)
	log: Frame_Log
	released: Released
	c, opened := waiting_conn(t, &log, &released, allocator)
	defer conn_done(t, c, &track, "left body written", &log)
	if !opened {
		return
	}
	c.write_timeout = REGRESSION_WAIT
	testing.expect(t, respond_owned(c, 10), "respond failed")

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
	testing.expect(t, handle_window_update(c, Frame_Header{length = WINDOW_UPDATE_SIZE, type = .Window_Update, stream_id = 1}, []u8{0, 0, 0, 4}), "a frame the case builds on was refused")
	testing.expect(t, send_deferred(c, credit = true), "send_deferred failed")
	bytes, ended := data_written(&log, 1)
	testing.expect_value(t, bytes, 4)
	testing.expect(t, !ended, "END_STREAM went out with the body unsent")
	testing.expect_value(t, released.calls, 0)

	// The rest: the body is through, the stream retired and its block released.
	clear(&log.frames)
	testing.expect(t, handle_window_update(c, Frame_Header{length = WINDOW_UPDATE_SIZE, type = .Window_Update, stream_id = 1}, []u8{0, 0, 1, 0}), "a frame the case builds on was refused")
	testing.expect(t, send_deferred(c, credit = true), "send_deferred failed")
	bytes, ended = data_written(&log, 1)
	testing.expect_value(t, bytes, 6)
	testing.expect(t, ended, "the last of the body did not end the stream")
	_, held = c.streams[1]
	testing.expect(t, !held, "the stream was not retired once its body was through")
	testing.expect_value(t, c.deferred, 0)
	testing.expect_value(t, released.calls, 1)
	testing.expect_value(t, released.bytes, 10)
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
	opened := [SETTING_SIZE]u8{0, u8(Setting.Initial_Window_Size), 0, 0, 1, 0}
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
		credit := build_frame(.Settings, 0, 0, opened[:])
		if row.conn_window == 0 {
			credit = bytes.concatenate({one_more_credit(1), one_more_credit(0)}, context.temp_allocator)
		}

		input := serve_input(shut_window(), build_frame(.Headers, FLAG_END_HEADERS | FLAG_END_STREAM, 1, request_block()), credit)
		defer delete(input)
		harness := serve_harness(input)
		defer serve_harness_destroy(&harness)
		c := owned_conn(IO{user = &harness, read = wire_read, write = serve_harness_write}, &released, allocator)
		defer conn_done(t, c, &track, row.name)
		c.send_window = row.conn_window

		serve(c)

		sent, ended := data_written(&harness, 1)
		testing.expectf(t, released.responded == 1, "%s: %d answers taken", row.name, released.responded)
		testing.expectf(t, sent == ANSWER_SIZE && ended, "%s: %d bytes of DATA, ended %v", row.name, sent, ended)
		testing.expectf(t, released.calls == 1, "%s: the block was released %d times", row.name, released.calls)
		testing.expectf(t, !saw_frame(&harness, .Goaway), "%s: GOAWAY %v", row.name, harness.goaway_code)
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
	ping := [PING_SIZE]u8{}
	trailing := build_frame(.Ping, 0, 0, ping[:])
	input := serve_input(
		shut_window(),
		build_frame(.Headers, FLAG_END_HEADERS | FLAG_END_STREAM, 1, request_block()),
		build_frame(.Goaway, 0, 0, goaway_payload(1)),
		one_more_credit(1),
		trailing,
	)
	defer delete(input)
	harness := serve_harness(input)
	defer serve_harness_destroy(&harness)
	c := owned_conn(IO{user = &harness, read = wire_read, write = serve_harness_write}, &released, allocator)
	defer conn_done(t, c, &track, "drain ended by a left body")

	serve(c)

	// The premise: the body went out through the drain, and the GOAWAY after it.
	testing.expect_value(t, released.responded, 1)
	sent, ended := data_written(&harness, 1)
	testing.expectf(t, sent == ANSWER_SIZE && ended, "%d bytes of DATA, ended %v", sent, ended)
	testing.expect(t, saw_frame(&harness, .Goaway), "no GOAWAY once the last stream was answered")
	testing.expect_value(t, harness.goaway_code, Error_Code.No_Error)
	testing.expectf(
		t,
		harness.pos == len(input) - len(trailing),
		"read %d bytes of %d: the frame after the drain ended was read",
		harness.pos,
		len(input),
	)
}

@(private = "file")
Stopping_Harness :: struct {
	// First, so `serve_harness_write` takes the struct for its harness.
	h:       Serve_Harness,
	// Set once `stop_at` bytes of the script have been read, as a shutdown would.
	stop:    bool,
	stop_at: int,
	// Unless 0, the one read that fails, as the shutdown's interrupt ends it,
	// once `fail_at` bytes have been read; it sets `stop` too.
	fail_at: int,
	failed:  bool,
}

@(private = "file")
stopping_read :: proc(user: rawptr, buf: []u8) -> (n: int, ok: bool) {
	s := cast(^Stopping_Harness)user
	buf := buf
	if s.fail_at > 0 && !s.failed {
		if s.h.pos == s.fail_at {
			s.failed = true
			sync.atomic_store(&s.stop, true)
			return 0, false
		}
		buf = buf[:min(len(buf), s.fail_at - s.h.pos)]
	}
	n, ok = wire_read(&s.h, buf)
	if s.h.pos >= s.stop_at {
		sync.atomic_store(&s.stop, true)
	}
	return
}

/*
A stream the shutdown's GOAWAY names may still complete (RFC 9113 6.8): a body
left on it for the peer's window goes out as the drain reads the peer's credit,
past a stream the peer opened after the GOAWAY, which is ignored. Once nothing is
left, nothing more is read.
*/
@(test)
test_a_drain_writes_a_left_body_as_credit_comes :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	allocator := track_allocations(&track)
	released: Released
	ping := [PING_SIZE]u8{}
	head := serve_input(
		shut_window(),
		build_frame(.Headers, FLAG_END_HEADERS | FLAG_END_STREAM, 1, request_block()),
		allocator = context.temp_allocator,
	)
	past := build_frame(.Headers, FLAG_END_HEADERS | FLAG_END_STREAM, 3, request_block())
	trailing := build_frame(.Ping, 0, 0, ping[:])
	// Off the temp allocator, which `serve` resets between frames.
	input := bytes.concatenate({head, past, one_more_credit(1), trailing})
	defer delete(input)
	sh := Stopping_Harness {
		h       = serve_harness(input),
		stop_at = len(head),
	}
	defer serve_harness_destroy(&sh.h)
	c := owned_conn(IO{user = &sh, read = stopping_read, write = serve_harness_write}, &released, allocator)
	defer conn_done(t, c, &track, "drain writing a left body")
	c.stop = &sh.stop

	serve(c)

	testing.expect(t, saw_frame(&sh.h, .Goaway), "no GOAWAY")
	testing.expect_value(t, sh.h.goaway_code, Error_Code.No_Error)
	testing.expect_value(t, sh.h.goaway_last, 1)
	testing.expect_value(t, released.responded, 1)
	sent, ended := data_written(&sh.h, 1)
	testing.expectf(t, sent == ANSWER_SIZE && ended, "%d bytes of DATA, ended %v", sent, ended)
	goaway_at, data_at := frame_index(&sh.h, .Goaway), frame_index(&sh.h, .Data, 1)
	testing.expectf(t, goaway_at >= 0 && data_at > goaway_at, "the body went out before the GOAWAY (frame %d, GOAWAY frame %d)", data_at, goaway_at)
	// Stream 3, answered, would have had a second block made and handed back.
	testing.expect_value(t, released.calls, 1)
	testing.expectf(
		t,
		sh.h.pos == len(input) - len(trailing),
		"read %d bytes of %d: want all but the frame after the body went out",
		sh.h.pos,
		len(input),
	)
}

/*
The shutdown's interrupt ends a read where it lands. At a frame's start the drain
reads on for credit; partway through a frame it reads nothing more, since what
follows is not a frame's start, and the body left goes unsent.
*/
@(test)
test_a_drain_reads_on_only_from_a_frames_start :: proc(t: ^testing.T) {
	Row :: struct {
		name:     string,
		// Bytes of the WINDOW_UPDATE read before the read that fails.
		cut_into: int,
		sent:     bool,
	}
	rows := [?]Row {
		{name = "at a frame's start", sent = true},
		{name = "partway through a frame header", cut_into = 4},
		{name = "partway through a payload", cut_into = FRAME_HEADER_SIZE + 2},
	}
	ping := [PING_SIZE]u8{}
	for row in rows {
		track: mem.Tracking_Allocator
		allocator := track_allocations(&track)
		released: Released
		head := serve_input(
			shut_window(),
			build_frame(.Headers, FLAG_END_HEADERS | FLAG_END_STREAM, 1, request_block()),
			allocator = context.temp_allocator,
		)
		trailing_len := FRAME_HEADER_SIZE + len(ping)
		// Off the temp allocator, which `serve` resets between frames.
		input := bytes.concatenate({head, one_more_credit(1), build_frame(.Ping, 0, 0, ping[:])})
		defer delete(input)
		sh := Stopping_Harness {
			h       = serve_harness(input),
			stop_at = len(input) + 1,
			fail_at = len(head) + row.cut_into,
		}
		defer serve_harness_destroy(&sh.h)
		c := owned_conn(IO{user = &sh, read = stopping_read, write = serve_harness_write}, &released, allocator)
		defer conn_done(t, c, &track, row.name)
		c.stop = &sh.stop

		serve(c)

		testing.expectf(t, sh.failed, "%s: the read never failed", row.name)
		testing.expectf(t, released.responded == 1, "%s: %d answers taken", row.name, released.responded)
		testing.expectf(t, saw_frame(&sh.h, .Goaway) && sh.h.goaway_last == 1, "%s: GOAWAY %v, last %d", row.name, saw_frame(&sh.h, .Goaway), sh.h.goaway_last)
		sent, ended := data_written(&sh.h, 1)
		testing.expectf(t, (sent == ANSWER_SIZE && ended) == row.sent, "%s: %d bytes of DATA, ended %v", row.name, sent, ended)
		want := len(input) - trailing_len if row.sent else sh.fail_at
		testing.expectf(t, sh.h.pos == want, "%s: read %d bytes, want %d", row.name, sh.h.pos, want)
	}
}

/*
A stream whose header block is still open when the drain refuses it is gone
before its CONTINUATION arrives. The block is still decoded, keeping HPACK in
step, for no stream, and the drain reads on to the credit for the left body.
*/
@(test)
test_a_drain_decodes_an_open_header_block_for_no_stream :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	allocator := track_allocations(&track)
	released: Released
	ping := [PING_SIZE]u8{}
	block := request_block()
	half := len(block) / 2
	head := serve_input(
		shut_window(),
		build_frame(.Headers, FLAG_END_HEADERS | FLAG_END_STREAM, 1, block),
		build_frame(.Headers, FLAG_END_STREAM, 3, block[:half]),
		allocator = context.temp_allocator,
	)
	trailing_len := FRAME_HEADER_SIZE + len(ping)
	// Off the temp allocator, which `serve` resets between frames.
	input := bytes.concatenate(
		{
			head,
			build_frame(.Continuation, FLAG_END_HEADERS, 3, block[half:]),
			one_more_credit(1),
			build_frame(.Ping, 0, 0, ping[:]),
		},
	)
	defer delete(input)
	sh := Stopping_Harness {
		h       = serve_harness(input),
		stop_at = len(head),
	}
	defer serve_harness_destroy(&sh.h)
	c := owned_conn(IO{user = &sh, read = stopping_read, write = serve_harness_write}, &released, allocator)
	defer conn_done(t, c, &track, "drain past an open header block")
	c.stop = &sh.stop

	serve(c)

	testing.expect_value(t, count_frames(&sh.h, .Rst_Stream, 3), 1)
	testing.expect_value(t, released.responded, 1)
	sent, ended := data_written(&sh.h, 1)
	testing.expectf(t, sent == ANSWER_SIZE && ended, "%d bytes of DATA, ended %v", sent, ended)
	testing.expect_value(t, released.calls, 1)
	testing.expectf(t, sh.h.pos == len(input) - trailing_len, "read %d bytes of %d", sh.h.pos, len(input))
}

// The stream a drain refuses with its header block open is not left as the block's.
@(test)
test_a_drain_leaves_no_open_header_block_on_a_stream_it_refused :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	allocator := track_allocations(&track)
	log: Frame_Log
	released: Released
	c, opened := waiting_conn(t, &log, &released, allocator)
	defer conn_done(t, c, &track, "drain refusing an open block", &log)
	if !opened {
		return
	}
	block := request_block()
	testing.expect(
		t,
		handle_headers(c, Frame_Header{length = len(block) / 2, type = .Headers, flags = FLAG_END_STREAM, stream_id = 3}, block[:len(block) / 2]),
		"a frame the case builds on was refused",
	)
	// The premise: stream 3's block is open, and its stream is the block's.
	testing.expect_value(t, c.continuation_on, 3)
	testing.expect(t, c.block_stream != nil && c.block_stream == c.streams[3], "stream 3 is not the open block's")

	drain(c)

	testing.expect_value(t, count_frames(&log, .Rst_Stream, 3), 1)
	testing.expect(t, c.block_stream == nil, "the open block still names the stream the drain refused")
	delete(c.header_block)
	c.header_block = nil
}

@(private = "file")
Counted_Log :: struct {
	using log: Frame_Log, // first, for `log_write`
	reads:     int,
}

@(private = "file")
counted_read :: proc(user: rawptr, buf: []u8) -> (n: int, ok: bool) {
	(^Counted_Log)(user).reads += 1
	return 0, false
}

/*
A drain allocates nothing, so no failed allocation leaves a stream parked below
the GOAWAY's last id unrefused, for the DATA that completes it to give it a
handler after the drain's last wait for them; and it still reads on for a body
left on a stream the GOAWAY names.
*/
@(test)
test_a_drain_refuses_and_reads_on_with_no_memory :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	allocator := track_allocations(&track)
	log: Counted_Log
	log.frames = make([dynamic]Frame_Header, 0, 8, allocator)
	released: Released
	c := make_conn(IO{user = &log, read = counted_read, write = log_write}, destroying_handler, &released, allocator)
	defer conn_done(t, c, &track, "drain with no memory", &log.log)
	c.release = count_release
	c.peer_initial_window = 0
	c.write_timeout = REGRESSION_WAIT
	// Stream 1 parked for its body, stream 3 answered with a body left on it.
	if !open_request(t, c, 1) || !open_request(t, c, 3, flags = FLAG_END_HEADERS | FLAG_END_STREAM) {
		return
	}
	owned := make([]u8, 10, c.allocator)
	if !testing.expect(t, respond(c, 3, Response{status = 200, body = owned, owned = owned}), "respond failed") ||
	   !testing.expect(t, has_deferred(c), "the premise: no body was left on stream 3") {
		return
	}

	f := testkit.Fail_Nth {
		backing = context.temp_allocator,
	}
	arm(&f, 1, max(int))
	{
		context.temp_allocator = testkit.fail_nth(&f)
		drain(c)
	}

	testing.expect_value(t, f.seen, 0)
	testing.expect_value(t, count_frames(&log.log, .Rst_Stream, 1), 1)
	testing.expect_value(t, log.rst_code, Error_Code.Refused_Stream)
	testing.expect_value(t, log.reads, 1)
}

/*
A drain takes every stream it may have to refuse into its list: MAX_CONCURRENT
parked, and one more refused at `open_request_stream` with its header block still
open. Each is reset REFUSED_STREAM under the one GOAWAY(NO_ERROR) and retired
(RFC 9113 6.8, 8.7): the resets are this end's, not frames the peer drew, so a
client within the concurrency it was told is not run past
MAX_CONTROL_FRAMES_PER_SECOND by them.
*/
@(test)
test_a_drain_holds_every_stream_it_refuses :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	allocator := track_allocations(&track)
	log: Frame_Log
	c := logged_conn(&log, destroying_handler, allocator)
	defer conn_done(t, c, &track, "drain at the stream limit", &log)
	for i in 0 ..< MAX_CONCURRENT {
		if !open_request(t, c, u32(2 * i + 1)) {
			return
		}
	}
	block := request_block()
	last := u32(2 * MAX_CONCURRENT + 1)
	if !testing.expect(t, handle_headers(c, Frame_Header{length = len(block) / 2, type = .Headers, stream_id = last}, block[:len(block) / 2]), "a frame the case builds on was refused") {
		return
	}
	// The premise: one stream more than MAX_CONCURRENT, the last refused and
	// its block's, none of them given to a handler.
	s, held := c.streams[last]
	if !testing.expect_value(t, len(c.streams), MAX_CONCURRENT + 1) ||
	   !testing.expect(t, held && s.refused && c.block_stream == s, "the last stream is not refused with its block open") ||
	   !testing.expect_value(t, count_frames(&log, .Rst_Stream), 0) {
		return
	}
	#assert(MAX_CONCURRENT + 1 > MAX_CONTROL_FRAMES_PER_SECOND, "the case needs more refusals than the control budget")

	drain(c)

	refused := count_frames(&log, .Rst_Stream)
	testing.expectf(t, refused == MAX_CONCURRENT + 1, "%d of %d streams refused", refused, MAX_CONCURRENT + 1)
	testing.expect_value(t, log.rst_code, Error_Code.Refused_Stream)
	testing.expect_value(t, count_frames(&log, .Goaway), 1)
	testing.expect_value(t, log.goaway_code, Error_Code.No_Error)
	testing.expect_value(t, len(c.streams), 0)
	testing.expect(t, c.block_stream == nil, "the open block still names a stream the drain refused")
	delete(c.header_block)
	c.header_block = nil
}

/*
A write refused partway through a drain's resets ends the connection, but every
stream it refuses is still retired: one parked below the GOAWAY's last id and
left in the table would be given a handler by the DATA that completes it, after
the drain's last wait for handlers.
*/
@(test)
test_a_drain_retires_every_stream_past_a_refused_write :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	allocator := track_allocations(&track)
	// The GOAWAY and one reset go out; the next write is refused.
	w := Refusing_Writer {
		allowed = 2,
	}
	requests: Request_Log
	c := make_conn(IO{user = &w, read = no_read, write = refusing_write}, counting_handler, &requests, allocator)
	defer conn_done(t, c, &track, "drain past a refused write")
	// Streams 1, 3 and 5 parked for their bodies, below stream 7, which was given
	// a handler and so is the last id the GOAWAY names. With one reset written
	// and the next refused, a third is the one a drain that stopped at the
	// refused write would leave.
	if !open_request(t, c, 1) || !open_request(t, c, 3) || !open_request(t, c, 5) ||
	   !open_request(t, c, 7, flags = FLAG_END_HEADERS | FLAG_END_STREAM) ||
	   !testing.expect_value(t, requests.dispatched, 1) {
		return
	}

	drain(c)

	testing.expect_value(t, w.refused, 1)
	testing.expect(t, sync.atomic_load(&c.closed), "the refused write did not close the connection")
	for id in ([]u32{1, 3, 5}) {
		_, held := c.streams[id]
		testing.expectf(t, !held, "stream %d, which the drain refused, is still held", id)
	}
	// The DATA a drain reads on for, ending each stream a reset may not have.
	// Each is probed: on the closed connection a frame's answer is refused, and
	// what counts is that no stream is given a handler.
	for id in ([]u32{1, 3, 5}) {
		_ = handle_frame(c, Frame_Header{type = .Data, flags = FLAG_END_STREAM, stream_id = id}, nil) // lint:allow its answer is refused on the closed connection
	}
	testing.expect_value(t, requests.dispatched, 1)
}

/*
A connection error in a frame the drain reads is said with a second GOAWAY
carrying its code, under the last stream id the first named (RFC 9113 5.4.1,
6.8): one `read_frame` refuses, and one `handle_frame` finds.
*/
@(test)
test_a_drain_says_a_connection_error_with_its_code :: proc(t: ^testing.T) {
	// A frame header announcing more than the frame size this end allows.
	oversized := [FRAME_HEADER_SIZE]u8{0xff, 0xff, 0xff, u8(Frame_Type.Ping), 0, 0, 0, 0, 0}
	cancel := RST_CANCEL
	Row :: struct {
		name: string,
		code: Error_Code,
	}
	rows := [?]Row{{name = "an oversized frame", code = .Frame_Size_Error}, {name = "RST_STREAM on an idle stream", code = .Protocol_Error}}
	for row in rows {
		track: mem.Tracking_Allocator
		allocator := track_allocations(&track)
		released: Released
		head := serve_input(
			shut_window(),
			build_frame(.Headers, FLAG_END_HEADERS | FLAG_END_STREAM, 1, request_block()),
			allocator = context.temp_allocator,
		)
		bad := oversized[:] if row.code == .Frame_Size_Error else build_frame(.Rst_Stream, 0, 7, cancel[:])
		input := bytes.concatenate({head, bad})
		defer delete(input)
		sh := Stopping_Harness {
			h       = serve_harness(input),
			stop_at = len(head),
		}
		defer serve_harness_destroy(&sh.h)
		c := owned_conn(IO{user = &sh, read = stopping_read, write = serve_harness_write}, &released, allocator)
		defer conn_done(t, c, &track, row.name)
		c.stop = &sh.stop

		serve(c)

		goaways := count_frames(&sh.h, .Goaway)
		testing.expectf(t, released.responded == 1, "%s: %d answers taken", row.name, released.responded)
		testing.expectf(t, goaways == 2, "%s: %d GOAWAYs", row.name, goaways)
		testing.expectf(t, sh.h.goaway_code == row.code, "%s: the last GOAWAY said %v", row.name, sh.h.goaway_code)
		testing.expectf(t, sh.h.goaway_last == 1, "%s: the last GOAWAY named stream %d", row.name, sh.h.goaway_last)
		testing.expectf(t, sh.h.pos == len(input), "%s: read %d bytes of %d", row.name, sh.h.pos, len(input))
	}
}

@(private = "file")
Socket_Serve :: struct {
	c:       ^Conn,
	fd:      linux.Fd,
	self:    loop.Handle,
	go_on:   loop.Sema,
	done:    sync.Sema,
	read:    int,
	// Set, with the shutdown's interrupt sent to the reader while it is busy,
	// once `stop_at` bytes have been read.
	stop:    bool,
	stop_at: int,
}

// Reads the socket on the reader's loop, as the server's transports do.
@(private = "file")
socket_serve_read :: proc(user: rawptr, buf: []u8) -> (n: int, ok: bool) {
	s := cast(^Socket_Serve)user
	for {
		got, err := linux.read(s.fd, buf)
		if err == .NONE && got > 0 {
			n = got
			break
		}
		if err != .EAGAIN || loop.wait_fd(s.fd, {.In}, time.tick_add(loop.tick_now(), REGRESSION_WAIT)) != .Ready {
			return 0, false
		}
	}
	s.read += n
	if s.read >= s.stop_at && !sync.atomic_load(&s.stop) {
		sync.atomic_store(&s.stop, true)
		loop.interrupt(s.self, s.fd)
	}
	return n, true
}

@(private = "file")
socket_serve_write :: proc(user: rawptr, buf: []u8) -> bool {
	s := cast(^Socket_Serve)user
	for sent := 0; sent < len(buf); {
		n, err := linux.write(s.fd, buf[sent:])
		if err != .NONE {
			return false
		}
		sent += n
	}
	return true
}

/*
Reads `fd` into `got` until a frame of type `until` is among what it holds, or
with none, to the end of the stream. False short of that: at the end of the
stream, a failed read, or once `REGRESSION_WAIT` has run out.
*/
@(private = "file")
read_frames :: proc(fd: linux.Fd, got: ^[dynamic]u8, until: Maybe(Frame_Type) = nil) -> bool {
	deadline := deadline_in(REGRESSION_WAIT)
	type, wanted := until.?
	for {
		pos := 0
		for fh in next_frame(got[:], &pos) {
			if wanted && fh.type == type {
				return true
			}
		}
		if loop.wait_fd(fd, {.In}, deadline) != .Ready {
			return false
		}
		buf: [256]u8
		n, err := linux.read(fd, buf[:])
		if err != .NONE {
			return false
		}
		if n == 0 {
			return !wanted
		}
		append(got, ..buf[:n])
	}
}

/*
The shutdown's interrupt is for the read that brought the stop, and ends none of
the drain's: with one kept for a reader that saw the stop while busy, the drain
still waits for the peer's credit and writes the left body.
*/
@(test)
test_a_drain_reads_credit_past_the_shutdown_interrupt :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	allocator := track_allocations(&track)
	fds: [2]linux.Fd
	if !testing.expect(t, linux.socketpair(.UNIX, .STREAM, .HOPOPT, &fds) == .NONE, "no socket pair") {
		return
	}
	defer linux.close(fds[0])
	defer linux.close(fds[1])
	flags, ferr := linux.fcntl(fds[0], linux.F_GETFL)
	if !testing.expect_value(t, ferr, linux.Errno.NONE) || !testing.expect_value(t, linux.fcntl(fds[0], linux.F_SETFL, flags + {.NONBLOCK}), linux.Errno.NONE) {
		return
	}
	head := serve_input(shut_window(), build_frame(.Headers, FLAG_END_HEADERS | FLAG_END_STREAM, 1, request_block()))
	defer delete(head)
	if !testing.expect(t, socket_serve_write(&Socket_Serve{fd = fds[1]}, head), "cannot send the request") {
		return
	}

	l, made := loop.make_loop()
	if !testing.expect(t, made, "no loop") {
		return
	}
	th := loop.spawn_thread(l, loop.run, context)
	if !testing.expect(t, th != nil, "no loop thread") {
		loop.destroy(l)
		return
	}
	defer {
		loop.stop(l)
		thread.join(th)
		thread.destroy(th)
		loop.destroy(l)
	}

	released: Released
	s := Socket_Serve {
		fd      = fds[0],
		stop_at = len(head),
	}
	c := owned_conn(IO{user = &s, read = socket_serve_read, write = socket_serve_write}, &released, allocator)
	c.stop = &s.stop
	s.c = c
	h, spawned := loop.spawn(l, proc(data: rawptr) {
		s := (^Socket_Serve)(data)
		// Its handle known before it reads, for the interrupt.
		if loop.sema_wait_with_timeout(&s.go_on, REGRESSION_WAIT) {
			serve(s.c)
		}
		sync.sema_post(&s.done)
	}, &s)
	if !testing.expect(t, spawned, "no fiber") {
		conn_done(t, c, &track, "drain past the interrupt")
		return
	}
	s.self = h
	loop.sema_post(&s.go_on)

	got := make([dynamic]u8, allocator)
	if testing.expect(t, read_frames(fds[1], &got, Frame_Type.Goaway), "no GOAWAY") {
		credit := one_more_credit(1)
		testing.expect(t, socket_serve_write(&Socket_Serve{fd = fds[1]}, credit), "cannot send the credit")
	}
	if !testing.expect(t, sync.sema_wait_with_timeout(&s.done, REGRESSION_WAIT), "serve never returned") {
		// Still the fiber's, so neither is given back.
		return
	}
	// Everything `serve` wrote, to the end of the stream.
	testing.expect_value(t, linux.shutdown(fds[0], .WR), linux.Errno.NONE)
	testing.expect(t, read_frames(fds[1], &got), "cannot read what serve wrote")
	log: Frame_Log
	pos := 0
	log_frames(&log, got[:], &pos)
	sent, ended := data_written(&log, 1)
	testing.expectf(t, released.responded == 1, "%d answers taken", released.responded)
	testing.expectf(t, sent == ANSWER_SIZE && ended, "%d bytes of DATA, ended %v", sent, ended)
	delete(log.frames)
	delete(got)
	conn_done(t, c, &track, "drain past the interrupt")
}

@(private = "file")
ANSWER_SIZE :: 100

// Answers inline with an owned body, on the reader, as a handler with no loop does.
@(private = "file")
answer_owned :: proc(c: ^Conn, req: ^Request) {
	id := req.stream_id
	request_destroy(c, req)
	owned := make([]u8, ANSWER_SIZE, c.allocator)
	if respond(c, id, Response{status = 200, body = owned, owned = owned}) {
		(cast(^Released)c.user).responded += 1
	}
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
		c, opened := waiting_conn(t, &log, &released, allocator)
		if !opened {
			conn_done(t, c, &track, "left body deadline", &log)
			return
		}
		c.write_timeout = row.timeout
		testing.expect(t, respond_owned(c, 10), "respond failed")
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
frame on a stream the peer has ended (RFC 9113 5.1), each answered as on any
other stream.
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
		c, opened := waiting_conn(t, &log, &released, allocator)
		defer conn_done(t, c, &track, row.name, &log)
		if !opened {
			return
		}
		c.write_timeout = REGRESSION_WAIT
		testing.expect(t, respond_owned(c, 10), "respond failed")
		testing.expect_value(t, c.deferred, 1)

		clear(&log.frames)
		ok := handle_frame(c, Frame_Header{length = len(row.payload), type = row.type, flags = row.flags, stream_id = 1}, row.payload)
		testing.expectf(t, ok, "%s: the connection failed", row.name)
		_, held := c.streams[1]
		testing.expectf(t, !held, "%s: the stream was not retired", row.name)
		testing.expectf(t, released.calls == 1, "%s: released %d times", row.name, released.calls)
		testing.expectf(t, saw_frame(&log, .Rst_Stream, 1) == row.answered, "%s: RST_STREAM sent %v", row.name, !row.answered)
		testing.expectf(t, c.deferred == 0, "%s: %d left bodies counted", row.name, c.deferred)
	}
}

// Without `owned` the caller keeps its body and `respond` waits on the window:
// nothing is left on the stream, and nothing released.
@(test)
test_a_body_without_owned_is_not_left :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	allocator := track_allocations(&track)
	log: Frame_Log
	released: Released
	c, opened := waiting_conn(t, &log, &released, allocator)
	defer conn_done(t, c, &track, "body kept by the caller", &log)
	if !opened {
		return
	}
	c.write_timeout = 0
	body := [4]u8{1, 2, 3, 4}
	testing.expect(t, !respond(c, 1, Response{status = 200, body = body[:]}), "respond sent a body no window had room for")
	testing.expect_value(t, c.deferred, 0)
	testing.expect_value(t, released.calls, 0)
	_, held := c.streams[1]
	testing.expect(t, !held, "respond left the stream behind")
	testing.expect_value(t, log.rst_code, Error_Code.Cancel)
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
	c, opened := waiting_conn(t, &log, &released, allocator)
	defer conn_done(t, c, &track, "drain behind a left body", &log)
	if !opened {
		return
	}
	c.write_timeout = REGRESSION_WAIT
	testing.expect(t, respond_owned(c, 10), "respond failed")

	clear(&log.frames)
	goaway := goaway_payload(1)
	testing.expect(t, handle_frame(c, Frame_Header{length = len(goaway), type = .Goaway}, goaway), "the peer's GOAWAY ended the connection with a body unsent")
	testing.expect(t, !saw_frame(&log, .Goaway), "GOAWAY went out with a body unsent")

	testing.expect(t, handle_frame(c, Frame_Header{length = WINDOW_UPDATE_SIZE, type = .Window_Update, stream_id = 1}, one_more_credit(1)[FRAME_HEADER_SIZE:]), "a frame the case builds on was refused")
	testing.expect(t, send_deferred(c, credit = true), "send_deferred failed")
	bytes, ended := data_written(&log, 1)
	testing.expectf(t, bytes == 10 && ended, "%d bytes of DATA, ended %v", bytes, ended)
	testing.expect(t, saw_frame(&log, .Goaway), "no GOAWAY once the last stream was answered")
	testing.expect_value(t, log.goaway_code, Error_Code.No_Error)
	testing.expect_value(t, released.calls, 1)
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
	c, opened := waiting_conn(t, &log, &released, allocator)
	defer conn_done(t, c, &track, "drain with a left body", &log)
	if !opened {
		return
	}
	c.write_timeout = REGRESSION_WAIT
	testing.expect(t, respond_owned(c, 10), "respond failed")
	// The premise: the body is left on the stream, which is not marked as its
	// handler's.
	testing.expect_value(t, c.deferred, 1)

	drain(c)

	testing.expect_value(t, count_frames(&log, .Goaway, 0), 1)
	testing.expect_value(t, log.goaway_code, Error_Code.No_Error)
	testing.expect_value(t, log.goaway_last, 1)
	testing.expect_value(t, count_frames(&log, .Rst_Stream, 1), 0)
}

// A connection answering with `answer_owned`, counting releases in `released`,
// its writes held to `REGRESSION_WAIT`.
@(private = "file")
owned_conn :: proc(io: IO, released: ^Released, allocator: mem.Allocator) -> ^Conn {
	c := make_conn(io, answer_owned, released, allocator)
	c.release = count_release
	c.write_timeout = REGRESSION_WAIT
	return c
}

// A SETTINGS frame shutting the initial window: no stream may send DATA.
@(private = "file")
shut_window :: proc() -> []u8 {
	return build_frame(.Settings, 0, 0, {0, u8(Setting.Initial_Window_Size), 0, 0, 0, 0})
}

// A WINDOW_UPDATE granting `stream_id`, or the connection at 0, 256 bytes more.
@(private = "file")
one_more_credit :: proc(stream_id: u32) -> []u8 {
	return build_frame(.Window_Update, 0, stream_id, {0, 0, 1, 0})
}
