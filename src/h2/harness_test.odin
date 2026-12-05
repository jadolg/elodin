package h2

import "core:bytes"
import "core:mem"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:time"

import "elodin:loop"
import "elodin:testkit"

/*
Fixtures shared by the server and client tests: the leak tracker, the IOs a
case drives a connection through and the logs of what it writes back, and the
frames and payloads a case builds its input from.
*/

// Starts tracking into `track`. The tracker is destroyed at the end of the
// caller's scope; `testkit.expect_no_leaks` is still the caller's to place.
@(private, deferred_in = untrack_allocations)
track_allocations :: proc(track: ^mem.Tracking_Allocator) -> mem.Allocator {
	mem.tracking_allocator_init(track, context.allocator)
	return mem.tracking_allocator(track)
}

@(private)
untrack_allocations :: proc(track: ^mem.Tracking_Allocator) {
	mem.tracking_allocator_destroy(track)
}

// RFC 7541 C.3.1: GET http / www.example.com, four fields.
@(private)
REQUEST_BLOCK :: "828684410f7777772e6578616d706c652e636f6d"

@(private)
request_block :: proc() -> []u8 {
	return testkit.unhex(REQUEST_BLOCK)
}

// Opens stream `id` on `c` with `REQUEST_BLOCK`, as a frame a case builds on;
// false, with the case failed, where `c` refused it.
@(private)
open_request :: proc(t: ^testing.T, c: ^Conn, id: u32, flags: u8 = FLAG_END_HEADERS, loc := #caller_location) -> bool {
	block := request_block()
	opened := handle_headers(c, Frame_Header{length = len(block), type = .Headers, flags = flags, stream_id = id}, block)
	return testing.expectf(t, opened, "stream %d, a frame the case builds on, was refused", id, loc = loc)
}

@(private)
no_read :: proc(user: rawptr, buf: []u8) -> (n: int, ok: bool) {
	return 0, false
}

@(private)
discard_write :: proc(user: rawptr, buf: []u8) -> bool {
	return true
}

// Lets `allowed` writes through, then refuses every one and counts it: a
// transport whose peer went away.
@(private)
Refusing_Writer :: struct {
	allowed: int,
	refused: int,
}

@(private)
refusing_write :: proc(user: rawptr, buf: []u8) -> bool {
	w := cast(^Refusing_Writer)user
	if sync.atomic_sub(&w.allowed, 1) > 0 {
		return true
	}
	sync.atomic_add(&w.refused, 1)
	return false
}

@(private)
Frame_Log :: struct {
	frames:      [dynamic]Frame_Header,
	// Sum of the connection WINDOW_UPDATE increments written.
	credit:      int,
	// Error code and last stream id of the last GOAWAY written.
	goaway_code: Error_Code,
	goaway_last: u32,
	// Error code of the last RST_STREAM written.
	rst_code:    Error_Code,
	// Posted for each HEADERS written, for a test on another thread to wait on.
	headers:     sync.Sema,
}

// The whole frame at `pos^` in `buf` and its body, moving `pos` past it; false at
// the end, or at a frame whose body has not all arrived.
@(private)
next_frame :: proc(buf: []u8, pos: ^int) -> (h: Frame_Header, body: []u8, ok: bool) {
	if pos^ + FRAME_HEADER_SIZE > len(buf) {
		return
	}
	h = parse_frame_header(buf[pos^:]) or_return
	end := pos^ + FRAME_HEADER_SIZE + h.length
	if end > len(buf) {
		return h, nil, false
	}
	body = buf[pos^ + FRAME_HEADER_SIZE:end]
	pos^ = end
	return h, body, true
}

// The bytes of a client's preface at the head of `buf`: none where it does not
// lead with one.
@(private)
skip_preface :: proc(buf: []u8) -> int {
	return len(PREFACE) if len(buf) >= len(PREFACE) && string(buf[:len(PREFACE)]) == PREFACE else 0
}

/*
Logs each whole frame in `buf` from `pos^`, moving `pos` past it, and stops at
the first frame whose body has not all arrived. At the head of `buf` a client's
preface, which is not a frame, is stepped over. A GOAWAY too short to hold its
last stream and code is not logged, so a test never counts one whose meaning is
unknown.
*/
@(private)
log_frames :: proc(log: ^Frame_Log, buf: []u8, pos: ^int) {
	if pos^ == 0 {
		pos^ = skip_preface(buf)
	}
	for h, body in next_frame(buf, pos) {
		if h.type == .Goaway && len(body) < GOAWAY_FIXED_SIZE {
			continue
		}
		append(&log.frames, h)
		if h.type == .Headers {
			sync.sema_post(&log.headers)
		}
		if h.type == .Window_Update && h.stream_id == 0 && len(body) == WINDOW_UPDATE_SIZE {
			log.credit += int(read_u32(body))
		}
		if h.type == .Goaway {
			log.goaway_code = Error_Code(read_u32(body[GOAWAY_CODE_AT:]))
			log.goaway_last = read_u32(body)
		}
		if h.type == .Rst_Stream && len(body) >= RST_STREAM_SIZE {
			log.rst_code = Error_Code(read_u32(body))
		}
	}
}

// Logs every frame written, each write holding whole frames.
@(private)
log_write :: proc(user: rawptr, buf: []u8) -> bool {
	log := cast(^Frame_Log)user
	if log == nil {
		return true
	}
	pos := 0
	log_frames(log, buf, &pos)
	return true
}

// Frames of `type` written, on `stream_id` or on any stream, that carry every
// flag in `flags`.
@(private)
count_frames :: proc(log: ^Frame_Log, type: Frame_Type, stream_id: Maybe(u32) = nil, flags: u8 = 0) -> int {
	n := 0
	id, one := stream_id.?
	for f in log.frames {
		if f.type == type && (!one || f.stream_id == id) && f.flags & flags == flags {
			n += 1
		}
	}
	return n
}

// Where in `log.frames` the first frame of `type`, on `stream_id` or on any
// stream, was written; -1 where none was.
@(private)
frame_index :: proc(log: ^Frame_Log, type: Frame_Type, stream_id: Maybe(u32) = nil) -> int {
	id, one := stream_id.?
	for f, i in log.frames {
		if f.type == type && (!one || f.stream_id == id) {
			return i
		}
	}
	return -1
}

// Bytes of DATA written on `stream_id`, and whether the last of them ended it.
@(private)
data_written :: proc(log: ^Frame_Log, stream_id: u32) -> (sent: int, ended: bool) {
	for f in log.frames {
		if f.type == .Data && f.stream_id == stream_id {
			sent += f.length
			ended = f.flags & FLAG_END_STREAM != 0
		}
	}
	return
}

@(test)
test_count_frames_keeps_to_the_stream_asked_for :: proc(t: ^testing.T) {
	log := Frame_Log {
		frames = make([dynamic]Frame_Header, 0, 4, context.temp_allocator),
	}
	append(&log.frames, Frame_Header{type = .Rst_Stream, stream_id = 1})
	append(&log.frames, Frame_Header{type = .Rst_Stream, stream_id = 3})
	append(&log.frames, Frame_Header{type = .Data, stream_id = 3})
	append(&log.frames, Frame_Header{type = .Ping})
	append(&log.frames, Frame_Header{type = .Ping, flags = FLAG_ACK})
	testing.expect_value(t, count_frames(&log, .Rst_Stream), 2)
	testing.expect_value(t, count_frames(&log, .Rst_Stream, 1), 1)
	testing.expect_value(t, count_frames(&log, .Rst_Stream, 5), 0)
	testing.expect_value(t, count_frames(&log, .Data, 1), 0)
	testing.expect_value(t, count_frames(&log, .Ping), 2)
	testing.expect_value(t, count_frames(&log, .Ping, flags = FLAG_ACK), 1)
	free_all(context.temp_allocator)
}

@(private)
saw_frame :: proc(log: ^Frame_Log, type: Frame_Type, stream_id: Maybe(u32) = nil) -> bool {
	return count_frames(log, type, stream_id) > 0
}

// A server connection on `handler` whose writes go to `log`.
@(private)
logged_conn :: proc(log: ^Frame_Log, handler: Handler, allocator: mem.Allocator) -> ^Conn {
	log.frames = make([dynamic]Frame_Header, 0, 8, allocator)
	return make_conn(IO{user = log, read = no_read, write = log_write}, handler, nil, allocator)
}

// A client whose writes go to `log`. Nothing is ever read.
@(private)
logged_client :: proc(log: ^Frame_Log, allocator := context.allocator) -> ^Client {
	log.frames = make([dynamic]Frame_Header, 0, 8, allocator)
	return client_make(IO{user = log, read = no_read, write = log_write}, allocator)
}

@(private)
Header_Log :: struct {
	block: [dynamic]u8,
}

// Keeps the header block of the first HEADERS frame written.
@(private)
log_headers :: proc(user: rawptr, buf: []u8) -> bool {
	log := cast(^Header_Log)user
	pos := skip_preface(buf)
	for h, body in next_frame(buf, &pos) {
		if h.type == .Headers && len(log.block) == 0 {
			append(&log.block, ..body)
		}
	}
	return true
}

// The fields of the logged header block, decoded in the temp allocator.
@(private)
logged_headers :: proc(log: ^Header_Log) -> ([]Header_Field, Hpack_Error) {
	table: Dynamic_Table
	dynamic_table_init(&table, DEFAULT_HEADER_TABLE_SIZE, context.temp_allocator)
	return decode(&table, log.block[:], context.temp_allocator)
}

// The value of `name` in the logged header block; "" when it is absent.
@(private)
logged_field :: proc(log: ^Header_Log, name: string) -> (value: string, err: Hpack_Error) {
	headers := logged_headers(log) or_return
	for f in headers {
		if f.name == name {
			return f.value, .None
		}
	}
	return "", .None
}

// Ends a tracked server test: the log, the connection, then the leak check.
@(private)
conn_done :: proc(t: ^testing.T, c: ^Conn, track: ^mem.Tracking_Allocator, what: string, log: ^Frame_Log = nil, loc := #caller_location) {
	if log != nil {
		delete(log.frames)
	}
	conn_unref(c)
	free_all(context.temp_allocator)
	testkit.expect_no_leaks(t, track, what, loc = loc)
}

// Ends a tracked client test: the log, the client, then the leak check.
@(private)
client_done :: proc(t: ^testing.T, c: ^Client, track: ^mem.Tracking_Allocator, what: string, log: ^Frame_Log = nil, loc := #caller_location) {
	if log != nil {
		delete(log.frames)
	}
	client_unref(c)
	free_all(context.temp_allocator)
	testkit.expect_no_leaks(t, track, what, loc = loc)
}

/*
Waits for `n` waiters to be parked on `c`: a thread in `cond_wait` is on its
list from before it lets its lock go until it is woken. False after five
seconds.
*/
@(private)
wait_for_waiter :: proc(c: ^loop.Cond, n := 1) -> bool {
	deadline := time.tick_add(time.tick_now(), 5 * time.Second)
	for time.tick_diff(time.tick_now(), deadline) > 0 {
		sync.mutex_lock(&c.mu)
		parked := 0
		for w := c.waiters.head; w != nil; w = w.next {
			parked += 1
		}
		sync.mutex_unlock(&c.mu)
		if parked >= n {
			return true
		}
		time.sleep(time.Millisecond) // lint:allow the poll's interval; the deadline above bounds it, and a waiter parking posts nothing
	}
	return false
}

// Bytes for a reader to read, as the wire would hand them over.
@(private)
Wire :: struct {
	bytes: []u8,
	pos:   int,
}

@(private)
wire_read :: proc(user: rawptr, buf: []u8) -> (n: int, ok: bool) {
	w := cast(^Wire)user
	n = copy(buf, w.bytes[w.pos:])
	w.pos += n
	// An empty read is not the end of the script while bytes remain.
	return n, n > 0 || (len(buf) == 0 && w.pos < len(w.bytes))
}

/*
Drives a connection end to end: `wire_read` reads it a script, and
`serve_harness_write` logs the frames it writes back. With `write` set, each
write goes to it first, handed `user`, and one it refuses is not logged.
*/
@(private)
Serve_Harness :: struct {
	// First, so `wire_read` takes the harness for its `Wire`.
	using wire: Wire,
	using log:  Frame_Log,
	// Every byte written, so a frame split across writes is logged once whole.
	written:    [dynamic]u8,
	// How much of `written` is logged.
	logged:     int,
	write:      proc(user: rawptr, buf: []u8) -> bool,
	user:       rawptr,
}

// A harness with `input` for its script; `serve_harness_destroy` frees its log.
@(private)
serve_harness :: proc(input: []u8) -> Serve_Harness {
	return Serve_Harness{wire = {bytes = input}, log = {frames = make([dynamic]Frame_Header, 0, 8)}, written = make([dynamic]u8, 0, 256)}
}

@(private)
serve_harness_destroy :: proc(h: ^Serve_Harness) {
	delete(h.frames)
	delete(h.written)
}

@(private)
serve_harness_write :: proc(user: rawptr, buf: []u8) -> bool {
	h := cast(^Serve_Harness)user
	if h.write != nil && !h.write(h.user, buf) {
		return false
	}
	append(&h.written, ..buf)
	log_frames(&h.log, h.written[:], &h.logged)
	return true
}

// `PREFACE`, then `frames`, end to end on `allocator`: a script for `serve`,
// which resets the temp allocator between frames.
@(private)
serve_input :: proc(frames: ..[]u8, allocator := context.allocator) -> []u8 {
	parts := make([dynamic][]u8, 0, len(frames) + 1, context.temp_allocator)
	append(&parts, transmute([]u8)string(PREFACE))
	append(&parts, ..frames)
	return bytes.concatenate(parts[:], allocator)
}

/*
Records what a connection wrote back and how many requests reached the handler,
which together say whether a header list was served or turned away.
*/
@(private)
Request_Log :: struct {
	rsts:       int,
	rst_code:   Error_Code,
	goaway:     bool,
	dispatched: int,
	// The last dispatched request's, cloned onto the temporary allocator.
	authority:  string,
	body:       string,
}

@(private)
request_log_write :: proc(user: rawptr, buf: []u8) -> bool {
	log := cast(^Request_Log)user
	if log == nil {
		return true
	}
	pos := 0
	for h, body in next_frame(buf, &pos) {
		#partial switch h.type {
		case .Rst_Stream:
			if len(body) >= RST_STREAM_SIZE {
				log.rsts += 1
				log.rst_code = Error_Code(read_u32(body))
			}
		case .Goaway:
			log.goaway = true
		}
	}
	return true
}

@(private)
counting_handler :: proc(conn: ^Conn, req: ^Request) {
	log := cast(^Request_Log)conn.user
	if log != nil {
		log.dispatched += 1
		log.authority = strings.clone(req.authority, context.temp_allocator)
		log.body = strings.clone(string(req.body), context.temp_allocator)
	}
	request_destroy(conn, req)
}

/*
A stream this end opened as `id`, with its body and window as client_request
would leave them.
*/
@(private)
open_test_stream :: proc(c: ^Client, id: u32, allocator: mem.Allocator) -> ^Client_Stream {
	s := new(Client_Stream, allocator)
	s.id = id
	s.send_window = c.peer_initial_window
	s.body = make([dynamic]u8, 0, 8, allocator)
	c.streams[id] = s
	c.next_stream_id = id + 2
	return s
}

// Posts `headers` and `data` as each kind of frame goes out, for a test on
// another thread to wait on.
@(private)
Frame_Signal :: struct {
	headers: sync.Sema,
	data:    sync.Sema,
}

@(private)
signal_write :: proc(user: rawptr, buf: []u8) -> bool {
	sig := cast(^Frame_Signal)user
	if h, ok := parse_frame_header(buf); ok {
		#partial switch h.type {
		case .Headers:
			sync.sema_post(&sig.headers)
		case .Data:
			sync.sema_post(&sig.data)
		}
	}
	return true
}

// Hands every request to `backing`, but holds the `block_at`th until `release`
// is posted, and then refuses it, posting `reached` first.
@(private)
Gate :: struct {
	backing:  mem.Allocator,
	seen:     int,
	block_at: int,
	reached:  sync.Sema,
	release:  sync.Sema,
}

@(private)
gate_proc :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	loc := #caller_location,
) -> (
	[]byte,
	mem.Allocator_Error,
) {
	g := cast(^Gate)data
	#partial switch mode {
	case .Alloc, .Alloc_Non_Zeroed, .Resize, .Resize_Non_Zeroed:
		g.seen += 1
		if g.seen == g.block_at {
			sync.sema_post(&g.reached)
			sync.sema_wait(&g.release)
			return nil, .Out_Of_Memory
		}
	}
	return g.backing.procedure(g.backing.data, mode, size, alignment, old_memory, old_size, loc)
}

// One frame, header and payload, in the temp allocator.
@(private)
frame_bytes :: proc(type: Frame_Type, flags: u8, stream_id: u32, payload: []u8) -> []u8 {
	out := make([dynamic]u8, 0, FRAME_HEADER_SIZE + len(payload), context.temp_allocator)
	write_frame_header(&out, len(payload), type, flags, stream_id)
	append(&out, ..payload)
	return out[:]
}

// Marks `c` closed and wakes every response parked on it, as a connection going
// away does, so a test's join cannot hang on a wait it already failed.
@(private)
close_conn :: proc(c: ^Conn) {
	loop.lock(&c.mu)
	c.closed = true
	loop.cond_broadcast(&c.cond)
	loop.unlock(&c.mu)
}

// A handler that releases its request and leaves the stream unanswered.
@(private)
destroying_handler :: proc(conn: ^Conn, req: ^Request) {
	request_destroy(conn, req)
}

// A handler that does nothing with its request.
@(private)
ignore_request :: proc(conn: ^Conn, req: ^Request) {
}

// RST_STREAM's payload for CANCEL.
@(private)
RST_CANCEL :: [RST_STREAM_SIZE]u8{0, 0, 0, u8(Error_Code.Cancel)}

// A GOAWAY payload: the last stream id and `code`.
@(private)
goaway_payload :: proc(last: u32, code := Error_Code.No_Error) -> []u8 {
	p := make([]u8, GOAWAY_FIXED_SIZE, context.temp_allocator)
	put_u32(p, last)
	put_u32(p[GOAWAY_CODE_AT:], u32(code))
	return p
}

// x-t: 1, a literal with incremental indexing: it becomes dynamic index 62, so
// a decoder that skipped it falls out of step with the peer's encoder.
@(private)
TRAILER :: [?]u8{0x40, 0x03, 'x', '-', 't', 0x01, '1'}
