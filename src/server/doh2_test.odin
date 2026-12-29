package server

import "base:runtime"
import "core:net"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:time"
import "elodin:config"
import "elodin:h2"
import "elodin:loop"
import "elodin:testkit"

/*
A scripted peer: hands `input` to the connection a read at a time and keeps
everything the connection writes back.

`await` holds the peer open until the answer has been written. `h2.serve` marks
the connection closed on its way out, and a closed connection refuses writes -
so a peer that leaves the moment its request is sent would silence a handler
still running on its request's fiber, which is not what a real one does. It
waits at most `SCRIPT_AWAIT`, a guard against a hang rather than a measure, and
`gave_up` says when it ran out.
*/
@(private = "file")
Script :: struct {
	input:      []u8,
	read:       int,
	await:      string,
	gave_up:    bool,
	mu:         sync.Mutex,
	output:     [dynamic]u8,
	// Signalled by every write, under `mu`.
	written:    sync.Cond,
	// Called on the reader each time every frame of `input` has been handled;
	// what it returns is read next, and once it returns nothing it is not called
	// again and the wait for `await` begins. Nil for none.
	spent:      proc(script: ^Script, data: rawptr) -> (more: []u8),
	spent_data: rawptr,
}

// How long a scripted peer waits for its `await`, or a probe for the responses
// it counts: far past any answer's writing, so that running out means it never
// came.
@(private = "file")
SCRIPT_AWAIT :: 10 * time.Second

@(private = "file")
script_read :: proc(user: rawptr, buf: []u8) -> (n: int, ok: bool) {
	s := cast(^Script)user
	if s.read >= len(s.input) {
		if s.spent != nil {
			if more := s.spent(s, s.spent_data); len(more) > 0 {
				s.input = more
				s.read = 0
				return script_read(user, buf)
			}
			s.spent = nil
		}
		deadline := time.tick_add(time.tick_now(), SCRIPT_AWAIT)
		sync.mutex_lock(&s.mu)
		for !strings.contains(string(s.output[:]), s.await) {
			left := time.tick_diff(time.tick_now(), deadline)
			if left <= 0 || !sync.cond_wait_with_timeout(&s.written, &s.mu, left) {
				s.gave_up = !strings.contains(string(s.output[:]), s.await)
				break
			}
		}
		sync.mutex_unlock(&s.mu)
		// Out of script: the peer has gone, which is what ends `h2.serve`.
		return 0, false
	}
	n = min(len(buf), len(s.input) - s.read)
	copy(buf, s.input[s.read:s.read + n])
	s.read += n
	return n, true
}

@(private = "file")
script_write :: proc(user: rawptr, buf: []u8) -> bool {
	s := cast(^Script)user
	sync.mutex_lock(&s.mu)
	defer sync.mutex_unlock(&s.mu)
	append(&s.output, ..buf)
	sync.cond_broadcast(&s.written)
	return true
}

// Everything a client sends for `requests` complete GETs, or requests of
// `method`: the preface, the SETTINGS it opens with - SETTINGS_INITIAL_WINDOW_SIZE
// among them when `initial_window` is given - and a HEADERS frame carrying each
// whole request.
@(private = "file")
one_get_request :: proc(path: string, requests := 1, initial_window: Maybe(u32) = nil, method := "GET") -> [dynamic]u8 {
	block := make([dynamic]u8, 0, 128, context.allocator)
	defer delete(block)
	h2.encode_header(&block, ":method", method)
	h2.encode_header(&block, ":scheme", "https")
	h2.encode_header(&block, ":authority", "dns.example")
	h2.encode_header(&block, ":path", path)

	out := make([dynamic]u8, 0, 256, context.allocator)
	append(&out, ..transmute([]u8)string(h2.PREFACE))
	if window, set := initial_window.?; set {
		h2.write_frame_header(&out, h2.SETTING_SIZE, .Settings, 0, 0)
		append(&out, 0, u8(h2.Setting.Initial_Window_Size))
		h2.append_u32(&out, window)
	} else {
		h2.write_frame_header(&out, 0, .Settings, 0, 0)
	}
	for i in 0 ..< requests {
		// A complete request in one frame.
		h2.write_frame_header(&out, len(block), .Headers, h2.FLAG_END_STREAM | h2.FLAG_END_HEADERS, u32(2 * i + 1))
		append(&out, ..block[:])
	}
	return out
}

// Whether any DATA frame went out, which is what says a response carried a
// body: a body is the flow-controlled part, and the only part that can park the
// fiber writing it.
@(private = "file")
wrote_a_body :: proc(out: []u8) -> bool {
	rest := out
	for {
		h, ok := h2.parse_frame_header(rest)
		if !ok {
			return false
		}
		// Ahead of the length check: a body cut short is still a body written.
		if h.type == .Data && h.length > 0 {
			return true
		}
		if h2.FRAME_HEADER_SIZE + h.length > len(rest) {
			return false
		}
		rest = rest[h2.FRAME_HEADER_SIZE + h.length:]
	}
}

// The next whole frame in `rest`, with `rest` moved past it; false at the end
// or at a frame cut short.
@(private = "file")
next_frame :: proc(rest: ^[]u8) -> (h: h2.Frame_Header, payload: []u8, ok: bool) {
	h = h2.parse_frame_header(rest^) or_return
	if h2.FRAME_HEADER_SIZE + h.length > len(rest^) {
		return h, nil, false
	}
	payload = rest[h2.FRAME_HEADER_SIZE:][:h.length]
	rest^ = rest[h2.FRAME_HEADER_SIZE + h.length:]
	return h, payload, true
}

// How many frames of `type` the connection wrote, and the payload of the first.
@(private = "file")
frames_of :: proc(out: []u8, type: h2.Frame_Type) -> (count: int, first: []u8) {
	rest := out
	for h, payload in next_frame(&rest) {
		if h.type == type {
			if count == 0 {
				first = payload
			}
			count += 1
		}
	}
	return
}

// The `:status` in a HEADERS block, decoded through `table`: HPACK sends the
// common codes (200, 404, 500 among them) as a static table index, not as
// digits. "" where the block does not decode or has none.
@(private = "file")
decode_status :: proc(table: ^h2.Dynamic_Table, block: []u8) -> string {
	fields, err := h2.decode(table, block, context.temp_allocator)
	if err != .None {
		return ""
	}
	for f in fields {
		if f.name == ":status" {
			return f.value
		}
	}
	return ""
}

// `decode_status` for a block decoded on its own.
@(private = "file")
response_status :: proc(block: []u8) -> string {
	table: h2.Dynamic_Table
	h2.dynamic_table_init(&table, h2.DEFAULT_HEADER_TABLE_SIZE, context.temp_allocator)
	return decode_status(&table, block)
}

// The `:status` of the first response in `out`, decoded; "" when there is none.
@(private = "file")
first_status :: proc(out: []u8) -> string {
	_, headers := frames_of(out, .Headers)
	return response_status(headers)
}

@(private = "file")
Gate :: struct {
	open:    sync.Sema,
	// Posted once the gate holds its loop.
	holding: sync.Sema,
	server:  ^Server,
}

// How long `serve_one` waits for the gate to hold its loop.
@(private = "file")
GATE_HOLDS :: 5 * time.Second

/*
Holds one of `max_pending` until opened, as a query waiting on an upstream would,
and its loop's thread with it: nothing else started on the loop runs before then.
*/
@(private = "file")
gate_job :: proc(data: rawptr) {
	g := cast(^Gate)data
	sync.sema_post(&g.holding)
	sync.sema_wait(&g.open)
	query_done(g.server)
}

@(private = "file")
Result :: struct {
	// Everything the connection wrote. The caller owns it.
	output:  [dynamic]u8,
	dropped: u64,
	// Requests refused by `server.allow_from`.
	refused: u64,
	// Requests in flight, the job occupying the bound not counted.
	queued:  int,
	// Whether the request counted as a question for `doh_question_overdue`.
	asked:   bool,
	// Questions still counted as awaiting an answer once every handler is done.
	pending: int,
	// Whether `last_question` was stamped after the gate opened, which with
	// `occupy` only the answer can have done.
	stamped_after_gate: bool,
}

// Who the scripted peer is, for the rate limiter: a test that has to spend the
// budget before the request arrives charges the same endpoint the connection
// will.
@(private = "file")
H2_PEER := net.Endpoint {
	address = net.IP4_Loopback,
	port    = 40000,
}

/*
Serve one GET for `path` over a whole HTTP/2 connection and report what came of
it.

`occupy` holds one query in flight that will not finish until the gate opens,
so `max_pending` of 1 is reached before the request arrives, and holds the loop:
a request started on its own fiber is answered only after the gate opens.

`limiter` is nil unless the case is about the response budget, which is what every
other transport's absent one means too.
*/
@(private = "file")
serve_one :: proc(
	t: ^testing.T,
	cfg: ^config.Config,
	path: string,
	await: string,
	occupy: bool,
	limiter: ^Rate_Limiter = nil,
	// Stop the loop first, so every start is refused while the server still
	// has loops: what a stack that cannot be mapped looks like.
	refuse_starts := false,
	peer := H2_PEER,
	requests := 1,
	loc := #caller_location,
) -> Result {
	r: H2_Run
	if !h2_run_start(t, &r, cfg, loc = loc) {
		return {}
	}
	if refuse_starts {
		loop.stop(r.tl.loops[0])
	}
	r.s.limiter = limiter

	gate := Gate{}
	if occupy {
		gate.server = &r.s
		// Opened and its loop stopped before this returns; through `rawptr` so the escape analysis takes that.
		if !testing.expect(t, submit_query(&r.s, gate_job, rawptr(&gate), 0) == .Accepted, "the gate was not started", loc = loc) {
			h2_run_stop(&r)
			return {}
		}
		if !testing.expect(t, sync.sema_wait_with_timeout(&gate.holding, GATE_HOLDS), "the gate did not hold its loop", loc = loc) {
			sync.sema_post(&gate.open)
			h2_run_stop(&r)
			return {}
		}
	}

	// The connection is served on this thread, as `h2_run_serve` serves it.
	context.allocator = runtime.heap_allocator()
	r.input = one_get_request(path, requests)
	hc := serve_script(&r.script, &r.ctx, &r.s, r.input[:], await, peer)
	testing.expectf(t, !r.script.gave_up, "the reply never wrote %q", await, loc = loc)

	// Read before the gate opens: until then the gate's place is counted in it,
	// and is taken back off below.
	queued := queries_pending(&r.s)
	if occupy {
		queued -= 1
	}

	opened := time.tick_now()
	sync.sema_post(&gate.open)
	h2.conn_wait_idle(hc)
	h2.conn_unref(hc)
	// Read once the loop is stopped, so nothing on it is still counting.
	h2_run_stop(&r)
	return result_of(&r.s, &r.ctx, r.script.output, queued, opened)
}

// What `serve_one` reports of `s` and `ctx` once the connection is idle, the
// gate having opened at `opened`.
@(private = "file")
result_of :: proc(s: ^Server, ctx: ^H2_Context, output: [dynamic]u8, queued: int, opened: time.Tick) -> Result {
	return Result {
		output = output,
		dropped = sync.atomic_load(&s.stats.dropped),
		refused = sync.atomic_load(&s.stats.refused),
		queued = queued,
		asked = ctx.last_question != (time.Tick{}),
		pending = ctx.pending,
		stamped_after_gate = time.tick_diff(opened, ctx.last_question) > 0,
	}
}

/*
An HTTP/2 connection to `s` from `peer` reading `input` until `await`, served
until the input is spent. `script` and `ctx` are filled here and outlive the
connection, which the caller waits idle and unrefs; the caller owns
`script.output`.
*/
@(private = "file")
serve_script :: proc(
	script: ^Script,
	ctx: ^H2_Context,
	s: ^Server,
	input: []u8,
	await: string,
	peer: net.Endpoint,
) -> ^h2.Conn {
	// The hook is the caller's, set before the call.
	script^ = Script {
		input      = input,
		await      = await,
		output     = make([dynamic]u8, 0, 256, context.allocator),
		spent      = script.spent,
		spent_data = script.spent_data,
	}
	// The answer bytes already waiting and the writers already busy are the
	// caller's, set before the call.
	ctx^ = H2_Context {
		server       = s,
		conn         = Conn{peer = peer},
		client       = "127.0.0.1",
		path         = s.cfg.listeners.doh.path,
		answer_bytes = ctx.answer_bytes,
		writing      = ctx.writing,
	}
	io := h2.IO {
		user  = script,
		read  = script_read,
		write = script_write,
	}
	hc := h2_make_conn(io, ctx)
	h2.serve(hc)
	return hc
}

/*
A test loop, a server on it, and one scripted connection to that server.

A started job is allocated on the connection's reader and released on the
request's own fiber, and in the server both run under the default heap
allocator. The test runner hands a test a per-test tracking allocator instead,
which would make that pairing a free through an allocator that never made the
block, so `h2_run_start` and `h2_run_serve` both allocate from the heap. The
caller keeps it where it declared it: `script.spent_data` and the probes point
into it, and owns `script.output`.
*/
@(private = "file")
H2_Run :: struct {
	t:      ^testing.T,
	tl:     Test_Loop,
	s:      Server,
	script: Script,
	ctx:    H2_Context,
	input:  [dynamic]u8,
}

// Start `r`'s loop, its fibers allocating from `fibers` or the heap, and a server for `cfg`
// on it. On false nothing is left to clean up; otherwise `h2_run_stop` ends it.
@(private = "file")
h2_run_start :: proc(
	t: ^testing.T,
	r: ^H2_Run,
	cfg: ^config.Config,
	fibers: Maybe(runtime.Allocator) = nil,
	loc := #caller_location,
) -> bool {
	// The loop takes its fibers' context from here.
	context.allocator = fibers.? or_else runtime.heap_allocator()
	r.t = t
	if !testing.expect(t, start_test_loop(&r.tl), "no loop", loc = loc) {
		return false
	}
	r.s = Server {
		cfg   = cfg,
		loops = r.tl.loops[:],
	}
	return true
}

/*
`requests` requests for `path` over one connection to `r.s` from `H2_PEER`,
read until `await`, which the test fails without, the connection waited idle
and let go. `r.script`'s hook and `r.ctx`'s waiting answer bytes and busy
writers are the caller's, set before.
*/
@(private = "file")
h2_run_serve :: proc(
	r: ^H2_Run,
	path: string,
	requests := 1,
	initial_window: Maybe(u32) = nil,
	method := "GET",
	await := "",
) {
	context.allocator = runtime.heap_allocator()
	r.input = one_get_request(path, requests, initial_window = initial_window, method = method)
	hc := serve_script(&r.script, &r.ctx, &r.s, r.input[:], await, H2_PEER)
	h2.conn_wait_idle(hc)
	h2.conn_unref(hc)
	testing.expectf(r.t, !r.script.gave_up, "the reply never wrote %q", await)
}

@(private = "file")
h2_run_stop :: proc(r: ^H2_Run) {
	stop_test_loop(&r.tl)
	delete(r.input)
}

// The default configuration serving DoH at /dns-query, with nothing behind the
// resolver to answer from, and `max_pending` when one is given.
@(private = "file")
doh2_config :: proc(max_pending: Maybe(int) = nil) -> config.Config {
	cfg := config.default_config()
	cfg.listeners.doh.path = "/dns-query"
	cfg.cache.enabled = false
	cfg.blocking.enabled = false
	if bound, ok := max_pending.?; ok {
		cfg.server.max_pending = bound
	}
	return cfg
}

/*
An answer goes out with nothing taken from the scratch, its `date` field
included: a writer that moved its answer off its scratch then waits on a client
that stops reading with no scratch to keep, and the pages its answer was built
in go back (#801).
*/
@(test)
test_doh2_an_answer_is_written_with_no_scratch :: proc(t: ^testing.T) {
	cfg := doh2_config()
	s := Server {
		cfg = &cfg,
	}
	script := Script {
		output = make([dynamic]u8, 0, 256, context.allocator),
	}
	defer delete(script.output)
	ctx := H2_Context {
		server = &s,
		client = "127.0.0.1",
		path   = cfg.listeners.doh.path,
	}
	hc := h2_make_conn(h2.IO{user = &script, read = script_read, write = script_write}, &ctx)
	if !testing.expect(t, hc != nil, "cannot make the connection") {
		return
	}
	defer h2.conn_unref(hc)
	body := [?]u8{1, 2, 3}
	// Every allocation the scratch is asked for refused, and counted.
	f := testkit.Fail_Nth {
		backing  = context.temp_allocator,
		fail_at  = 1,
		fail_for = max(int),
	}
	{
		context.temp_allocator = testkit.fail_nth(&f)
		h2_respond(&ctx, hc, 1, h2.Response{status = 200, content_type = DOH_CONTENT_TYPE, body = body[:]})
	}
	testing.expectf(t, f.seen == 0, "the answer asked the scratch for %d allocations", f.seen)
	_, headers := frames_of(script.output[:], .Headers)
	// No stream is open for a body to go out on: the HEADERS, date and all, is
	// what the scratch would have been asked for.
	testing.expect_value(t, response_status(headers), "200")
	free_all(context.temp_allocator)
}

/*
A request whose job cannot be allocated is shed as one whose fiber cannot be
started: a 503 with no body, counted dropped, and nothing left counted pending
or holding the connection.
*/
@(test)
test_doh2_sheds_a_request_with_no_memory_for_its_job :: proc(t: ^testing.T) {
	cfg := doh2_config(8)
	s := Server {
		cfg = &cfg,
	}
	script := Script {
		output = make([dynamic]u8, 0, 256, context.allocator),
	}
	defer delete(script.output)
	ctx := H2_Context {
		server = &s,
		client = "127.0.0.1",
		path   = cfg.listeners.doh.path,
	}
	hc := h2_make_conn(h2.IO{user = &script, read = script_read, write = script_write}, &ctx)
	if !testing.expect(t, hc != nil, "cannot make the connection") {
		return
	}
	defer h2.conn_unref(hc)
	req := h2.Request {
		stream_id = 1,
		method    = "GET",
		path      = cfg.listeners.doh.path,
	}
	f := testkit.Fail_Nth{backing = context.allocator, fail_at = 1, fail_for = 1}
	{
		context.allocator = testkit.fail_nth(&f)
		h2_start(&ctx, hc, &req, asked = true, max_pending = cfg.server.max_pending)
	}
	testing.expect(t, f.seen >= 1, "premise: the job's allocation was refused")
	testing.expect_value(t, first_status(script.output[:]), "503")
	testing.expect(t, !wrote_a_body(script.output[:]), "the shed answer carried a body")
	testing.expect_value(t, s.stats.dropped, u64(1))
	testing.expect_value(t, sync.atomic_load(&ctx.pending), 0)
	free_all(context.temp_allocator)
}

/*
A reload can take a held connection's network out of `server.allow_from`, and its
next request is refused 403 and the connection closed, as over HTTP/1.1 (#642).
The `:status` is decoded from the HEADERS frame on the wire, which is where a 403
the encoder could not spell would show up as 500. The peer asks twice; the second
request is never read, so it is neither answered nor counted.
*/
@(test)
test_doh2_a_held_connection_outside_the_allow_list_gets_403 :: proc(t: ^testing.T) {
	cfg := doh2_config()

	// TEST-NET-3: in no range the default allow list names.
	outside := net.Endpoint{address = net.IP4_Address{203, 0, 113, 9}, port = 1}
	got := serve_one(t, &cfg, "/not-the-endpoint", "403", occupy = false, peer = outside, requests = 2)
	defer delete(got.output)

	answered, headers := frames_of(got.output[:], .Headers)
	testing.expect_value(t, answered, 1)
	// Not 404 either: a source outside the allow list is told nothing about paths.
	testing.expect_value(t, response_status(headers), "403")
	testing.expect_value(t, got.refused, 1)
	// RFC 9113 6.8: a GOAWAY before closing, and NO_ERROR, since the peer did nothing wrong.
	goaways, goaway := frames_of(got.output[:], .Goaway)
	testing.expect_value(t, goaways, 1)
	if testing.expectf(t, len(goaway) == h2.GOAWAY_FIXED_SIZE, "GOAWAY payload is %d bytes, not %d", len(goaway), h2.GOAWAY_FIXED_SIZE) {
		code := h2.read_u32(goaway[4:])
		testing.expect_value(t, code, u32(h2.Error_Code.No_Error))
	}
	free_all(context.temp_allocator)
}

/*
A request whose fiber cannot be started on a running server is shed as at
`max_pending`, not answered on the reader: answering there stops the connection
reading for an upstream round trip, and a body past the client's window would
park on a WINDOW_UPDATE only that reader could read.
*/
@(test)
test_doh2_sheds_a_request_it_cannot_start :: proc(t: ^testing.T) {
	cfg := doh2_config(8)

	got := serve_one(t, &cfg, "/dns-query?dns=AAAAAAAAAAAAAAAA", "", occupy = false, refuse_starts = true)
	defer delete(got.output)

	testing.expect_value(t, first_status(got.output[:]), "503")
	testing.expect(t, !wrote_a_body(got.output[:]), "the shed answer carried a body")
	testing.expect_value(t, got.dropped, u64(1))
}

/*
DoH over HTTP/2 must shed against `max_pending` like every other queued query.

It is the only stream transport that starts a query on a fiber of its own per
request rather than answering on its connection's fiber, so without the bound it
runs up to `max_connections` x `MAX_HELD_STREAMS` queries beside the UDP ones
`max_pending` sheds at a few hundred.

The query is a bare DNS header with no question, which the endpoint answers
FORMERR without reaching the cache, the filters or an upstream group - none of
which are wired up here. A shed request never gets that far, but a regression
that queues it again should fail this test rather than crash it.
*/
@(test)
test_doh2_sheds_when_max_pending_is_full :: proc(t: ^testing.T) {
	cfg := doh2_config(1)

	// A bare 12-byte DNS header, base64url with no padding.
	got := serve_one(t, &cfg, "/dns-query?dns=AAAAAAAAAAAAAAAA", "", occupy = true)
	defer delete(got.output)

	testing.expectf(t, got.queued == 0, "%d requests were queued past max_pending", got.queued)

	// The status is the whole answer: a shed carries no body, so that it cannot
	// park the reader on flow control. See `h2_shed`.
	testing.expectf(t, first_status(got.output[:]) == "503", "the shed request was answered %q, not 503 (nothing was shed)", first_status(got.output[:]))
	testing.expect(
		t,
		!wrote_a_body(got.output[:]),
		"the shed answer carried a body, which can park the reader on flow control",
	)
	testing.expect_value(t, got.dropped, u64(1))
}

// The shed is a limit, not a policy: with room under `max_pending` the same
// request is started on a fiber of its own and answered there.
@(test)
test_doh2_queues_while_max_pending_has_room :: proc(t: ^testing.T) {
	cfg := doh2_config(8)

	got := serve_one(t, &cfg, "/not-the-endpoint", "not found", occupy = false)
	defer delete(got.output)

	answer := string(got.output[:])
	// The 404 status is a static-table index rather than three digits on the
	// wire; its body is what shows plainly.
	testing.expect(
		t,
		strings.contains(answer, "not found"),
		"the request was not answered",
	)
	testing.expect_value(t, first_status(got.output[:]), "404")
	// Also what says `wrote_a_body` can tell: this answer has one.
	testing.expect(t, wrote_a_body(got.output[:]), "the 404 went out without its body")
	testing.expect_value(t, got.dropped, u64(0))
}

/*
A request over the response budget is answered 429 and never queued.

HTTP/2 multiplexes, so one connection carries as many requests as the client
cares to open streams for - up to `MAX_CONCURRENT` at a time, each of them
replaced the moment it completes - and `max_connections` bounds none of that.
The charge is on the connection's reader fiber ahead of `submit_query`, so an
over-budget request costs a HEADERS frame rather than a place in `max_pending`
and a fiber of its own.

The bucket is spent before the connection opens, which is what a client that has
already been asking looks like. A query is deliberately held in flight and
`max_pending` left wide: had the request been queued instead, it would still be
pending for `queued` to find, and the answer would be 503 rather than 429.
*/
@(test)
test_doh2_refuses_a_request_over_the_rate_limit :: proc(t: ^testing.T) {
	cfg := doh2_config(8)

	// One response a second, so the pool holds two; spent through
	// `stream_rate_check`, which is the pool an h2 request is charged to - see
	// `Rate_Class`. The slip is on, which a connection must not use.
	limiter := make_rate_limiter(1, 2)
	defer destroy_rate_limiter(limiter)
	spend_stream_budget(t, limiter, H2_PEER)

	got := serve_one(t, &cfg, "/dns-query?dns=AAAAAAAAAAAAAAAA", "", occupy = true, limiter = limiter)
	defer delete(got.output)

	testing.expectf(t, got.queued == 0, "%d over-budget requests were queued", got.queued)
	testing.expectf(t, first_status(got.output[:]) == "429", "the over-budget request was answered %q, not 429", first_status(got.output[:]))
	// The status is the whole answer, for the reason `h2_shed` sends none either:
	// a body can park the reader on flow control.
	testing.expect(
		t,
		!wrote_a_body(got.output[:]),
		"the refusal carried a body, which can park the reader on flow control",
	)

	limited, slipped, _ := rate_limit_stats(limiter)
	testing.expect_value(t, limited, u64(1))
	// A truncated DNS answer is a UDP answer; nothing here may be counted as one.
	testing.expect_value(t, slipped, u64(0))
	// The limiter's own figure says what happened, so `dropped` - which is about a
	// backlog this server could not work through - must not also move.
	testing.expect_value(t, got.dropped, u64(0))
}

/*
The response budget is denominated in answers to questions, so a request that was
never going to be one is not charged against it.

A scanner on the DoH port, or a device fetching the .mobileconfig, reaches no
resolver, no cache and no upstream - the costs this bound exists to hold down -
and charging them would let either of them spend a budget that belongs to the
clients being served. The same argument `h2_shed` counts by, one step earlier.
*/
@(test)
test_doh2_rate_limit_charges_only_queries :: proc(t: ^testing.T) {
	cfg := doh2_config(8)

	limiter := make_rate_limiter(1, 0)
	defer destroy_rate_limiter(limiter)
	// Nothing left for a query, let alone for anything that is not one. The stream
	// pool, which is the one an h2 request is charged to - see `Rate_Class`.
	spend_stream_budget(t, limiter, H2_PEER)

	got := serve_one(t, &cfg, "/not-the-endpoint", "not found", occupy = false, limiter = limiter)
	defer delete(got.output)

	answer := string(got.output[:])
	testing.expect(t, strings.contains(answer, "not found"), "the request was refused rather than answered 404")
	testing.expectf(t, first_status(got.output[:]) == "404", "a request that is not a query was answered %q, not 404", first_status(got.output[:]))

	limited, _, _ := rate_limit_stats(limiter)
	testing.expect_value(t, limited, u64(0))
}

/*
`dropped` counts queries the server refused, not streams it turned away.

A request for some other path is shed like any other once `max_pending` is
full - it would have taken a fiber of its own to answer - but it was never going
to reach the resolver, so counting it would have a scanner on the DoH port
inflating the figure an operator reads as "this server cannot keep up".
*/
@(test)
test_doh2_shed_counts_only_queries :: proc(t: ^testing.T) {
	cfg := doh2_config(1)

	got := serve_one(t, &cfg, "/not-the-endpoint", "", occupy = true)
	defer delete(got.output)

	testing.expectf(t, got.queued == 0, "%d requests were queued past max_pending", got.queued)
	testing.expect_value(t, first_status(got.output[:]), "503")
	testing.expect_value(t, got.dropped, u64(0))
}

/*
Nor is a request the endpoint turns down on its framing, addressed to the DNS path
though it is.

A `dns` parameter that is not base64 - or a missing one, or a POST naming the
wrong content type, or a message short of a DNS header - is answered out of the
request and nothing else: no resolver, no cache, no upstream, none of the costs
this bound exists to hold down. Charged, they would let anything able to address
`/dns-query` spend the budget of the clients sharing its prefix, without even
the expense of asking a question - a cheaper flood than the one the limiter was
added for. `h2_charged` is what draws the line, and it draws it with the same
checks the request's fiber answers by, so the two cannot come apart.
*/
@(test)
test_doh2_rate_limit_charges_only_well_formed_queries :: proc(t: ^testing.T) {
	cfg := doh2_config(8)

	limiter := make_rate_limiter(1, 0)
	defer destroy_rate_limiter(limiter)
	// Nothing left for a query, let alone for something that is not one. The stream
	// pool, which is the one an h2 request is charged to - see `Rate_Class`.
	spend_stream_budget(t, limiter, H2_PEER)

	// The endpoint, and a parameter with no base64 in it at all.
	got := serve_one(
		t,
		&cfg,
		"/dns-query?dns=%%%%",
		"malformed dns parameter",
		occupy = false,
		limiter = limiter,
	)
	defer delete(got.output)

	answer := string(got.output[:])
	testing.expect(
		t,
		strings.contains(answer, "malformed dns parameter"),
		"the request was not answered 400",
	)
	testing.expectf(t, first_status(got.output[:]) == "400", "a request that is not a query was answered %q, not 400", first_status(got.output[:]))

	limited, _, _ := rate_limit_stats(limiter)
	testing.expect_value(t, limited, u64(0))
}

/*
A connection that has asked nothing for too long gets no further frame read (#344).

`h2_begin` is where every frame starts, so it is where the bound is applied: the
budget it hands the read is already spent, which is what ends `h2.serve`.
Without it, each frame would get a fresh budget whatever came before it, and a
peer completing a SETTINGS or a PING inside every idle wait would hold its
connection forever while nothing charged it.
*/
@(test)
test_doh2_stops_reading_a_connection_that_asks_nothing :: proc(t: ^testing.T) {
	cfg := config.default_config()
	cfg.server.client_timeout = 100 * time.Millisecond
	s := Server {
		cfg = &cfg,
	}

	ctx := H2_Context {
		server        = &s,
		last_question = time.tick_add(time.tick_now(), -time.Second),
	}
	h2_begin(&ctx, true)
	testing.expect(
		t,
		ctx.budget.deadline != (time.Tick{}) && time.tick_diff(time.tick_now(), ctx.budget.deadline) <= 0,
		"a frame was given time on a connection that has asked nothing for ten client_timeouts",
	)

	// Not between a frame's header and its payload, though: that payload may be
	// the question that keeps the connection.
	h2_begin(&ctx, false)
	testing.expect_value(t, ctx.budget.deadline, time.Tick{})

	// And a connection that has just asked is read as before: the idle wait,
	// and no deadline until the frame's first byte starts one.
	ctx.last_question = time.tick_now()
	h2_begin(&ctx, true)
	testing.expect_value(t, ctx.budget.idle, cfg.server.client_timeout)
	testing.expect_value(t, ctx.budget.deadline, time.Tick{})

	// Nor is one waiting on an answer, however long ago it asked: a slow
	// upstream is not the connection asking nothing.
	ctx.last_question = time.tick_add(time.tick_now(), -time.Second)
	ctx.pending = 1
	h2_begin(&ctx, true)
	testing.expect_value(t, ctx.budget.deadline, time.Tick{})
}

/*
Only a question keeps an h2 connection, where the limiter can charge for one.

A request for another path costs the peer nothing - see
`test_doh2_rate_limit_charges_only_queries` - so it must not buy more time on the
connection either, or the 404 is the free way to hold one.
*/
@(test)
test_doh2_only_a_question_keeps_the_connection :: proc(t: ^testing.T) {
	cfg := doh2_config(8)

	limiter := make_rate_limiter(100, 0)
	defer destroy_rate_limiter(limiter)

	scanned := serve_one(t, &cfg, "/not-the-endpoint", "not found", occupy = false, limiter = limiter)
	defer delete(scanned.output)
	testing.expect(t, !scanned.asked, "a request for another path counted as a question")

	// Held behind the gate (`occupy`), so the answer comes well after the question.
	queried := serve_one(t, &cfg, "/dns-query?dns=AAAAAAAAAAAAAAAA", "", occupy = true, limiter = limiter)
	defer delete(queried.output)
	testing.expect(t, queried.asked, "a query did not count as a question")
	// Left counted, the connection could never again be let go.
	testing.expect_value(t, queried.pending, 0)
	// As over HTTP/1.1: the time a question takes is not time spent asking nothing.
	testing.expect(t, queried.stamped_after_gate, "the answer did not restart the connection's window")
}

// The body `h2_error` gives a request for another path.
@(private = "file")
NOT_FOUND_BODY :: "not found\n"

@(private = "file")
Stall_Probe :: struct {
	server:  ^Server,
	ctx:     ^H2_Context,
	// HEADERS frames out when the probe looked, and of those how many were 503.
	headers: int,
	shed:    int,
	// `queries_pending` then; the connection's answers being written and
	// queued, and their bytes waiting on the client.
	pending: int,
	writing: int,
	queued:  int,
	charged: int,
	met:     bool,
	// Responses to wait for, then the answers being written and queued.
	want_headers: int,
	want_writing: int,
	want_queued:  int,
	// Whether they were all there.
	settled: bool,
}

// How many of the HEADERS frames in `out` carry `status`.
@(private = "file")
statuses_of :: proc(out: []u8, status: string) -> (count: int) {
	table: h2.Dynamic_Table
	h2.dynamic_table_init(&table, h2.DEFAULT_HEADER_TABLE_SIZE, context.temp_allocator)
	rest := out
	for h, payload in next_frame(&rest) {
		if h.type == .Headers && decode_status(&table, payload) == status {
			count += 1
		}
	}
	return
}

// Waits, on the reader with every request dispatched, for `want_headers`
// responses to have started and the connection's writers and queue to settle,
// and notes what the server holds while their bodies wait on a window the peer
// never opens.
@(private = "file")
stall_probe :: proc(script: ^Script, data: rawptr) -> []u8 {
	p := cast(^Stall_Probe)data
	deadline := time.tick_add(time.tick_now(), SCRIPT_AWAIT)
	sync.mutex_lock(&script.mu)
	defer sync.mutex_unlock(&script.mu)
	wait_for_headers(script, p, deadline)
	// The answers behind the writers are built on fibers of their own, which
	// nothing here can wait on.
	for time.tick_diff(time.tick_now(), deadline) > 0 {
		sync.mutex_lock(&p.ctx.jobs_mu)
		p.writing = p.ctx.writing
		p.queued = 0
		for job := p.ctx.queue_head; job != nil; job = job.next {
			p.queued += 1
		}
		sync.mutex_unlock(&p.ctx.jobs_mu)
		if p.writing == p.want_writing && p.queued == p.want_queued {
			p.settled = true
			break
		}
		time.sleep(time.Millisecond) // lint:allow a poll with a deadline: nothing signals an answer queued
	}
	p.pending = queries_pending(p.server)
	p.charged = sync.atomic_load(&p.ctx.answer_bytes)
	return nil
}

/*
A response waiting on the client's flow-control window holds no place in
`server.max_pending` (#792), nor a fiber (#806).

The peer opens with SETTINGS_INITIAL_WINDOW_SIZE 0 and asks more than
`max_pending` and `STREAM_MAX_IN_FLIGHT` times, so every answer's HEADERS goes
out and its body waits on credit that never comes. Each answer is already built
by then, and a place held across that wait is one a UDP query - a cache hit
included - is dropped for. What the connection holds instead is its answers'
bytes, left on their streams: no writer, and nothing queued behind one.
*/
@(test)
test_doh2_a_stalled_window_holds_no_place :: proc(t: ^testing.T) {
	// Room for a connection's whole burst, so nothing is shed for work in
	// progress, and twice as many requests as either bound.
	REQUESTS :: 2 * STREAM_MAX_IN_FLIGHT
	cfg := doh2_config(REQUESTS)
	r: H2_Run
	if !h2_run_start(t, &r, &cfg) {
		return
	}
	defer h2_run_stop(&r)
	probe := Stall_Probe {
		server       = &r.s,
		ctx          = &r.ctx,
		want_headers = REQUESTS,
	}
	r.script.spent = stall_probe
	r.script.spent_data = &probe
	h2_run_serve(&r, "/not-the-endpoint", REQUESTS, initial_window = 0)
	defer delete(r.script.output)

	if !testing.expectf(t, probe.met, "only %d responses started", probe.headers) {
		return
	}
	// The premise: the bodies wait on the window.
	testing.expect(t, !wrote_a_body(r.script.output[:]), "a body went out through a window of 0")
	testing.expectf(t, probe.pending == 0, "%d of max_pending held by responses waiting on the client's window", probe.pending)
	testing.expectf(t, probe.shed == 0, "%d requests were shed while the server held nothing but parked responses", probe.shed)
	testing.expectf(t, probe.settled, "%d answers being written and %d queued on one connection", probe.writing, probe.queued)
	// Every answer was moved off its scratch and charged to the connection.
	testing.expect_value(t, probe.charged, REQUESTS * len(NOT_FOUND_BODY))
	// Every answer is written or let go once the connection ends.
	testing.expect_value(t, r.ctx.pending, 0)
	testing.expect_value(t, r.ctx.writing, 0)
	testing.expect_value(t, r.ctx.answer_bytes, 0)
	testing.expect(t, r.ctx.queue_head == nil && r.ctx.queue_tail == nil, "answers left queued on a finished connection")
}

/*
A connection's queued answers are written as the ones ahead of them finish:
twice `STREAM_MAX_IN_FLIGHT` at once, through a window wide enough for every
answer, are all answered and none shed.
*/
@(test)
test_doh2_queued_answers_are_written :: proc(t: ^testing.T) {
	REQUESTS :: 2 * STREAM_MAX_IN_FLIGHT
	cfg := doh2_config(REQUESTS)
	r: H2_Run
	if !h2_run_start(t, &r, &cfg) {
		return
	}
	defer h2_run_stop(&r)
	probe := Stall_Probe {
		server       = &r.s,
		ctx          = &r.ctx,
		want_headers = REQUESTS,
	}
	r.script.spent = all_answered_probe
	r.script.spent_data = &probe
	h2_run_serve(&r, "/not-the-endpoint", REQUESTS)
	defer delete(r.script.output)

	testing.expectf(t, probe.met, "%d of %d requests answered", probe.headers, REQUESTS)
	testing.expect_value(t, statuses_of(r.script.output[:], "404"), REQUESTS)
	testing.expect_value(t, probe.shed, 0)
}

// Waits, on the reader with every request dispatched, for `want_headers`
// responses to have started.
@(private = "file")
all_answered_probe :: proc(script: ^Script, data: rawptr) -> []u8 {
	p := cast(^Stall_Probe)data
	assert(p.want_headers > 0, "a probe waiting for no headers is met before anything is written")
	sync.mutex_lock(&script.mu)
	defer sync.mutex_unlock(&script.mu)
	wait_for_headers(script, p, time.tick_add(time.tick_now(), SCRIPT_AWAIT))
	return nil
}

// Waits, with `script.mu` held, until `p.want_headers` responses have started
// or `deadline` passes, and counts the 503s among them.
@(private = "file")
wait_for_headers :: proc(script: ^Script, p: ^Stall_Probe, deadline: time.Tick) {
	for {
		p.headers, _ = frames_of(script.output[:], .Headers) // lint:allow the first payload, not an error
		if p.headers >= p.want_headers {
			p.met = true
			break
		}
		left := time.tick_diff(time.tick_now(), deadline)
		if left <= 0 || !sync.cond_wait_with_timeout(&script.written, &script.mu, left) {
			break
		}
	}
	p.shed = statuses_of(script.output[:], "503")
}

// Resets the second half of the streams once every answer is queued behind
// writers the test holds the places of, then walks the queue as a writer
// coming free does, and counts the streams left once it has.
@(private = "file")
Reset_Probe :: struct {
	stall:   Stall_Probe,
	hc:      ^h2.Conn,
	phase:   int,
	frames:  [dynamic]u8,
	// The connection's streams once the queue was walked, and whether it was.
	held:    int,
	walked:  bool,
}

@(private = "file")
reset_probe :: proc(script: ^Script, data: rawptr) -> []u8 {
	p := cast(^Reset_Probe)data
	p.phase += 1
	switch p.phase {
	case 1:
		stall_probe(script, &p.stall)
		sync.mutex_lock(&p.stall.ctx.jobs_mu)
		if p.stall.ctx.queue_head != nil {
			p.hc = p.stall.ctx.queue_head.h2conn
		}
		sync.mutex_unlock(&p.stall.ctx.jobs_mu)
		for i in STREAM_MAX_IN_FLIGHT ..< 2 * STREAM_MAX_IN_FLIGHT {
			h2.write_frame_header(&p.frames, h2.RST_STREAM_SIZE, .Rst_Stream, 0, u32(2 * i + 1))
			h2.append_u32(&p.frames, u32(h2.Error_Code.Cancel))
		}
		return p.frames[:]
	case 2:
		for job := h2_next_answer(p.stall.ctx); job != nil; job = h2_next_answer(p.stall.ctx) {
			h2_write_answer(job)
			h2_job_free(job)
		}
		sync.mutex_lock(&p.stall.ctx.jobs_mu)
		p.walked = p.stall.ctx.writing == STREAM_MAX_IN_FLIGHT - 1 && p.stall.ctx.queue_head == nil
		sync.mutex_unlock(&p.stall.ctx.jobs_mu)
		if p.hc != nil {
			loop.lock(&p.hc.mu)
			p.held = len(p.hc.streams)
			loop.unlock(&p.hc.mu)
		}
		p.stall.charged = sync.atomic_load(&p.stall.ctx.answer_bytes)
	}
	return nil
}

/*
A queued answer whose stream the peer resets while it waits is let go when its
turn comes, stream and all: its slot in `h2.MAX_HELD_STREAMS`, its request bytes
and its answer's go back then, not when the connection ends. Kept, a peer that
resets what it queued would fill the table with streams nothing will ever
retire.

The answers queue behind `STREAM_MAX_IN_FLIGHT` writers whose places the test
holds, as a client that stops reading the socket holds them.
*/
@(test)
test_doh2_a_reset_queued_answer_gives_its_stream_back :: proc(t: ^testing.T) {
	REQUESTS :: 2 * STREAM_MAX_IN_FLIGHT
	cfg := doh2_config(REQUESTS)
	r: H2_Run
	if !h2_run_start(t, &r, &cfg) {
		return
	}
	defer h2_run_stop(&r)
	r.ctx.writing = STREAM_MAX_IN_FLIGHT
	probe := Reset_Probe {
		stall = {server = &r.s, ctx = &r.ctx, want_writing = STREAM_MAX_IN_FLIGHT, want_queued = REQUESTS},
	}
	defer delete(probe.frames)
	r.script.spent = reset_probe
	r.script.spent_data = &probe
	h2_run_serve(&r, "/not-the-endpoint", REQUESTS, initial_window = 0)
	defer delete(r.script.output)

	// The premise: every answer was queued, then the queue was walked with the
	// connection open.
	if !testing.expectf(t, probe.stall.settled, "%d answers queued", probe.stall.queued) {
		return
	}
	testing.expect(t, probe.walked, "the queue was never walked")
	// The answers left on their streams for a window that never opens, and
	// nothing the peer reset.
	testing.expect_value(t, statuses_of(r.script.output[:], "404"), REQUESTS - STREAM_MAX_IN_FLIGHT)
	testing.expect_value(t, probe.held, REQUESTS - STREAM_MAX_IN_FLIGHT)
	testing.expect_value(t, probe.stall.charged, (REQUESTS - STREAM_MAX_IN_FLIGHT) * len(NOT_FOUND_BODY))
}

// What came of one request for another path, and what the server held after it.
@(private = "file")
Refused :: struct {
	status:  string,
	body:    bool,
	pending: int,
	charged: int,
	// What the server's `answer_pool` held once the reply was out.
	pooled:  int,
	// Whether the reply's HEADERS frame ended its stream: no body to follow.
	ended:   bool,
}

/*
One request for another path on a connection with `charged` bytes of answers
already waiting, on a server whose `answer_pool` is full with `pool_full`, on a
loop whose fibers cannot allocate `refuse` bytes; zero refuses nothing. The peer
stays until `await` is written: an answer's body can go out after its headers.
*/
@(private = "file")
refused_answer :: proc(t: ^testing.T, charged: int, pool_full := false, refuse := 0, await := "GMT") -> (r: Refused) {
	cfg := doh2_config(STREAM_MAX_IN_FLIGHT)
	refusing := Refusing_Allocator {
		size = refuse,
	}
	run: H2_Run
	if !h2_run_start(t, &run, &cfg, fibers = refusing_allocator(&refusing)) {
		return
	}
	defer h2_run_stop(&run)
	pool := answer_pool_size(&run.s)
	if !testing.expect(t, pool > 0, "the server has no answer pool") {
		return
	}
	if pool_full {
		run.s.answer_pool = pool
	}
	run.ctx.answer_bytes = charged
	// A 404 is a table index on the wire, but every reply's `date` ends in GMT.
	h2_run_serve(&run, "/not-the-endpoint", await = await)
	defer delete(run.script.output)
	return Refused {
		status = strings.clone(first_status(run.script.output[:]), context.temp_allocator),
		body = wrote_a_body(run.script.output[:]),
		pending = queries_pending(&run.s),
		charged = run.ctx.answer_bytes,
		pooled = run.s.answer_pool,
		ended = headers_end_stream(run.script.output[:]),
	}
}

// Whether the first HEADERS frame in `out` ends its stream (END_STREAM), which
// is settled when it is written, however soon the peer leaves after it.
@(private = "file")
headers_end_stream :: proc(out: []u8) -> bool {
	rest := out
	for h in next_frame(&rest) {
		if h.type == .Headers {
			return h.flags & h2.FLAG_END_STREAM != 0
		}
	}
	return false
}

/*
An answer that would take its connection past `STREAM_MAX_ANSWER_BYTES` waiting
on the client, on a server whose `answer_pool` is full, is answered 503 instead,
with no body to wait on the window, and its place given back.
*/
@(test)
test_doh2_an_answer_past_the_connection_budget_and_the_pool_is_503 :: proc(t: ^testing.T) {
	// This test alone resets the flag; see `test_each_answer_budget_flag_has_one_test`.
	sync.atomic_store(&answer_budget_reported[.DoH], false)
	got := refused_answer(t, charged = STREAM_MAX_ANSWER_BYTES, pool_full = true)
	testing.expect_value(t, got.status, "503")
	testing.expect(t, got.ended && !got.body, "the refusal carried a body, which waits on the window")
	testing.expect_value(t, got.pending, 0)
	testing.expect_value(t, got.charged, STREAM_MAX_ANSWER_BYTES)
	testing.expect(t, sync.atomic_load(&answer_budget_reported[.DoH]), "the refusal was not reported")
	free_all(context.temp_allocator)
}

/*
An answer past its connection's `STREAM_MAX_ANSWER_BYTES` on a server whose
`answer_pool` has room is answered (#816): a client reading more slowly than its
answers are built is no attack. Once written, its charge goes back, the pool's
with the connection's.
*/
@(test)
test_doh2_an_answer_past_the_connection_budget_waits_in_the_pool :: proc(t: ^testing.T) {
	// The body, written from the pool after the headers.
	got := refused_answer(t, charged = STREAM_MAX_ANSWER_BYTES, await = NOT_FOUND_BODY)
	testing.expect_value(t, got.status, "404")
	testing.expect(t, got.body, "the answer went without its body")
	testing.expect_value(t, got.pending, 0)
	testing.expect_value(t, got.charged, STREAM_MAX_ANSWER_BYTES)
	testing.expect_value(t, got.pooled, 0)
	free_all(context.temp_allocator)
}

/*
An answer there is no room to move off its scratch is answered 503 too, its
place given back first: kept on the scratch, it would hold that place for as
long as the client kept its window shut, which is #792 again under memory
pressure.
*/
@(test)
test_doh2_an_answer_with_no_room_to_move_is_503 :: proc(t: ^testing.T) {
	got := refused_answer(t, charged = 0, refuse = len(NOT_FOUND_BODY))
	testing.expect_value(t, got.status, "503")
	testing.expect(t, got.ended && !got.body, "the refusal carried a body, which waits on the window")
	testing.expect_value(t, got.pending, 0)
	testing.expect_value(t, got.charged, 0)
	free_all(context.temp_allocator)
}

/*
A reply to HEAD carries no body, so none is kept or charged for it: on a
connection whose answer budget is spent, a HEAD is still answered, with the
status the GET would have had.
*/
@(test)
test_doh2_a_head_answer_charges_no_body :: proc(t: ^testing.T) {
	cfg := doh2_config(STREAM_MAX_IN_FLIGHT)
	r: H2_Run
	if !h2_run_start(t, &r, &cfg) {
		return
	}
	defer h2_run_stop(&r)
	r.ctx.answer_bytes = STREAM_MAX_ANSWER_BYTES
	// The peer stays until the reply is out: a 404 is a table index on the
	// wire, but every reply's `date` ends in GMT.
	h2_run_serve(&r, "/not-the-endpoint", method = "HEAD", await = "GMT")
	defer delete(r.script.output)

	testing.expect_value(t, first_status(r.script.output[:]), "404")
	testing.expect(t, headers_end_stream(r.script.output[:]) && !wrote_a_body(r.script.output[:]), "a reply to HEAD carried a body")
	testing.expect_value(t, r.ctx.answer_bytes, STREAM_MAX_ANSWER_BYTES)
}
