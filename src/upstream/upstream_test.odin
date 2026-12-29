package upstream

import "base:runtime"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:os"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import "elodin:config"
import "elodin:dns"
import "elodin:loop"
import "elodin:netx"
import "elodin:testkit"
import "elodin:tlsx"

@(private = "file")
Mock :: struct {
	socket: net.UDP_Socket,
	stop:   bool,
}

/*
`m` started on loopback and a race group's settings over two members both
pointing at it, with an A query for `example.com.` under `id`. On false nothing
is left to stop.
*/
@(private = "file")
race_setup :: proc(t: ^testing.T, m: ^Echo_Mock, responder: ^^thread.Thread, id: u16) -> (cfg: config.Upstream_Config, wire: []u8, ok: bool) {
	bound: net.Endpoint
	bound, responder^ = serve_udp_mock(t, m, echo_mock_loop) or_return
	servers := make([]config.Upstream_Spec, 2, context.temp_allocator)
	servers[0] = {name = "a", kind = .UDP, address = "127.0.0.1", port = bound.port}
	servers[1] = {name = "b", kind = .UDP, address = "127.0.0.1", port = bound.port}
	cfg = config.Upstream_Config{strategy = .Race, timeout = 2 * time.Second, attempts = 1, servers = servers}
	query := dns.Message{id = id, question = []dns.Question{{name = "example.com.", type = .A, class = .IN}}}
	enc_err: dns.Encode_Error
	wire, _, enc_err = dns.encode_message(query, context.temp_allocator)
	if !testing.expectf(t, enc_err == .None, "cannot encode the query: %v", enc_err) {
		stop_udp_mock(m, responder^)
		return {}, nil, false
	}
	return cfg, wire, true
}

// Whether every race leg has let go of `g`.
@(private = "file")
legs_done :: proc(g: ^Group) -> bool {
	return !busy(g)
}

// The arena behind `context.temp_allocator`, or nil if this thread was given
// something else and the measurement would be meaningless.
@(private = "file")
temp_arena :: proc() -> ^runtime.Arena {
	if context.temp_allocator.procedure != runtime.default_temp_allocator_proc {
		return nil
	}
	data := cast(^runtime.Default_Temp_Allocator)context.temp_allocator.data
	if data == nil {
		return nil
	}
	return &data.arena
}

/*
A race starts only the legs its budget has room for. A loser runs on after its
query has the answer, so the budget, not the query, is what bounds them: with no
room the members are asked in turn, with room for one only one is asked, and with
no budget every member is.
*/
@(test)
test_a_race_starts_only_the_legs_its_budget_has_room_for :: proc(t: ^testing.T) {
	m := Echo_Mock{}
	responder: ^thread.Thread
	cfg, wire, ok := race_setup(t, &m, &responder, 0x2B2B)
	if !ok {
		return
	}
	defer stop_udp_mock(&m, responder)

	Case :: struct {
		name:   string,
		budget: ^Racer_Budget,
		asked:  int,
	}
	full := Racer_Budget{in_flight = 1, limit = 1}
	room := Racer_Budget{limit = 1}
	cases := []Case {
		{"no room", &full, 1},
		{"room for one", &room, 1},
		{"no budget", nil, 2},
	}
	for c in cases {
		g, gerr := make_group(cfg, racers = c.budget)
		if !testing.expectf(t, gerr == .None, "%s: cannot build the group: %v", c.name, gerr) {
			return
		}
		before := sync.atomic_load(&m.hits)
		_, _, err := resolve_race(g, wire, 2 * time.Second, context.temp_allocator)
		testing.expectf(t, err == .None, "%s: the race was not answered: %v", c.name, err)
		// Every leg has let go of the group once it is not busy, and a leg that
		// has let go has had its answer.
		if !testkit.wait_until(g, legs_done, 5 * time.Second) {
			// A leg still holds the group and this frame's budgets: the test
			// ends where it stands, which the runner keeps (see `stop_loop_within`).
			testing.fail_now(t, fmt.tprintf("%s: a leg never finished", c.name))
		}
		testing.expectf(
			t,
			sync.atomic_load(&m.hits) - before == c.asked,
			"%s: %d members asked, want %d",
			c.name,
			sync.atomic_load(&m.hits) - before,
			c.asked,
		)
		if c.budget != nil {
			want := 1 if c.budget == &full else 0
			testing.expectf(t, sync.atomic_load(&c.budget.in_flight) == want, "%s: the budget was not given back", c.name)
		}
		destroy_group(g)
	}
	free_all(context.temp_allocator)
}

/*
A race answer the caller's arena has no room for is `Out_Of_Memory`, not an
empty reply: an empty one reads as a NOERROR that is no referral, so the sweep
would take it and the client would be sent nothing.
*/
@(test)
test_a_race_answer_that_cannot_be_copied_is_not_an_empty_answer :: proc(t: ^testing.T) {
	m := Echo_Mock{}
	responder: ^thread.Thread
	cfg, wire, ok := race_setup(t, &m, &responder, 0x2C2C)
	if !ok {
		return
	}
	defer stop_udp_mock(&m, responder)
	g, gerr := make_group(cfg)
	if !testing.expectf(t, gerr == .None, "cannot build the group: %v", gerr) {
		return
	}
	resp, _, err := resolve_race(g, wire, 2 * time.Second, mem.nil_allocator())
	testing.expect_value(t, err, Error.Out_Of_Memory)
	testing.expect_value(t, len(resp), 0)
	if !testkit.wait_until(g, legs_done, 5 * time.Second) {
		// A leg still holds the group: the test ends where it stands, which the
		// runner keeps (see `stop_loop_within`).
		testing.fail_now(t, "a leg never finished")
	}
	destroy_group(g)
	free_all(context.temp_allocator)
}

// A group with no usable server is refused with nothing left allocated: a reload
// that cannot build one keeps running, so a leak here is one per SIGHUP.
@(test)
test_a_group_with_no_usable_server_releases_what_it_took :: proc(t: ^testing.T) {
	g, err := make_group(config.Upstream_Config{})
	testing.expect(t, g == nil, "a group with no servers was built")
	testing.expect_value(t, err, Error.Not_Resolved)
}

/*
A race leg runs on a pool worker that lives as long as the process does, and
nothing outside `race_worker` resets that thread's scratch arena. The arena
chains a fresh block when the current one fills rather than reusing it, so a leg
that leaves its scratch behind costs the server a few kilobytes per query
forever. The test below drives real legs against a loopback responder and checks
the arena is back to empty after each one.
*/
@(test)
test_race_worker_releases_its_scratch :: proc(t: ^testing.T) {
	arena := temp_arena()
	if arena == nil {
		testing.expect(t, false, "this thread has no default temp allocator to measure")
		return
	}

	m := Echo_Mock{}
	u, responder, ok := start_udp_mock(t, &m, echo_mock_loop)
	if !ok {
		return
	}
	defer stop_udp_mock(&m, responder, u)

	wire := example_query(0x2A2A, edns = false)

	LEGS :: 64

	// Laid out the way `resolve_race` lays it out, since `race_worker` releases
	// the state itself and expects to own all of this.
	st := new(Race_State)
	st.refs = 1
	st.last_err = .Timeout
	st.timeout = 2 * time.Second
	st.query = make([]u8, len(wire))
	copy(st.query, wire)
	st.jobs = make([]Race_Job, LEGS)
	group := Group{}
	st.group = &group

	// `wire` lives in the arena the legs are about to reset, and it has been
	// copied into `st.query` by now.
	free_all(context.temp_allocator)

	answered := 0
	for i in 0 ..< LEGS {
		st.jobs[i] = Race_Job {
			upstream = u,
			state    = st,
		}
		sync.mutex_lock(&st.mu)
		st.refs += 1
		st.outstanding += 1
		sync.mutex_unlock(&st.mu)
		sync.atomic_add(&group.racing, 1)

		race_worker(&st.jobs[i])

		// Both readings are taken before anything else runs: formatting a failure
		// message would itself allocate from the arena being measured.
		used := arena.total_used
		if st.response != nil {
			answered += 1
		}
		if used != 0 {
			testing.expectf(
				t,
				false,
				"leg %d left %d bytes in the temp arena; race_worker did not reset it",
				i,
				used,
			)
			break
		}
	}

	// Legs that allocate nothing would satisfy the check above without proving
	// anything, so confirm the responder was actually reached.
	testing.expect(t, answered > 0, "no leg ever got an answer, so nothing was measured")
	// And each leg let go of the group as it finished, which is what a reload
	// waits on before releasing one; see `busy`.
	testing.expect(t, !busy(&group), "a finished race worker still counts against its group")
	race_state_release(st)
}

/*
An HTTP responder that serves exactly one connection and then returns.

One connection is all any test here needs, and it keeps the mock free of the
stop flag a long-running loop would want. Its accept is bounded by a timeout on
the listener - `start_http_mock` always sets one - so a client that never dials
fails the test rather than hanging the join.
*/
@(private)
Http_Mock :: struct {
	listener: net.TCP_Socket,
	reply:    string,
	// Keep the connection open after the reply, until the client closes it or
	// `HTTP_MOCK_HOLD` passes, as a server holding a kept-alive connection does.
	hold:     bool,
}

/*
How long a holding `Http_Mock` keeps a connection the client leaves open, and
the idle bound `exchange_against` reads under against one (and each read of
`drain_request` waits under): well inside the hold,
so a read past the end of the reply ends in `.Timeout` rather than at the
mock's close, and far past the moment any reply takes to cross loopback.
*/
@(private)
HTTP_MOCK_HOLD :: 10 * time.Second
@(private)
HTTP_MOCK_IDLE :: 5 * time.Second

@(private)
http_mock_once :: proc(m: ^Http_Mock) {
	client, _, err := net.accept_tcp(m.listener)
	if err != nil {
		return
	}
	defer net.close(client)
	if _, whole := drain_request(client); !whole {
		return
	}
	_, _ = net.send_tcp(client, transmute([]u8)m.reply) // lint:allow a reply lost here fails the exchange under test
	if m.hold {
		if !mock_bound(client, HTTP_MOCK_HOLD) {
			return
		}
		buf: [dns.MAX_UDP_SIZE]u8
		for {
			n, rerr := net.recv_tcp(client, buf[:])
			if rerr != nil || n <= 0 {
				break
			}
		}
	}
	// Closing here is what ends a reply with no length information, which is how
	// the truncated-body case below reaches its error path.
}

// A running `Http_Mock`: its thread and the address it listens on.
@(private)
Http_Run :: struct {
	mock:   Http_Mock,
	server: ^thread.Thread,
	bound:  net.Endpoint,
}

// How long an `Http_Mock` from `start_http_mock` waits for its one connection.
@(private)
HTTP_MOCK_ACCEPT :: 3 * time.Second

/*
Listen on loopback and answer the first connection with `reply`, on a thread of
its own; `stop_http_mock` ends it. The accept gives up after `accept`, so a test
that never dials - a regression that sends the client elsewhere, or a return
before the dial - fails rather than hangs the join. Nil, with the test failed,
where it cannot be set up.
*/
@(private)
start_http_mock :: proc(
	t: ^testing.T,
	reply: string,
	hold := false,
	accept := HTTP_MOCK_ACCEPT,
	loc := #caller_location,
) -> (
	run: ^Http_Run,
	ok: bool,
) {
	listener, bound := testkit.listen_loopback(t, loc) or_return
	if serr := net.set_option(listener, .Receive_Timeout, accept); !testing.expectf(t, serr == nil, "cannot bound the accept: %v", serr, loc = loc) {
		net.close(listener)
		return nil, false
	}
	run = new(Http_Run)
	run.mock = Http_Mock {
		listener = listener,
		reply    = reply,
		hold     = hold,
	}
	run.bound = bound
	run.server = thread.create_and_start_with_poly_data(&run.mock, http_mock_once)
	if !testing.expect(t, run.server != nil, "cannot start the HTTP mock", loc = loc) {
		net.close(listener)
		free(run)
		return nil, false
	}
	return run, true
}

@(private)
stop_http_mock :: proc(run: ^Http_Run) {
	thread.join(run.server)
	thread.destroy(run.server)
	net.close(run.mock.listener)
	free(run)
}

/*
Read the request the client sent, to its end, before answering or hanging up.

`close` on a socket with unread data in its receive buffer sends an RST rather
than a FIN, and the two are different errors here: an RST is `IO_Error` where a
FIN is `Peer_Closed`, which is the distinction half these tests are about. One
`recv` does not drain it - `http_exchange` writes the head and the body as
separate sends, so the request arrives as two segments and the second may still
be in flight when the first is read.

So the drain ends where the request says it does: at the blank line after its
head, then `Content-Length` bytes on. Not at a silence, which a client stalled
between its two sends breaks just as well (#949). A client that sends nothing
and closes ends it at the close; `HTTP_MOCK_IDLE` bounds each read, so one that
stalls and stays, before its request or inside it, ends there - a limit no test
here waits on. `whole` says the request's own end was what ended it, and a mock
answers only a whole request: one that ended any other way is a client that
did not send what the test meant it to, and answering anyway would let that
test pass on a reply to half a request.
*/
@(private)
drain_request :: proc(client: net.TCP_Socket) -> (read: int, whole: bool) {
	if !mock_bound(client, HTTP_MOCK_IDLE) {
		// Unbounded, the drain could wait on the client for good.
		return
	}
	head: [MOCK_REQUEST_HEAD_MAX]u8
	end := -1
	for end < 0 {
		if read == len(head) {
			return
		}
		n, err := net.recv_tcp(client, head[read:])
		if err != nil || n <= 0 {
			return
		}
		read += n
		end = strings.index(string(head[:read]), "\r\n\r\n")
	}
	// What of the body is still to come.
	length, framed := request_content_length(string(head[:end]))
	if !framed {
		return
	}
	left := length - (read - end - 4)
	buf: [4096]u8
	for left > 0 {
		n, err := net.recv_tcp(client, buf[:min(left, len(buf))])
		if err != nil || n <= 0 {
			return
		}
		read += n
		left -= n
	}
	return read, true
}

// The most of a request head `drain_request` reads before it stops looking for
// the end of one.
@(private)
MOCK_REQUEST_HEAD_MAX :: 16 * 1024

// The `Content-Length` of the request whose head, up to its blank line, is
// `head`; 0 when it has none, as a request with no body does. Not `ok` for a
// head whose body this cannot measure, which no drain can end at: a length that
// is no length a DNS message has, a second length, a `Transfer-Encoding` (the
// client never sends one), or a field name ending in white space (RFC 9112 5.1).
@(private)
request_content_length :: proc(head: string) -> (length: int, ok: bool) {
	rest := head
	found := false
	for line in strings.split_lines_iterator(&rest) {
		colon := strings.index_byte(line, ':')
		if colon < 0 {
			continue
		}
		name := line[:colon]
		if strings.has_suffix(name, " ") || strings.has_suffix(name, "\t") || dns.name_equal_fold(name, "transfer-encoding") {
			return 0, false
		}
		if !dns.name_equal_fold(name, "content-length") {
			continue
		}
		if found {
			return 0, false
		}
		n := netx.parse_decimal(strings.trim_space(line[colon + 1:]), dns.MAX_MESSAGE) or_return
		length, found = int(n), true
	}
	return length, true
}

@(private = "file")
Drain_Case :: struct {
	name:  string,
	sends: []string,
	// Slept before each send after the first, past the 50 ms of quiet the drain
	// once took for the end of a request (#949).
	delay: time.Duration,
	whole: bool,
}

@(private = "file")
Drain_Job :: struct {
	socket: net.TCP_Socket,
	read:   int,
	whole:  bool,
}

/*
The drain reads to the end the request declares, however late its body comes,
and stops there with the client still connected, rather than at the client's
close or the bound. A client that sends nothing and closes ends it with nothing
read.
*/
@(test)
test_drain_request_reads_to_the_end_of_the_request :: proc(t: ^testing.T) {
	POST_HEAD :: "POST /dns-query HTTP/1.1\r\nHost: m\r\ncontent-length:  5 \r\n\r\n"
	GET_HEAD :: "GET / HTTP/1.1\r\nHost: m\r\n\r\n"
	cases := []Drain_Case {
		{"a body sent late", {POST_HEAD, "hello"}, 200 * time.Millisecond, true},
		{"a head sent in pieces", {"POST /dns-query HTTP/1.1\r\n", "Content-Length: 5\r\n\r", "\nhello"}, 100 * time.Millisecond, true},
		{"one send", {POST_HEAD + "hello"}, 0, true},
		{"no body", {GET_HEAD}, 0, true},
		{"nothing", {}, 0, false},
		// No length a drain can end at: not whole, rather than read to the
		// bound or a close passed off as the request's end.
		{"a chunked body", {"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"}, 0, false},
	}
	for c in cases {
		if !drain_case(t, c) {
			return
		}
	}
}

// One `Drain_Case` against a live drain; false when the case could not be set
// up, which ends the table.
@(private = "file")
drain_case :: proc(t: ^testing.T, c: Drain_Case) -> bool {
	// All of what was sent, which is all of one request.
	want := 0
	for s in c.sends {
		want += len(s)
	}
	listener, bound, listening := testkit.listen_loopback(t)
	if !listening {
		return false
	}
	set_or_fail(t, listener, .Receive_Timeout, 3 * time.Second)
	client, derr := dial_tcp_timeout(bound, 2 * time.Second)
	if !testing.expectf(t, derr == .None, "%s: cannot dial: %v", c.name, derr) {
		net.close(listener)
		return false
	}
	server, _, aerr := net.accept_tcp(listener)
	net.close(listener)
	if !testing.expectf(t, aerr == nil, "%s: cannot accept: %v", c.name, aerr) {
		net.close(client)
		return false
	}
	job := Drain_Job {
		socket = server,
	}
	drainer := must_start(t, thread.create_and_start_with_poly_data(&job, proc(j: ^Drain_Job) {j.read, j.whole = drain_request(j.socket)}))
	for s, i in c.sends {
		if i > 0 {
			time.sleep(c.delay) // lint:allow the stall is the stimulus: the drain waits out any pace up to its bound
		}
		n, serr := net.send_tcp(client, transmute([]u8)s)
		testing.expectf(t, serr == nil && n == len(s), "%s: send %d: %d bytes, %v", c.name, i, n, serr)
	}
	if len(c.sends) == 0 {
		net.close(client)
	}
	// Joined with the client still open when it sent anything: a drain that
	// waited for the close would end only at its bound, and not whole.
	thread.join(drainer)
	thread.destroy(drainer)
	if len(c.sends) > 0 {
		net.close(client)
	}
	net.close(server)
	testing.expectf(t, job.read == want && job.whole == c.whole, "%s: drained %d bytes, whole %v; want %d, %v", c.name, job.read, job.whole, want, c.whole)
	return true
}

/*
The heads whose body the drain cannot measure are not `ok`, so it ends them not
whole without waiting on a body: a length past any message (the cap, which a
drain would otherwise wait out to its bound), a second length, a chunked body,
and a name ending in white space, which would hide the length it names.
*/
@(test)
test_request_content_length_refuses_what_it_cannot_measure :: proc(t: ^testing.T) {
	Length_Case :: struct {
		head:   string,
		length: int,
		ok:     bool,
	}
	cases := []Length_Case {
		{"GET / HTTP/1.1\r\nHost: m", 0, true},
		{"POST / HTTP/1.1\r\ncontent-LENGTH:  5 ", 5, true},
		{"POST / HTTP/1.1\r\nContent-Length: 70000", 0, false},
		{"POST / HTTP/1.1\r\nContent-Length: 5x", 0, false},
		{"POST / HTTP/1.1\r\nContent-Length: 0\r\nContent-Length: 5", 0, false},
		{"POST / HTTP/1.1\r\nTransfer-Encoding: chunked", 0, false},
		{"POST / HTTP/1.1\r\nContent-Length : 5", 0, false},
		{"POST / HTTP/1.1\r\nContent-Length\t: 5", 0, false},
	}
	for c in cases {
		length, ok := request_content_length(c.head)
		testing.expectf(t, length == c.length && ok == c.ok, "%q: %d, %v; want %d, %v", c.head, length, ok, c.length, c.ok)
	}
}

/*
`reply` read through `exchange_against` under a tracking allocator of its own,
the exchange expected to succeed. The body is freed before this returns, so only
what was read off the head is the caller's to look at.
*/
@(private)
response_head :: proc(t: ^testing.T, reply: string) -> (resp: Http_Response, ok: bool) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)
	err: Error
	resp, err, ok = exchange_against(t, reply, &track)
	if !ok {
		return
	}
	ok = testing.expectf(t, err == .None, "%q: %v", reply, err)
	if len(resp.body) > 0 {
		delete(resp.body, mem.tracking_allocator(&track))
		resp.body = nil
	}
	return
}

/*
Run one exchange against `reply` and hand back what the caller's allocator was
left holding.

`http_exchange` documents the body as the only thing the caller owns, so once
that is released a correct exchange has nothing outstanding.
*/
@(private)
exchange_against :: proc(
	t: ^testing.T,
	reply: string,
	track: ^mem.Tracking_Allocator,
	hold := false,
) -> (
	resp: Http_Response,
	err: Error,
	ok: bool,
) {
	run, started := start_http_mock(t, reply, hold = hold)
	if !started {
		return {}, .None, false
	}
	defer stop_http_mock(run)

	socket, derr := dial_tcp_timeout(run.bound, 2 * time.Second)
	if derr != .None {
		testing.expectf(t, false, "cannot dial the mock: %v", derr)
		return {}, .None, false
	}
	stream := Stream {
		socket = socket,
	}
	defer stream_close(&stream)

	resp, err = http_exchange(
		&stream,
		Http_Request{method = "GET", path = "/list.txt", host = "mock.invalid", accept = "text/plain"},
		mem.tracking_allocator(track),
		idle = HTTP_MOCK_IDLE if hold else 0,
	)
	return resp, err, true
}

/*
A body is held once while it is read, and afterwards in exactly its size: not in
the reader's buffer and a copy of it (#414), nor in a buffer still holding every
chunk already copied out, nor in the slack its doubling left.

A buffer grown by doubling from 8 KB holds 1,000,000 bytes in 1 MiB, 5% over,
so a body held twice at any point is the only way past the peak bound. The same
5% is inside any ratio bound on what is held, so that one is exact.
*/
@(test)
test_a_body_is_held_once_while_it_is_read :: proc(t: ^testing.T) {
	SIZE :: 1_000_000
	sized := strings.builder_make()
	defer strings.builder_destroy(&sized)
	fmt.sbprintf(&sized, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", SIZE)
	unframed := strings.builder_make()
	defer strings.builder_destroy(&unframed)
	strings.write_string(&unframed, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
	chunked := strings.builder_make()
	defer strings.builder_destroy(&chunked)
	strings.write_string(&chunked, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
	for _ in 0 ..< SIZE / 1000 {
		strings.write_string(&chunked, "3e8\r\n")
		for _ in 0 ..< 1000 {
			strings.write_byte(&chunked, 'x')
		}
		strings.write_string(&chunked, "\r\n")
	}
	strings.write_string(&chunked, "0\r\n\r\n")
	one_chunk := strings.builder_make()
	defer strings.builder_destroy(&one_chunk)
	fmt.sbprintf(&one_chunk, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n%x\r\n", SIZE)
	for _ in 0 ..< SIZE {
		strings.write_byte(&sized, 'x')
		strings.write_byte(&unframed, 'x')
		strings.write_byte(&one_chunk, 'x')
	}
	strings.write_string(&one_chunk, "\r\n0\r\n\r\n")

	framings := [4]string{"Content-Length", "until close", "chunked", "one chunk"}
	replies := [4]string {
		strings.to_string(sized),
		strings.to_string(unframed),
		strings.to_string(chunked),
		strings.to_string(one_chunk),
	}
	for reply, framing in replies {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, context.allocator)
		defer mem.tracking_allocator_destroy(&track)
		{
			context.allocator = mem.tracking_allocator(&track)
			resp, err, ok := exchange_against(t, reply, &track)
			if !ok {
				continue
			}
			testing.expect_value(t, err, Error.None)
			testing.expect_value(t, len(resp.body), SIZE)
			testing.expectf(
				t,
				track.current_memory_allocated == SIZE,
				"%s: a %d-byte body is held in %d bytes",
				framings[framing],
				SIZE,
				track.current_memory_allocated,
			)
			delete(resp.body)
		}
		testing.expectf(
			t,
			track.peak_memory_allocated < 1.2 * SIZE,
			"%s: a %d-byte body peaked at %d bytes",
			framings[framing],
			SIZE,
			track.peak_memory_allocated,
		)
	}
	free_all(context.temp_allocator)
}

/*
A body ended by the close before a byte of it arrived is no body, and holds
nothing: callers free a body only when it has a length, so an empty one that
still owned the reader's buffer would leak it.
*/
@(test)
test_an_empty_body_holds_nothing :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)
	{
		// The reader's buffer in the caller's allocator, as a list's is.
		context.allocator = mem.tracking_allocator(&track)
		resp, err, ok := exchange_against(t, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n", &track)
		if !ok {
			return
		}
		testing.expect_value(t, err, Error.None)
		testing.expectf(t, resp.body == nil, "an empty body came back as %d bytes at %p", len(resp.body), raw_data(resp.body))
	}
	testkit.expect_no_leaks(t, &track, "empty body")
	free_all(context.temp_allocator)
}

/*
A body that arrived with the fields sits past them in the reader's buffer, so the
buffer handed over as the body is the body moved to its start: whole, and held in
exactly its size.
*/
@(test)
test_a_body_read_with_its_fields_is_handed_over_whole :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)
	{
		// The reader's buffer in the caller's allocator, as a list's is.
		context.allocator = mem.tracking_allocator(&track)
		resp, err, ok := exchange_against(t, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello", &track)
		if !ok {
			return
		}
		testing.expect_value(t, err, Error.None)
		testing.expect_value(t, string(resp.body), "hello")
		testing.expect_value(t, track.current_memory_allocated, 5)
		delete(resp.body)
	}
	testkit.expect_no_leaks(t, &track, "body read with its fields")
	free_all(context.temp_allocator)
}

@(test)
test_redirect_location_is_not_the_callers_to_free :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)

	// Two Location headers: a server repeating the field must not cost a string
	// per copy, and the first one is the one that counts.
	resp, err, ok := exchange_against(
		t,
		"HTTP/1.1 302 Found\r\nLocation: http://example.org/first\r\nLocation: http://example.org/second\r\nContent-Length: 0\r\n\r\n",
		&track,
	)
	if !ok {
		return
	}
	testing.expectf(t, err == .None, "exchange failed: %v", err)
	testing.expect_value(t, resp.status, 302)
	testing.expect_value(t, resp.location, "http://example.org/first")
	testing.expect(t, resp.body == nil, "a zero-length body should be nil")

	testkit.expect_no_leaks(t, &track, "redirect")
	free_all(context.temp_allocator)
}

@(test)
test_truncated_chunked_body_is_released :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)

	// One chunk, then the connection drops before the terminating zero chunk.
	resp, err, ok := exchange_against(
		t,
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
		&track,
	)
	if !ok {
		return
	}
	testing.expect(t, err != .None, "a truncated chunked body was accepted")
	testing.expect(t, resp.body == nil, "a failed exchange returned a body")

	// The half-assembled body is the reader's to drop, not the caller's.
	testkit.expect_no_leaks(t, &track, "truncated chunked")
	free_all(context.temp_allocator)
}

// The query echoed back with the QR bit set and one A record from TEST-NET-3.
@(private = "file")
a_record_reply :: proc(query: []u8) -> []u8 {
	out := make([dynamic]u8, 0, len(query) + 16, context.temp_allocator)
	append(&out, ..query)
	out[2] |= 0x80
	out[6], out[7] = 0, 1 // one answer
	// Owner name as a pointer back to the question at offset 12, then A/IN,
	// a TTL, and a four-byte address from TEST-NET-3.
	append(&out, 0xc0, 0x0c)
	append(&out, 0, 1, 0, 1)
	append(&out, 0, 0, 0, 60)
	append(&out, 0, 4)
	append(&out, 203, 0, 113, 7)
	return out[:]
}

/*
A header field costs a line, and the header scan counts fields as well as
lines. The `MAX_HTTP_LINE` cap in `reader_line` bounds one line, not how many of
them arrive, so without a count a list host answering with field after short
field would keep the parser reading for as long as it cared to send. Nothing here
is the caller's memory, but the work is ours, and a response that needs more
than `MAX_HTTP_HEADERS` fields to be understood is not one worth waiting for.

Trailers are the same loop by another name, so the chunked reader is held to the
same count.
*/
@(private = "file")
many_field_reply :: proc(count: int, trailers: bool) -> string {
	b := strings.builder_make(context.temp_allocator)
	strings.write_string(&b, "HTTP/1.1 200 OK\r\n")
	if trailers {
		strings.write_string(&b, "Transfer-Encoding: chunked\r\n")
	} else {
		strings.write_string(&b, "Content-Length: 0\r\n")
	}
	if !trailers {
		for i in 0 ..< count {
			fmt.sbprintf(&b, "X-Pad-%d: v\r\n", i)
		}
	}
	strings.write_string(&b, "\r\n")
	if trailers {
		strings.write_string(&b, "0\r\n")
		for i in 0 ..< count {
			fmt.sbprintf(&b, "X-Trailer-%d: v\r\n", i)
		}
		strings.write_string(&b, "\r\n")
	}
	return strings.to_string(b)
}

@(test)
test_header_count_is_capped :: proc(t: ^testing.T) {
	Case :: struct {
		count:    int,
		trailers: bool,
		refused:  bool,
		what:     string,
	}
	CASES := []Case {
		{MAX_HTTP_HEADERS - 1, false, false, "headers under the cap"},
		{MAX_HTTP_HEADERS + 1, false, true, "headers over the cap"},
		{MAX_HTTP_HEADERS - 1, true, false, "trailers under the cap"},
		{MAX_HTTP_HEADERS + 1, true, true, "trailers over the cap"},
	}

	for c in CASES {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, context.allocator)
		defer mem.tracking_allocator_destroy(&track)

		resp, err, ok := exchange_against(t, many_field_reply(c.count, c.trailers), &track)
		if !ok {
			return
		}
		if c.refused {
			testing.expectf(t, err == .HTTP_Error, "%s: accepted with %v", c.what, err)
			testing.expectf(t, resp.body == nil, "%s: a refused exchange returned a body", c.what)
		} else {
			testing.expectf(t, err == .None, "%s: refused with %v", c.what, err)
		}

		if resp.body != nil {
			delete(resp.body, mem.tracking_allocator(&track))
		}
		testkit.expect_no_leaks(t, &track, c.what)
		free_all(context.temp_allocator)
	}
}

/*
A responder that answers every query with one A record, so a bootstrap lookup
gets far enough to be cached.
*/
@(private = "file")
a_record_loop :: proc(m: ^Mock) {
	buf: [dns.MAX_UDP_SIZE]u8
	for !sync.atomic_load(&m.stop) {
		n, client, err := net.recv_udp(m.socket, buf[:])
		if err != nil || n < dns.HEADER_SIZE {
			continue
		}
		_, _ = net.send_udp(m.socket, a_record_reply(buf[:n]), client) // lint:allow a reply lost here fails the exchange under test
		free_all(context.temp_allocator)
	}
}

@(private = "file")
Spoof_Mock :: struct {
	socket:  net.UDP_Socket, // the address the query is sent to
	spoofer: net.UDP_Socket, // an unrelated port the answer arrives from
	stop:    bool,
}

// Answer from a port the resolver never asked, as an off-path forgery would.
@(private = "file")
spoof_loop :: proc(m: ^Spoof_Mock) {
	buf: [dns.MAX_UDP_SIZE]u8
	for !sync.atomic_load(&m.stop) {
		n, client, err := net.recv_udp(m.socket, buf[:])
		if err != nil || n < dns.HEADER_SIZE {
			continue
		}
		_, _ = net.send_udp(m.spoofer, a_record_reply(buf[:n]), client) // lint:allow a reply lost here fails the exchange under test
		free_all(context.temp_allocator)
	}
}

// Answer with the right ID over a question that was never asked.
@(private = "file")
wrong_question_loop :: proc(m: ^Mock) {
	buf: [dns.MAX_UDP_SIZE]u8
	for !sync.atomic_load(&m.stop) {
		n, client, err := net.recv_udp(m.socket, buf[:])
		if err != nil || n <= dns.HEADER_SIZE + 1 {
			continue
		}
		reply := a_record_reply(buf[:n])
		// First byte of the first label of the question, so the name differs
		// while the ID and the QR bit stay agreeable.
		reply[dns.HEADER_SIZE + 1] = 'x'
		_, _ = net.send_udp(m.socket, reply, client) // lint:allow a reply lost here fails the exchange under test
		free_all(context.temp_allocator)
	}
}

/*
A bootstrap answer has to come from the server that was asked.

The 16-bit ID is all an off-path attacker has to guess, and the entry it lands in
is held for its TTL, up to `BOOTSTRAP_TTL`, and used to resolve blocklist hosts as
well as upstreams.
*/
@(test)
test_bootstrap_ignores_a_reply_from_another_port :: proc(t: ^testing.T) {
	m := Spoof_Mock{}
	spoofer, _, spoof_ok := bind_loopback_udp(t)
	if !spoof_ok {
		return
	}
	defer net.close(spoofer)
	m.spoofer = spoofer
	bound, responder, ok := serve_udp_mock(t, &m, spoof_loop)
	if !ok {
		return
	}
	defer stop_udp_mock(&m, responder)

	addr, _, _, err := bootstrap_query(
		net.endpoint_to_string(bound, context.temp_allocator),
		"mock.invalid",
		.A,
		time.tick_add(time.tick_now(), 200 * time.Millisecond),
	)
	testing.expect_value(t, err, Error.Not_Resolved)
	testing.expect(t, addr == nil, "a rejected answer still produced an address")
	free_all(context.temp_allocator)
}

// The question has to be echoed back too, as it is on the main exchange path.
@(test)
test_bootstrap_ignores_a_reply_to_another_question :: proc(t: ^testing.T) {
	m := Mock{}
	bound, responder, ok := serve_udp_mock(t, &m, wrong_question_loop)
	if !ok {
		return
	}
	defer stop_udp_mock(&m, responder)

	addr, _, _, err := bootstrap_query(
		net.endpoint_to_string(bound, context.temp_allocator),
		"mock.invalid",
		.A,
		time.tick_add(time.tick_now(), 200 * time.Millisecond),
	)
	testing.expect_value(t, err, Error.Not_Resolved)
	testing.expect(t, addr == nil, "a rejected answer still produced an address")
	free_all(context.temp_allocator)
}

// The honest responder is still accepted, so the checks above are not simply
// refusing everything.
@(test)
test_bootstrap_accepts_the_server_it_asked :: proc(t: ^testing.T) {
	m := Mock{}
	bound, responder, ok := serve_udp_mock(t, &m, a_record_loop)
	if !ok {
		return
	}
	defer stop_udp_mock(&m, responder)

	addr, _, _, err := bootstrap_query(
		net.endpoint_to_string(bound, context.temp_allocator),
		"mock.invalid",
		.A,
		time.tick_add(time.tick_now(), 200 * time.Millisecond),
	)
	testing.expect_value(t, err, Error.None)
	testing.expect_value(t, addr, net.Address(net.IP4_Address{203, 0, 113, 7}))
	free_all(context.temp_allocator)
}

// Enough bootstrap queries that both bounds below sit well clear of chance.
@(private = "file")
ID_TRIALS :: 64

@(private = "file")
Id_Mock :: struct {
	socket: net.UDP_Socket,
	// Written by the responder thread, read by the test once every query it
	// makes has been answered.
	ids:    [ID_TRIALS]u16,
	count:  int,
	stop:   bool,
}

// Record the transaction ID of every query, then answer it as an honest server
// would so the caller moves on to the next one.
@(private = "file")
id_recording_loop :: proc(m: ^Id_Mock) {
	buf: [dns.MAX_UDP_SIZE]u8
	for !sync.atomic_load(&m.stop) {
		n, client, err := net.recv_udp(m.socket, buf[:])
		if err != nil || n < dns.HEADER_SIZE {
			continue
		}
		if seen := sync.atomic_load(&m.count); seen < len(m.ids) {
			m.ids[seen], _ = dns.peek_id(buf[:n]) // lint:allow n is at least a header
			sync.atomic_store(&m.count, seen + 1)
		}
		_, _ = net.send_udp(m.socket, a_record_reply(buf[:n]), client) // lint:allow a reply lost here fails the exchange under test
		free_all(context.temp_allocator)
	}
}

/*
The transaction ID on a bootstrap query has to be drawn, not read off the clock.

The two tests above are the rest of what guards this path: the reply has to come
from the server that was asked and answer the question that was sent. That
leaves elodin's ephemeral source port and these sixteen bits as the whole of
what an off-path attacker has to guess, and a forged reply that gets past them
sets the address of the upstream itself — held for its TTL, up to `BOOTSTRAP_TTL`, consulted
for blocklist hosts as well, so one landed guess redirects every later query
rather than poisoning a single name.

An ID taken from the low bits of a nanosecond timestamp is not sixteen bits of
anything. It is a function of when the query went out, and bootstrap queries go
out at moments an attacker can watch for or cause: process start, a reload, an
upstream that just stopped answering.

So the check is against the clock rather than against randomness in the
abstract, which a test cannot establish anyway. Note the time immediately before
each query and see where the ID the responder receives sits relative to it.
Derived from the clock it lands a microsecond or two past that reading every
time; drawn, it lands in a window that size only as often as chance puts it
there.
*/
@(test)
test_bootstrap_query_id_does_not_follow_the_clock :: proc(t: ^testing.T) {
	TRIALS :: ID_TRIALS
	/*
	Nanoseconds between the reading below and the point the ID is chosen inside
	`bootstrap_query` — a port split, an address parse and a name
	canonicalisation, on the order of a microsecond. Wide enough that a thread
	descheduled in the middle still counts, narrow enough that a drawn ID misses
	it most of the time.
	*/
	WINDOW :: 20_000
	/*
	Chance puts a drawn ID inside that window WINDOW/65536 of the time, about a
	third of the trials; more than MAX_IN_WINDOW of them land there by chance
	with a probability of 3.5e-10 (the binomial tail). A clock-derived one lands
	there in every trial it is not descheduled out of.
	*/
	MAX_IN_WINDOW :: 43
	/*
	Fewer than MIN_DISTINCT distinct IDs among ID_TRIALS uniform 16-bit ones has
	a probability of 1.5e-10, so the two checks together fail a drawn ID less
	than once in 10^9 runs.
	*/
	MIN_DISTINCT :: ID_TRIALS - 4
	#assert(ID_TRIALS == 64 && WINDOW == 20_000, "the probabilities above are for these figures")

	m := Id_Mock{}
	bound, responder, ok := serve_udp_mock(t, &m, id_recording_loop)
	if !ok {
		return
	}
	defer stop_udp_mock(&m, responder)

	// Not from the temp allocator, which the loop below resets between trials so
	// that a receive buffer per trial is not held at once.
	address := net.endpoint_to_string(bound, context.allocator)
	defer delete(address)

	sent_at: [TRIALS]i64
	for i in 0 ..< TRIALS {
		sent_at[i] = time.now()._nsec
		addr, _, _, err := bootstrap_query(address, "mock.invalid", .A, time.tick_add(time.tick_now(), 200 * time.Millisecond))
		free_all(context.temp_allocator)
		if err != .None || addr == nil {
			testing.expectf(t, false, "trial %d: the honest responder's answer was refused", i)
			return
		}
	}

	seen := sync.atomic_load(&m.count)
	if seen != TRIALS {
		testing.expectf(t, false, "the responder saw %d queries, expected %d", seen, TRIALS)
		return
	}

	in_window := 0
	ids_seen: map[u16]bool
	defer delete(ids_seen)
	for i in 0 ..< TRIALS {
		id := m.ids[i]
		ids_seen[id] = true
		// Where the ID sits after the low sixteen bits of the send time, going
		// forwards and wrapping, which is what the elapsed nanoseconds would be
		// if the clock were where it came from.
		if (u32(id) + 65536 - u32(u16(sent_at[i]))) % 65536 < WINDOW {
			in_window += 1
		}
	}

	testing.expectf(
		t,
		in_window <= MAX_IN_WINDOW,
		"%d of %d bootstrap ids landed within %d ns after the send time; the id is coming from the clock",
		in_window,
		TRIALS,
		WINDOW,
	)
	// A constant ID, or one that only moves every few milliseconds, would also
	// sit inside that window - but so does a chance handful, so distinctness is
	// what tells the two apart.
	testing.expectf(
		t,
		len(ids_seen) >= MIN_DISTINCT,
		"only %d distinct ids in %d bootstrap queries",
		len(ids_seen),
		TRIALS,
	)
}

/*
Refreshing an expired entry must not clone the hostname again.

A map assignment keeps the key the map already holds, so the second clone would
be orphaned the moment it was handed over — once per hostname per refresh, for
as long as the process runs.
*/
@(test)
test_bootstrap_refresh_does_not_orphan_its_key :: proc(t: ^testing.T) {
	sync.mutex_lock(&bootstrap_cache_owner)
	defer sync.mutex_unlock(&bootstrap_cache_owner)
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)
	// The cache clones its keys and builds its map from the ambient allocator.
	context.allocator = mem.tracking_allocator(&track)

	m := Mock{}
	bound, responder, mock_ok := serve_udp_mock(t, &m, a_record_loop)
	if !mock_ok {
		return
	}
	defer stop_udp_mock(&m, responder)

	HOST :: "mock.invalid"
	servers := []string{net.endpoint_to_string(bound, context.temp_allocator)}

	// What the test holds before the cache allocates anything, which is what
	// `bootstrap_destroy` must bring it back to.
	baseline := len(track.allocation_map)
	addr, _, err := bootstrap_resolve(servers, HOST)
	testing.expect_value(t, err, Error.None)
	testing.expect(t, addr != nil, "the first lookup returned no address")
	settled := len(track.allocation_map)

	// Expire the entry so the next call takes the refresh path rather than
	// returning the cached address.
	sync.mutex_lock(&bootstrap_cache.mu)
	entry := bootstrap_cache.entries[HOST + "."]
	entry.expires = loop.moment_add(loop.moment_now(), -time.Minute)
	bootstrap_cache.entries[HOST + "."] = entry
	sync.mutex_unlock(&bootstrap_cache.mu)

	addr2, _, err2 := bootstrap_resolve(servers, HOST)
	testing.expect_value(t, err2, Error.None)
	testing.expect(t, addr2 != nil, "the refresh returned no address")

	testing.expectf(
		t,
		len(track.allocation_map) == settled,
		"the refresh added %d allocation(s); the hostname was cloned over a key the map already had",
		len(track.allocation_map) - settled,
	)
	testing.expect_value(t, len(bootstrap_cache.entries), 1)

	// A reload that replaces the bootstrap servers forgets what the old ones
	// said: the entry is removed, its key freed, and asking again resolves it
	// afresh. Checked here because this test owns the package-global cache.
	bootstrap_forget()
	testing.expect_value(t, len(bootstrap_cache.entries), 0)
	testing.expect_value(t, len(track.allocation_map), settled - 1)
	_, _, err3 := bootstrap_resolve(servers, HOST)
	testing.expect_value(t, err3, Error.None)
	testing.expect_value(t, len(track.allocation_map), settled)

	/*
	A new hostname sweeps out the expired ones (#530). A blocklist's redirect
	hops are resolved here too, under names the list host picks; unswept, the
	map would keep one key per hop for the life of the process.
	*/
	HOPS :: []string{"hop1.invalid", "hop2.invalid"}
	for hop in HOPS {
		_, _, hop_err := bootstrap_resolve(servers, hop)
		testing.expectf(t, hop_err == .None, "%s did not resolve: %v", hop, hop_err)
	}
	testing.expect_value(t, len(bootstrap_cache.entries), 1 + len(HOPS))
	sync.mutex_lock(&bootstrap_cache.mu)
	for _, &e in bootstrap_cache.entries {
		e.expires = loop.moment_add(loop.moment_now(), -time.Minute)
	}
	sync.mutex_unlock(&bootstrap_cache.mu)
	_, _, err4 := bootstrap_resolve(servers, "hop3.invalid")
	testing.expect_value(t, err4, Error.None)
	testing.expect_value(t, len(bootstrap_cache.entries), 1)
	testing.expect(t, "hop3.invalid." in bootstrap_cache.entries, "the new hostname was swept with the expired")
	// Another spelling of the same name is the same entry.
	_, _, err5 := bootstrap_resolve(servers, "HOP3.Invalid.")
	testing.expect_value(t, err5, Error.None)
	testing.expect_value(t, len(bootstrap_cache.entries), 1)
	testing.expect_value(t, len(track.allocation_map), settled)

	// Within the TTL the sweep frees nothing, so the count is capped too: a
	// name resolved while the map is full is answered and not kept.
	// Bounded by the cap, so a sweep that drops live entries fails the count
	// below rather than spinning here.
	for i := 1; i <= BOOTSTRAP_MAX_ENTRIES && len(bootstrap_cache.entries) < BOOTSTRAP_MAX_ENTRIES; i += 1 {
		name := fmt.tprintf("fill%d.invalid", i)
		if _, _, fill_err := bootstrap_resolve(servers, name); !testing.expectf(t, fill_err == .None, "%s did not resolve: %v", name, fill_err) {
			break
		}
	}
	_, _, over_err := bootstrap_resolve(servers, "over.invalid")
	testing.expect_value(t, over_err, Error.None)
	testing.expect_value(t, len(bootstrap_cache.entries), BOOTSTRAP_MAX_ENTRIES)
	testing.expect(t, !("over.invalid." in bootstrap_cache.entries), "a name past the cap was kept")

	// The cache is a package global that outlives this test, and its keys point
	// into the tracking allocator that is about to go away. Destroying it hands
	// back every key and the map's storage.
	bootstrap_destroy()
	testing.expect(t, bootstrap_cache.entries == nil, "the map survived its destroy")
	testing.expect_value(t, len(track.allocation_map), baseline)

	free_all(context.temp_allocator)
}

/*
A chunk size too large to be an int must be refused, not narrowed.

Read with `strconv.parse_u64_of_base`, a header of sixteen `F`s is a valid u64
that turns negative on the way into `int`. A negative count slips past the
body-size guard, walks the reader's position backwards and asks for a slice
whose end precedes its start. The release build's bounds checks would stop that
by killing the process a peer can reach; refusing the size is how it stays an
error instead. `h2.parse_chunk_line` reads any size past the limit as
`limit + 1`, which the reader refuses.
*/
@(test)
test_chunk_size_too_large_is_refused :: proc(t: ^testing.T) {
	CASES :: []string {
		"FFFFFFFFFFFFFFFF\r\nxxxx\r\n0\r\n\r\n",
		"8000000000000000\r\nxxxx\r\n0\r\n\r\n",
		// Longer than 16 digits: past 64 bits, and still read as past the limit.
		"10000000000000001\r\nxxxx\r\n0\r\n\r\n",
	}
	for body in CASES {
		r := Buf_Reader {
			buf = make([dynamic]u8, 0, 128, context.temp_allocator),
		}
		append(&r.buf, ..transmute([]u8)body)

		_, err := read_chunked(&r, context.temp_allocator, MAX_HTTP_BODY)
		testing.expectf(t, err != .None, "%q was accepted as a chunk size", body)
		testing.expectf(t, r.pos >= 0, "%q left the reader at position %d", body, r.pos)
	}
	free_all(context.temp_allocator)
}

// `max_body` is the most the caller's allocator is asked to hold, from the first
// reservation on: a small limit is not met with a full-size starting buffer.
@(test)
test_read_chunked_never_reserves_past_its_limit :: proc(t: ^testing.T) {
	body := "4\r\nabcd\r\n0\r\n\r\n"
	r := Buf_Reader {
		buf = make([dynamic]u8, 0, 128, context.temp_allocator),
	}
	append(&r.buf, ..transmute([]u8)body)
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)

	got, err := read_chunked(&r, mem.tracking_allocator(&track), 100)
	testing.expect_value(t, err, Error.None)
	testing.expect_value(t, string(got), "abcd")
	testing.expectf(t, track.peak_memory_allocated <= 100, "peaked at %d bytes for a limit of 100", track.peak_memory_allocated)
	delete(got, mem.tracking_allocator(&track))
	free_all(context.temp_allocator)
}

// A piece the caller's allocator cannot take fails the body: dropped, it would
// leave a gap in a list that is then cached and loaded as whole.
@(test)
test_read_chunked_fails_a_piece_it_cannot_hold :: proc(t: ^testing.T) {
	body := "20\r\nabcdefghijklmnopqrstuvwxyz012345\r\n0\r\n\r\n"
	r := Buf_Reader {
		buf = make([dynamic]u8, 0, 128, context.temp_allocator),
	}
	append(&r.buf, ..transmute([]u8)body)
	// Room for less than the chunk, and nothing past it.
	backing: [16]u8
	arena: mem.Arena
	mem.arena_init(&arena, backing[:])

	got, err := read_chunked(&r, mem.arena_allocator(&arena), 100)
	testing.expect_value(t, err, Error.Too_Large)
	testing.expectf(t, got == nil, "a body with a piece missing came back: %q", string(got))
	free_all(context.temp_allocator)
}

// A body copied into an allocator that cannot hold it fails, rather than coming
// back empty as if the server had sent nothing.
@(test)
test_a_body_the_allocator_cannot_hold_fails :: proc(t: ^testing.T) {
	r := Buf_Reader {
		buf = make([dynamic]u8, 0, 128, context.temp_allocator),
	}
	append(&r.buf, "0123456789abcdefghijklmnopqrstuv")
	backing: [16]u8
	arena: mem.Arena
	mem.arena_init(&arena, backing[:])

	got, err := reader_take(&r, r.buf[:], mem.arena_allocator(&arena))
	testing.expect_value(t, err, Error.Too_Large)
	testing.expectf(t, got == nil, "a body the allocator could not hold came back as %d bytes", len(got))
	free_all(context.temp_allocator)
}

// A count that cannot be read cannot be satisfied, and must not be answered
// with a slice running backwards from the cursor.
@(test)
test_reader_exact_refuses_a_negative_count :: proc(t: ^testing.T) {
	r := Buf_Reader {
		buf = make([dynamic]u8, 0, 32, context.temp_allocator),
	}
	append(&r.buf, "abcdefgh")
	r.pos = 4

	_, err := reader_exact(&r, -1)
	testing.expect(t, err != .None, "a negative count was accepted")
	testing.expect_value(t, r.pos, 4)
	free_all(context.temp_allocator)
}

// A `Buf_Reader` over a loopback connection whose peer answers `reply`, from
// `open_reader`; `close_reader` ends it.
@(private = "file")
Reader_Run :: struct {
	http:   ^Http_Run,
	stream: Stream,
	r:      Buf_Reader,
}

/*
Dial an `Http_Mock` answering `reply`, send it the request it waits for, and
hand back a `Buf_Reader` on the connection with `capacity` bytes of buffer.
Nil, with the test failed, where any of it cannot be done.
*/
@(private = "file")
open_reader :: proc(t: ^testing.T, reply: string, capacity := 8192, loc := #caller_location) -> (rr: ^Reader_Run, ok: bool) {
	run := start_http_mock(t, reply, loc = loc) or_return
	socket, derr := dial_tcp_timeout(run.bound, 2 * time.Second)
	if !testing.expectf(t, derr == .None, "cannot dial the mock: %v", derr, loc = loc) {
		stop_http_mock(run)
		return nil, false
	}
	if serr := net.set_option(socket, .Receive_Timeout, 2 * time.Second); !testing.expectf(t, serr == nil, "cannot bound the reads: %v", serr, loc = loc) {
		net.close(socket)
		stop_http_mock(run)
		return nil, false
	}
	rr = new(Reader_Run)
	rr.http = run
	rr.stream = Stream {
		socket = socket,
	}
	rr.r = Buf_Reader {
		stream = &rr.stream,
		buf    = make([dynamic]u8, 0, capacity),
	}
	// The mock reads a request before it answers.
	if werr := stream_write(&rr.stream, transmute([]u8)string("GET / HTTP/1.1\r\n\r\n")); !testing.expectf(t, werr == .None, "cannot send the mock its request: %v", werr, loc = loc) {
		close_reader(rr)
		return nil, false
	}
	return rr, true
}

@(private = "file")
close_reader :: proc(rr: ^Reader_Run) {
	delete(rr.r.buf)
	stream_close(&rr.stream)
	stop_http_mock(rr.http)
	free(rr)
}

/*
A read waiting for a length grows the buffer to that length and no further,
even when the peer has sent more behind it - the CRLF after a chunk, the next
response - or the last read would grow the whole buffer again for a few bytes.
*/
@(test)
test_reader_exact_grows_to_what_it_waits_for :: proc(t: ^testing.T) {
	SIZE :: 100_000
	rr, opened := open_reader(t, strings.concatenate({strings.repeat("x", SIZE, context.temp_allocator), "\r\n0\r\n\r\n"}, context.temp_allocator))
	if !opened {
		return
	}
	defer close_reader(rr)
	data, err := reader_exact(&rr.r, SIZE)
	testing.expect_value(t, err, Error.None)
	testing.expect_value(t, len(data), SIZE)
	testing.expect_value(t, cap(rr.r.buf), SIZE)
}

// A body with no length is refused past its limit before the buffer has grown
// past that limit, not after doubling beyond it.
@(test)
test_reader_to_end_grows_no_further_than_its_limit :: proc(t: ^testing.T) {
	LIMIT :: 100_000
	rr, opened := open_reader(t, strings.repeat("x", 150_000, context.temp_allocator))
	if !opened {
		return
	}
	defer close_reader(rr)
	_, err := reader_to_end(&rr.r, LIMIT)
	testing.expect_value(t, err, Error.Too_Large)
	testing.expectf(t, cap(rr.r.buf) <= LIMIT + 1, "a %d-byte limit grew the buffer to %d", LIMIT, cap(rr.r.buf))
}

/*
`reader_line`'s `MAX_HTTP_LINE` guard must measure the unconsumed remainder, not
the whole buffer. Consumed bytes stay in `r.buf` until a read needs the room, so
a guard on the whole buffer, once a body has pushed it past that, would refuse
the next line that needs a fresh socket read with nothing outstanding to read.

`r.buf` is primed here to simulate exactly that: a chunk body already consumed
past `MAX_HTTP_LINE`, with the cursor at the end of it, as `read_chunked` leaves things
right after a chunk's trailing CRLF. The terminal "0\r\n\r\n" line is still on
the wire, so answering it requires `reader_fill` to run, which a guard on the
whole buffer would never let happen.
*/
@(test)
test_reader_line_guard_measures_the_remainder :: proc(t: ^testing.T) {
	PRIMED :: MAX_HTTP_LINE + 4096
	rr, opened := open_reader(t, "0\r\n\r\n", capacity = PRIMED)
	if !opened {
		return
	}
	defer close_reader(rr)
	r := &rr.r
	// Stand in for a chunk body already consumed past `MAX_HTTP_LINE`, cursor
	// at the end of it - nothing unconsumed, everything still counted by a
	// guard that looks at len(r.buf) alone.
	append(&r.buf, ..make([]u8, PRIMED, context.temp_allocator))
	r.pos = len(r.buf)

	line, err := reader_line(r)
	testing.expectf(t, err == .None, "the terminal chunk line was refused: %v", err)
	testing.expect_value(t, line, "0")
	free_all(context.temp_allocator)
}

/*
A response with no framing information ends when the connection does, and that
reader is held to `MAX_HTTP_BODY` as the other framings are: the header scan
stops at `MAX_HTTP_LINE`, and chunked and Content-Length both check it. Unbounded, it
would read until the peer stopped sending, so a list host that never sent a
length would decide for itself how much memory to take.

Driven with a small limit rather than through `http_exchange`, so the bound is
exercised without moving 64 MB across the loopback on every run.
*/
@(test)
test_unframed_body_stops_at_the_limit :: proc(t: ^testing.T) {
	LIMIT :: 4096

	Case :: struct {
		body_len: int,
		refused:  bool,
		what:     string,
	}
	CASES := []Case{{LIMIT / 2, false, "under the limit"}, {LIMIT * 8, true, "over the limit"}}

	for c in CASES {
		rr, opened := open_reader(t, strings.repeat("x", c.body_len, context.temp_allocator), capacity = 256)
		if !opened {
			return
		}
		defer close_reader(rr)
		data, err := reader_to_end(&rr.r, LIMIT)
		if c.refused {
			testing.expectf(t, err != .None, "a body %s was read to the end anyway", c.what)
			testing.expectf(t, len(data) == 0, "a refused body still handed back %d bytes", len(data))
		} else {
			testing.expectf(t, err == .None, "a body %s failed: %v", c.what, err)
			testing.expectf(t, len(data) == c.body_len, "a body %s came back as %d bytes", c.what, len(data))
		}
	}
	free_all(context.temp_allocator)
}

/*
A Content-Length that is not a length must not fall through to the one reader
with no length to work with.

`-1` parses, so it would slip past both the `== 0` and the `> 0` case and land
on the read-to-end path, and the `> MAX_HTTP_BODY` check that guards the
ordinary case sits inside the branch it would never reach.
*/
@(test)
test_content_length_out_of_range_is_refused :: proc(t: ^testing.T) {
	CASES :: []string {
		"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\nhello",
		"HTTP/1.1 200 OK\r\nContent-Length: -9999999\r\n\r\nhello",
	}
	for reply in CASES {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, context.allocator)
		defer mem.tracking_allocator_destroy(&track)

		resp, err, ok := exchange_against(t, reply, &track)
		if !ok {
			return
		}
		testing.expectf(t, err != .None, "%q was accepted, with a %d byte body", reply, len(resp.body))
		if resp.body != nil {
			delete(resp.body, mem.tracking_allocator(&track))
		}
		testkit.expect_no_leaks(t, &track, "negative content-length")
		free_all(context.temp_allocator)
	}
}

/*
The response side of the same field, held to the same grammar.

`Content-Length` is `1*DIGIT` (RFC 9110 8.6) and the status code is exactly
three of them (RFC 9112 4). `strconv.parse_int` with its default base reads a
good deal more: a prefix picks the base, so `0x10` is 16; `_` between digits is
skipped; and a sign is allowed. A value past 64 bits is refused too, rather
than read off whatever the parser hands back beside its failure.

What reaches this parser is a blocklist server's reply or a DoH upstream's, over
a connection this client keeps alive and reuses. A length it reads differently
from the peer that sent it leaves the reader standing in the middle of a body,
and the next response read off that connection starts from wherever that landed.
The server-side half of this is in `server/doh.odin`, where it is a smuggling
primitive rather than a desync with oneself.
*/
@(test)
test_response_framing_fields_are_strict_decimal :: proc(t: ^testing.T) {
	Case :: struct {
		reply:    string,
		accepted: bool,
		what:     string,
	}

	CASES := []Case {
		{"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", true, "a plain decimal length"},
		{"HTTP/1.1 200 OK\r\nContent-Length: 0x5\r\n\r\nhello", false, "a hexadecimal length"},
		{"HTTP/1.1 200 OK\r\nContent-Length: 0b101\r\n\r\nhello", false, "a binary length"},
		{"HTTP/1.1 200 OK\r\nContent-Length: 1_0\r\n\r\nhelloworld", false, "a digit separator in the length"},
		{"HTTP/1.1 200 OK\r\nContent-Length: +5\r\n\r\nhello", false, "a signed length"},
		// 2^64 + 5, past what any length can be.
		{"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551621\r\n\r\nhello", false, "a length past 64 bits"},
		{"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 0\r\n\r\nhello", false, "conflicting lengths"},
		{"HTTP/1.1 0x1 OK\r\nContent-Length: 0\r\n\r\n", false, "a hexadecimal status"},
		{"HTTP/1.1 1_0 OK\r\nContent-Length: 0\r\n\r\n", false, "a digit separator in the status"},
		{"HTTP/1.1 2000 OK\r\nContent-Length: 0\r\n\r\n", false, "a four-digit status"},
	}

	for c in CASES {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, context.allocator)
		defer mem.tracking_allocator_destroy(&track)

		resp, err, ok := exchange_against(t, c.reply, &track)
		if !ok {
			return
		}
		if c.accepted {
			testing.expectf(t, err == .None, "%s was refused: %v", c.what, err)
			testing.expectf(t, string(resp.body) == "hello", "%s: body came back as %q", c.what, string(resp.body))
		} else {
			testing.expectf(t, err != .None, "%s was accepted, with a %d byte body", c.what, len(resp.body))
		}
		if resp.body != nil {
			delete(resp.body, mem.tracking_allocator(&track))
		}
		testkit.expect_no_leaks(t, &track, c.what)
		free_all(context.temp_allocator)
	}
}

@(private = "file")
Big_Mock :: struct {
	socket: net.UDP_Socket,
	size:   int,
	stop:   bool,
}

// Echoes the query with QR set, padded out to `size` bytes.
//
// The padding is not a well-formed record section, which does not matter here:
// what is under test is how many of the bytes on the wire survive the receive,
// and `response_matches` only reads the header and the question.
@(private = "file")
big_reply_loop :: proc(m: ^Big_Mock) {
	buf: [dns.MAX_EDNS_UDP_SIZE]u8
	out := make([]u8, m.size)
	defer delete(out)
	for !sync.atomic_load(&m.stop) {
		n, client, err := net.recv_udp(m.socket, buf[:])
		if err != nil {
			continue
		}
		if n < dns.HEADER_SIZE || n > m.size {
			continue
		}
		copy(out, buf[:n])
		for i in n ..< m.size {
			out[i] = 0xAA
		}
		out[2] |= 0x80
		_, _ = net.send_udp(m.socket, out, client) // lint:allow a reply lost here fails the exchange under test
	}
}

/*
An answer as large as the query said it could be must arrive whole.

`recv_udp` fills the buffer it is given and drops the rest of the datagram
without saying so, so a buffer smaller than what the query advertised turns a
perfectly good answer into a prefix of one — with the header and question still
intact, so nothing downstream notices.
*/
@(test)
test_udp_answer_up_to_the_advertised_size_is_not_truncated :: proc(t: ^testing.T) {
	ADVERTISED :: 8192
	REPLY :: 6000

	m := Big_Mock {
		size = REPLY,
	}
	u, responder, ok := start_udp_mock(t, &m, big_reply_loop, timeout = 2 * time.Second)
	if !ok {
		return
	}
	defer stop_udp_mock(&m, responder, u)

	// The OPT record is the whole point: it is what tells the upstream how much
	// room there is, and therefore how much has to be read back.
	query := dns.Message {
		id         = 0x2A2A,
		question   = []dns.Question{{name = "example.com.", type = .A, class = .IN}},
		additional = []dns.Record{dns.make_opt(ADVERTISED, false)},
	}
	query.flags.rd = true
	wire, _, enc_err := dns.encode_message(query, context.temp_allocator)
	if !testing.expectf(t, enc_err == .None, "cannot encode the query: %v", enc_err) {
		return
	}

	resp, xerr := exchange(u, wire, 2 * time.Second, context.temp_allocator)
	testing.expectf(t, xerr == .None, "the exchange failed: %v", xerr)
	testing.expectf(
		t,
		len(resp) == REPLY,
		"the answer came back %d bytes of %d; the rest of the datagram was dropped",
		len(resp),
		REPLY,
	)
	free_all(context.temp_allocator)
}

@(private = "file")
Overrun_Mock :: struct {
	// The UDP side, padding every answer as `big_reply_loop` does.
	using big: Big_Mock,
	listener:  net.TCP_Socket,
}

// Serves one framed answer and returns; one retry is all this needs.
@(private = "file")
overrun_tcp_once :: proc(m: ^Overrun_Mock) {
	client, _, err := net.accept_tcp(m.listener)
	if err != nil {
		return
	}
	defer net.close(client)

	query, rerr := read_framed_tcp(client, make([]u8, m.size, context.temp_allocator))
	if rerr != .None || len(query) < dns.HEADER_SIZE {
		return
	}

	msg := make([]u8, m.size, context.temp_allocator)
	copy(msg, query)
	for i in len(query) ..< len(msg) {
		msg[i] = 0xAA
	}
	flags, _ := dns.peek_flags(msg) // lint:allow msg holds the header checked above
	flags.qr = true
	dns.put_flags(msg, flags)
	_ = write_all_tcp(client, frame_tcp(msg)) // lint:allow a reply lost here fails the exchange under test
}

/*
An upstream that ignores the advertised size is retried over TCP.

Sizing the buffer correctly only settles what a well-behaved responder sends.
One that overruns the room it was given leaves a prefix of an answer in the
buffer with its header and question intact, which is the shape most likely to
be mistaken for a whole one — so it has to be recognised and asked again on a
transport with no such limit, the same way the TC bit is handled.
*/
@(test)
test_udp_answer_over_the_advertised_size_falls_back_to_tcp :: proc(t: ^testing.T) {
	// Past what `example_query` advertises, `dns.EDNS_UDP_SIZE`.
	REPLY :: 3000
	#assert(REPLY > dns.EDNS_UDP_SIZE)

	listener, udp, port, bound := bind_loopback_tcp_and_udp(t)
	if !bound {
		return
	}
	// So the accept below gives up on its own if the retry never comes, rather
	// than turning a regression into a hung test.
	set_or_fail(t, listener, .Receive_Timeout, 3 * time.Second)
	set_socket_timeouts(udp, 50 * time.Millisecond)

	m := Overrun_Mock {
		big = {socket = udp, size = REPLY},
		listener = listener,
	}
	udp_thread := thread.create_and_start_with_poly_data(&m.big, big_reply_loop)
	tcp_thread := thread.create_and_start_with_poly_data(&m, overrun_tcp_once)
	if !testing.expect(t, udp_thread != nil && tcp_thread != nil, "cannot start the mocks") {
		sync.atomic_store(&m.stop, true)
		if udp_thread != nil {
			thread.join(udp_thread)
			thread.destroy(udp_thread)
		}
		if tcp_thread != nil {
			thread.join(tcp_thread)
			thread.destroy(tcp_thread)
		}
		net.close(udp)
		net.close(listener)
		return
	}
	defer {
		sync.atomic_store(&m.stop, true)
		thread.join(udp_thread)
		thread.destroy(udp_thread)
		thread.join(tcp_thread)
		thread.destroy(tcp_thread)
		net.close(udp)
		net.close(listener)
	}

	u, uerr := make_upstream(
		config.Upstream_Spec{name = "mock", kind = .UDP, address = "127.0.0.1", port = port},
		0,
		2 * time.Second,
		context.allocator,
	)
	testing.expectf(t, uerr == .None, "cannot build the upstream: %v", uerr)
	if uerr != .None {
		return
	}
	defer destroy(u)

	wire := example_query(0x2A2A)

	resp, xerr := exchange(u, wire, 2 * time.Second, context.temp_allocator)
	testing.expectf(t, xerr == .None, "the exchange failed: %v", xerr)
	testing.expectf(
		t,
		len(resp) == REPLY,
		"got %d bytes of %d; the overrun was not retried on a transport that could carry it",
		len(resp),
		REPLY,
	)
	free_all(context.temp_allocator)
}

/*
Package-private rather than file-private: `padding_test.odin` stands up a DoT
mock of its own and there is one key generation to share between them.
*/
@(private)
DOT_CERT_DIR_PREFIX :: "/tmp/elodin-upstream-test-"

@(private)
dot_cert_once: sync.Once
@(private)
dot_cert_path: string
@(private)
dot_key_path: string
@(private)
dot_cert_ok: bool

// Generated into a `testkit.private_dir` of this run's own, so no run reads a
// pair another is writing; the sweep takes the pairs of runs that have ended.
// `certs/` is used when a developer already has one; CI never does.
@(private)
generate_dot_certs :: proc() {
	if os.exists("certs/cert.pem") && os.exists("certs/key.pem") {
		dot_cert_path, dot_key_path, dot_cert_ok = "certs/cert.pem", "certs/key.pem", true
		return
	}

	testkit.sweep_private_dirs(DOT_CERT_DIR_PREFIX)
	dir, made := testkit.private_dir(DOT_CERT_DIR_PREFIX)
	if !made {
		return
	}
	dot_cert_path = fmt.aprintf("%s/cert.pem", dir, allocator = runtime.heap_allocator())
	dot_key_path = fmt.aprintf("%s/key.pem", dir, allocator = runtime.heap_allocator())

	process, perr := os.process_start(
		os.Process_Desc {
			command = []string {
				"openssl",
				"req",
				"-x509",
				"-newkey",
				"ec",
				"-pkeyopt",
				"ec_paramgen_curve:prime256v1",
				"-nodes",
				"-keyout",
				dot_key_path,
				"-out",
				dot_cert_path,
				"-days",
				"2",
				"-subj",
				"/CN=elodin.local",
				"-addext",
				"subjectAltName=DNS:elodin.local,DNS:localhost,IP:127.0.0.1",
			},
		},
	)
	if perr != nil {
		return
	}
	state, werr := os.process_wait(process)
	if werr != nil || state.exit_code != 0 {
		return
	}
	dot_cert_ok = true
}

/*
A loopback listener and a TLS server context on the test certificate, for a DoT
or DoH mock to serve on, and with `client` a client context that does not verify
it (the certificate is self-signed), offering `alpn`. The caller ends it with
`dot_fixture_destroy`.

SIGPIPE is ignored because a peer hanging up mid-handshake raises it on the
write that follows, which the server ignores (see main.odin) and the test runner
does not.
*/
@(private)
Dot_Fixture :: struct {
	listener: net.TCP_Socket,
	bound:    net.Endpoint,
	sctx:     ^tlsx.Context,
	cctx:     ^tlsx.Context,
}

@(private)
dot_fixture :: proc(
	t: ^testing.T,
	client := false,
	alpn: []string = nil,
	server_alpn: []string = nil,
) -> (
	f: Dot_Fixture,
	ok: bool,
) {
	sync.once_do(&dot_cert_once, generate_dot_certs)
	if !testing.expect(t, dot_cert_ok, "no certificate available and openssl could not make one") {
		return
	}
	listener, bound, listening := testkit.listen_loopback(t)
	if !listening {
		return
	}
	sctx, serr := tlsx.server_context(dot_cert_path, dot_key_path, server_alpn)
	if !testing.expectf(t, serr == .None, "server_context: %v", serr) {
		net.close(listener)
		return
	}
	f = Dot_Fixture{listener = listener, bound = bound, sctx = sctx}
	if client {
		cctx, cerr := tlsx.client_context(false, "", alpn)
		if !testing.expectf(t, cerr == .None, "client_context: %v", cerr) {
			dot_fixture_destroy(&f)
			return {}, false
		}
		f.cctx = cctx
	}
	return f, true
}

/*
A TLS peer on `listener` for `conns` connections in turn, at most
`len(alpn)`: each accepted under `ctx`, the protocol its handshake chose kept
(on the heap; `tls_peer_free` frees it), then read until the client closes it.
`ended` is how each read ended: `.Closed` for a close_notify, an error for a
bare EOF or a connection that never came.
*/
@(private)
Tls_Peer :: struct {
	listener: net.TCP_Socket,
	ctx:      ^tlsx.Context,
	conns:    int,
	alpn:     [2]string,
	ended:    [2]tlsx.Error,
}

@(private)
tls_peer_run :: proc(p: ^Tls_Peer) {
	for &e in p.ended {
		e = .IO_Error
	}
	for i in 0 ..< min(p.conns, len(p.alpn)) {
		socket, _, aerr := net.accept_tcp(p.listener)
		if aerr != nil {
			return
		}
		if net.set_option(socket, .Receive_Timeout, 3 * time.Second) != nil {
			net.close(socket)
			return
		}
		conn, terr := tlsx.server_accept(p.ctx, socket)
		if terr != .None {
			net.close(socket)
			return
		}
		// The test's thread frees it, which may track a heap of its own.
		p.alpn[i] = strings.clone(tlsx.alpn_protocol(conn), runtime.heap_allocator())
		buf: [1024]u8
		for {
			if _, err := tlsx.read(conn, buf[:]); err != .None {
				p.ended[i] = err
				break
			}
		}
		tlsx.close(conn)
	}
}

@(private)
tls_peer_free :: proc(p: ^Tls_Peer) {
	for a in p.alpn {
		delete(a, runtime.heap_allocator())
	}
}

@(private)
dot_fixture_destroy :: proc(f: ^Dot_Fixture) {
	if f.cctx != nil {
		tlsx.context_destroy(f.cctx)
	}
	tlsx.context_destroy(f.sctx)
	net.close(f.listener)
}

@(private = "file")
Dot_Reset_Mock :: struct {
	listener: net.TCP_Socket,
	ctx:      ^tlsx.Context,
	resets:   int,
}

// The longest query `dot_reset_once` echoes; the queries it is sent are far
// shorter.
@(private = "file")
DOT_ECHO_MAX :: 1024

@(private = "file")
dot_reset_once :: proc(m: ^Dot_Reset_Mock) {
	/*
	Hang up on the first caller hard.

	SO_LINGER with a zero timeout makes close() send a RST instead of a FIN,
	which is what the handshake being cut off looks like on the wire. A FIN
	would not do: OpenSSL has a protocol error of its own for that.
	*/
	first, _, ferr := net.accept_tcp(m.listener)
	if ferr != nil {
		return
	}
	if !testkit.reset_close(first) {
		return
	}
	sync.atomic_add(&m.resets, 1)

	// The retry, answered properly.
	second, _, serr := net.accept_tcp(m.listener)
	if serr != nil {
		return
	}
	if !mock_bound(second, 3 * time.Second, send = true) {
		net.close(second)
		return
	}
	conn, terr := tlsx.server_accept(m.ctx, second)
	if terr != .None {
		net.close(second)
		return
	}
	defer tlsx.close(conn)

	length: [2]u8
	if tlsx.read_full(conn, length[:]) != .None {
		return
	}
	n := tcp_length(length[:])
	if n < dns.HEADER_SIZE || n > DOT_ECHO_MAX {
		return
	}
	// Echoed back with the QR bit set, which is all `response_matches` asks for.
	buf: [DOT_ECHO_MAX]u8
	if tlsx.read_full(conn, buf[:n]) != .None {
		return
	}
	echo := frame_tcp(buf[:n])
	echo[4] |= 0x80
	_, _ = tlsx.write(conn, echo) // lint:allow a lost echo fails the exchange under test
}

/*
A DoT upstream whose handshake is killed by the peer gets one more try.

Some resolvers - Quad9, from some networks - reset a noticeable share of
connections partway through the TLS handshake while the very next attempt
succeeds. That is indistinguishable from a healthy server as far as the answers
go, but three of those in a row park the upstream for the failure cooldown and
push every query onto the fallback. So a handshake that died at the transport
level is retried once on a fresh connection, the same way a pooled connection
found dead is not counted against the server.

The mock resets its first connection and serves the second, so the query only
comes back if the retry happened.
*/
@(test)
test_dot_handshake_reset_by_the_peer_is_retried :: proc(t: ^testing.T) {
	// The reset arrives while OpenSSL still has handshake bytes to push, so the
	// write that follows raises SIGPIPE. The server ignores it (see main.odin);
	// the test runner does not.
	f, fixture_ok := dot_fixture(t)
	if !fixture_ok {
		return
	}
	defer dot_fixture_destroy(&f)
	listener, bound, sctx := f.listener, f.bound, f.sctx
	// So a missing retry ends the accept below rather than hanging the suite.
	set_or_fail(t, listener, .Receive_Timeout, 3 * time.Second)

	m := Dot_Reset_Mock {
		listener = listener,
		ctx      = sctx,
	}
	mock_thread := must_start(t, thread.create_and_start_with_poly_data(&m, dot_reset_once))
	defer {
		thread.join(mock_thread)
		thread.destroy(mock_thread)
	}

	u, uerr := make_upstream(
		// Unverified: the mock's certificate is self-signed, and what is under
		// test is the retry rather than the trust decision.
		config.Upstream_Spec{name = "mock", kind = .TLS, address = "127.0.0.1", port = bound.port},
		0,
		2 * time.Second,
		context.allocator,
	)
	testing.expectf(t, uerr == .None, "cannot build the upstream: %v", uerr)
	if uerr != .None {
		return
	}
	defer destroy(u)

	wire := example_query(0x5151, edns = false)

	resp, xerr := exchange(u, wire, 2 * time.Second, context.temp_allocator)
	testing.expectf(t, xerr == .None, "the exchange failed: %v", xerr)
	testing.expect_value(t, sync.atomic_load(&m.resets), 1)
	testing.expectf(t, len(resp) == len(wire), "got %d bytes back, expected %d", len(resp), len(wire))
	free_all(context.temp_allocator)
}

@(private = "file")
Tls_Reset_Mock :: struct {
	listener: net.TCP_Socket,
	ctx:      ^tlsx.Context,
	resets:   int,
	accepted: int,
}

// The same hard hang-up as `dot_reset_once`, but the second connection is only
// handshaken: `open_stream` hands back a stream and leaves the protocol on it to
// its caller, so there is nothing else to answer here.
@(private = "file")
tls_reset_once :: proc(m: ^Tls_Reset_Mock) {
	first, _, ferr := net.accept_tcp(m.listener)
	if ferr != nil {
		return
	}
	if !testkit.reset_close(first) {
		return
	}
	sync.atomic_add(&m.resets, 1)

	second, _, serr := net.accept_tcp(m.listener)
	if serr != nil {
		return
	}
	if !mock_bound(second, 3 * time.Second, send = true) {
		net.close(second)
		return
	}
	conn, terr := tlsx.server_accept(m.ctx, second)
	if terr != .None {
		net.close(second)
		return
	}
	sync.atomic_add(&m.accepted, 1)
	tlsx.close(conn)
}

/*
The DoH side of the same reset.

`open_stream` carries every HTTPS upstream - HTTP/1.1, HTTP/2 and the bootstrap
resolver - and reaches the same resolvers over the same networks, so a handshake
the peer killed is worth exactly the retry the DoT path gets.
*/
@(test)
test_https_handshake_reset_by_the_peer_is_retried :: proc(t: ^testing.T) {
	f, fixture_ok := dot_fixture(t, client = true)
	if !fixture_ok {
		return
	}
	defer dot_fixture_destroy(&f)
	listener, bound, sctx, cctx := f.listener, f.bound, f.sctx, f.cctx
	set_or_fail(t, listener, .Receive_Timeout, 3 * time.Second)

	m := Tls_Reset_Mock {
		listener = listener,
		ctx      = sctx,
	}
	mock_thread := must_start(t, thread.create_and_start_with_poly_data(&m, tls_reset_once))
	defer thread.destroy(mock_thread)

	stream, oerr := open_stream(bound, cctx, "", time.tick_add(time.tick_now(), 2 * time.Second))
	testing.expectf(t, oerr == .None, "open_stream failed: %v", oerr)
	if oerr == .None {
		testing.expect(t, stream.tls != nil, "the stream came back without a TLS session")
		stream_close(&stream)
	}

	// Under TLS 1.3 the client is done once it has sent its Finished, so the
	// mock may still be inside `server_accept` at this point. What it counted is
	// only worth reading once it has stopped counting.
	thread.join(mock_thread)
	testing.expect_value(t, sync.atomic_load(&m.resets), 1)
	testing.expect_value(t, sync.atomic_load(&m.accepted), 1)
	free_all(context.temp_allocator)
}

/*
A redirect may not drop the TLS the operator asked for, nor move a fetch that
started on the public internet onto an address only this machine can reach.

`split_http_url` restricting the scheme to http or https is not filter enough
on a redirect target: alone, it lets `Location: http://…` silently undo the
transport the operator configured - and blocklists decide what gets *blocked*,
so the interesting tampering is removal, which produces no visible failure.
*/
@(test)
test_redirect_allowed_refuses_downgrade_and_retarget :: proc(t: ^testing.T) {
	Case :: struct {
		origin_scheme: string,
		origin_public: bool,
		scheme:        string,
		addr:          string,
		allowed:       bool,
		what:          string,
	}
	CASES := []Case {
		{"https", true, "https", "8.8.8.8", true, "https staying https"},
		{"https", true, "http", "8.8.8.8", false, "https downgraded to http"},
		{"http", true, "https", "8.8.8.8", true, "http upgraded to https"},
		{"http", true, "http", "8.8.8.8", true, "http staying http"},
		{"https", true, "https", "127.0.0.1", false, "a public origin retargeted at loopback"},
		{"https", true, "https", "169.254.169.254", false, "a public origin retargeted at link-local"},
		{"https", true, "https", "64:ff9b::a9fe:a9fe", false, "a public origin retargeted at link-local through NAT64"},
		{"https", true, "https", "64:ff9b::808:808", true, "a public origin retargeted at a public host through NAT64"},
		{"https", true, "https", "64:ff9b:1:abcd::a9fe:a9fe", false, "a public origin retargeted through a local-use NAT64 /96 this cannot read"},
		// An operator who configured a local mirror meant it.
		{"http", false, "http", "127.0.0.1", true, "a local mirror redirecting locally"},
		{"https", false, "https", "10.0.0.1", true, "a private origin staying private"},
	}
	for c in CASES {
		addr := net.parse_address(c.addr)
		if addr == nil {
			testing.expectf(t, false, "%q did not parse as an address", c.addr)
			continue
		}
		got := redirect_allowed(c.origin_scheme, c.origin_public, c.scheme, addr)
		testing.expectf(t, got == c.allowed, "%s: expected allowed=%v, got %v", c.what, c.allowed, got)
	}
}

// And the ordinary case still works: a redirect that keeps the operator's
// scheme and stays where it was pointed is followed to the end.
@(test)
test_redirect_within_the_configured_scheme_is_followed :: proc(t: ^testing.T) {
	// Stopped by the deferred calls, after the last read of the replies they
	// hold; a fetch that never dials one fails at the end of its accept, which
	// outlasts the fetch so that a slow one is still answered.
	TOTAL :: 10 * time.Second
	dest, dest_started := start_http_mock(t, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nrules", accept = 2 * TOTAL)
	if !dest_started {
		return
	}
	defer stop_http_mock(dest)
	origin, origin_started := start_http_mock(
		t,
		fmt.tprintf("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:%d/list.txt\r\nContent-Length: 0\r\n\r\n", dest.bound.port),
		accept = 2 * TOTAL,
	)
	if !origin_started {
		return
	}
	defer stop_http_mock(origin)

	url := fmt.tprintf("http://127.0.0.1:%d/list.txt", origin.bound.port)
	body, ferr := fetch_url(url, nil, 5 * time.Second, TOTAL, context.temp_allocator)
	testing.expectf(t, ferr == .None, "an in-scheme redirect was refused: %v", ferr)
	testing.expect_value(t, string(body), "rules")
}

// Binds a responder that answers every query with `rcode`, and hands back the
// upstream pointing at it.
@(private = "file")
start_rcode_mock :: proc(
	t: ^testing.T,
	m: ^Echo_Mock,
	name: string,
	rcode: dns.Rcode,
) -> (
	u: ^Upstream,
	responder: ^thread.Thread,
	ok: bool,
) {
	m.rcode = u8(rcode) & 0xf
	return start_udp_mock(t, m, echo_mock_loop, name)
}

/*
A lookup the server makes on its own account has to outlive one upstream
declining to answer it.

`exchange` reads the rcode only for BADCOOKIE, so a SERVFAIL is a successful
exchange and `resolve_sequential` returns it from the first server to reply -
the failover loop never runs, because nothing failed in the sense it measures.
That is right for a client's question, whose answer is the rcode. It is wrong
for a DS or DNSKEY lookup, where SERVFAIL says nothing about the delegation and
leaves the chain unestablished, refusing a name that another upstream in the
group could have settled.

Two responders, in configured order: the first answers SERVFAIL to everything,
the second answers NOERROR. `resolve` is expected to take the first at its word;
`resolve_answerable` is expected to go on and find the second.
*/
@(test)
test_a_chain_lookup_is_asked_elsewhere_when_one_upstream_declines :: proc(t: ^testing.T) {
	refuser := Echo_Mock{}
	answerer := Echo_Mock{}

	bad, bad_thread, bad_ok := start_rcode_mock(t, &refuser, "refuser", .Serv_Fail)
	if !bad_ok {
		return
	}
	defer stop_udp_mock(&refuser, bad_thread, bad)

	good, good_thread, good_ok := start_rcode_mock(t, &answerer, "answerer", .No_Error)
	if !good_ok {
		return
	}
	defer stop_udp_mock(&answerer, good_thread, good)

	servers := []^Upstream{bad, good}

	g := failover_group(servers)

	query := dns.Message {
		id       = 0x2A2A,
		question = []dns.Question{{name = "bahn.de.", type = .DS, class = .IN}},
	}
	query.flags.rd = true
	wire, _, enc := dns.encode_message(query, context.temp_allocator)
	testing.expectf(t, enc == dns.Encode_Error.None, "cannot encode the query: %v", enc)
	if enc != .None {
		return
	}

	// What a client's own question gets, and should go on getting: the rcode is
	// the answer, and the first server to reply gave one.
	plain, plain_winner, plain_err := resolve(&g, wire, context.allocator)
	testing.expect_value(t, plain_err, Error.None)
	testing.expect_value(t, dns.peek_rcode(plain), dns.Rcode.Serv_Fail)
	testing.expect_value(t, plain_winner, bad)
	delete(plain, context.allocator)

	// What the chain walk gets: the declining server is skipped over rather
	// than believed.
	resp, winner, err := resolve_answerable(&g, wire, context.allocator)
	testing.expect_value(t, err, Error.None)
	testing.expect_value(t, dns.peek_rcode(resp), dns.Rcode.No_Error)
	testing.expect_value(t, winner, good)
	testing.expect(t, sync.atomic_load(&answerer.hits) > 0, "the second upstream was never asked")
	delete(resp, context.allocator)

	free_all(context.temp_allocator)
}

/*
And the sweep does not spend the timeout on a server already in its cooldown.

The reason is what the sweep costs when it does. A parked member is one whose own
exchanges timed out `FAILURE_THRESHOLD` times over, and asking it again buys `g.timeout` of
waiting before this procedure returns - per parked member, at every step of a
chain walk, and on the path a client's own apex `DS` takes through here, where a
validating stub gives up in two to five seconds. It is the failure the routed
apex `DS` was moved off the route to avert, reached by waiting instead.

Two responders, and the second is the one that could answer: parked, so it is
not asked, and the first server's SERVFAIL stands. Asserted on the hit count
rather than on the clock - had the sweep gone to it, its answer would have won
and this would read NOERROR - so nothing here turns on how long a timeout takes.
The cooldown is written onto the upstream rather than waited for:
`FAILURE_THRESHOLD` failures are what `record_failure` needs, and none of them
is what this case is about.
*/
@(test)
test_the_sweep_leaves_a_parked_upstream_alone :: proc(t: ^testing.T) {
	refuser := Echo_Mock{}
	answerer := Echo_Mock{}

	bad, bad_thread, bad_ok := start_rcode_mock(t, &refuser, "refuser", .Serv_Fail)
	if !bad_ok {
		return
	}
	defer stop_udp_mock(&refuser, bad_thread, bad)

	good, good_thread, good_ok := start_rcode_mock(t, &answerer, "answerer", .No_Error)
	if !good_ok {
		return
	}
	defer stop_udp_mock(&answerer, good_thread, good)

	good.failures = FAILURE_THRESHOLD
	good.down_until = loop.moment_add(loop.moment_now(), COOLDOWN)

	servers := []^Upstream{bad, good}

	g := failover_group(servers)

	query := dns.Message {
		id       = 0x2B2B,
		question = []dns.Question{{name = "bahn.de.", type = .DS, class = .IN}},
	}
	query.flags.rd = true
	wire, _, enc := dns.encode_message(query, context.temp_allocator)
	testing.expectf(t, enc == dns.Encode_Error.None, "cannot encode the query: %v", enc)
	if enc != .None {
		return
	}

	resp, winner, err := resolve_answerable(&g, wire, context.allocator)
	testing.expect_value(t, err, Error.None)
	testing.expect_value(t, dns.peek_rcode(resp), dns.Rcode.Serv_Fail)
	testing.expect_value(t, winner, bad)
	testing.expect_value(t, sync.atomic_load(&answerer.hits), 0)
	delete(resp, context.allocator)

	free_all(context.temp_allocator)
}

// The other half: when nobody can answer, the first reply still comes back with
// its rcode intact, so `zone_step` reads it and calls the chain unavailable
// rather than the caller getting a transport error it would report differently.
@(test)
test_a_chain_lookup_keeps_the_reply_when_no_upstream_can_answer :: proc(t: ^testing.T) {
	first := Echo_Mock{}
	second := Echo_Mock{}

	a, a_thread, a_ok := start_rcode_mock(t, &first, "first", .Serv_Fail)
	if !a_ok {
		return
	}
	defer stop_udp_mock(&first, a_thread, a)

	b, b_thread, b_ok := start_rcode_mock(t, &second, "second", .Refused)
	if !b_ok {
		return
	}
	defer stop_udp_mock(&second, b_thread, b)

	servers := []^Upstream{a, b}

	g := failover_group(servers)

	query := dns.Message {
		id       = 0x2A2A,
		question = []dns.Question{{name = "bahn.de.", type = .DS, class = .IN}},
	}
	query.flags.rd = true
	wire, _, enc := dns.encode_message(query, context.temp_allocator)
	testing.expectf(t, enc == dns.Encode_Error.None, "cannot encode the query: %v", enc)
	if enc != .None {
		return
	}

	resp, winner, err := resolve_answerable(&g, wire, context.allocator)
	testing.expect_value(t, err, Error.None)
	testing.expect_value(t, dns.peek_rcode(resp), dns.Rcode.Serv_Fail)
	testing.expect_value(t, winner, a)
	testing.expect(t, sync.atomic_load(&second.hits) > 0, "the second upstream was never asked")
	delete(resp, context.allocator)

	free_all(context.temp_allocator)
}

/*
A peer that hangs up is named as one, not filed under the transport.

`reader_fill` reaching EOF is the peer having closed, which on a pooled
connection is routine - it is what `Connection: keep-alive` costs when the
server's idle timer is shorter than ours. Reported as `IO_Error` it would be
indistinguishable from the transport breaking, and `FAILURE_THRESHOLD` of them
would park a server that was answering everything else.
*/
@(test)
test_a_hang_up_is_not_filed_as_a_transport_error :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)

	// Accepted, read, and closed without a byte of reply: the shape of a
	// connection the server had already finished with.
	resp, err, ok := exchange_against(t, "", &track)
	if !ok {
		return
	}
	testing.expectf(t, err == .Peer_Closed, "a hang-up was reported as %v", err)
	testing.expect(t, resp.body == nil, "a failed exchange returned a body")

	testkit.expect_no_leaks(t, &track, "hang-up")
	free_all(context.temp_allocator)
}

/*
A responder that accepts every connection and closes it without a word.

The server a query meets when its connection was already finished with, and -
on the second connection - the one that limits how often a source may connect.
*/
@(private = "file")
Hangup_Mock :: struct {
	listener: net.TCP_Socket,
	conns:    int,
	stop:     bool,
}

@(private = "file")
hangup_mock_loop :: proc(m: ^Hangup_Mock) {
	for {
		client, accepted := accept_until_stop(m.listener, &m.stop)
		if !accepted {
			break
		}
		sync.atomic_add(&m.conns, 1)
		// Drained before closing, so the close is a FIN rather than the RST a
		// socket with unread data sends. A hang-up is the orderly one; a reset
		// is a different event and not the one under test - see
		// `drain_request` for why one `recv` is not a drain.
		drain_request(client)
		net.close(client)
	}
}

/*
The DoH query that dialled its own connection is retried too.

`exchange_doh_h1` retries a connection it dialled as it does one from the pool,
as `exchange_pipelined` does (#372): a peer that limits how often a source may
connect refuses the new connection as readily as it recycles an old one, and
the query that paid for the dial would otherwise be the only one with no second
chance. What the retry must not do is paper over the diagnosis, so the error
the caller gets is still the hang-up.

Driven straight at the HTTP/1.1 half with no `tls_ctx`, the way the tests
around `http_exchange` are: what is under test is the retry and the kind, and
a TLS handshake in front of them proves neither.
*/
@(test)
test_the_doh_query_that_dialled_is_retried :: proc(t: ^testing.T) {
	listener, bound, listening := testkit.listen_loopback(t)
	if !listening {
		return
	}
	set_or_fail(t, listener, .Receive_Timeout, 200 * time.Millisecond)

	m := Hangup_Mock {
		listener = listener,
	}
	responder := must_start(t, thread.create_and_start_with_poly_data(&m, hangup_mock_loop))
	defer {
		sync.atomic_store(&m.stop, true)
		thread.join(responder)
		thread.destroy(responder)
		net.close(listener)
	}

	u, made := doh_test_upstream(t, bound.port, "hangup")
	if !made {
		return
	}
	defer destroy(u)

	wire := example_query(0x7373, edns = false)
	body := doh_body(wire)

	// The pool is empty, so this dials.
	_, err := exchange_doh_h1(u, wire, body, time.tick_add(loop.tick_now(), 2 * time.Second), context.temp_allocator)
	testing.expectf(t, err == .Peer_Closed, "a hang-up was reported as %v", err)
	testing.expect(t, sync.atomic_load(&m.conns) >= 2, "the query that dialled was not retried")
	free_all(context.temp_allocator)
}

/*
A DoH reply over HTTP/1.1 that is turned away leaves the caller holding nothing.

`http_exchange` hands back a body whatever the status, from the caller's
allocator - which on the race path is the heap, freed by the worker only on
success. So every refusal releases it: a non-200 (a 503 maintenance page, a 429
with text), and a 200 too short to be a DNS message (#524).

Each is also asked on a pooled connection. A whole reply is the server's answer
rather than a stale connection, so it is reported as the HTTP/2 path reports it
and not retried: the mock serves one connection, and a second dial would wait
out the deadline.
*/
@(test)
test_a_refused_doh_h1_reply_releases_its_body :: proc(t: ^testing.T) {
	Refusal :: struct {
		reply: string,
		err:   Error,
	}
	refusals := []Refusal {
		{reply = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello", err = .Unavailable},
		{reply = "HTTP/1.1 429 Too Many Requests\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nslow!\r\n0\r\n\r\n", err = .Throttled},
		{reply = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello", err = .HTTP_Error},
	}
	query := EXAMPLE_QUERY
	for refusal in refusals {
		reply := refusal.reply
		for pooled in ([]bool{false, true}) {
			run, started := start_http_mock(t, reply)
			if !started {
				return
			}
			bound := run.bound

			// No `tls_ctx`, as in the retry test above: the body is the question.
			u, made := doh_test_upstream(t, bound.port, "refusing")
			track: mem.Tracking_Allocator
			mem.tracking_allocator_init(&track, context.allocator)
			if made {
				if pooled {
					socket, derr := dial_tcp_timeout(bound, time.Second)
					if testing.expectf(t, derr == .None, "cannot dial the mock: %v", derr) {
						put_idle(u, Stream{socket = socket})
					}
				}
				resp, err := exchange_doh_h1(u, query, query, time.tick_add(loop.tick_now(), 2 * time.Second), mem.tracking_allocator(&track))
				testing.expectf(t, err == refusal.err, "%q pooled=%v: got %v, want %v", reply[:12], pooled, err, refusal.err)
				testing.expect(t, resp == nil, "a refused reply came back as an answer")
				testkit.expect_no_leaks(t, &track, reply[:12])
				destroy(u)
			}
			mem.tracking_allocator_destroy(&track)
			stop_http_mock(run)
		}
	}
	free_all(context.temp_allocator)
}

/*
A DoH reply over HTTP/1.1 is a DNS message, so it is at most `dns.MAX_MESSAGE`
bytes (RFC 8484 6), not the 64 MB a blocklist may be (#525).
Every framing stops there: a Content-Length past it before a byte of the body
is read, chunks and a close-delimited body as they reach it. Neither the
caller's allocator nor the reader's buffer holds more than one message's worth
on the way, and a message of exactly the limit still goes through.

The body echoes the query's header and question, so a reply that got past the
bound would be taken as the answer. Each is also asked on a pooled connection: a
reply too long is the server's answer, not a stale connection, so it is not
asked again on a fresh one - the mock serves one connection, and a second dial
would wait out the deadline.
*/
@(test)
test_doh_h1_reply_is_bounded_by_a_dns_message :: proc(t: ^testing.T) {
	query := EXAMPLE_QUERY
	Framing :: enum {
		Content_Length,
		Chunked,
		Unframed,
	}
	for framing in Framing {
		for size in ([]int{dns.MAX_MESSAGE, dns.MAX_MESSAGE + 1, 98304}) {
			for pooled in ([]bool{false, true}) {
				message := make([]u8, size, context.temp_allocator)
				copy(message, query)
				message[2] |= 0x80
				b := strings.builder_make(context.temp_allocator)
				strings.write_string(&b, "HTTP/1.1 200 OK\r\n")
				switch framing {
				case .Content_Length:
					fmt.sbprintf(&b, "Content-Length: %d\r\n\r\n", size)
					strings.write_bytes(&b, message)
				case .Chunked:
					strings.write_string(&b, "Transfer-Encoding: chunked\r\n\r\n")
					for rest := message; len(rest) > 0; {
						n := min(len(rest), 16384)
						fmt.sbprintf(&b, "%x\r\n", n)
						strings.write_bytes(&b, rest[:n])
						strings.write_string(&b, "\r\n")
						rest = rest[n:]
					}
					strings.write_string(&b, "0\r\n\r\n")
				case .Unframed:
					strings.write_string(&b, "Connection: close\r\n\r\n")
					strings.write_bytes(&b, message)
				}

				// Held open until the client is done, so a refusal is the client's and
				// not a reset from a mock that closed with the reply still in flight.
				// Only the unframed body needs the close to end it.
				run, started := start_http_mock(t, strings.to_string(b), hold = framing != .Unframed)
				if !started {
					return
				}
				bound := run.bound

				u, made := doh_test_upstream(t, bound.port, "oversized")
				if made {
					caller, reader: mem.Tracking_Allocator
					mem.tracking_allocator_init(&caller, context.allocator)
					mem.tracking_allocator_init(&reader, context.allocator)
					if pooled {
						socket, derr := dial_tcp_timeout(bound, time.Second)
						if testing.expectf(t, derr == .None, "cannot dial the mock: %v", derr) {
							put_idle(u, Stream{socket = socket})
						}
					}
					resp: []u8
					err: Error
					{
						context.allocator = mem.tracking_allocator(&reader)
						resp, err = exchange_doh_h1(u, query, query, time.tick_add(loop.tick_now(), 5 * time.Second), mem.tracking_allocator(&caller))
					}
					if size <= dns.MAX_MESSAGE {
						testing.expectf(t, err == .None, "%v %d pooled=%v: a whole DNS message was refused: %v", framing, size, pooled, err)
						testing.expectf(t, len(resp) == size, "%v %d pooled=%v: came back as %d bytes", framing, size, pooled, len(resp))
					} else {
						testing.expectf(t, err == .Too_Large, "%v %d pooled=%v: accepted as a DNS message: err=%v len=%d", framing, size, pooled, err, len(resp))
					}
					if resp != nil {
						delete(resp, mem.tracking_allocator(&caller))
					}
					testing.expectf(t, caller.peak_memory_allocated <= dns.MAX_MESSAGE + 1,
						"%v %d pooled=%v: peak %d bytes in the caller's allocator", framing, size, pooled, caller.peak_memory_allocated)
					testing.expectf(t, reader.peak_memory_allocated < 2 * dns.MAX_MESSAGE,
						"%v %d pooled=%v: the reader's buffer peaked at %d bytes", framing, size, pooled, reader.peak_memory_allocated)
					testkit.expect_no_leaks(t, &caller, "oversized")
					mem.tracking_allocator_destroy(&caller)
					mem.tracking_allocator_destroy(&reader)
					destroy(u)
				}
				stop_http_mock(run)
			}
		}
	}
	free_all(context.temp_allocator)
}

@(private = "file")
http_mock_twice :: proc(ms: ^[2]Http_Mock) {
	http_mock_once(&ms[0])
	http_mock_once(&ms[1])
}

/*
A 408 on a pooled connection is the server closing one it found idle, and the
request may be repeated (RFC 9110 15.5.9): it is asked again on a fresh dial,
which answers. On a connection the query dialled itself, a 408 is the server's
answer to this request and is reported. The mock serves the pooled connection
the 408 and the next one a reply. A body past a DNS message changes neither:
a non-200 is the server's answer whatever it carries, and nobody reads it.
*/
@(test)
test_a_doh_h1_408_on_a_pooled_connection_is_retried :: proc(t: ^testing.T) {
	query := EXAMPLE_QUERY
	answer := make([]u8, len(query), context.temp_allocator)
	copy(answer, query)
	answer[2], answer[3] = 0x81, 0x80
	padding := strings.repeat("x", 98304, context.temp_allocator)
	timeout_pages := []string {
		"HTTP/1.1 408 Request Timeout\r\nContent-Length: 4\r\nConnection: close\r\n\r\nidle",
		fmt.tprintf("HTTP/1.1 408 Request Timeout\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(padding), padding),
		fmt.tprintf("HTTP/1.1 408 Request Timeout\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n%x\r\n%s\r\n0\r\n\r\n", len(padding), padding),
	}
	ok_reply := fmt.tprintf(
		"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		len(answer),
		string(answer),
	)

	for timeout_page, page in timeout_pages {
		for pooled in ([]bool{true, false}) {
			listener, bound, listening := testkit.listen_loopback(t)
			if !listening {
				return
			}
			// The fresh-dial run takes one connection; the mock gives up on the other.
			set_or_fail(t, listener, .Receive_Timeout, time.Second)
			ms := [2]Http_Mock{{listener = listener, reply = timeout_page}, {listener = listener, reply = ok_reply}}
			server := must_start(t, thread.create_and_start_with_poly_data(&ms, http_mock_twice))

			u, made := doh_test_upstream(t, bound.port, "idle-closing")
			track: mem.Tracking_Allocator
			mem.tracking_allocator_init(&track, context.allocator)
			if made {
				if pooled {
					socket, derr := dial_tcp_timeout(bound, time.Second)
					if testing.expectf(t, derr == .None, "cannot dial the mock: %v", derr) {
						put_idle(u, Stream{socket = socket})
					}
				}
				resp, err := exchange_doh_h1(u, query, query, time.tick_add(loop.tick_now(), 2 * time.Second), mem.tracking_allocator(&track))
				if pooled {
					testing.expectf(t, err == .None, "page %d: a 408 on a pooled connection was not retried: %v", page, err)
					testing.expect(t, len(resp) == len(answer), "the retry's answer did not come back")
				} else {
					testing.expectf(t, err == .HTTP_Error, "page %d: a 408 on a fresh dial gave %v", page, err)
				}
				if resp != nil {
					delete(resp, mem.tracking_allocator(&track))
				}
				testkit.expect_no_leaks(t, &track, "408")
				destroy(u)
			}
			mem.tracking_allocator_destroy(&track)
			thread.join(server)
			thread.destroy(server)
			net.close(listener)
		}
	}
	free_all(context.temp_allocator)
}

/*
A list host's redirect with no Location is refused, and the body it came with
is released: `fetch_url` takes the body from its caller's allocator, which for
a list refresh is the heap (#524).
*/
@(test)
test_a_redirect_without_a_location_releases_its_body :: proc(t: ^testing.T) {
	run, started := start_http_mock(t, "HTTP/1.1 301 Moved Permanently\r\nContent-Length: 5\r\nConnection: close\r\n\r\nmoved")
	if !started {
		return
	}
	defer stop_http_mock(run)
	bound := run.bound

	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)
	url := fmt.tprintf("http://127.0.0.1:%d/list.txt", bound.port)
	body, err := fetch_url(url, nil, 2 * time.Second, 5 * time.Second, mem.tracking_allocator(&track))
	testing.expect_value(t, err, Error.HTTP_Error)
	testing.expect(t, body == nil, "a redirect with nowhere to go came back as the list")
	testkit.expect_no_leaks(t, &track, "301 without a Location")
	free_all(context.temp_allocator)
}

/*
A reply cut in half is the server breaking, not a connection being recycled.

`reader_fill` reaching EOF says the peer closed, and the two cases that reaches
it are not the same thing: a close before a byte of the response arrived is the
pooled connection the server had already finished with, and must not count
towards health; a close partway through one is a reply that cannot be used,
from a server that is answering badly. Folding the second into `Peer_Closed`
would leave a resolver truncating every response retried forever and never
parked.
*/
@(test)
test_a_truncated_reply_is_not_a_hang_up :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)

	// A status line, a length, and then the connection goes - so bytes did
	// arrive and the body they promised did not.
	resp, err, ok := exchange_against(
		t,
		"HTTP/1.1 200 OK\r\nContent-Length: 64\r\n\r\nhalf",
		&track,
	)
	if !ok {
		return
	}
	testing.expectf(t, err == .IO_Error, "a truncated reply was reported as %v", err)
	testing.expect(t, resp.body == nil, "a failed exchange returned a body")

	testkit.expect_no_leaks(t, &track, "truncated reply")
	free_all(context.temp_allocator)
}

/*
Both DoH attempts share one deadline.

The retry above is what makes this reachable: were each attempt handed the
whole of `upstream.timeout`, a query that retried could cost twice what its
caller was promised, with an upstream worker held for all of it - the
compounding `exchange_pipelined` carries one deadline to prevent. Checked at
the cheap end, where a query arriving with nothing left must not dial at all.
*/
@(test)
test_a_doh_query_with_no_budget_left_does_not_dial :: proc(t: ^testing.T) {
	listener, bound, listening := testkit.listen_loopback(t)
	if !listening {
		return
	}
	set_or_fail(t, listener, .Receive_Timeout, 200 * time.Millisecond)

	m := Hangup_Mock {
		listener = listener,
	}
	responder := must_start(t, thread.create_and_start_with_poly_data(&m, hangup_mock_loop))
	defer {
		sync.atomic_store(&m.stop, true)
		thread.join(responder)
		thread.destroy(responder)
		net.close(listener)
	}

	u, made := doh_test_upstream(t, bound.port, "spent")
	if !made {
		return
	}
	defer destroy(u)

	wire := example_query(0x8484, edns = false)
	body := doh_body(wire)

	_, err := exchange_doh_h1(u, wire, body, time.tick_add(loop.tick_now(), 0), context.temp_allocator)
	testing.expectf(t, err == .Timeout, "a query with no budget reported %v", err)
	testing.expect_value(t, sync.atomic_load(&m.conns), 0)
	free_all(context.temp_allocator)
}

/*
A responder that accepts one connection, reads whatever arrives on it and
never answers. What the two tests below measure is how long a caller is held,
so the mock's job is to be silent and stay put.
*/
@(private = "file")
Stall_Mock :: struct {
	listener: net.TCP_Socket,
	conns:    int,
	stop:     bool,
}

@(private = "file")
stall_mock_loop :: proc(m: ^Stall_Mock) {
	for {
		client, accepted := accept_until_stop(m.listener, &m.stop)
		if !accepted {
			break
		}
		sync.atomic_add(&m.conns, 1)
		if !mock_bound(client, 50 * time.Millisecond) {
			net.close(client)
			continue
		}
		buf: [4096]u8
		for !sync.atomic_load(&m.stop) {
			n, rerr := net.recv_tcp(client, buf[:])
			if netx.timed_out(rerr) {
				continue
			}
			if rerr != nil || n <= 0 {
				break
			}
		}
		net.close(client)
	}
}

/*
A pooled DoH connection is used on this query's deadline, not the one that
opened it.

The deadlines a connection carries are whatever the query that dialled it had
left: `open_stream` puts that figure on the socket, and `get_h2_conn` puts the
configured timeout on a connection it discovers is HTTP/1.1 and hands to the
pool. Taken back out and used as it was found, a connection opened with a whole
timeout holds a query that has a fraction of one for all of it - and one opened
with a sliver cuts a patient query short.

Driven at the HTTP/1.1 half with a connection pooled by hand, because what is
under test is the figure on the socket and a real first query would only be a
slower way to put one there.
*/
@(test)
test_a_pooled_doh_connection_takes_this_querys_deadline :: proc(t: ^testing.T) {
	listener, bound, listening := testkit.listen_loopback(t)
	if !listening {
		return
	}
	set_or_fail(t, listener, .Receive_Timeout, 200 * time.Millisecond)

	m := Stall_Mock {
		listener = listener,
	}
	responder := must_start(t, thread.create_and_start_with_poly_data(&m, stall_mock_loop))
	defer {
		sync.atomic_store(&m.stop, true)
		thread.join(responder)
		thread.destroy(responder)
		net.close(listener)
	}

	u, made := doh_test_upstream(t, bound.port, "pooled")
	if !made {
		return
	}
	defer destroy(u)

	// A connection left in the pool by a query that had five seconds.
	socket, derr := dial_tcp_timeout(bound, time.Second)
	if !testing.expectf(t, derr == .None, "cannot dial the mock: %v", derr) {
		return
	}
	set_socket_timeouts(socket, 5 * time.Second)
	put_idle(u, Stream{socket = socket})

	wire := example_query(0x9595, edns = false)
	body := doh_body(wire)

	// Two hundred milliseconds, against a server that says nothing. Both
	// attempts are inside one deadline, so the whole call is.
	stream_waits_reset()
	deadline := time.tick_add(loop.tick_now(), 200 * time.Millisecond)
	_, err := exchange_doh_h1(u, wire, body, deadline, context.temp_allocator)
	testing.expectf(t, err == .Timeout, "a silent server reported %v", err)
	// The request written and the reply waited for, on the query's deadline
	// rather than the five seconds the pooled connection was left with.
	expect_stream_waits(t, 2, by = deadline)
	// The timeout is the deadline spent, so nothing is left to redial with.
	testing.expectf(t, sync.atomic_load(&m.conns) == 1, "a timed-out pooled query dialled again: %d connections", sync.atomic_load(&m.conns))
	free_all(context.temp_allocator)
}

@(private = "file")
Releaser :: struct {
	u:    ^Upstream,
	// Whether the exchange was seen waiting on `u.conn_cond` before the release.
	seen: bool,
}

// Ends the dial `u.connecting` stands for, once a caller waits on it.
@(private = "file")
release_connecting :: proc(r: ^Releaser) {
	waiting :: proc(u: ^Upstream) -> bool {
		sync.mutex_lock(&u.conn_cond.mu)
		defer sync.mutex_unlock(&u.conn_cond.mu)
		return u.conn_cond.waiters.head != nil
	}
	r.seen = testkit.wait_until(r.u, waiting, 5 * time.Second)
	sync.mutex_lock(&r.u.mu)
	r.u.connecting = false
	loop.cond_broadcast(&r.u.conn_cond)
	sync.mutex_unlock(&r.u.mu)
}

/*
Both DoH attempts share one deadline over HTTP/2 as well - including the
fallback to HTTP/1.1.

Were each of `exchange_doh_h2`'s iterations to hand `get_h2_conn` and
`h2.client_request` the whole of `upstream.timeout`, a peer sending GOAWAY late
into the first attempt would cost the caller twice what it was promised, with
an upstream worker held for all of it.

Measured at the fallback, which is the part of it a test can drive without an
HTTP/2 server: the dial that discovers HTTP/1.1 is made on this query's budget,
so what reaches `exchange_doh_h1` has to be what is left of it. The wait before
that dial is a caller queued behind somebody else's handshake, which is
`u.connecting` and the ordinary way to spend time in `get_h2_conn`. It is
released as soon as the exchange waits on it: any time at all before the dial
puts a clock started there past the query's deadline, which is what the waits
are checked against.
*/
@(test)
test_the_doh_h2_fallback_keeps_the_querys_deadline :: proc(t: ^testing.T) {
	listener, bound, listening := testkit.listen_loopback(t)
	if !listening {
		return
	}
	set_or_fail(t, listener, .Receive_Timeout, 200 * time.Millisecond)

	m := Stall_Mock {
		listener = listener,
	}
	responder := must_start(t, thread.create_and_start_with_poly_data(&m, stall_mock_loop))
	defer {
		sync.atomic_store(&m.stop, true)
		thread.join(responder)
		thread.destroy(responder)
		net.close(listener)
	}

	u, made := doh_test_upstream(t, bound.port, "queued")
	if !made {
		return
	}
	defer destroy(u)

	wire := example_query(0x9696, edns = false)
	body := doh_body(wire)

	// Waiting for a dial somebody else was making.
	sync.mutex_lock(&u.mu)
	u.connecting = true
	sync.mutex_unlock(&u.mu)
	r := Releaser {
		u = u,
	}
	releaser := must_start(t, thread.create_and_start_with_poly_data(&r, release_connecting))
	defer {
		thread.join(releaser)
		thread.destroy(releaser)
		testing.expect(t, r.seen, "the exchange never waited on the dial in flight")
	}

	stream_waits_reset()
	deadline := time.tick_add(time.tick_now(), time.Second)
	_, err := exchange_doh_h2(u, wire, body, time.Second, deadline, context.temp_allocator)
	testing.expectf(t, err == .Timeout, "a silent server reported %v", err)
	// The fallback's request and read run to the query's deadline, not to a
	// clock of their own.
	expect_stream_waits(t, 2, by = deadline)
	free_all(context.temp_allocator)
}

/*
A response's field names and its `close` option compare without regard to ASCII
case only, and a value keeps whatever is not OWS (#432). `strings.equal_fold`
folds Unicode, so with it `Tran\u017ffer-Encoding` - the long s, U+017F - would
frame the body as chunked, and `clo\u017fe` or a trailing non-breaking space
would close a connection the server meant to keep.
*/
@(test)
test_http_response_fields_fold_ascii_only :: proc(t: ^testing.T) {
	Case :: struct {
		fields:     string,
		body:       string,
		keep_alive: bool,
		what:       string,
	}
	CASES := []Case {
		{"Connection: close\r\nContent-Length: 5\r\n", "hello", false, "Connection: close"},
		{"CONNECTION: Close\r\nContent-Length: 5\r\n", "hello", false, "an uppercase Connection: Close"},
		{"Connection: clo\u017fe\r\nContent-Length: 5\r\n", "hello", true, "close spelled with a long s"},
		{"Connection: close\u00a0\r\nContent-Length: 5\r\n", "hello", true, "close with a non-breaking space"},
		{"Tran\u017ffer-Encoding: chunked\r\nContent-Length: 5\r\n", "hello", true, "Transfer-Encoding with a long s"},
		{"Transfer-Encoding: chunked\r\n", "5\r\nhello\r\n0\r\n\r\n", true, "real chunked framing"},
	}
	for c in CASES {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, context.allocator)
		resp, err, ok := exchange_against(t, fmt.tprintf("HTTP/1.1 200 OK\r\n%s\r\n%s", c.fields, c.body), &track)
		if ok {
			testing.expectf(t, err == .None, "%s: exchange failed: %v", c.what, err)
			testing.expectf(t, string(resp.body) == "hello", "%s: body %q", c.what, string(resp.body))
			testing.expectf(t, resp.keep_alive == c.keep_alive, "%s: keep-alive %v, want %v", c.what, resp.keep_alive, c.keep_alive)
			delete(resp.body, mem.tracking_allocator(&track))
		}
		mem.tracking_allocator_destroy(&track)
		free_all(context.temp_allocator)
	}
}

// A chunk size with a non-breaking space after it is not a chunk size: BWS is
// spaces and tabs, where `strings.trim_space` takes the NBSP off as well (#432).
@(test)
test_http_chunk_size_keeps_what_is_not_bws :: proc(t: ^testing.T) {
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)
	resp, err, ok := exchange_against(
		t,
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\u00a0\r\nhello\r\n0\r\n\r\n",
		&track,
	)
	if !ok {
		return
	}
	testing.expectf(t, err != .None, "a chunk size ending in a non-breaking space was read, body %q", string(resp.body))
	delete(resp.body, mem.tracking_allocator(&track))
	free_all(context.temp_allocator)
}

/*
`Connection` is a list of options (RFC 9110 7.6.1), and `close` anywhere in it
means the server will close after this response. Read as one token, `keep-alive,
close` would keep a connection the server was about to drop, so the next query
on it would fail as a transport error (#437). An option that merely contains the
letters is not `close`. An HTTP/1.0 response keeps nothing unless it says so
(RFC 9112 9.3).
*/
@(test)
test_http_response_connection_is_a_list :: proc(t: ^testing.T) {
	Case :: struct {
		head:       string,
		keep_alive: bool,
	}
	CASES := []Case {
		{"HTTP/1.1 200 OK\r\nConnection: keep-alive, close\r\n", false},
		{"HTTP/1.1 200 OK\r\nConnection: close, TE\r\n", false},
		{"HTTP/1.1 200 OK\r\nConnection: TE,close\r\n", false},
		{"HTTP/1.1 200 OK\r\nConnection: foo ,\tClose ,\r\n", false},
		{"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nConnection: close\r\n", false},
		{"HTTP/1.1 200 OK\r\nConnection: closed\r\n", true},
		{"HTTP/1.1 200 OK\r\nConnection: xclose, keep-alive\r\n", true},
		{"HTTP/1.1 200 OK\r\nConnection: close-later\r\n", true},
		{"HTTP/1.1 200 OK\r\nConnection: ,\r\n", true},
		{"HTTP/1.0 200 OK\r\n", false},
		{"HTTP/1.0 200 OK\r\nConnection: keep-alive\r\n", false},
		{"HTTP/1.9 200 OK\r\n", true},
	}
	for c in CASES {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, context.allocator)
		resp, err, ok := exchange_against(t, fmt.tprintf("%sContent-Length: 5\r\n\r\nhello", c.head), &track)
		if ok {
			testing.expectf(t, err == .None, "%q: exchange failed: %v", c.head, err)
			testing.expectf(t, resp.keep_alive == c.keep_alive, "%q: keep-alive %v, want %v", c.head, resp.keep_alive, c.keep_alive)
			delete(resp.body, mem.tracking_allocator(&track))
			testkit.expect_no_leaks(t, &track, c.head)
		}
		mem.tracking_allocator_destroy(&track)
		free_all(context.temp_allocator)
	}
}

/*
The only transfer coding this client can read is `chunked` alone, and it asks for
no others (#437). Found as a substring, `chunked, gzip` would be framed as
chunks and the gzip body inside handed on as the answer, and `xchunked` would
read chunk framing out of a body with none. RFC 9112 6.1 makes `chunked` the final coding and
forbids applying it twice; anything else is refused. So is any Transfer-Encoding
on an HTTP/1.0 response, whose framing RFC 9112 6.1 calls faulty. Alongside a
Content-Length the chunks win (RFC 9112 6.3), and the connection is not pooled:
where the other framing would have left off is not a place to read the next
response from.
*/
@(test)
test_http_transfer_encoding_is_exactly_chunked :: proc(t: ^testing.T) {
	Case :: struct {
		fields:  string,
		refused: bool,
		version: string,
		pooled:  bool,
	}
	CHUNKS :: "5\r\nhello\r\n0\r\n\r\n"
	CASES := []Case {
		{"Transfer-Encoding: chunked\r\n", false, "1.1", true},
		{"Transfer-Encoding: CHUNKED\r\n", false, "1.1", true},
		{"Transfer-Encoding:  chunked\t\r\n", false, "1.1", true},
		{"Transfer-Encoding: chunked, gzip\r\n", true, "1.1", false},
		{"Transfer-Encoding: gzip, chunked\r\n", true, "1.1", false},
		{"Transfer-Encoding: xchunked\r\n", true, "1.1", false},
		{"Transfer-Encoding: chunkedx\r\n", true, "1.1", false},
		{"Transfer-Encoding: chunked, chunked\r\n", true, "1.1", false},
		{"Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n", true, "1.1", false},
		{"Transfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n", true, "1.1", false},
		{"Transfer-Encoding: identity\r\n", true, "1.1", false},
		{"Transfer-Encoding:\r\n", true, "1.1", false},
		{"Transfer-Encoding: chunked\r\nContent-Length: 5\r\n", false, "1.1", false},
		{"Content-Length: 99\r\nTransfer-Encoding: chunked\r\n", false, "1.1", false},
		{"Transfer-Encoding: chunked\r\n", true, "1.0", false},
		{"Transfer-Encoding: chunked\r\nContent-Length: 5\r\n", true, "1.0", false},
	}
	for c in CASES {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, context.allocator)
		reply := fmt.tprintf("HTTP/%s 200 OK\r\n%s\r\n%s", c.version, c.fields, CHUNKS)
		resp, err, ok := exchange_against(t, reply, &track)
		if ok {
			if c.refused {
				testing.expectf(t, err == .HTTP_Error, "%q got %v, body %q", reply, err, string(resp.body))
			} else {
				testing.expectf(t, err == .None, "%q failed: %v", reply, err)
				testing.expectf(t, string(resp.body) == "hello", "%q: body %q", reply, string(resp.body))
				testing.expectf(t, resp.keep_alive == c.pooled, "%q: keep-alive %v, want %v", reply, resp.keep_alive, c.pooled)
			}
			delete(resp.body, mem.tracking_allocator(&track))
			testkit.expect_no_leaks(t, &track, reply)
		}
		mem.tracking_allocator_destroy(&track)
		free_all(context.temp_allocator)
	}
}

/*
A chunk line is `1*HEXDIG` and then RFC 9112 7.1.1's extensions, whose BWS is
the only whitespace it holds: ` 5` and `5 ` are no chunk size (#437), nor are
`+5` and `0_5`, which `strconv` reads, nor is an extension outside the grammar.
*/
@(test)
test_http_chunk_size_takes_bws_only_before_an_extension :: proc(t: ^testing.T) {
	Case :: struct {
		size:    string,
		refused: bool,
	}
	CASES := []Case {
		{"5", false},
		{"5;ext", false},
		{"5 ;ext", false},
		{"5\t; ext=1", false},
		{" 5", true},
		{"5 ", true},
		{"\t5", true},
		{"5\t", true},
		{" 5;ext", true},
		{"5 5", true},
		// `strconv.parse_u64_of_base` takes a sign and skips `_`.
		{"+5", true},
		{"0_5", true},
		{"_5", true},
		{"5;", true},
		{"5;a=", true},
		{"5;a b", true},
		{"5;ext ", true},
		{"5;a=\"q\"", false},
	}
	for c in CASES {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, context.allocator)
		reply := fmt.tprintf("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n%s\r\nhello\r\n0\r\n\r\n", c.size)
		resp, err, ok := exchange_against(t, reply, &track)
		if ok {
			if c.refused {
				testing.expectf(t, err == .HTTP_Error, "chunk size %q got %v, body %q", c.size, err, string(resp.body))
			} else {
				testing.expectf(t, err == .None, "chunk size %q failed: %v", c.size, err)
				testing.expectf(t, string(resp.body) == "hello", "chunk size %q: body %q", c.size, string(resp.body))
			}
			delete(resp.body, mem.tracking_allocator(&track))
			testkit.expect_no_leaks(t, &track, c.size)
		}
		mem.tracking_allocator_destroy(&track)
		free_all(context.temp_allocator)
	}
}

/*
A response this client cannot frame the way the grammar writes it is refused,
not read some other way (#437 review).

- A chunk's data is followed by CRLF and nothing else (RFC 9112 7.1). Were the
  line read and thrown away, `helloEXTRA` would give `hello` and the connection
  would go back to the pool.
- A field line starting with whitespace is obs-fold (RFC 9112 5.2), and space
  before the colon makes no field name (5.1). Skipped, `chunked` + ` , gzip`
  would read as chunked alone and `keep-alive` + ` close` would be pooled; a
  line with no colon at all is no field line either, in the header block or the
  trailer section (7.1.2).
- A bare LF, a bare CR or a NUL inside a line (RFC 9112 2.2, RFC 9110 5.5):
  `keep-alive\nConnection: close` would be one value holding no `close`
  element, where a peer taking the LF for a line end sent two fields.
- The version is `HTTP/<DIGIT>.<DIGIT>` (RFC 9112 2.3): `HTTP/1.1x` passes an
  `HTTP/` prefix check, and this client speaks no major version but 1 - the
  server side answers others with a 505.
*/
@(test)
test_http_response_malformed_framing_is_refused :: proc(t: ^testing.T) {
	CASES :: []string {
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloEXTRA\r\n0\r\n\r\n",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello \r\n0\r\n\r\n",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n , gzip\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
		"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\n close\r\nContent-Length: 5\r\n\r\nhello",
		"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\n\tclose\r\nContent-Length: 5\r\n\r\nhello",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding : chunked\r\nContent-Length: 5\r\n\r\nhello",
		"HTTP/1.1 200 OK\r\nContent-Length\t: 5\r\n\r\nhello",
		"HTTP/1.1 200 OK\r\nno colon here\r\nContent-Length: 5\r\n\r\nhello",
		"HTTP/1.1 200 OK\r\n: 5\r\nContent-Length: 5\r\n\r\nhello",
		"HTTP/1.1x 200 OK\r\nContent-Length: 5\r\n\r\nhello",
		"HTTP/1.9junk 200 OK\r\nContent-Length: 5\r\n\r\nhello",
		"HTTP/11 200 OK\r\nContent-Length: 5\r\n\r\nhello",
		"HTTP/ 200 OK\r\nContent-Length: 5\r\n\r\nhello",
		"HTTP/2.0 200 OK\r\nContent-Length: 5\r\n\r\nhello",
		"HTTP/0.9 200 OK\r\nContent-Length: 5\r\n\r\nhello",
		"HTTP/1.1 200 OK\r\nConnection: keep-alive\nConnection: close\r\nContent-Length: 5\r\n\r\nhello",
		"HTTP/1.1 200 OK\r\nX: a\nTransfer-Encoding: chunked, gzip\r\nContent-Length: 5\r\n\r\nhello",
		"HTTP/1.1 200 OK\r\nX: a\rConnection: close\r\nContent-Length: 5\r\n\r\nhello",
		"HTTP/1.1 200 OK\r\nX: a\x00b\r\nContent-Length: 5\r\n\r\nhello",
		"HTTP/1.1 200 O\nK\r\nContent-Length: 5\r\n\r\nhello",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\x00\r\nhello\r\n0\r\n\r\n",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nno colon here\r\n\r\n",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n X-T: v\r\n\r\n",
	}
	for reply in CASES {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, context.allocator)
		resp, err, ok := exchange_against(t, reply, &track)
		if ok {
			testing.expectf(t, err == .HTTP_Error, "%q got %v, body %q, keep-alive %v", reply, err, string(resp.body), resp.keep_alive)
			delete(resp.body, mem.tracking_allocator(&track))
			testkit.expect_no_leaks(t, &track, reply)
		}
		mem.tracking_allocator_destroy(&track)
		free_all(context.temp_allocator)
	}
}

/*
A response's status can say where its body ends (RFC 9112 6.3): a 1xx, 204 or
304 has none, whatever its fields say, and a 1xx is followed by the response
the request is waiting for (RFC 9110 15.2). Read by fields alone, all three would
fall to the read-to-end path (#442): a 204 on a kept-alive connection would wait
for a close that never came, and a CDN's `103 Early Hints` would swallow the 200
behind it as its body and then be turned down for not being a 200.

The mock holds the connection open after replying, as a server that means to
keep it does, so reading past the end shows up as a `.Timeout`. A 101 is refused:
this client never asks to switch protocols. Interim responses are counted
against the field limit, or a peer could send them forever.
*/
@(test)
test_http_bodyless_statuses_end_at_the_fields :: proc(t: ^testing.T) {
	Case :: struct {
		reply:      string,
		refused:    bool,
		status:     int,
		body:       string,
		keep_alive: bool,
	}
	OK :: "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	CASES := []Case {
		{"HTTP/1.1 204 No Content\r\n\r\n", false, 204, "", true},
		{"HTTP/1.1 304 Not Modified\r\nETag: \"x\"\r\n\r\n", false, 304, "", true},
		// A 304 may carry the Content-Length of the representation it stands for.
		{"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n", false, 304, "", true},
		// Whatever its size: no body follows it to hold to `max_body`.
		{"HTTP/1.1 304 Not Modified\r\nContent-Length: 100000000\r\n\r\n", false, 304, "", true},
		// A 204 carries no framing fields (RFC 9110 8.6, 6.1). One that does may
		// have sent the body it framed, so the connection goes no further.
		{"HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n", false, 204, "", false},
		{"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n", false, 204, "", false},
		{"HTTP/1.1 103 Early Hints\r\nLink: </a>; rel=preload\r\n\r\n" + OK, false, 200, "ok", true},
		{"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 102 Processing\r\n\r\n" + OK, false, 200, "ok", true},
		// A close announced on an interim response still holds: keeping it costs
		// a dial at most, and ignoring it pools a socket the server will drop.
		{"HTTP/1.1 103 Early Hints\r\nConnection: close\r\n\r\n" + OK, false, 200, "ok", false},
		{"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok", false, 200, "ok", false},
		{"HTTP/1.1 101 Switching Protocols\r\nUpgrade: h2c\r\n\r\n" + OK, true, 0, "", false},
		// Not a status at all (RFC 9110 15), so not an interim one to pass over.
		{"HTTP/1.1 099 Weird\r\n\r\n" + OK, true, 0, "", false},
		{"HTTP/1.1 000 Zero\r\n\r\n" + OK, true, 0, "", false},
		{"HTTP/1.1 600 Past\r\nContent-Length: 2\r\n\r\nok", true, 0, "", false},
		{"HTTP/1.1 103 Early Hints\r\n folded\r\n\r\n" + OK, true, 0, "", false},
		// A 1xx carries no framing fields (RFC 9110 8.6, RFC 9112 6.1). Passed
		// over, what one framed was read as the answer - here a 200 of the
		// peer's choosing - and the real one left for the next query to find.
		{"HTTP/1.1 103 Early Hints\r\nContent-Length: 42\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nfake" + OK, true, 0, "", false},
		{"HTTP/1.1 100 Continue\r\nTransfer-Encoding: chunked\r\n\r\n" + OK, true, 0, "", false},
		{"HTTP/1.1 103 Early Hints\r\nContent-Length: 100000000\r\n\r\n" + OK, true, 0, "", false},
		{"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1x 200 OK\r\n\r\n", true, 0, "", false},
	}
	for c in CASES {
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, context.allocator)
		resp, err, ok := exchange_against(t, c.reply, &track, hold = true)
		if ok {
			if c.refused {
				testing.expectf(t, err == .HTTP_Error, "%q got %v, status %d", c.reply, err, resp.status)
			} else {
				testing.expectf(t, err == .None, "%q failed: %v", c.reply, err)
				testing.expectf(t, resp.status == c.status, "%q: status %d, want %d", c.reply, resp.status, c.status)
				testing.expectf(t, string(resp.body) == c.body, "%q: body %q, want %q", c.reply, string(resp.body), c.body)
				testing.expectf(t, resp.keep_alive == c.keep_alive, "%q: keep-alive %v, want %v", c.reply, resp.keep_alive, c.keep_alive)
			}
			delete(resp.body, mem.tracking_allocator(&track))
			testkit.expect_no_leaks(t, &track, c.reply)
		}
		mem.tracking_allocator_destroy(&track)
		free_all(context.temp_allocator)
	}

	// An interim response's Location is not the answer's.
	{
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, context.allocator)
		defer mem.tracking_allocator_destroy(&track)
		reply := "HTTP/1.1 103 Early Hints\r\nLocation: http://interim.invalid/\r\n\r\n" + OK
		resp, err, ok := exchange_against(t, reply, &track, hold = true)
		if ok {
			testing.expectf(t, err == .None, "a 103 with a Location failed: %v", err)
			testing.expectf(t, resp.location == "", "the 103's Location reached the answer: %q", resp.location)
			delete(resp.body, mem.tracking_allocator(&track))
			testkit.expect_no_leaks(t, &track, "interim Location")
		}
		free_all(context.temp_allocator)
	}

	/*
	Interim responses draw on the final response's field budget, on purpose:
	a budget each would let a run of them go on a hundred times as long. 103
	with 60 fields costs 61, and a 200 with 40 more is one over.
	*/
	{
		b := strings.builder_make(context.temp_allocator)
		strings.write_string(&b, "HTTP/1.1 103 Early Hints\r\n")
		for _ in 0 ..< 60 {
			strings.write_string(&b, "Link: </a>; rel=preload\r\n")
		}
		strings.write_string(&b, "\r\nHTTP/1.1 200 OK\r\n")
		for _ in 0 ..< 39 {
			strings.write_string(&b, "X: y\r\n")
		}
		strings.write_string(&b, "Content-Length: 2\r\n\r\nok")
		track: mem.Tracking_Allocator
		mem.tracking_allocator_init(&track, context.allocator)
		defer mem.tracking_allocator_destroy(&track)
		resp, err, ok := exchange_against(t, strings.to_string(b), &track, hold = true)
		if ok {
			testing.expectf(t, err == .HTTP_Error, "a 103 and a 200 over the shared budget got %v, status %d", err, resp.status)
			delete(resp.body, mem.tracking_allocator(&track))
			testkit.expect_no_leaks(t, &track, "shared budget")
		}
		free_all(context.temp_allocator)
	}

	// Endless interim responses run into the field limit rather than forever.
	b := strings.builder_make(context.temp_allocator)
	for _ in 0 ..= MAX_HTTP_HEADERS {
		strings.write_string(&b, "HTTP/1.1 100 Continue\r\n\r\n")
	}
	strings.write_string(&b, OK)
	track: mem.Tracking_Allocator
	mem.tracking_allocator_init(&track, context.allocator)
	defer mem.tracking_allocator_destroy(&track)
	resp, err, ok := exchange_against(t, strings.to_string(b), &track, hold = true)
	if ok {
		testing.expectf(t, err == .HTTP_Error, "%d interim responses got %v, status %d", MAX_HTTP_HEADERS + 1, err, resp.status)
		delete(resp.body, mem.tracking_allocator(&track))
		testkit.expect_no_leaks(t, &track, "endless interims")
	}
	free_all(context.temp_allocator)
}

/*
Answers one connection with `head`, then one `line` every `TRICKLE_INTERVAL`,
`count` times or until the client goes away: a response that is always just
about to arrive, so no single read ever waits long enough to time out. While
`quiet`, each line waits for `release` instead, which `stop_trickle` posts: a
peer that has gone quiet for as long as the client cares to wait.
*/
@(private = "file")
Trickle_Mock :: struct {
	listener: net.TCP_Socket,
	head:     string,
	line:     string,
	count:    int,
	quiet:    bool,
	release:  sync.Sema,
}

@(private = "file")
TRICKLE_INTERVAL :: 100 * time.Millisecond

// How long a held mock waits to be released before it lets go on its own, so a
// test that fails before releasing it still joins.
@(private = "file")
HELD_MOCK_GUARD :: 5 * time.Second

@(private = "file")
trickle_mock_once :: proc(m: ^Trickle_Mock) {
	client, _, err := net.accept_tcp(m.listener)
	if err != nil {
		return
	}
	defer net.close(client)
	if _, whole := drain_request(client); !whole {
		return
	}
	if len(m.head) > 0 {
		if n, serr := net.send_tcp(client, transmute([]u8)m.head); serr != nil || n <= 0 {
			return
		}
	}
	for _ in 0 ..< m.count {
		if m.quiet {
			_ = sync.sema_wait_with_timeout(&m.release, HELD_MOCK_GUARD) // lint:allow released or not, the line goes out to a client that stopped waiting
		} else {
			time.sleep(TRICKLE_INTERVAL) // lint:allow the pace is the stimulus: the fetch's total deadline ends it at any pace
		}
		if n, serr := net.send_tcp(client, transmute([]u8)m.line); serr != nil || n <= 0 {
			return
		}
	}
}

@(private = "file")
start_trickle :: proc(
	t: ^testing.T,
	head, line: string,
	count := 40,
	quiet := false,
) -> (
	m: ^Trickle_Mock,
	server: ^thread.Thread,
	port: int,
	ok: bool,
) {
	listener, bound, listening := testkit.listen_loopback(t)
	if !listening {
		return
	}
	// So a test that returns before dialling ends the accept, not the suite.
	set_or_fail(t, listener, .Receive_Timeout, 3 * time.Second)
	m = new(Trickle_Mock)
	m^ = Trickle_Mock {
		listener = listener,
		head     = head,
		line     = line,
		count    = count,
		quiet    = quiet,
	}
	server = must_start(t, thread.create_and_start_with_poly_data(m, trickle_mock_once))
	return m, server, bound.port, true
}

@(private = "file")
stop_trickle :: proc(m: ^Trickle_Mock, server: ^thread.Thread) {
	sync.sema_post(&m.release, m.count)
	thread.join(server)
	thread.destroy(server)
	net.close(m.listener)
	free(m)
}

/*
A DoH query over HTTP/1.1 is bounded by its timeout as a whole, not per read
(#445). As a per-read timeout on the socket, the budget would let a server
sending a header line every 100ms - each read well inside a 500ms timeout -
hold the query and its worker for as long as it cared to, up to the field limit
and then through a chunked body a byte at a time.
*/
@(test)
test_a_trickled_doh_response_is_bounded_by_the_query_timeout :: proc(t: ^testing.T) {
	m, server, port, ok := start_trickle(t, "HTTP/1.1 200 OK\r\n", "X-Slow: 1\r\n")
	if !ok {
		return
	}
	defer stop_trickle(m, server)

	u, made := doh_test_upstream(t, port, "trickle")
	if !made {
		return
	}
	defer destroy(u)

	wire := example_query(0x4450, edns = false)
	body := doh_body(wire)

	stream_waits_reset()
	deadline := time.tick_add(loop.tick_now(), 500 * time.Millisecond)
	_, err := exchange_doh_h1(u, wire, body, deadline, context.temp_allocator)
	testing.expectf(t, err == .Timeout, "a trickled response reported %v", err)
	// The request, then a read per line the server trickled: every one on the
	// query's deadline, none on a clock restarted by the line before it.
	expect_stream_waits(t, 3, by = deadline)
	free_all(context.temp_allocator)
}

/*
The list download has the same bound, as a total over the whole fetch (#445):
here a chunked body a byte at a time, each chunk well inside the one-second
read timeout. And the read timeout still holds under a total that has plenty
left, so a host that goes quiet is given up on at `timeout`, not at `total`.
*/
@(test)
test_a_trickled_list_download_is_bounded_by_its_total :: proc(t: ^testing.T) {
	{
		m, server, port, ok := start_trickle(t, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", "1\r\nx\r\n")
		if !ok {
			return
		}
		stream_waits_reset()
		start := time.tick_now()
		body, err := fetch_url(fmt.tprintf("http://127.0.0.1:%d/list.txt", port), nil, time.Second, 500 * time.Millisecond, context.temp_allocator)
		stop_trickle(m, server)
		testing.expectf(t, err == .Timeout, "a trickled body reported %v, %d bytes", err, len(body))
		// The request and a read per chunk, all on the fetch's one total.
		expect_stream_waits_share(t, start, 500 * time.Millisecond, 3)
	}
	{
		m, server, port, ok := start_trickle(t, "HTTP/1.1 200 OK\r\n", "X: y\r\n", count = 1, quiet = true)
		if !ok {
			return
		}
		stream_waits_reset()
		body, err := fetch_url(fmt.tprintf("http://127.0.0.1:%d/list.txt", port), nil, 300 * time.Millisecond, 10 * time.Second, context.temp_allocator)
		stop_trickle(m, server)
		testing.expectf(t, err != .None, "a silent host was answered, %d bytes", len(body))
		expect_stream_waits(t, 2, idle = 300 * time.Millisecond)
	}
	free_all(context.temp_allocator)
}

/*
A body with no framing ends when the peer closes, and nothing else ends it. A
deadline or a read timeout is a failure, not an end: otherwise the part that had
arrived would come back as the whole of it, with no error - for a blocklist, a
partial list written over the good cached one (#445 review).
*/
@(test)
test_an_unframed_body_cut_short_is_not_a_body :: proc(t: ^testing.T) {
	{
		m, server, port, ok := start_trickle(t, "HTTP/1.1 200 OK\r\n\r\n", "0.0.0.0 ads.example\n")
		if !ok {
			return
		}
		body, err := fetch_url(fmt.tprintf("http://127.0.0.1:%d/list.txt", port), nil, time.Second, 500 * time.Millisecond, context.temp_allocator)
		stop_trickle(m, server)
		testing.expectf(t, err == .Timeout, "a body past the deadline reported %v with %d bytes", err, len(body))
	}
	{
		m, server, port, ok := start_trickle(t, "HTTP/1.1 200 OK\r\n\r\n0.0.0.0 ads.example\n", "x", count = 1, quiet = true)
		if !ok {
			return
		}
		body, err := fetch_url(fmt.tprintf("http://127.0.0.1:%d/list.txt", port), nil, 300 * time.Millisecond, 10 * time.Second, context.temp_allocator)
		stop_trickle(m, server)
		testing.expectf(t, err == .Timeout, "a body that went quiet reported %v with %d bytes", err, len(body))
	}
	free_all(context.temp_allocator)
}

@(private = "file")
Tls_Silent_Mock :: struct {
	listener: net.TCP_Socket,
	ctx:      ^tlsx.Context,
	// Posted once the client is done with it; see `HELD_MOCK_GUARD`.
	release:  sync.Sema,
}

// Completes the handshake, reads once, and says nothing until released.
@(private = "file")
tls_silent_once :: proc(m: ^Tls_Silent_Mock) {
	// So a test that returns before dialling ends the accept, not the suite.
	if net.set_option(m.listener, .Receive_Timeout, 3 * time.Second) != nil {
		return
	}
	client, _, err := net.accept_tcp(m.listener)
	if err != nil {
		return
	}
	if !mock_bound(client, 3 * time.Second, send = true) {
		net.close(client)
		return
	}
	conn, terr := tlsx.server_accept(m.ctx, client)
	if terr != .None {
		net.close(client)
		return
	}
	buf: [4096]u8
	_, _ = tlsx.read(conn, buf[:])
	_ = sync.sema_wait_with_timeout(&m.release, HELD_MOCK_GUARD) // lint:allow released or not, the client has stopped waiting
	tlsx.close(conn)
}

/*
The deadline reads as a timeout over TLS as well. A read that rounded what is
left down to whole milliseconds for `poll` would give up a fraction early, and a
clock read after the fact would find the deadline not yet passed and report the
peer as broken rather than slow (#445 review).
*/
@(test)
test_a_silent_tls_peer_is_a_timeout :: proc(t: ^testing.T) {
	f, fixture_ok := dot_fixture(t, client = true, alpn = []string{"http/1.1"})
	if !fixture_ok {
		return
	}
	defer dot_fixture_destroy(&f)
	listener, bound, sctx, cctx := f.listener, f.bound, f.sctx, f.cctx

	m := Tls_Silent_Mock {
		listener = listener,
		ctx      = sctx,
	}
	server := must_start(t, thread.create_and_start_with_poly_data(&m, tls_silent_once))
	defer {
		sync.sema_post(&m.release)
		thread.join(server)
		thread.destroy(server)
	}

	stream, oerr := open_stream(bound, cctx, "doh.invalid", time.tick_add(time.tick_now(), 2 * time.Second))
	if !testing.expectf(t, oerr == .None, "cannot open the stream: %v", oerr) {
		return
	}
	defer stream_close(&stream)
	stream_waits_reset()
	start := time.tick_now()
	deadline := time.tick_add(start, 300 * time.Millisecond)
	_, err := http_exchange(
		&stream,
		Http_Request{method = "GET", path = "/", host = "doh.invalid"},
		context.temp_allocator,
		deadline = deadline,
	)
	spent := time.tick_since(start)
	testing.expectf(t, err == .Timeout, "a silent TLS peer reported %v after %v", err, spent)
	expect_stream_waits(t, 2, by = deadline)
	// Not a moment before it either: a TLS read that rounded the wait down to
	// whole milliseconds would give up with a fraction of the budget left.
	testing.expectf(t, spent >= 300 * time.Millisecond, "a 300ms deadline gave up after %v", spent)
	free_all(context.temp_allocator)
}

/*
The request's writes are held to the deadline too, not only to the per-call
write timeout `open_stream` puts on the connection: a peer that stopped reading
would otherwise hold a large request body for that long whatever the deadline
said.
*/
@(test)
test_a_peer_that_stops_reading_is_bounded_by_the_deadline :: proc(t: ^testing.T) {
	expect_write_bounded(t, 500 * time.Millisecond, 0, "a 500ms deadline")
}

// And a write waits no longer than `idle` under a deadline far off, as a read
// does, so a list host that stops reading cannot hold the fetch for the whole
// total.
@(test)
test_a_peer_that_stops_reading_is_bounded_by_the_idle_bound :: proc(t: ^testing.T) {
	expect_write_bounded(t, 10 * time.Second, 300 * time.Millisecond, "a 300ms idle bound")
}

// A request body far larger than the socket buffers, to a peer that reads
// nothing, ends in `.Timeout`, every write held to `deadline` (from now) and
// `idle`; `bound_name` names the one that should end it.
@(private = "file")
expect_write_bounded :: proc(t: ^testing.T, deadline, idle: time.Duration, bound_name: string) {
	f, fixture_ok := dot_fixture(t, client = true, alpn = []string{"http/1.1"})
	if !fixture_ok {
		return
	}
	defer dot_fixture_destroy(&f)

	m := Tls_Silent_Mock {
		listener = f.listener,
		ctx      = f.sctx,
	}
	server := must_start(t, thread.create_and_start_with_poly_data(&m, tls_silent_once))
	defer {
		sync.sema_post(&m.release)
		thread.join(server)
		thread.destroy(server)
	}

	stream, oerr := open_stream(f.bound, f.cctx, "doh.invalid", time.tick_add(time.tick_now(), 3 * time.Second))
	if !testing.expectf(t, oerr == .None, "cannot open the stream: %v", oerr) {
		return
	}
	defer stream_close(&stream)
	body := make([]u8, 16 * 1024 * 1024)
	defer delete(body)
	stream_waits_reset()
	by := time.tick_add(time.tick_now(), deadline)
	_, err := http_exchange(
		&stream,
		Http_Request{method = "POST", path = "/", host = "doh.invalid", body = body},
		context.temp_allocator,
		deadline = by,
		idle = idle,
	)
	testing.expectf(t, err == .Timeout, "a peer that stopped reading reported %v under %s", err, bound_name)
	expect_stream_waits(t, 1, by = by, idle = idle)
	free_all(context.temp_allocator)
}

// A read bound on its own, with no deadline over it, still bounds each read.
@(test)
test_an_idle_bound_holds_without_a_deadline :: proc(t: ^testing.T) {
	m, server, port, ok := start_trickle(t, "HTTP/1.1 200 OK\r\n", "X: y\r\n", count = 1, quiet = true)
	if !ok {
		return
	}
	defer stop_trickle(m, server)
	socket, derr := dial_tcp_timeout(net.Endpoint{address = net.IP4_Loopback, port = port}, time.Second)
	if !testing.expectf(t, derr == .None, "cannot dial the mock: %v", derr) {
		return
	}
	stream := Stream {
		socket = socket,
	}
	defer stream_close(&stream)
	set_socket_timeouts(socket, 3 * time.Second)
	stream_waits_reset()
	_, err := http_exchange(&stream, Http_Request{method = "GET", path = "/", host = "mock.invalid"}, context.temp_allocator, idle = 300 * time.Millisecond)
	testing.expectf(t, err == .Timeout, "a silent peer under a 300ms idle bound reported %v", err)
	expect_stream_waits(t, 2, idle = 300 * time.Millisecond)
	free_all(context.temp_allocator)
}

/*
A path or host the request line cannot hold is refused before anything is sent
(#438): a list url comes from config and a redirect's `Location` from whoever
answered, and either would otherwise be written into the request line and `Host`
verbatim. The method, `Accept` and `Content-Type` are written verbatim too, and
are held to the same rule. The mock answers 200 to anything, so a request that
went out succeeds.
*/
@(test)
test_a_request_line_holds_only_visible_ascii :: proc(t: ^testing.T) {
	Case :: struct {
		path, host:   string,
		method:       string,
		accept:       string,
		content_type: string,
	}
	cases := []Case {
		{"/a b", "mock.invalid", "GET", "", ""},
		{"/a\tb", "mock.invalid", "GET", "", ""},
		{"/hosts.txt\r\nX-Injected: 1", "mock.invalid", "GET", "", ""},
		{"/hösts.txt", "mock.invalid", "GET", "", ""},
		{"/", "mock.invalid\r\nX-Injected: 1", "GET", "", ""},
		{"/", "mock invalid", "GET", "", ""},
		{"/", "mock.invalid", "GET / HTTP/1.1\r\nX-Injected: 1\r\n\r\nGET", "", ""},
		{"/", "mock.invalid", "", "", ""},
		{"/", "mock.invalid", "GET", "*/*\r\nX-Injected: 1", ""},
		{"/", "mock.invalid", "POST", "", "text/plain\r\nX-Injected: 1"},
		{"/", "mock.invalid", "GET", " text/plain", ""},
		{"/", "mock.invalid", "POST", "", "text/plain\x00"},
		// RFC 9110 5.5: no control but HTAB is a `field-vchar`, nor is DEL.
		{"/", "mock.invalid", "GET", "text/\x0bplain", ""},
		{"/", "mock.invalid", "POST", "", "text/plain\x7f"},
		// The control: an ordinary request goes out and is answered.
		{"/hosts.txt", "mock.invalid", "POST", "text/plain, */*", "text/plain"},
	}
	for c in cases {
		m, server, port, ok := start_trickle(t, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", "", count = 0)
		if !ok {
			return
		}
		socket, derr := dial_tcp_timeout(net.Endpoint{address = net.IP4_Loopback, port = port}, time.Second)
		if !testing.expectf(t, derr == .None, "cannot dial the mock: %v", derr) {
			stop_trickle(m, server)
			return
		}
		stream := Stream {
			socket = socket,
		}
		set_socket_timeouts(socket, 3 * time.Second)
		req := Http_Request {
			method       = c.method,
			path         = c.path,
			host         = c.host,
			body         = transmute([]u8)string("x"),
			accept       = c.accept,
			content_type = c.content_type,
		}
		_, err := http_exchange(&stream, req, context.temp_allocator)
		want: Error = .None if c.path == "/hosts.txt" else .HTTP_Error
		testing.expectf(t, err == want, "%v: %v, want %v", c, err, want)
		// Closed first, so the mock's read of a request that never came ends.
		stream_close(&stream)
		stop_trickle(m, server)
	}
	free_all(context.temp_allocator)
}

/*
A url `fetch_url` would refuse to write into a request line is refused before
it is looked up or dialled: a redirect's host is a DNS query and an SNI too.
Port 1 on loopback has nothing listening, so a dial that went ahead would come
back refused rather than as the `.HTTP_Error` of the check.
*/
@(test)
test_fetch_url_refuses_a_bad_url_before_dialling :: proc(t: ^testing.T) {
	_, err := fetch_url("http://127.0.0.1:1/a b", nil, time.Second, time.Second, context.temp_allocator)
	testing.expectf(t, err == .HTTP_Error, "a url with a space was dialled: %v", err)
	// And a host that is not one: userinfo is a lookup of `a@127.0.0.1` otherwise.
	_, err = fetch_url("http://a@127.0.0.1:1/", nil, time.Second, time.Second, context.temp_allocator)
	testing.expectf(t, err == .HTTP_Error, "a url with userinfo was looked up: %v", err)
	free_all(context.temp_allocator)
}

/*
A zero timeout is no timeout: the floor that keeps a sliver of a deadline from
rounding to zero applies to a non-zero figure only, and does not turn zero into
a millisecond. No configuration reaches zero - the loader refuses an
`upstream.timeout` under a millisecond (#499).
*/
@(test)
test_a_zero_socket_timeout_is_still_no_timeout :: proc(t: ^testing.T) {
	m, server, port, ok := start_trickle(t, "", "x", count = 1)
	if !ok {
		return
	}
	defer stop_trickle(m, server)
	socket, derr := dial_tcp_timeout(net.Endpoint{address = net.IP4_Loopback, port = port}, time.Second)
	if !testing.expectf(t, derr == .None, "cannot dial the mock: %v", derr) {
		return
	}
	defer net.close(socket)
	// The mock answers once it has read a request.
	request := "GET / HTTP/1.1\r\n\r\n"
	if n, serr := net.send_tcp(socket, transmute([]u8)request); !testing.expectf(t, serr == nil && n == len(request), "cannot send the mock its request: %d, %v", n, serr) {
		return
	}
	set_socket_timeouts(socket, 0)
	buf: [16]u8
	// Through the call every transport reads with: the socket is non-blocking,
	// and this is what waits on it for as long as its timeout says.
	n, rerr := loop.recv_tcp(socket, buf[:])
	testing.expectf(t, rerr == nil && n == 1, "a read with no timeout gave %d bytes, %v", n, rerr)
}

// A redirect's Location is the list host's to write: a host with a stray bracket
// is refused, not looked up.
@(test)
test_a_stray_bracket_in_a_url_is_refused :: proc(t: ^testing.T) {
	for url in ([]string{"http://]:80/", "http://a]:]:80/", "https://[]:]:443/", "http://dns.example::80/", "http:///list"}) {
		_, _, _, _, _, ok := split_http_url(url)
		testing.expectf(t, !ok, "%q was split", url)
	}
	_, _, _, port, host, ok := split_http_url("https://[::1]:8443/list")
	testing.expect(t, ok && host == "::1" && port == 8443, "a bracketed literal still splits")
	_, _, _, port, host, ok = split_http_url("https://[::1]/list")
	testing.expect(t, ok && host == "::1" && port == 443, "and one with no port")
}

// The authority brackets an IPv6 literal; the TLS name check is given it bare.
@(test)
test_a_doh_authority_brackets_an_ipv6_literal :: proc(t: ^testing.T) {
	testing.expect_value(t, authority_of("2606:4700::1111", "https://[2606:4700::1111]/dns-query"), "[2606:4700::1111]")
	testing.expect_value(t, authority_of("1.1.1.1", "https://1.1.1.1:443/dns-query"), "1.1.1.1")
	testing.expect_value(t, authority_of("dns.example", "https://dns.example/dns-query"), "dns.example")
	// And names a port that is not https's own, as the url does.
	testing.expect_value(t, authority_of("dns.example", "https://dns.example:8443/dns-query"), "dns.example:8443")
	testing.expect_value(t, authority_of("2606:4700::1111", "https://[2606:4700::1111]:8443/dns-query"), "[2606:4700::1111]:8443")
}

// `doh_authority` into scratch, or a marker no authority matches where it had no room.
@(private = "file")
authority_of :: proc(hostname, url: string) -> string {
	authority, ok := doh_authority(hostname, url, context.temp_allocator)
	return authority if ok else "<no room>"
}

@(private = "file")
late_resolver_worker :: proc(u: ^Upstream) {
	_, _ = exchange(u, example_query(1, edns = false), 200 * time.Millisecond, context.temp_allocator) // lint:allow the test judges the resolver this query starts, not its answer
	free_all(context.temp_allocator)
}

/*
An upstream whose hostname did not resolve at startup is resolved by whichever
queries reach it first, several at once, while others are already reading the
endpoint to dial it (issue #347). Run under `-sanitize:thread` to see the race;
without it, this checks what every thread ends up with, and that a later lookup
that races it leaves it, while a refresh that finds another address replaces it
whole.

Marked unresolved by hand over an address literal rather than resolved through
the bootstrap cache, which is package-global and owned by another test while it
runs; the literal takes the same path to publishing the endpoint. The member is
a bound socket that never answers, so no other test's server is asked.
*/
@(test)
test_a_late_resolved_endpoint_is_published_whole :: proc(t: ^testing.T) {
	u, socket, ok := silent_upstream(t, "late")
	if !ok {
		return
	}
	defer net.close(socket)
	defer destroy(u)
	u.resolved = false
	u.endpoint = {}

	workers: [8]^thread.Thread
	for &w in workers {
		w = must_start(t, thread.create_and_start_with_poly_data(u, late_resolver_worker))
	}
	for w in workers {
		thread.join(w)
		thread.destroy(w)
	}

	ep, _, eerr := endpoint_of(u)
	testing.expect_value(t, eerr, Error.None)
	// The socket's own port, not the spec the endpoint was built from.
	bound, berr := net.bound_endpoint(socket)
	testing.expectf(t, berr == nil && ep.port == bound.port, "the endpoint is on port %d, the member's socket on %d (%v)", ep.port, bound.port, berr)
	testing.expect(t, ep.address == net.Address(net.IP4_Loopback), "the endpoint is not the address the name resolved to")

	// A first lookup that finishes after another published leaves that one:
	// the two raced, and nothing moved.
	// The upstream owns its spec's strings, so the replacement is one too.
	delete(u.spec.address, u.allocator)
	u.spec.address = strings.clone("127.0.0.2", u.allocator)
	testing.expect_value(t, resolve_endpoint(u), Error.None)
	ep, _, eerr = endpoint_of(u)
	testing.expect_value(t, eerr, Error.None)
	testing.expect(t, ep.address == net.Address(net.IP4_Loopback), "a racing first lookup replaced the one published")
	// A refresh past the TTL publishes what it found, on the member's port.
	testing.expect_value(t, resolve_endpoint(u, refresh = true), Error.None)
	ep, _, eerr = endpoint_of(u)
	testing.expect_value(t, eerr, Error.None)
	testing.expect(t, ep.address == net.Address(net.IP4_Address{127, 0, 0, 2}) && ep.port == bound.port, "the refresh was not published whole")
}

/*
A thread whose bootstrap lookup failed does not take back the endpoint another
thread published meanwhile, which would send every later query back through the
bootstrap servers.
*/
@(test)
test_a_failed_resolution_does_not_unpublish_the_endpoint :: proc(t: ^testing.T) {
	u, uerr := make_upstream(
		config.Upstream_Spec{name = "kept", kind = .UDP, address = "127.0.0.1", port = 41154},
		0,
		time.Second,
		context.allocator,
	)
	if !testing.expectf(t, uerr == .None, "setup: %v", uerr) {
		return
	}
	defer destroy(u)
	// The losing thread's view: a hostname with no bootstrap servers to ask.
	// The upstream owns its spec's strings, so the replacement is one too.
	delete(u.spec.address, u.allocator)
	u.spec.address = strings.clone("kept-347.test", u.allocator)
	testing.expect_value(t, resolve_endpoint(u), Error.None)

	ep, _, eerr := endpoint_of(u)
	testing.expect_value(t, eerr, Error.None)
	testing.expect_value(t, ep.port, 41154)
}

@(private)
write_all_tcp :: proc(socket: net.TCP_Socket, buf: []u8) -> Error {
	// One call: `loop.send_tcp` writes the whole buffer or says why not.
	if _, err := loop.send_tcp(socket, buf); err != nil {
		return .IO_Error
	}
	return .None
}

@(private)
read_full_tcp :: proc(socket: net.TCP_Socket, buf: []u8) -> Error {
	got := 0
	for got < len(buf) {
		n, err := loop.recv_tcp(socket, buf[got:])
		if err != nil || n <= 0 {
			return .IO_Error
		}
		got += n
	}
	return .None
}
