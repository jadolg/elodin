package server

import "base:runtime"
import "core:fmt"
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
import "elodin:testkit"
import "elodin:tlsx"

/*
Answers written to one stream from several fibers at once arrive whole, each
behind its own length prefix, when every write stalls part-way: the peer
advertises a window of a few KB and the writer's send buffer is as small, so an
answer many times either has to wait for the peer to read, part-written, while
the other fibers want the socket.
*/

@(private = "file")
STALL_WRITERS :: 4
// Many times the stalled buffers, so every answer is written in several parts.
@(private = "file")
STALL_ANSWER :: 32 * 1024
@(private = "file")
STALL_TIMEOUT :: 5 * time.Second

// `bytes` written to the connection as an answer is (`stream_write`).
@(private = "file")
Write_Job :: struct {
	session: ^Stream_Session,
	bytes:   []u8,
}

@(private = "file")
write_job :: proc(data: rawptr) {
	job := cast(^Write_Job)data
	stream_write(job.session, job.bytes)
}

@(private = "file")
Stall_Accept :: struct {
	listener: net.TCP_Socket,
	ctx:      ^tlsx.Context,
	conn:     ^tlsx.Conn,
}

@(private = "file")
stall_accept :: proc(a: ^Stall_Accept) {
	socket, _, err := net.accept_tcp(a.listener)
	if err != nil {
		return
	}
	if net.set_option(socket, .Receive_Timeout, STALL_TIMEOUT) != nil {
		net.close(socket)
		return
	}
	conn, terr := tlsx.server_accept(a.ctx, socket)
	if terr != .None {
		net.close(socket)
		return
	}
	a.conn = conn
}

/*
A TLS session on loopback whose writes stall: `writer` with a send buffer of a
few KB, `reader` behind a window as small, both given `STALL_TIMEOUT` to wait.
The writer is the client end, which makes no difference to what is written.
*/
@(private = "file")
Stall_Pair :: struct {
	server_ctx: ^tlsx.Context,
	client_ctx: ^tlsx.Context,
	writer:     ^tlsx.Conn,
	reader:     ^tlsx.Conn,
}

@(private = "file")
stall_pair :: proc(t: ^testing.T, p: ^Stall_Pair) -> bool {
	cert, key, have := ensure_profile_certs(t)
	if !have {
		return false
	}
	listener, bound, listening := testkit.stall_listener(STALL_TIMEOUT, backlog = 1)
	if !testing.expect(t, listening, "cannot set a stalling listener up") {
		return false
	}
	defer net.close(listener)
	serr, cerr: tlsx.Error
	p.server_ctx, serr = tlsx.server_context(cert, key)
	if !testing.expectf(t, serr == .None, "server_context: %v", serr) {
		return false
	}
	p.client_ctx, cerr = tlsx.client_context(false)
	if !testing.expectf(t, cerr == .None, "client_context: %v", cerr) {
		return false
	}

	accept := Stall_Accept{listener = listener, ctx = p.server_ctx}
	th := thread.create_and_start_with_poly_data(&accept, stall_accept)
	if !testing.expect(t, th != nil, "cannot start the accepting thread") {
		return false
	}
	socket, derr := net.dial_tcp_from_endpoint(bound)
	connected := testing.expectf(t, derr == nil, "dial: %v", derr)
	if connected {
		// Before the handshake, which carries it over as the write deadline.
		oerr := net.set_option(socket, .Send_Timeout, STALL_TIMEOUT)
		connected = testing.expectf(t, oerr == nil, "cannot bound the writes: %v", oerr)
		herr := tlsx.Error.None
		if connected {
			p.writer, herr = tlsx.client_connect(p.client_ctx, socket, "elodin.local")
			connected = testing.expectf(t, herr == .None, "client_connect: %v", herr)
		}
		if !connected {
			net.close(socket)
		}
	}
	thread.join(th)
	thread.destroy(th)
	p.reader = accept.conn
	return connected &&
		testing.expect(t, p.reader != nil, "the accepting end never completed its handshake") &&
		testing.expect(t, testkit.shrink_buffer(socket, .SNDBUF), "cannot shrink the send buffer")
}

@(private = "file")
stall_pair_destroy :: proc(p: ^Stall_Pair) {
	tlsx.close(p.writer)
	tlsx.close(p.reader)
	tlsx.context_destroy(p.server_ctx)
	tlsx.context_destroy(p.client_ctx)
}

@(test)
test_stream_answers_written_at_once_arrive_whole :: proc(t: ^testing.T) {
	pair: Stall_Pair
	defer stall_pair_destroy(&pair)
	if !stall_pair(t, &pair) {
		return
	}
	tl: Test_Loop
	if !testing.expect(t, start_test_loop(&tl), "no loop") {
		return
	}
	session := Stream_Session {
		conn = Conn{socket = pair.writer.socket, tls = pair.writer},
	}
	jobs: [STALL_WRITERS]Write_Job
	responses: [STALL_WRITERS][size_of(u16) + STALL_ANSWER]u8
	started := 0
	for &job, i in jobs {
		responses[i][0] = u8(STALL_ANSWER >> 8)
		responses[i][1] = u8(STALL_ANSWER & 0xff)
		for &b in responses[i][size_of(u16):] {
			b = u8('a' + i)
		}
		job = Write_Job{&session, responses[i][:]}
		if _, ok := loop.spawn(tl.loops[0], write_job, &job); ok {
			started += 1
		}
	}
	defer stop_test_loop(&tl)
	if !testing.expectf(t, started == STALL_WRITERS, "%d of %d writers started", started, STALL_WRITERS) {
		return
	}

	seen: [STALL_WRITERS]bool
	body := make([]u8, STALL_ANSWER, context.temp_allocator)
	for n in 0 ..< STALL_WRITERS {
		prefix: [2]u8
		if !testing.expectf(t, tlsx.read_full(pair.reader, prefix[:]) == .None, "answer %d: no prefix", n) {
			return
		}
		length := int(prefix[0]) << 8 | int(prefix[1])
		if !testing.expectf(t, length == STALL_ANSWER, "answer %d: a prefix of %d, not %d", n, length, STALL_ANSWER) {
			return
		}
		if !testing.expectf(t, tlsx.read_full(pair.reader, body) == .None, "answer %d: the body did not arrive", n) {
			return
		}
		writer_index := int(body[0]) - 'a'
		if !testing.expectf(t, writer_index >= 0 && writer_index < STALL_WRITERS && !seen[writer_index], "answer %d: starts with %q", n, body[0]) {
			return
		}
		seen[writer_index] = true
		for b, at in body {
			if b != body[0] {
				testing.expectf(t, false, "answer %d: byte %d is %q in an answer of %q, so another answer was written into it", n, at, b, body[0])
				return
			}
		}
	}
	testing.expect(t, stream_answered(&session), "no answer was counted as written")
	testing.expect(t, !sync.atomic_load(&session.broken), "a write failed")
}

/*
Once a write on the connection has failed nothing more is written to it, and an
answer written on a connection that has not is.
*/
@(test)
test_a_broken_stream_is_not_written_to :: proc(t: ^testing.T) {
	pair: Stall_Pair
	defer stall_pair_destroy(&pair)
	if !stall_pair(t, &pair) {
		return
	}
	session := Stream_Session {
		conn   = Conn{socket = pair.writer.socket, tls = pair.writer},
		broken = true,
	}
	skipped := [?]u8{0, 4, 's', 's', 's', 's'}
	written := [?]u8{0, 4, 'w', 'w', 'w', 'w'}
	jobs := [2]Write_Job{{&session, skipped[:]}, {&session, written[:]}}
	for &job in jobs {
		tl: Test_Loop
		if !testing.expect(t, start_test_loop(&tl), "no loop") {
			return
		}
		_, started := loop.spawn(tl.loops[0], write_job, &job)
		stop_test_loop(&tl)
		if !testing.expect(t, started, "a writer did not start") {
			return
		}
		testing.expect(t, stream_answered(&session) != sync.atomic_load(&session.broken), "answered and broken agree")
		session.broken = false
	}
	got: [len(written)]u8
	if !testing.expect(t, tlsx.read_full(pair.reader, got[:]) == .None, "the answer on the healthy connection did not arrive") {
		return
	}
	testing.expectf(t, got[2] == 'w', "the first answer to arrive starts with %q, the one written while broken", got[2])
}

/*
A write that fails ends the connection's reads too: the reader, parked waiting
for the client's next message, is woken at once rather than at the end of its
idle wait, so a connection nothing more can be written to does not keep its
place in `max_connections`.
*/
@(test)
test_a_failed_write_ends_the_reads :: proc(t: ^testing.T) {
	pair: Stall_Pair
	defer stall_pair_destroy(&pair)
	if !stall_pair(t, &pair) {
		return
	}
	// Long enough that a read waiting it out is told apart from one ended.
	tlsx.set_timeouts(pair.writer, STALL_TIMEOUT, 100 * time.Millisecond)
	session := Stream_Session {
		conn = Conn{socket = pair.writer.socket, tls = pair.writer},
	}
	// Never read, so the write stalls past its timeout.
	response: [STALL_ANSWER]u8
	job := Write_Job{&session, response[:]}
	tl: Test_Loop
	if !testing.expect(t, start_test_loop(&tl), "no loop") {
		return
	}
	_, started := loop.spawn(tl.loops[0], write_job, &job)
	stop_test_loop(&tl)
	if !testing.expect(t, started, "the writer did not start") {
		return
	}
	// The premise: the write failed.
	if !testing.expect(t, sync.atomic_load(&session.broken), "the stalled write did not fail") {
		return
	}
	buf: [64]u8
	start := time.tick_now()
	_, err := tlsx.read(pair.writer, buf[:])
	testing.expectf(t, err != .None && err != .Timeout, "the read ended %v after %v, not at once", err, time.tick_since(start))
}

@(private = "file")
Stall_Dispatch :: struct {
	session: ^Stream_Session,
	message: []u8,
	count:   int,
}

// The connection's reader: `count` queries, pipelined.
@(private = "file")
stall_dispatch :: proc(data: rawptr) {
	d := cast(^Stall_Dispatch)data
	for _ in 0 ..< d.count {
		stream_dispatch(d.session, d.message)
	}
}

/*
A TCP connection over `Stall_Pair.writer` whose answers wait on a client that
does not read, and the server it is on: no cache and no blocklist, so a bare
DNS header is answered FORMERR with nothing behind the resolver.
*/
@(private = "file")
Stalled_Session :: struct {
	cfg:      config.Config,
	server:   Server,
	session:  Stream_Session,
	blocker:  [size_of(u16) + STALL_ANSWER]u8,
	blocking: Write_Job,
	header:   [dns.HEADER_SIZE]u8,
	reader:   Stall_Dispatch,
}

/*
Starts `st` on `tl`'s loop: an answer far past what the stalled buffers hold is
written first, so every answer after it waits on the peer, and then `queries`
queries are read. The server has `max_pending` places and `answer_pool` bytes
of answer pool, and the connection `charged` bytes already waiting. On false
`t` is failed and `pair`'s reader is closed, which ends whatever did start.
*/
@(private = "file")
stalled_session :: proc(
	t: ^testing.T,
	st: ^Stalled_Session,
	tl: ^Test_Loop,
	pair: ^Stall_Pair,
	queries: int,
	max_pending: int,
	answer_pool := 0,
	charged := 0,
	loc := #caller_location,
) -> bool {
	st.cfg = config.default_config()
	st.cfg.cache.enabled = false
	st.cfg.blocking.enabled = false
	st.cfg.server.max_pending = max_pending
	st.server = Server {
		cfg         = &st.cfg,
		loops       = tl.loops[:],
		answer_pool = answer_pool,
	}
	st.session = Stream_Session {
		server       = &st.server,
		conn         = Conn{socket = pair.writer.socket, tls = pair.writer},
		proto        = .TCP,
		client       = "127.0.0.1",
		answer_bytes = charged,
	}
	st.blocking = Write_Job{&st.session, st.blocker[:]}
	st.reader = Stall_Dispatch{&st.session, st.header[:], queries}
	// Spawned first, so on a loop that runs its fibers in order it holds the
	// write lock, parked on the peer, before any query is read.
	_, blocked := loop.spawn(tl.loops[0], write_job, &st.blocking)
	_, reading := loop.spawn(tl.loops[0], stall_dispatch, &st.reader)
	if !testing.expect(t, blocked && reading, "the writer or the reader did not start", loc = loc) {
		tlsx.close(pair.reader)
		pair.reader = nil
		return false
	}
	return true
}

// How many of `st`'s queries are in flight, and how many of `max_pending`'s
// places its server holds.
@(private = "file")
stalled_counts :: proc(st: ^Stalled_Session) -> (in_flight, pending: int) {
	sync.mutex_lock(&st.session.mu)
	in_flight = st.session.in_flight
	sync.mutex_unlock(&st.session.mu)
	return in_flight, queries_pending(&st.server)
}

/*
A pipelined answer waiting on a client that does not read holds no place in
`server.max_pending` (#792).

An answer far past what the stalled buffers hold is written first, so every
answer after it waits on the peer, and the connection pipelines as many queries
as it may. Each answer is built by the time it waits, and a place held across
that wait is one a UDP query - a cache hit included - is dropped for: one
connection would hold all but one of its queries' places for the write timeout,
and `max_connections_per_prefix` of them every place there is.
*/
@(test)
test_stream_a_stalled_reader_holds_no_place :: proc(t: ^testing.T) {
	pair: Stall_Pair
	defer stall_pair_destroy(&pair)
	if !stall_pair(t, &pair) {
		return
	}
	// The queries are allocated on the reader and freed on their own fibers.
	context.allocator = runtime.heap_allocator()
	tl: Test_Loop
	if !testing.expect(t, start_test_loop(&tl), "no loop") {
		return
	}
	defer stop_test_loop(&tl)
	// Room for the connection's whole burst, so nothing waits for work in progress.
	st: Stalled_Session
	if !stalled_session(t, &st, &tl, &pair, queries = STREAM_MAX_IN_FLIGHT, max_pending = STREAM_MAX_IN_FLIGHT) {
		return
	}
	session := &st.session

	all_waiting :: proc(data: rawptr) -> bool {
		in_flight, pending := stalled_counts((^Stalled_Session)(data))
		return in_flight == STREAM_MAX_IN_FLIGHT && pending == 0
	}
	// The premise is in the first count: a query is out of `in_flight` only
	// once its answer is written, so all of them in it are all of them waiting.
	if !wait_until(all_waiting, &st, STALL_TIMEOUT / 2) {
		in_flight, pending := stalled_counts(&st)
		testing.expectf(t, in_flight == STREAM_MAX_IN_FLIGHT, "%d of %d queries in flight, the reader waiting on a place", in_flight, STREAM_MAX_IN_FLIGHT)
		testing.expectf(t, pending == 0, "%d of max_pending held by answers waiting on the client", pending)
	}
	// What waits is the answer framed for the wire, and all of it is charged:
	// each query's FORMERR header behind its two-byte length, the one in the
	// connection's own place included (#801).
	framed := dns.HEADER_SIZE + size_of(u16)
	testing.expect_value(t, sync.atomic_load(&session.answer_bytes), STREAM_MAX_IN_FLIGHT * framed)

	// The peer goes, which fails the stalled write and every one behind it.
	tlsx.close(pair.reader)
	pair.reader = nil
}

// What became of a connection whose counted answer was refused, and what the
// server held after it.
@(private = "file")
Ended :: struct {
	broken:  bool,
	pending: int,
	charged: int,
	// Whether the answer already being written arrived whole.
	whole:   bool,
}

/*
Two queries on a connection with `charged` bytes of answers already waiting, on
a server whose `answer_pool` is full, on a loop whose fibers cannot allocate
`refuse` bytes; zero refuses nothing.

An answer far past the stalled buffers holds the write, so both answers would
wait: the first query's in the connection's own place and the second's counted,
and each is refused.
*/
@(private = "file")
refused_stream_answer :: proc(t: ^testing.T, charged: int, refuse := 0) -> (e: Ended) {
	pair: Stall_Pair
	defer stall_pair_destroy(&pair)
	if !stall_pair(t, &pair) {
		return
	}
	refusing := Refusing_Allocator {
		size = refuse,
	}
	// The loop's fibers take its context; this thread allocates on the heap.
	context.allocator = refusing_allocator(&refusing)
	tl: Test_Loop
	started := start_test_loop(&tl)
	context.allocator = runtime.heap_allocator()
	if !testing.expect(t, started, "no loop") {
		return
	}
	defer stop_test_loop(&tl)
	// Two queries, the second beside the first's own place.
	st: Stalled_Session
	if !stalled_session(t, &st, &tl, &pair, queries = 2, max_pending = 1, answer_pool = MAX_ANSWER_COPY, charged = charged) {
		return
	}

	broken :: proc(data: rawptr) -> bool {
		return sync.atomic_load(&(^Stream_Session)(data).broken)
	}
	e.broken = wait_until(broken, &st.session, STALL_TIMEOUT / 2)
	e.pending = queries_pending(&st.server)
	e.charged = sync.atomic_load(&st.session.answer_bytes)
	// Read once the server has had its say, which frees the write under way.
	got := make([]u8, size_of(u16) + STALL_ANSWER, context.temp_allocator)
	e.whole = tlsx.read_full(pair.reader, got) == .None
	tlsx.close(pair.reader)
	pair.reader = nil
	return
}

/*
`answer_budget_reported` is the package's, and the tests run in parallel. A test
that resets a transport's flag and reads it back after a refusal owns that
transport's: a second test resetting the same one could land between the
first's refusal and its read, or its own refusal set the flag for the first's
read. Held to one reset per transport across the package's tests; a test that
reaches a refusal without resetting the flag is not counted.
*/
@(test)
test_each_answer_budget_flag_has_one_test :: proc(t: ^testing.T) {
	infos, err := os.read_directory_by_path(#directory, -1, context.temp_allocator)
	if !testing.expectf(t, err == nil, "cannot list %s: %v", #directory, err) {
		return
	}
	resets: [Protocol]int
	for fi in infos {
		if !strings.has_suffix(fi.name, "_test.odin") {
			continue
		}
		data, rerr := os.read_entire_file(fi.fullpath, context.temp_allocator)
		if !testing.expectf(t, rerr == nil, "cannot read %s: %v", fi.fullpath, rerr) {
			return
		}
		for proto in Protocol {
			resets[proto] += strings.count(string(data), fmt.tprintf("atomic_store(&answer_budget_reported[.%v]", proto))
		}
	}
	for n, proto in resets {
		testing.expectf(t, n <= 1, "%d tests reset answer_budget_reported[.%v]", n, proto)
	}
	// The two that do, found, so the count above is of something.
	testing.expect(t, resets[.TCP] == 1 && resets[.DoH] == 1, "the TCP and DoH budget tests were not found")
	free_all(context.temp_allocator)
}

/*
A connection whose answers would go past `STREAM_MAX_ANSWER_BYTES` waiting on its
client, on a server whose `answer_pool` is full, is closed, and
the place of the answer that found both full given back. The answer already going out still
arrives whole once the client reads: what is closed is the rest of the
connection, not the answer under way.
*/
@(test)
test_stream_an_answer_past_the_connection_budget_and_the_pool_ends_it :: proc(t: ^testing.T) {
	// This test alone resets the flag; see `test_each_answer_budget_flag_has_one_test`.
	sync.atomic_store(&answer_budget_reported[.TCP], false)
	e := refused_stream_answer(t, charged = STREAM_MAX_ANSWER_BYTES)
	testing.expect(t, e.broken, "a connection past its answer budget was kept")
	testing.expect_value(t, e.pending, 0)
	testing.expect_value(t, e.charged, STREAM_MAX_ANSWER_BYTES)
	testing.expect(t, sync.atomic_load(&answer_budget_reported[.TCP]), "the close was not reported")
	testing.expect(t, e.whole, "the answer under way was cut off")
	free_all(context.temp_allocator)
}

/*
A connection whose counted answer there is no room to move off its scratch is
closed the same way, the answer's place given back first: kept on the scratch,
the answer would hold that place for as long as the client did not read, which
is #792 again under memory pressure.
*/
@(test)
test_stream_an_answer_with_no_room_to_move_ends_it :: proc(t: ^testing.T) {
	// The counted query's FORMERR header, framed.
	e := refused_stream_answer(t, charged = 0, refuse = dns.HEADER_SIZE + size_of(u16))
	testing.expect(t, e.broken, "a connection whose answer had no room to move was kept")
	testing.expect_value(t, e.pending, 0)
	testing.expect_value(t, e.charged, 0)
	testing.expect(t, e.whole, "the answer under way was cut off")
	free_all(context.temp_allocator)
}
