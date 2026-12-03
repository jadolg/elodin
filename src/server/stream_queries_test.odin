package server

import "core:net"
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

@(private = "file")
Write_Job :: struct {
	session:  ^Stream_Session,
	response: []u8,
}

@(private = "file")
write_job :: proc(data: rawptr) {
	job := cast(^Write_Job)data
	own := stream_take_place(job.session)
	stream_send(job.session, stream_hold(job.session, job.response), own)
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
	cert, key, have := ensure_profile_certs()
	if !testing.expect(t, have, "no certificate available and openssl could not make one") {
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

/*
Answers written to one stream from several fibers at once arrive whole, each
behind its own length prefix: the first stalls part-way and the others queue
behind it.
*/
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
	// Past the first, each answer is past the connection's share and the pool's.
	pool := Stream_Answer_Pool {
		limit = STALL_WRITERS * (2 + STALL_ANSWER),
	}
	session := Stream_Session {
		pool = &pool,
		conn = Conn{socket = pair.writer.socket, tls = pair.writer},
	}
	jobs: [STALL_WRITERS]Write_Job
	responses: [STALL_WRITERS][STALL_ANSWER]u8
	started := 0
	for &job, i in jobs {
		for &b in responses[i] {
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
	// Every answer is read, but the writer may not yet be back from its last
	// write; the loop stops once it is.
	stop_test_loop(&tl)
	testing.expect(t, stream_answered(&session), "no answer was counted as written")
	testing.expect(t, !sync.atomic_load(&session.broken), "a write failed")
	testing.expectf(t, !session.writing && session.queue == nil, "the writer's turn did not end with the queue empty: writing %v", session.writing)
	testing.expectf(t, session.held == 0 && pool.held == 0, "%d bytes still charged to the share and %d to the pool once every answer was written", session.held, pool.held)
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
	skipped := [?]u8{'s', 's', 's', 's'}
	written := [?]u8{'w', 'w', 'w', 'w'}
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
	got: [2 + len(written)]u8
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

/*
Another fiber's turn to write on `session`: `writer` is its answer, charged to
the share and holding a place, so everything sent waits behind it.
*/
@(private = "file")
begin_writer :: proc(t: ^testing.T, session: ^Stream_Session) -> ^Stream_Answer {
	one := [1]u8{0}
	writer := stream_hold(session, one[:])
	if !testing.expect(t, writer != nil, "the writer's answer was not held") {
		return nil
	}
	session.writing = true
	session.in_flight = 1
	session.held = len(writer.wire)
	return writer
}

// The writer's turn played out without writing: `writer` and the queue behind it
// freed in order, as written.
@(private = "file")
drain_writer :: proc(session: ^Stream_Session, writer: ^Stream_Answer) {
	for answer := stream_next_queued(session, writer); answer != nil; answer = stream_next_queued(session, answer) {
	}
}

/*
Answers waiting on a client fill the connection's share, then draw on the pool;
an answer neither has room for ends the connection and is not queued, and every
byte is given back as the answers are written.
*/
@(test)
test_answers_past_the_share_and_the_pool_end_the_connection :: proc(t: ^testing.T) {
	client, accepted, ok := loopback_tcp_pair(t)
	if !ok {
		return
	}
	defer net.close(client)
	defer net.close(accepted)
	largest :: 2 + dns.MAX_MESSAGE
	pool := Stream_Answer_Pool {
		limit = 2 * largest,
	}
	session := Stream_Session {
		pool = &pool,
		conn = Conn{socket = accepted},
	}
	writer := begin_writer(t, &session)
	if writer == nil {
		return
	}
	send :: proc(t: ^testing.T, session: ^Stream_Session, size: int) -> bool {
		own := stream_take_place(session)
		answer := stream_hold(session, make([]u8, size - 2, context.temp_allocator))
		if !testing.expect(t, answer != nil, "an answer was not held") {
			return false
		}
		stream_send(session, answer, own)
		return true
	}
	defer free_all(context.temp_allocator)

	// The share to the byte.
	if !send(t, &session, config.CONNECTION_ANSWER_BYTES - session.held) {
		drain_writer(&session, writer)
		return
	}
	testing.expectf(t, session.held == config.CONNECTION_ANSWER_BYTES && pool.held == 0, "with the share just full, %d bytes in the share and %d in the pool", session.held, pool.held)
	// The pool to the byte.
	for _ in 0 ..< 2 {
		if !send(t, &session, largest) {
			drain_writer(&session, writer)
			return
		}
	}
	testing.expectf(t, pool.held == pool.limit, "%d bytes in the pool, not its limit of %d", pool.held, pool.limit)
	testing.expect(t, !sync.atomic_load(&session.broken), "the connection was ended with the share and the pool full and no further")

	if !send(t, &session, 3) {
		drain_writer(&session, writer)
		return
	}
	testing.expect(t, sync.atomic_load(&session.broken), "an answer with no room in the share or the pool did not end the connection")
	queued := 0
	for a := session.queue; a != nil; a = a.next {
		queued += 1
	}
	testing.expectf(t, queued == 3, "%d answers queued, not the three that had room", queued)
	got, err := read_until_close(client, STALL_TIMEOUT)
	testing.expectf(t, err == nil && got == "", "the peer did not see the connection end: read %d bytes, %v", len(got), err)

	drain_writer(&session, writer)
	testing.expectf(t, session.held == 0 && pool.held == 0 && session.in_flight == 0, "once written, %d bytes in the share, %d in the pool, %d in flight", session.held, pool.held, session.in_flight)
}

// The pool's limit, one answer at its largest per place, holds at the largest
// int rather than wrap.
@(test)
test_the_answer_pool_limit :: proc(t: ^testing.T) {
	testing.expect_value(t, stream_pool_limit(64), 64 * (2 + dns.MAX_MESSAGE))
	testing.expect_value(t, stream_pool_limit(max(int) / 2), max(int))
	testing.expect_value(t, stream_pool_limit(0), 0)
}

/*
An answer queued behind the writer keeps its query's place among
`STREAM_MAX_IN_FLIGHT` until it is written, so a client that does not read has
no more than that many queries answered and unread.
*/
@(test)
test_a_queued_answer_keeps_its_place_until_written :: proc(t: ^testing.T) {
	client, accepted, ok := loopback_tcp_pair(t)
	if !ok {
		return
	}
	defer net.close(client)
	defer net.close(accepted)
	session := Stream_Session {
		conn = Conn{socket = accepted},
	}
	writer := begin_writer(t, &session)
	if writer == nil {
		return
	}
	own := stream_take_place(&session)
	counted := stream_take_place(&session)
	if !testing.expect(t, own && !counted, "the first place was not the own one and the second a counted one") {
		drain_writer(&session, writer)
		return
	}
	one := [1]u8{0}
	for is_own in ([2]bool{own, counted}) {
		answer := stream_hold(&session, one[:])
		if !testing.expect(t, answer != nil, "an answer was not held") {
			drain_writer(&session, writer)
			return
		}
		stream_send(&session, answer, own = is_own)
	}
	testing.expectf(t, session.in_flight == 3, "%d in flight with the writer's answer and two queued unwritten", session.in_flight)
	testing.expect(t, !session.own_busy, "the own place is still taken once its query's answer is queued")

	drain_writer(&session, writer)
	testing.expectf(t, session.in_flight == 0 && !session.writing, "%d in flight, writing %v, once the queue is written", session.in_flight, session.writing)
}

// An answer sent once the connection has ended is dropped, not queued, and
// gives its place back.
@(test)
test_an_answer_on_an_ended_connection_is_dropped :: proc(t: ^testing.T) {
	client, accepted, ok := loopback_tcp_pair(t)
	if !ok {
		return
	}
	defer net.close(client)
	defer net.close(accepted)
	session := Stream_Session {
		conn    = Conn{socket = accepted},
		writing = true,
	}
	stream_take_place(&session)
	stream_end(&session)
	one := [1]u8{0}
	answer := stream_hold(&session, one[:])
	if !testing.expect(t, answer != nil, "an answer was not held") {
		return
	}
	stream_send(&session, answer, own = true)
	testing.expectf(t, session.queue == nil && session.held == 0, "an answer queued on an ended connection, %d bytes charged", session.held)
	testing.expectf(t, session.in_flight == 0, "%d in flight after the dropped answer", session.in_flight)
}
