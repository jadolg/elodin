package server

import "core:net"
import "core:strings"
import "core:sync"
import "core:sys/linux"
import "core:testing"
import "core:time"
import "elodin:config"
import "elodin:loop"

/*
A connection asks the listeners' `stop` before each request it reads, so one
whose reader is busy when the shutdown's interrupt lands - not waiting in a read
for the interrupt to end - reads nothing more either. What the client sent is
left in the socket, unread.
*/

// The bytes `sent` are still in `accepted`'s receive queue, so no reader took them.
@(private = "file")
expect_unread :: proc(t: ^testing.T, accepted: net.TCP_Socket, sent: []u8, loc := #caller_location) {
	if !set_wait(t, accepted, .Receive_Timeout, 3 * time.Second, loc) {
		return
	}
	buf := make([]u8, len(sent), context.temp_allocator)
	got := 0
	for got < len(sent) {
		n, err := net.recv_tcp(accepted, buf[got:])
		if !testing.expectf(t, err == nil && n > 0, "the request was read off the socket (%v after %d bytes)", err, got, loc = loc) {
			return
		}
		got += n
	}
	testing.expect(t, string(buf[:got]) == string(sent), "the socket holds something other than the request", loc = loc)
}

@(test)
test_a_stopping_stream_reads_no_further_message :: proc(t: ^testing.T) {
	client, accepted, paired := loopback_tcp_pair(t)
	if !paired {
		return
	}
	defer net.close(client)
	defer net.close(accepted)

	// A query for the root A record behind its length prefix.
	message := []u8{0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1}
	query, framed := stream_frame(message, context.temp_allocator)
	if !testing.expect(t, framed, "cannot frame the query") {
		return
	}
	if _, serr := net.send_tcp(client, query); !testing.expectf(t, serr == nil, "cannot send the query: %v", serr) {
		return
	}
	cfg := config.default_config()
	s := Server {
		cfg = &cfg,
	}
	stop := true
	serve_dns_stream(&s, Conn{socket = accepted, peer = net.Endpoint{address = net.IP4_Loopback, port = 1}, stop = &stop}, .TCP, "test")
	expect_unread(t, accepted, query)
}

@(test)
test_a_stopping_doh_connection_reads_no_further_request :: proc(t: ^testing.T) {
	client, accepted, paired := loopback_tcp_pair(t)
	if !paired {
		return
	}
	defer net.close(client)
	defer net.close(accepted)

	request := "GET /not-served HTTP/1.1\r\nHost: dns.example\r\n\r\n"
	if _, serr := net.send_tcp(client, transmute([]u8)request); !testing.expectf(t, serr == nil, "cannot send the request: %v", serr) {
		return
	}
	cfg := config.default_config()
	s := Server {
		cfg = &cfg,
	}
	stop := true
	serve_doh(&s, Conn{socket = accepted, peer = net.Endpoint{address = net.IP4_Loopback, port = 1}, stop = &stop}, "test")
	expect_unread(t, accepted, transmute([]u8)request)
}

// A response on a connection the server is closing says "close" (RFC 9112 section 9.6).
@(test)
test_a_response_on_a_stopping_connection_says_close :: proc(t: ^testing.T) {
	stop := false
	conn := Conn {
		stop = &stop,
	}
	testing.expect_value(t, http_connection_field(conn, keep_alive = true), "keep-alive")
	stop = true
	testing.expect_value(t, http_connection_field(conn, keep_alive = true), "close")
	testing.expect_value(t, http_connection_field(Conn{}, keep_alive = true), "keep-alive")
	testing.expect_value(t, http_connection_field(Conn{}, keep_alive = false), "close")
}

@(private = "file")
Lingering :: struct {
	conn:    Conn,
	started: loop.Sema,
	done:    sync.Sema,
}

/*
The drain before a close is not cut short by the interrupt a shutdown sends to
every connection's read: what the client sent behind the answers is still taken
off the socket, so the close does not reset the connection and take those
answers back.
*/
@(test)
test_a_linger_outlasts_the_shutdown_interrupt :: proc(t: ^testing.T) {
	client, accepted, paired := loopback_tcp_pair(t)
	if !paired {
		return
	}
	defer net.close(client)
	defer net.close(accepted)
	if !testing.expect(t, net.set_blocking(accepted, false) == nil, "cannot make the socket non-blocking") {
		return
	}
	tl: Test_Loop
	if !testing.expect(t, start_test_loop(&tl), "no loop") {
		return
	}
	defer stop_test_loop(&tl)

	// Unset as the linger starts: a shutdown that lands during it.
	stop := false
	lg := Lingering {
		conn = Conn{socket = accepted, stop = &stop},
	}
	h, spawned := loop.spawn(tl.loops[0], proc(data: rawptr) {
		lg := (^Lingering)(data)
		// Posted and parked in the linger's first read in one turn, so the
		// interrupt finds it waiting there.
		loop.sema_post(&lg.started)
		conn_linger(lg.conn, LINGER_WAIT, LINGER_WAIT, len(PIPELINED))
		sync.sema_post(&lg.done)
	}, &lg)
	if !testing.expect(t, spawned, "no fiber") {
		return
	}
	testing.expect(t, loop.sema_wait_with_timeout(&lg.started, LINGER_WAIT), "the linger never started")
	// Set once the linger waits in its read, so it began before the stop.
	began := time.tick_now()
	for sync.atomic_load(&h.fiber.state) != .Parked && time.tick_since(began) < LINGER_WAIT {
		time.sleep(time.Millisecond) // lint:allow a fiber's state moves on its loop's thread; nothing signals it
	}
	if !testing.expect(t, sync.atomic_load(&h.fiber.state) == .Parked, "the linger never waited") {
		return
	}
	sync.atomic_store(&stop, true)
	loop.interrupt(h, linux.Fd(accepted))
	marker: sync.Sema
	// Run after the interrupt is acted on, posts being taken in order.
	_, marked := loop.spawn(tl.loops[0], proc(data: rawptr) {
		sync.sema_post((^sync.Sema)(data))
	}, &marker)
	testing.expect(t, marked, "no marker fiber")
	testing.expect(t, sync.sema_wait_with_timeout(&marker, LINGER_WAIT), "the marker never ran")
	_, serr := net.send_tcp(client, transmute([]u8)string(PIPELINED))
	testing.expectf(t, serr == nil, "cannot send: %v", serr)
	testing.expect(t, sync.sema_wait_with_timeout(&lg.done, LINGER_WAIT), "the linger never ended")

	buf: [len(PIPELINED)]u8
	n, rerr := net.recv_tcp(accepted, buf[:])
	testing.expectf(t, rerr == .Would_Block, "the linger left %d bytes unread (%v)", n, rerr)
}

@(private = "file")
PIPELINED :: "pipelined"
@(private = "file")
LINGER_WAIT :: 5 * time.Second

@(private = "file")
Pipelined_Reader :: struct {
	s:      ^Server,
	conn:   Conn,
	// What a read of the socket found once `serve_doh` had returned.
	left:   net.TCP_Recv_Error,
	done:   sync.Sema,
}

@(private = "file")
Blocker :: struct {
	reader:      loop.Handle,
	fd:          linux.Fd,
	interrupted: sync.Sema,
	release:     sync.Sema,
}

/*
A shutdown that ends the read of a request pipelined behind an answer, before
the request has arrived whole, drains what the client sent of it before the
close, as the check before each request does: closed on unread bytes, the
connection is reset and the answer already written goes with it.

The interrupt is sent from a fiber on the reader's loop that then holds the
loop's thread, so the rest of the request is in the socket, unread, when the
interrupted reader runs again.
*/
@(test)
test_a_stopping_doh_connection_drains_a_request_cut_short :: proc(t: ^testing.T) {
	client, accepted, paired := loopback_tcp_pair(t)
	if !paired {
		return
	}
	defer net.close(client)
	defer net.close(accepted)
	if !testing.expect(t, net.set_blocking(accepted, false) == nil, "cannot make the socket non-blocking") {
		return
	}
	if !set_wait(t, client, .Receive_Timeout, LINGER_WAIT) {
		return
	}
	tl: Test_Loop
	if !testing.expect(t, start_test_loop(&tl), "no loop") {
		return
	}
	defer stop_test_loop(&tl)

	cfg := config.default_config()
	s := Server {
		cfg = &cfg,
	}
	stop := false
	pr := Pipelined_Reader {
		s    = &s,
		conn = Conn{socket = accepted, peer = net.Endpoint{address = net.IP4_Loopback, port = 1}, stop = &stop},
	}
	h, spawned := loop.spawn(tl.loops[0], proc(data: rawptr) {
		pr := (^Pipelined_Reader)(data)
		serve_doh(pr.s, pr.conn, "test")
		buf: [64]u8
		_, pr.left = net.recv_tcp(pr.conn.socket, buf[:])
		sync.sema_post(&pr.done)
	}, &pr)
	if !testing.expect(t, spawned, "no fiber") {
		return
	}

	first :: "GET /not-served HTTP/1.1\r\nHost: dns.example\r\n\r\n"
	second_head :: "GET /not-served HTTP/1.1\r\nHo"
	second_rest :: "st: dns.example\r\n\r\n"
	if _, serr := net.send_tcp(client, transmute([]u8)string(first + second_head)); !testing.expectf(t, serr == nil, "cannot send: %v", serr) {
		return
	}
	// The first answer, whole: the reader has moved on to the second request.
	buf: [512]u8 // lint:allow one 404's head and body, read to its blank line
	got := 0
	for !strings.contains(string(buf[:got]), "not found\n") {
		n, rerr := net.recv_tcp(client, buf[got:])
		if !testing.expectf(t, rerr == nil && n > 0, "no first answer (%v after %q)", rerr, string(buf[:got])) {
			return
		}
		got += n
	}
	// The premise: the reader waits in the read of the second request.
	began := time.tick_now()
	for sync.atomic_load(&h.fiber.state) != .Parked && time.tick_since(began) < LINGER_WAIT {
		time.sleep(time.Millisecond) // lint:allow a fiber's state moves on its loop's thread; nothing signals it
	}
	if !testing.expect(t, sync.atomic_load(&h.fiber.state) == .Parked, "the reader never waited on the second request") {
		return
	}
	sync.atomic_store(&stop, true)

	b := Blocker {
		reader = h,
		fd     = linux.Fd(accepted),
	}
	_, blocking := loop.spawn(tl.loops[0], proc(data: rawptr) {
		b := (^Blocker)(data)
		loop.interrupt(b.reader, b.fd)
		sync.sema_post(&b.interrupted)
		_ = sync.sema_wait_with_timeout(&b.release, LINGER_WAIT) // lint:allow holds the loop's thread; the test posts it
	}, &b)
	if !testing.expect(t, blocking, "no blocker fiber") {
		return
	}
	testing.expect(t, sync.sema_wait_with_timeout(&b.interrupted, LINGER_WAIT), "the interrupt was never sent")
	_, serr := net.send_tcp(client, transmute([]u8)string(second_rest))
	testing.expectf(t, serr == nil, "cannot send: %v", serr)
	sync.sema_post(&b.release)
	testing.expect(t, sync.sema_wait_with_timeout(&pr.done, LINGER_WAIT), "the reader never finished")
	testing.expectf(t, pr.left == .Would_Block, "the rest of the request was left unread (%v)", pr.left)
}

/*
A whole request read after the stop is set, and refused, is answered with its
refusal as at any other time: only a read the shutdown cut short goes without
one.
*/
@(test)
test_a_stopping_doh_connection_answers_a_refused_request :: proc(t: ^testing.T) {
	client, accepted, paired := loopback_tcp_pair(t)
	if !paired {
		return
	}
	defer net.close(client)
	defer net.close(accepted)
	if !testing.expect(t, net.set_blocking(accepted, false) == nil, "cannot make the socket non-blocking") {
		return
	}
	if !set_wait(t, client, .Receive_Timeout, LINGER_WAIT) {
		return
	}
	tl: Test_Loop
	if !testing.expect(t, start_test_loop(&tl), "no loop") {
		return
	}
	defer stop_test_loop(&tl)

	cfg := config.default_config()
	s := Server {
		cfg = &cfg,
	}
	stop := false
	pr := Pipelined_Reader {
		s    = &s,
		conn = Conn{socket = accepted, peer = net.Endpoint{address = net.IP4_Loopback, port = 1}, stop = &stop},
	}
	h, spawned := loop.spawn(tl.loops[0], proc(data: rawptr) {
		pr := (^Pipelined_Reader)(data)
		serve_doh(pr.s, pr.conn, "test")
		sync.sema_post(&pr.done)
	}, &pr)
	if !testing.expect(t, spawned, "no fiber") {
		return
	}
	// The premise: the reader waits in the read of its first request when the
	// stop is set, so it reads the request whole.
	began := time.tick_now()
	for sync.atomic_load(&h.fiber.state) != .Parked && time.tick_since(began) < LINGER_WAIT {
		time.sleep(time.Millisecond) // lint:allow a fiber's state moves on its loop's thread; nothing signals it
	}
	if !testing.expect(t, sync.atomic_load(&h.fiber.state) == .Parked, "the reader never waited on the request") {
		return
	}
	sync.atomic_store(&stop, true)

	// A version this server does not speak: refused with a 505 (`http_version_status`).
	refused :: "GET /dns-query HTTP/2.0\r\nHost: dns.example\r\n\r\n"
	if _, serr := net.send_tcp(client, transmute([]u8)string(refused)); !testing.expectf(t, serr == nil, "cannot send: %v", serr) {
		return
	}
	buf: [len("HTTP/1.1 505")]u8
	got := 0
	for got < len(buf) {
		n, rerr := net.recv_tcp(client, buf[got:])
		if !testing.expectf(t, rerr == nil && n > 0, "no answer to the refused request (%v after %q)", rerr, string(buf[:got])) {
			break
		}
		got += n
	}
	testing.expectf(t, string(buf[:got]) == "HTTP/1.1 505", "the refusal began %q", string(buf[:got]))
	testing.expect(t, sync.sema_wait_with_timeout(&pr.done, LINGER_WAIT), "the reader never finished")
}
