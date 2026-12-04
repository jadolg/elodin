package server

import "core:net"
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

	stop := true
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
