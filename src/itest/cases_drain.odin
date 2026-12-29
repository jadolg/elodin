package itest

import "core:fmt"
import "core:sys/posix"
import "core:time"
import "elodin:dns"
import "elodin:h2"

/*
At shutdown every client connection answers the queries it took up and closes,
instead of being served until its client goes idle for `client_timeout` (#840).

The mock holds every upstream reply until one query from each connection is
waiting, so each connection has a query in flight when the stop is signalled,
decided by the case and not by a clock. The case's own query to the mock is
what releases them, once the server has closed its listeners, which it does
only after setting `stop`.
*/

// One name for each transport, so no two of the queries are one upstream query.
@(private = "file")
TCP_NAME :: "tcp.drain.test."
@(private = "file")
DOT_NAME :: "dot.drain.test."
@(private = "file")
H2_NAME :: "h2.drain.test."
@(private = "file")
H1_NAME :: "h1.drain.test."
@(private = "file")
RELEASE_NAME :: "release.drain.test."
// Far past the time the stop takes, so a server that waits for idle
// connections to time out cannot pass.
@(private = "file")
DRAIN_CLIENT_TIMEOUT :: 20 * time.Second
@(private = "file")
DRAIN_TRANSPORTS :: 4
@(private = "file")
TCP_ID :: 0x0101
@(private = "file")
DOT_ID :: 0x0202
@(private = "file")
RELEASE_ID :: 0x0303

run_drain_cases :: proc(r: ^Runner) {
	group :: "drain"
	upstream_port := next_port(r)
	mock := mock_make(group, upstream_port)
	mock_delay_all(mock, 0, nil)
	if !mock_start_or_skip(r, mock, group) {
		return
	}
	defer mock_stop(mock)

	udp_port := next_port(r)
	tcp_port := next_port(r)
	dot_port := next_port(r)
	doh_port := next_port(r)
	config := base_config(
		udp_port,
		upstream_at(upstream_port),
		log = "{ level: info }",
		// Past the time the case holds the answers, so none of them is the
		// server giving up on the upstream.
		timeout = "10s",
		tcp = tcp_at(tcp_port),
		listeners_extra = fmt.tprintf("%s\n%s", dot_listener(r, dot_port), doh_listener(r, doh_port)),
		extra = fmt.tprintf("server:\n  client_timeout: %v\n", DRAIN_CLIENT_TIMEOUT),
	)
	srv, ok := start_server(
		r,
		Server_Options {
			config = config,
			udp_port = udp_port,
			tcp_port = tcp_port,
			dot_port = dot_port,
			doh_port = doh_port,
		},
	)
	if !ok {
		return
	}
	defer stop_server(&srv)

	start_case(r, "shutdown: every client connection answers what it read, then closes")
	defer end_case(r)

	tcp, tcp_ok := dial_tcp(tcp_port, timeout = DRAIN_CLIENT_TIMEOUT)
	if !check(r, tcp_ok, "cannot connect over TCP") {
		return
	}
	defer close_conn(&tcp)
	dot, dot_ok := dial_tls(dot_port)
	if !check(r, dot_ok, "cannot connect over DoT") {
		return
	}
	defer close_conn(&dot)
	h2c, h2_ok := h2_connect(doh_port)
	if !check(r, h2_ok, "cannot connect over DoH/2") {
		return
	}
	defer h2_close(h2c)
	h1, h1_ok := dial_tls(doh_port, []string{"http/1.1"})
	if !check(r, h1_ok, "cannot connect over DoH/1.1") {
		return
	}
	defer close_conn(&h1)

	a := u16(dns.Type.A)
	mock_hold_until(mock, DRAIN_TRANSPORTS + 1)
	sent := conn_write(&tcp, frame_all({build_query(TCP_NAME, a, id = TCP_ID)}))
	sent = conn_write(&dot, frame_all({build_query(DOT_NAME, a, id = DOT_ID)})) && sent
	sent = h2_send_get(h2c, 1, "/dns-query", build_query(H2_NAME, a, id = 0)) && sent
	h1_request := build_http_request("POST", "/dns-query", "application/dns-message", build_query(H1_NAME, a, id = 0))
	sent = conn_write(&h1, h1_request) && sent
	if !check(r, sent, "cannot send the queries") {
		return
	}
	// The premise: each connection has read its query and is waiting on the answer.
	if !check(r, wait_held(mock, DRAIN_TRANSPORTS, &srv), "%s", mock_hold_report(mock)) {
		return
	}

	signalled := time.tick_now()
	if !check(r, posix.kill(posix.pid_t(srv.process.pid), .SIGTERM) == .OK, "cannot signal the server") {
		return
	}
	if !check(r, wait_port_closed(&srv, tcp_port), "the server never closed its listeners") {
		return
	}
	// The last query the hold waits for, which sends every held answer.
	released := query_udp(upstream_port, build_query(RELEASE_NAME, a, id = RELEASE_ID))
	check(r, released.ok, "the mock did not answer the query that releases the hold")

	tcp_answer := stream_read_answer(&tcp, context.temp_allocator)
	if check(r, tcp_answer.ok, "the query in flight over TCP was not answered") {
		check_eq_int(r, int(parse_header(r, tcp_answer.wire).id), TCP_ID, "TCP answer id")
	}
	dot_answer := stream_read_answer(&dot, context.temp_allocator)
	if check(r, dot_answer.ok, "the query in flight over DoT was not answered") {
		check_eq_int(r, int(parse_header(r, dot_answer.wire).id), DOT_ID, "DoT answer id")
	}

	h2_collect(h2c, {1}, DRAIN_CLIENT_TIMEOUT)
	// The GOAWAY can follow the answer: the hold is released once the listeners
	// close, which may be before this connection's drain writes it. Not bound to
	// `srv`: it exits once drained, with the GOAWAY still unread here, and its
	// close is what ends the pump.
	hang := wait_on()
	for !h2c.goaway && !stop_waiting(hang) && h2_pump(h2c) {}
	res := stream_result(r, h2c, 1)
	check(r, res.done && res.status == 200, "the stream in flight over DoH/2 ended with status %d (done %v)", res.status, res.done)
	// RFC 9113 section 6.8: GOAWAY(NO_ERROR) naming the stream that was answered.
	if check(r, h2c.goaway, "no GOAWAY over DoH/2") {
		check(r, h2c.goaway_code == h2.Error_Code.No_Error, "GOAWAY code %v", h2c.goaway_code)
		check_eq_int(r, int(h2c.goaway_last), 1, "GOAWAY last stream id")
	}

	h1_answer := read_http_response(&h1, context.temp_allocator)
	if check(r, h1_answer.ok && h1_answer.status == 200, "the request in flight over DoH/1.1 ended with status %d", h1_answer.status) {
		check_eq_str(r, header_value(h1_answer.headers, "Connection"), "close", "DoH/1.1 Connection field")
	}

	state, exited := wait_exit(&srv)
	took := time.tick_since(signalled)
	if check(r, exited, "the server did not exit") {
		check(r, state.success && state.exit_code == 0, "exited with code %d", state.exit_code)
		// Well inside one `client_timeout`, which is what an idle client
		// connection would hold a server that does not wake it.
		check(r, took < DRAIN_CLIENT_TIMEOUT / 2, "the stop took %v with client_timeout %v", took, DRAIN_CLIENT_TIMEOUT)
	}
}
