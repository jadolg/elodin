package itest

import "core:fmt"
import "core:net"
import "elodin:config"
import "elodin:dns"
import "elodin:server"
import "elodin:testkit"

/*
A TCP or DoT client that pipelines queries for a large answer and never reads
them (issue #796).

Its answers are built and wait on the client: they hold no `server.max_pending`
place, so datagrams from everyone else are still admitted. Their bytes come
from the connection's share and then from a pool one answer at its largest per
`max_pending` place (`server.Stream_Answer_Pool`); an answer with no room in
either ends the connection, and a client whose answers have room keeps it.

The client advertises a window of a few KB and an internet path's segment size
(`testkit.stall_dial`), so the server's first write stalls well inside the
first answer.
*/

@(private = "file")
BIG :: "big.slow-reader.test."
@(private = "file")
HIT :: "hit.slow-reader.test."
// Held at the mock, so the query for it keeps the connection's own place.
@(private = "file")
HELD :: "held.slow-reader.test."
@(private = "file")
HELD_ID :: 0xffff
// TXT records of about 260 bytes: an answer of about 60 KB, several times the
// stalled connection's window and send buffer.
@(private = "file")
BIG_RECORDS :: 230
// `max_pending` for the cases that hold every place and run out of room: a
// counted place for each of the queries beside the connection's own, and a pool
// of as many large answers.
@(private = "file")
PENDING :: 2
// As many answers as a connection may have in flight, far past a pool of
// `PENDING` large answers and the connection's share.
@(private = "file")
OVER :: server.STREAM_MAX_IN_FLIGHT
// `max_pending` for the case that has room: a pool that holds `OVER` large
// answers.
@(private = "file")
ROOMY :: 4 * server.STREAM_MAX_IN_FLIGHT
// Long enough that a stalled write is still stalled while each case looks.
@(private = "file")
SLOW_CLIENT_TIMEOUT :: "20s"

Slow_Reader_Transport :: enum {
	TCP,
	DoT,
}

// A server for the cases, its ports, and the size of the large answer it has cached.
@(private = "file")
Slow_Server :: struct {
	srv:          Server,
	udp_port:     int,
	tcp_port:     int,
	dot_port:     int,
	metrics_port: int,
	answer_size:  int,
}

run_slow_reader_cases :: proc(r: ^Runner) {
	group :: "slow reader"
	upstream_port := next_port(r)
	mock := mock_make("slow-reader", upstream_port)
	big := big_txt_answer(BIG, BIG_RECORDS, context.allocator)
	defer delete(big)
	// Truncated over UDP, so the server takes it over TCP whole.
	mock_truncate_udp(mock, BIG, u16(dns.Type.TXT), big)
	mock_synth(mock, HIT, u16(dns.Type.A), {192, 0, 2, 1})
	// Every other name waits on the hold; with none set it is answered at once.
	mock_delay_all(mock, 0, nil)
	if !mock_start_or_skip(r, mock, group) {
		return
	}
	defer mock_stop(mock)

	tight: Slow_Server
	// At debug, for the line that says a connection was ended.
	if slow_server_start(r, &tight, upstream_port, PENDING, log = "{ level: debug }") {
		for transport in Slow_Reader_Transport {
			start_case(r, fmt.tprintf("%v: answers waiting on a client that does not read hold no max_pending place", transport))
			holds_no_place(r, &tight, mock, transport)
			end_case(r)
		}
		for transport in Slow_Reader_Transport {
			start_case(r, fmt.tprintf("%v: a client whose answers have no room left has its connection ended", transport))
			ended_past_the_room(r, &tight, transport)
			end_case(r)
		}
		stop_server(&tight.srv)
	}

	roomy: Slow_Server
	if slow_server_start(r, &roomy, upstream_port, ROOMY) {
		for transport in Slow_Reader_Transport {
			start_case(r, fmt.tprintf("%v: a client whose large answers have room in the pool keeps its connection", transport))
			kept_with_room(r, &roomy, transport)
			end_case(r)
		}
		stop_server(&roomy.srv)
	}
}

// Start a server with `max_pending` and cache the large answer and the hit on it;
// false, with nothing left running, where either fails.
@(private = "file")
slow_server_start :: proc(r: ^Runner, s: ^Slow_Server, upstream_port: int, max_pending: int, log := "{ level: warn }") -> bool {
	s.udp_port = next_port(r)
	s.tcp_port = next_port(r)
	s.dot_port = next_port(r)
	s.metrics_port = next_port(r)
	ok: bool
	s.srv, ok = start_server(
		r,
		Server_Options {
			config = base_config(
				s.udp_port,
				upstream_at(upstream_port),
				log = log,
				timeout = "5s",
				tcp = tcp_at(s.tcp_port),
				cache = "{ enabled: true }",
				listeners_extra = dot_listener(r, s.dot_port),
				extra = fmt.tprintf(
					"server:\n  max_pending: %d\n  client_timeout: %s\n  rate_limit: {{ enabled: false }}\nmetrics: {{ enabled: true, address: \"127.0.0.1\", port: %d }}",
					max_pending,
					SLOW_CLIENT_TIMEOUT,
					s.metrics_port,
				),
			),
			udp_port = s.udp_port,
			tcp_port = s.tcp_port,
			dot_port = s.dot_port,
		},
	)
	if !ok {
		return false
	}
	start_case(r, fmt.tprintf("slow reader: max_pending %d: the large answer and the hit are cached", max_pending))
	warm := query_tcp(s.tcp_port, build_query(BIG, u16(dns.Type.TXT)), context.temp_allocator)
	s.answer_size = len(warm.wire)
	warmed :=
		check(r, warm.ok, "the large answer was not answered over tcp") &&
		check(r, dns.peek_rcode(warm.wire) == .No_Error, "the large answer came back %v", dns.peek_rcode(warm.wire)) &&
		check(r, s.answer_size > 4 * testkit.STALL_MSS, "the large answer is %d bytes, too small to stall a write", s.answer_size) &&
		check(r, query_udp(s.udp_port, build_query(HIT, u16(dns.Type.A)), context.temp_allocator).ok, "the hit was not answered")
	end_case(r)
	if !warmed {
		stop_server(&s.srv)
	}
	return warmed
}

// A connection whose client never reads, with `queries` written down it.
@(private = "file")
stall_queries :: proc(r: ^Runner, transport: Slow_Reader_Transport, port: int, queries: [][]u8) -> (c: Test_Conn, ok: bool) {
	socket, dialled := testkit.stall_dial(port)
	if !check(r, dialled, "cannot dial a stalling connection") {
		return
	}
	c = Test_Conn{socket = socket}
	// Bounded, so a case whose answers never come fails rather than hangs.
	if !check(
		r,
		net.set_option(socket, .Receive_Timeout, CLIENT_TIMEOUT) == nil && net.set_option(socket, .Send_Timeout, CLIENT_TIMEOUT) == nil,
		"cannot bound the stalling connection's reads and writes",
	) {
		net.close(socket)
		return
	}
	if transport == .DoT {
		if c, ok = tls_over(socket); !check(r, ok, "the TLS handshake failed") {
			return
		}
	}
	if !check(r, conn_write(&c, frame_all(queries)), "the queries were not sent") {
		close_slow(&c)
		return
	}
	return c, true
}

@(private = "file")
close_slow :: proc(c: ^Test_Conn) {
	close_tls(c)
	net.close(c.socket)
}

// `count` queries for `BIG`, their ids counting from zero.
@(private = "file")
big_queries :: proc(count: int) -> [][]u8 {
	queries := make([][]u8, count, context.temp_allocator)
	for &q, i in queries {
		q = build_query(BIG, u16(dns.Type.TXT), id = u16(i))
	}
	return queries
}

// Wait until the metric `name` is `want` or more, or `stop_waiting` says to stop.
@(private = "file")
wait_metric_at_least :: proc(srv: ^Server, metrics_port: int, name: string, want: int) -> bool {
	hang := wait_on(srv)
	for !stop_waiting(hang) {
		if metric_value(metrics_page(srv, metrics_port), name) >= want {
			return true
		}
	}
	return false
}

// Wait until the metric `name` is `want` or less, or `stop_waiting` says to stop.
@(private = "file")
wait_metric_at_most :: proc(srv: ^Server, metrics_port: int, name: string, want: int) -> bool {
	hang := wait_on(srv)
	for !stop_waiting(hang) {
		if v := metric_value(metrics_page(srv, metrics_port), name); v >= 0 && v <= want {
			return true
		}
	}
	return false
}

/*
A query held at the mock keeps the connection's own place, so every answer
behind it is a counted query's: the first stalls writing, the rest wait behind
it. With all of them built, nothing is in flight and a datagram is answered;
reading the answers afterwards shows every one was still waiting on the client
while it was.
*/
@(private = "file")
holds_no_place :: proc(r: ^Runner, s: ^Slow_Server, mock: ^Mock, transport: Slow_Reader_Transport) {
	srv, metrics_port := &s.srv, s.metrics_port
	before := metric_value(metrics_page(srv, metrics_port), "elodin_queries_total")
	if !check(r, before >= 0, "elodin_queries_total is not in the scrape") {
		return
	}
	held := mock_held(mock)
	// The held query and the one that releases it.
	mock_hold_until(mock, held + 2)
	queries := make([dynamic][]u8, 0, 1 + PENDING, context.temp_allocator)
	append(&queries, build_query(HELD, u16(dns.Type.A), id = HELD_ID))
	append(&queries, ..big_queries(PENDING))
	c, ok := stall_queries(r, transport, s.tcp_port if transport == .TCP else s.dot_port, queries[:])
	if !ok {
		return
	}
	defer close_slow(&c)
	// The premise: the own place is held upstream, and every counted place has
	// taken a query.
	if !check(r, wait_held(mock, held + 1, srv), "the held query did not reach the mock: %s", mock_hold_report(mock)) {
		return
	}
	if !check(r, wait_metric_at_least(srv, metrics_port, "elodin_queries_total", before + len(queries)), "the server did not take all %d queries", len(queries)) {
		return
	}
	if !check(r, wait_metric_at_most(srv, metrics_port, "elodin_queries_inflight", 0), "queries stayed in flight while their answers waited on the client") {
		return
	}
	if !check(r, query_udp(s.udp_port, build_query(HIT, u16(dns.Type.A)), context.temp_allocator).ok, "a cached name was not answered over udp") {
		return
	}
	release := fmt.tprintf("release-%v.slow-reader.test.", transport)
	if !check(r, query_udp(s.udp_port, build_query(release, u16(dns.Type.A)), context.temp_allocator).ok, "the query releasing the hold was not answered") {
		return
	}
	bigs := 0
	for i in 0 ..< len(queries) {
		answer := stream_read_answer(&c, context.temp_allocator)
		if !check(r, answer.ok, "answer %d of %d did not arrive, so a write gave up before the datagram was answered", i + 1, len(queries)) {
			return
		}
		if parse_header(r, answer.wire).id != HELD_ID {
			check_eq_int(r, len(answer.wire), s.answer_size, "answer length")
			bigs += 1
		}
	}
	check_eq_int(r, bigs, PENDING, "large answers")
}

/*
Answers built faster than the client reads them, past the connection's share
and the pool, end the connection: fewer than were asked for arrive.
*/
@(private = "file")
ended_past_the_room :: proc(r: ^Runner, s: ^Slow_Server, transport: Slow_Reader_Transport) {
	ended := fmt.tprintf("%s: ending the connection from", "tcp" if transport == .TCP else "dot")
	before := log_count(&s.srv, ended)
	if !check(r, OVER * s.answer_size > server.stream_pool_limit(PENDING) + config.CONNECTION_ANSWER_BYTES, "%d answers of %d bytes fit the room", OVER, s.answer_size) {
		return
	}
	c, ok := stall_queries(r, transport, s.tcp_port if transport == .TCP else s.dot_port, big_queries(OVER))
	if !ok {
		return
	}
	defer close_slow(&c)
	// Before anything is read, so the client's reads cannot be what drains the
	// waiting answers.
	if !check(r, wait_for_log_count(&s.srv, ended, before + 1), "the server did not end the connection with no room left") {
		return
	}
	arrived := 0
	for arrived < OVER && stream_read_answer(&c, context.temp_allocator).ok {
		arrived += 1
	}
	check(r, arrived < OVER, "all %d answers arrived: the connection was not ended", OVER)
}

/*
A client that reads, more slowly than its large answers are built, has them
wait in the pool and gets every one: with all of them built and none read, they
are far past the connection's share.
*/
@(private = "file")
kept_with_room :: proc(r: ^Runner, s: ^Slow_Server, transport: Slow_Reader_Transport) {
	srv, metrics_port := &s.srv, s.metrics_port
	if !check(r, (OVER - 1) * s.answer_size <= server.stream_pool_limit(ROOMY), "%d answers of %d bytes do not fit the pool", OVER, s.answer_size) {
		return
	}
	before := metric_value(metrics_page(srv, metrics_port), "elodin_queries_total")
	if !check(r, before >= 0, "elodin_queries_total is not in the scrape") {
		return
	}
	c, ok := stall_queries(r, transport, s.tcp_port if transport == .TCP else s.dot_port, big_queries(OVER))
	if !ok {
		return
	}
	defer close_slow(&c)
	// The premise: every query is in, and every counted one's answer built, so
	// the answers are waiting before the first read.
	if !check(r, wait_metric_at_least(srv, metrics_port, "elodin_queries_total", before + OVER), "the server did not take all %d queries", OVER) {
		return
	}
	if !check(r, wait_metric_at_most(srv, metrics_port, "elodin_queries_inflight", 0), "queries stayed in flight while their answers waited on the client") {
		return
	}
	for i in 0 ..< OVER {
		answer := stream_read_answer(&c, context.temp_allocator)
		if !check(r, answer.ok, "answer %d of %d did not arrive: the connection was ended with room for it", i + 1, OVER) {
			return
		}
		check_eq_int(r, len(answer.wire), s.answer_size, "answer length")
	}
}
