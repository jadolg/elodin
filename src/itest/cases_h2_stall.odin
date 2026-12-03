package itest

import "core:fmt"
import "core:time"
import "elodin:testkit"

/*
Issue #792: a response waiting on a client's flow-control window held its place
in `server.max_pending` for `client_timeout`, so one HTTP/2 connection that
never opened its window shed every UDP query, cache hits included.

`max_pending` is `STALL_PLACES`, which is also how many requests one connection
runs at once (the server's `STREAM_MAX_IN_FLIGHT`), and the connection opens with
a window of one byte and asks twice that many times for a cached name: every
answer it is sent stops after its first byte, and waits there.
*/
@(private = "file")
STALL_PLACES :: 16

run_h2_stall_case :: proc(r: ^Runner) {
	fix := fixture("a")
	upstream_port := next_port(r)
	mock := mock_make("h2 stall", upstream_port)
	mock_reply(mock, fix.qname, fix.qtype, testkit.unhex(fix.response, context.allocator))
	if !mock_start_or_skip(r, mock, "h2 stall") {
		return
	}
	defer mock_stop(mock)

	udp_port, doh_port, metrics_port := next_port(r), next_port(r), next_port(r)
	config := base_config(
		udp_port,
		upstream_at(upstream_port),
		log = "{ level: error }",
		listeners_extra = doh_listener(r, doh_port),
		cache = "{ enabled: true, max_entries: 100 }",
		// A write timeout far past the case, so nothing parked is let go during it.
		extra = fmt.tprintf(
			"server:\n  max_pending: %d\n  client_timeout: 60s\n  rate_limit: {{ enabled: false }}\nmetrics: {{ enabled: true, address: \"127.0.0.1\", port: %d }}",
			STALL_PLACES,
			metrics_port,
		),
	)
	srv, ok := start_server(r, Server_Options{config = config, udp_port = udp_port, doh_port = doh_port})
	if !ok {
		return
	}
	defer stop_server(&srv)

	start_case(r, "h2: a client that keeps its window shut holds no place in max_pending")
	defer end_case(r)
	query := build_query(fix.qname, fix.qtype, id = 0x7920, allocator = context.allocator)
	defer delete(query)
	if !check(r, query_udp(udp_port, query).ok, "the cache was not filled") {
		return
	}
	c, cok := h2_connect(doh_port, H2_Settings{initial_window = 1})
	if !check(r, cok, "cannot open an h2 connection") {
		return
	}
	defer h2_close(c)
	for i in 0 ..< 2 * STALL_PLACES {
		if !check(r, h2_send_request(c, u32(2 * i + 1), "POST", "/dns-query", query), "cannot send request %d", i) {
			return
		}
	}

	// Each pump waits at most `CLIENT_TIMEOUT` for a frame, so the deadline is
	// checked between them.
	started := 0
	deadline := time.tick_add(time.tick_now(), CLIENT_TIMEOUT + 2 * time.Second)
	for started < STALL_PLACES && time.tick_diff(time.tick_now(), deadline) > 0 && h2_pump(c) {
		started = stalled_answers(c)
	}
	if !check(r, started >= STALL_PLACES, "only %d answers started", started) {
		return
	}
	// The premise: the answers are parked on the window, not finished.
	for _, res in c.results {
		if res.status == 200 {
			check(r, !res.done && len(res.body) <= 1, "an answer got past a window of one byte")
		}
	}

	res := query_udp(udp_port, query, timeout = time.Second)
	check(r, res.ok, "a cache hit over UDP went unanswered while one h2 connection kept its window shut")
	check_eq_int(r, metric_value(metrics_page(&srv, metrics_port), "elodin_queries_inflight"), 0, "queries in flight")
}

// How many streams have had a 200 begin.
@(private = "file")
stalled_answers :: proc(c: ^H2_Client) -> int {
	n := 0
	for _, res in c.results {
		if res.status == 200 {
			n += 1
		}
	}
	return n
}
