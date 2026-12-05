package itest

import "base:runtime"
import "core:fmt"
import "core:net"
import "core:time"
import "elodin:dns"

// The server's `max_pending`.
@(private = "file")
MAX_PENDING :: 8

// How many of `MAX_PENDING` may wait on an upstream: all but the quarter.
@(private = "file")
UPSTREAM_WAITS :: MAX_PENDING - MAX_PENDING / 4

// The misses sent at once: twice what may be in flight.
@(private = "file")
MISSES :: 2 * MAX_PENDING

/*
How long each query waits for its answer: well inside the upstream `timeout`
and the `stale_timeout` a query sent to the held upstream would wait out, so
running out of it says the query went there, and a host stalled for seconds
does not.
*/
@(private = "file")
ANSWER_WAIT :: 10 * time.Second

/*
Issue #623: misses held by a dead upstream fill `server.max_pending`, and then
the readers shed cache hits with them.

`max_pending` is `MAX_PENDING`, so `UPSTREAM_WAITS` may wait on an upstream and the rest are
kept for answers that need none. Once the cache is filled the mock holds every
reply until the case ends, under a timeout far longer than the case, so every
miss sent to it holds its place however long the steps take; were one to time
out, the failures would park the upstream (`upstream.COOLDOWN`) and a late miss
would be refused for that instead. What says the places are taken is the mock
having been asked by `UPSTREAM_WAITS` of them: a miss reaches the upstream only
once it has one.
*/
run_upstream_wait_cases :: proc(r: ^Runner) {
	hit := "hit.waits.example."
	old := "old.waits.example."
	upstream_port := next_port(r)
	mock := mock_make("waits", upstream_port)
	// Delayed by nothing, so a hold catches them: a query that reaches the
	// held upstream waits however it is answered.
	hit_answer := make_a_response(hit, {203, 0, 113, 1}, 300)
	defer delete(hit_answer)
	old_answer := make_a_response(old, {203, 0, 113, 2}, 1)
	defer delete(old_answer)
	mock_delay(mock, hit, u16(dns.Type.A), 0, hit_answer)
	mock_delay(mock, old, u16(dns.Type.A), 0, old_answer)
	mock_delay_all(mock, 0, nil)
	if !mock_start_or_skip(r, mock, "upstream waits") {
		return
	}
	defer mock_stop(mock)

	udp_port, metrics_port := next_port(r), next_port(r)
	config := base_config(
		udp_port,
		upstream_at(upstream_port),
		log = "{ level: error }",
		timeout = "60s",
		upstream_extra = "  attempts: 1",
		cache = "{ enabled: true, max_entries: 100, serve_stale: true, stale_timeout: 30s }",
		extra = fmt.tprintf(
			"server:\n  max_pending: %d\n  rate_limit: {{ enabled: false }}\n%s",
			MAX_PENDING,
			metrics_at(metrics_port),
		),
	)
	srv, ok := start_server(r, Server_Options{config = config, udp_port = udp_port})
	if !ok {
		return
	}
	defer stop_server(&srv)
	// Before the stop, so a graceful one has nothing left to wait out.
	defer mock_release_hold(mock)

	start_case(r, "upstream waits: a cache hit is answered while misses hold a silent upstream")
	{
		primed_hit := query_udp(udp_port, build_query(hit, u16(dns.Type.A), id = 1))
		primed_old := query_udp(udp_port, build_query(old, u16(dns.Type.A), id = 2))
		if !check(r, primed_hit.ok && primed_old.ok, "the cache was not filled") {
			end_case(r)
			return
		}
		// Past `old`'s one-second TTL, so `serve_stale` is all that keeps it.
		time.sleep(1200 * time.Millisecond) // lint:allow a TTL runs out on the server's clock; no event marks it
		mock_hold_until(mock, max(int)) // released by `mock_release_hold`, not by a count
		mock_reset_counts(mock)

		flood, err := net.make_unbound_udp_socket(.IP4)
		if !check(r, err == nil, "no client socket") {
			end_case(r)
			return
		}
		defer net.close(flood)
		to := net.Endpoint{address = net.IP4_Loopback, port = udp_port}
		// Without a bound of their own the misses would take every place.
		for i in 0 ..< MISSES {
			miss := build_query(fmt.tprintf("miss%d.waits.example.", i), u16(dns.Type.A), id = u16(100 + i))
			if _, serr := net.send_udp(flood, miss, to); !check(r, serr == nil, "miss %d was not sent: %v", i, serr) {
				end_case(r)
				return
			}
		}
		check(r, mock_wait_for(mock, asked_more_than, UPSTREAM_WAITS - 1, &srv), "fewer than %d misses reached the silent upstream", UPSTREAM_WAITS)
		check_eq_int(r, mock_total(mock), UPSTREAM_WAITS, "misses that reached the silent upstream")
		/*
		The misses past the bound are each settled before the hit goes out: refused at
		once, or dropped while `max_pending` is full of the others' refusals. Until
		then a hit can meet that full count and be shed for a reason this case is
		not about; which way each one goes is the readers' timing.
		*/
		check(r, misses_settled(&srv, flood, metrics_port, MISSES - UPSTREAM_WAITS), "the misses past the bound were not all refused or dropped")

		back, inflight := places_back(&srv, metrics_port)
		check(r, back, "the refused misses kept their places: %d in flight", inflight)
		res := query_udp(udp_port, build_query(hit, u16(dns.Type.A), id = 3), timeout = ANSWER_WAIT)
		if check(r, res.ok, "the cache hit was shed with the misses") {
			check_eq_str(r, first_address(r, res.wire), "203.0.113.1", "the cached answer")
		}

		// A miss past the bound is told SERVFAIL now, not held for the timeout.
		back, inflight = places_back(&srv, metrics_port)
		check(r, back, "the cache hit kept its place: %d in flight", inflight)
		miss := query_udp(udp_port, build_query("late.waits.example.", u16(dns.Type.A), id = 4), timeout = ANSWER_WAIT)
		if check(r, miss.ok, "a miss past the bound went unanswered") {
			check(r, dns.peek_rcode(miss.wire) == .Serv_Fail, "a miss past the bound answered %v", dns.peek_rcode(miss.wire))
		}

		// And an expired entry goes out at once rather than after `stale_timeout`.
		back, inflight = places_back(&srv, metrics_port)
		check(r, back, "the late miss kept its place: %d in flight", inflight)
		stale := query_udp(udp_port, build_query(old, u16(dns.Type.A), id = 5), timeout = ANSWER_WAIT)
		if check(r, stale.ok, "the expired entry was shed with the misses") {
			check_eq_str(r, first_address(r, stale.wire), "203.0.113.2", "the expired answer")
		}
		check_eq_int(r, mock_total(mock), UPSTREAM_WAITS, "queries that reached the silent upstream in all")
		// The premise: the misses still wait at the upstream, so it was the bound
		// that refused the late miss, not a cooldown their timeouts began.
		back, inflight = places_back(&srv, metrics_port)
		check(r, back && inflight == UPSTREAM_WAITS, "%d in flight, not the %d misses held at the upstream", inflight, UPSTREAM_WAITS)
	}
	end_case(r)
}

/*
Wait until only the `UPSTREAM_WAITS` misses on the silent upstream are in flight. A client
has its answer before the query's fiber gives its place back, so a query sent
the moment the last one is answered can still find `max_pending` full (#828).
*/
@(private = "file")
places_back :: proc(srv: ^Server, metrics_port: int) -> (back: bool, inflight: int) {
	return wait_metric_at_most(srv, metrics_port, "elodin_queries_inflight", UPSTREAM_WAITS)
}

/*
Wait until `want` misses have been settled: each one either refused, a SERVFAIL
read from `socket`, or dropped, which `elodin_queries_dropped_total` on the
metrics endpoint counts; false once `stop_waiting` says to stop. No deadline of
its own, as for `wait_started`.
*/
@(private = "file")
misses_settled :: proc(srv: ^Server, socket: net.UDP_Socket, metrics_port: int, want: int) -> bool {
	refused := 0
	buf: [dns.MAX_UDP_SIZE]u8
	hang := wait_on(srv)
	for !stop_waiting(hang) {
		runtime.DEFAULT_TEMP_ALLOCATOR_TEMP_GUARD()
		// Short reads, so the dropped count is looked at between them.
		if net.set_option(socket, .Receive_Timeout, 50 * time.Millisecond) != nil {
			return false
		}
		if n, _, err := net.recv_udp(socket, buf[:]); err == nil && n >= dns.HEADER_SIZE && dns.peek_rcode(buf[:n]) == .Serv_Fail {
			refused += 1
		}
		if refused + metric_value(metrics_page(srv, metrics_port), "elodin_queries_dropped_total") >= want {
			return true
		}
	}
	return false
}
