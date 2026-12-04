package itest

import "core:fmt"
import "core:time"
import "elodin:dns"
import "elodin:testkit"

/*
Issue #792: a response waiting on a client's flow-control window held its place
in `server.max_pending` for `client_timeout`, so one HTTP/2 connection that
never opened its window shed every UDP query, cache hits included.

Issue #806: each of those answers held a fiber as well, one of the connection's
`STREAM_MAX_IN_FLIGHT` writers, and the answers queued behind them waited for
one. Every answer now starts, none waiting on a fiber, the server runs no more
fibers than the connection's reader for them, and opened, the windows let every
one finish.

`max_pending` is `STALL_PLACES`, which is also how many requests one connection
runs at once (the server's `STREAM_MAX_IN_FLIGHT`), and the connection opens with
a window of one byte and asks twice that many times for a cached name: every
answer it is sent stops after its first byte, and waits there.
*/
@(private = "file")
STALL_PLACES :: 16
/*
How long the case waits for every request to be taken, and then again for none
to be in flight. Both together are well short of the case's `client_timeout`,
at which a parked answer's write gives up and its place goes back anyway, so a
place held while parked (#792) still fails the case. A clock rather than an
event, because nothing the server says marks a place held for good, and it
holds only while the metrics endpoint answers, as `within` is checked between
reads.
*/
@(private = "file")
IN_FLIGHT_SETTLES :: 30 * time.Second
/*
The case's `client_timeout`, which is also how long an answer left on its
stream waits for the window before it is reset: past both waits for the answers
to start, each of which can run one pump of `CLIENT_TIMEOUT` over its deadline,
the three metric waits, each of which can run one metrics read of two requests
over its bound, and the wait for the opened answers to finish, which can run one
pump over its own.
*/
@(private = "file")
STALL_CLIENT_TIMEOUT :: 240 * time.Second
#assert(
	2 * (2 * CLIENT_TIMEOUT + 2 * time.Second) + 3 * (IN_FLIGHT_SETTLES + 2 * CLIENT_TIMEOUT) + H2_COLLECT_WAIT + CLIENT_TIMEOUT <
	STALL_CLIENT_TIMEOUT,
)
// How long the opened answers have to finish.
@(private = "file")
H2_COLLECT_WAIT :: 10 * time.Second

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
			"server:\n  max_pending: %d\n  client_timeout: %ds\n  rate_limit: {{ enabled: false }}\nmetrics: {{ enabled: true, address: \"127.0.0.1\", port: %d }}",
			STALL_PLACES,
			int(STALL_CLIENT_TIMEOUT / time.Second),
			metrics_port,
		),
	)
	srv, ok := start_server(r, Server_Options{config = config, udp_port = udp_port, doh_port = doh_port})
	if !ok {
		return
	}
	defer stop_server(&srv)

	start_case(r, "h2: a client that keeps its window shut holds no place in max_pending, nor a fiber")
	defer end_case(r)
	query := build_query(fix.qname, fix.qtype, id = 0x7920, allocator = context.allocator)
	defer delete(query)
	if !check(r, query_udp(udp_port, query).ok, "the cache was not filled") {
		return
	}
	page := metrics_page(&srv, metrics_port)
	before := metric_value(page, "elodin_queries_total")
	before_dropped := metric_value(page, "elodin_queries_dropped_total")
	if !check(r, before >= 0 && before_dropped >= 0, "elodin_queries_total or elodin_queries_dropped_total could not be read") {
		return
	}
	before += before_dropped
	idle_fibers := metric_sum(page, "elodin_fibers")
	if !check(r, idle_fibers > 0, "elodin_fibers is not on the scrape") {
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

	// Every request is taken or turned away, so none is still to come behind
	// the parked ones. Turned away is the bound doing its job: one read can
	// bring in more requests than there are places.
	took, total := wait_metric_at_least(
		&srv,
		metrics_port,
		"elodin_queries_total",
		before + 2 * STALL_PLACES,
		plus = "elodin_queries_dropped_total",
		within = IN_FLIGHT_SETTLES,
	)
	if !check(r, took, "queries taken and dropped read %d, short of the %d requests on top of %d", total, 2 * STALL_PLACES, before) {
		return
	}
	// Taken is not yet answered: the requests behind the parked ones may still
	// be worked out, so what is waited for is that none is left in flight.
	settled, inflight := wait_metric_at_most(&srv, metrics_port, "elodin_queries_inflight", 0, within = IN_FLIGHT_SETTLES)
	check(r, settled, "elodin_queries_inflight read %d while the answers waited on a shut window", inflight)

	res := query_udp(udp_port, query, timeout = time.Second)
	check(r, res.ok, "a cache hit over UDP went unanswered while one h2 connection kept its window shut")

	// Every request has its response started, a 200 or the 503 of one turned
	// away: no answer waits for a fiber to write it.
	responded := responses_started(c)
	deadline = time.tick_add(time.tick_now(), CLIENT_TIMEOUT + 2 * time.Second)
	for responded < 2 * STALL_PLACES && time.tick_diff(time.tick_now(), deadline) > 0 && h2_pump(c) {
		responded = responses_started(c)
	}
	if !check(r, responded == 2 * STALL_PLACES, "only %d of %d responses started", responded, 2 * STALL_PLACES) {
		return
	}

	// The connection's reader is the one fiber it holds. A writer ends once its
	// frames are on the socket, so this is waited for, not read once. A scrape
	// that failed sums to 0, which is no sample: the server always runs fibers.
	fibers := 0
	settle := time.tick_add(time.tick_now(), IN_FLIGHT_SETTLES)
	for time.tick_diff(time.tick_now(), settle) > 0 {
		fibers = metric_sum(metrics_page(&srv, metrics_port), "elodin_fibers")
		if fibers > 0 && fibers <= idle_fibers + 1 {
			break
		}
		time.sleep(10 * time.Millisecond) // lint:allow the poll's interval; the deadline above bounds it, and a fiber ending posts nothing
	}
	check(r, fibers > 0 && fibers <= idle_fibers + 1, "%d fibers with answers waiting on the window, %d before the connection", fibers, idle_fibers)

	// Opened, the windows let every answer started finish.
	ids := make([dynamic]u32, 0, 2 * STALL_PLACES, context.temp_allocator)
	for id, res in c.results {
		if res.status == 200 {
			append(&ids, id)
		}
	}
	for id in ids {
		if !check(r, h2_send_window_update(c, id, dns.MAX_MESSAGE), "cannot open stream %d's window", id) {
			return
		}
	}
	if !check(r, h2_collect(c, ids[:], timeout = H2_COLLECT_WAIT), "the answers did not finish once their windows opened") {
		return
	}
	for id in ids {
		res := stream_result(r, c, id)
		check(r, !res.reset, "stream %d was reset", id)
		check(r, len(res.body) > 2 && res.body[0] == 0x79 && res.body[1] == 0x20, "stream %d's answer is not the one asked for", id)
	}
}

// How many streams have had a response begin, of any status.
@(private = "file")
responses_started :: proc(c: ^H2_Client) -> int {
	n := 0
	for _, res in c.results {
		if res.status != 0 {
			n += 1
		}
	}
	return n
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

/*
A cached name asked on an HTTP/2 connection behind `STALL_PLACES` misses is
answered while the misses are still waiting on their upstream: a connection
bounds the answers it writes at once, not the questions it has being worked
out, so a cache hit does not wait out the slowest lookups beside it (#792).

The upstream goes silent after the cache is filled, with a five-second timeout
and one attempt, so each miss waits that long. `max_pending` is left to the
default, room for all of them.
*/
run_h2_hit_behind_misses_case :: proc(r: ^Runner) {
	fix := fixture("a")
	upstream_port := next_port(r)
	mock := mock_make("h2 behind misses", upstream_port)
	mock_reply(mock, fix.qname, fix.qtype, testkit.unhex(fix.response, context.allocator))
	if !mock_start_or_skip(r, mock, "h2 behind misses") {
		return
	}
	defer mock_stop(mock)

	udp_port, doh_port := next_port(r), next_port(r)
	config := base_config(
		udp_port,
		upstream_at(upstream_port),
		log = "{ level: error }",
		timeout = "5s",
		upstream_extra = "  attempts: 1",
		listeners_extra = doh_listener(r, doh_port),
		cache = "{ enabled: true, max_entries: 100 }",
		extra = "server:\n  rate_limit: { enabled: false }",
	)
	srv, ok := start_server(r, Server_Options{config = config, udp_port = udp_port, doh_port = doh_port})
	if !ok {
		return
	}
	defer stop_server(&srv)

	start_case(r, "h2: a cache hit behind slow misses on one connection is answered while they wait")
	defer end_case(r)
	hit := build_query(fix.qname, fix.qtype, id = 0x7921, allocator = context.allocator)
	defer delete(hit)
	if !check(r, query_udp(udp_port, hit).ok, "the cache was not filled") {
		return
	}
	mock_go_silent(mock)
	mock_reset_counts(mock)
	c, cok := h2_connect(doh_port)
	if !check(r, cok, "cannot open an h2 connection") {
		return
	}
	defer h2_close(c)
	misses := make([]u32, STALL_PLACES, context.temp_allocator)
	for i in 0 ..< STALL_PLACES {
		misses[i] = u32(2 * i + 1)
		miss := build_query(fmt.tprintf("miss%d.stall.example.", i), fix.qtype, id = u16(i), allocator = context.temp_allocator)
		if !check(r, h2_send_request(c, misses[i], "POST", "/dns-query", miss), "cannot send miss %d", i) {
			return
		}
	}
	hit_stream := u32(2 * STALL_PLACES + 1)
	if !check(r, h2_send_request(c, hit_stream, "POST", "/dns-query", hit), "cannot send the hit") {
		return
	}
	if !check(r, h2_collect(c, []u32{hit_stream}), "the cache hit was never answered") {
		return
	}
	waiting := 0
	for id in misses {
		if !h2_all_done(c, []u32{id}) {
			waiting += 1
		}
	}
	check_eq_int(r, waiting, STALL_PLACES, "misses still waiting when the cache hit was answered")
	res := stream_result(r, c, hit_stream)
	check_eq_int(r, res.status, 200, "the cache hit's status")
	// The premise: every miss went to the silent upstream, so each was slow.
	check(r, mock_wait_for(mock, asked_more_than, STALL_PLACES - 1, &srv), "fewer than %d misses reached the silent upstream", STALL_PLACES)
}
