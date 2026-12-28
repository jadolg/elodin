package itest

import "core:fmt"
import "core:sync"
import "core:time"
import "elodin:dns"
import "elodin:testkit"

/*
Upstream coverage: the transports elodin speaks as a client, the three
strategies, health cooldown, and the UDP-to-TCP retry.

Distinct answers per mock make it possible to tell which upstream served a
query from the response alone.
*/

// A minimal A response for `name`, answering with the given address. Built by
// hand so the assertion does not depend on the encoder under test.
//
// Package-visible because the cache cases want the same thing: a canned payload
// for a mock to hand back, whose TTL the case chose rather than the encoder.
make_a_response :: proc(name: string, addr: [4]u8, ttl: u32, allocator := context.allocator) -> []u8 {
	buf := make([dynamic]u8, 0, 64, allocator)
	append(&buf, 0, 0) // id, patched by the mock
	append(&buf, 0x81, 0x80) // QR, RD, RA
	append(&buf, 0, 1, 0, 1, 0, 0, 0, 0)

	name_start := len(buf)
	append_name(&buf, name)
	name_len := len(buf) - name_start
	append(&buf, 0, 1, 0, 1) // type A, class IN

	// Answer: the name repeated in full rather than compressed, which keeps
	// this helper simple and is perfectly legal.
	for i in 0 ..< name_len {
		append(&buf, buf[name_start + i])
	}
	append(&buf, 0, 1, 0, 1)
	append(&buf, u8(ttl >> 24), u8(ttl >> 16), u8(ttl >> 8), u8(ttl))
	append(&buf, 0, 4)
	append(&buf, addr[0], addr[1], addr[2], addr[3])
	return buf[:]
}

@(private = "file")
QNAME :: "probe.test."

run_strategy_cases :: proc(r: ^Runner) {
	/*
	Three upstreams, each answering with a distinguishable address.

	TEST-NET-2, a documentation range: the rebinding guard refuses an answer that
	points a public name into private space, so the case does not depend on that
	guard's default. Any documentation range
	does; the addresses only have to differ from each other.
	*/
	ports := [3]int{next_port(r), next_port(r), next_port(r)}
	mocks: [3]^Mock
	addrs := [3][4]u8{{198, 51, 100, 1}, {198, 51, 100, 2}, {198, 51, 100, 3}}

	for i in 0 ..< 3 {
		mocks[i] = mock_make(fmt.tprintf("up%d", i + 1), ports[i])
		mock_reply_all(mocks[i], make_a_response(QNAME, addrs[i], 60))
		if !mock_start_or_skip(r, mocks[i], "strategies") {
			for k in 0 ..< i {
				mock_stop(mocks[k])
			}
			return
		}
	}
	defer for m in mocks {
		mock_stop(m)
	}

	// `timeout` past the client's own (`UPSTREAM_PAST_CLIENT_S`) for a case where
	// waiting on a member that does not answer must leave the client unanswered.
	strategy_config :: proc(udp_port: int, strategy: string, ports: []int, timeout := "2s") -> string {
		return base_config(
			udp_port,
			upstreams_at(ports),
			log = "{ level: debug, queries: true }",
			timeout = timeout,
			upstream_extra = fmt.tprintf("  strategy: %s\n  attempts: 1", strategy),
		)
	}

	// --- failover ---
	{
		udp_port := next_port(r)
		srv, ok := start_server(
			r,
			Server_Options{config = strategy_config(udp_port, "failover", ports[:]), udp_port = udp_port},
		)
		if ok {
			start_case(r, "strategy: failover always prefers the first upstream")
			{
				for i in 0 ..< 4 {
					res := query_udp(udp_port, build_query(QNAME, u16(dns.Type.A), id = u16(i)))
					if check(r, res.ok, "no response on attempt %d", i) {
						check_eq_str(r, first_address(r, res.wire), "198.51.100.1", "answering upstream")
					}
				}
			}
			end_case(r)
			stop_server(&srv)
		}
	}

	// --- round robin ---
	{
		udp_port := next_port(r)
		srv, ok := start_server(
			r,
			Server_Options{config = strategy_config(udp_port, "round_robin", ports[:]), udp_port = udp_port},
		)
		if ok {
			start_case(r, "strategy: round_robin visits every upstream in turn")
			{
				seen := map[string]int{}
				defer delete(seen)
				for i in 0 ..< 6 {
					res := query_udp(udp_port, build_query(QNAME, u16(dns.Type.A), id = u16(i)))
					if check(r, res.ok, "no response on attempt %d", i) {
						seen[first_address(r, res.wire)] += 1
					}
				}
				check_eq_int(r, len(seen), 3, "distinct upstreams used over six queries")
				for addr in ([]string{"198.51.100.1", "198.51.100.2", "198.51.100.3"}) {
					check(r, seen[addr] == 2, "upstream %s answered %d times, want 2", addr, seen[addr])
				}
			}
			end_case(r)
			stop_server(&srv)
		}
	}

	// --- race ---
	{
		// A first upstream that holds its answer and a fast second: the fast one
		// must win even though it is not first in the list.
		slow_port := next_port(r)
		fast_port := next_port(r)
		slow := mock_make("slow", slow_port)
		mock_delay_all(slow, 0, make_a_response(QNAME, {198, 51, 100, 9}, 60))
		fast := mock_make("fast", fast_port)
		mock_reply_all(fast, make_a_response(QNAME, {198, 51, 100, 8}, 60))

		// Both are stopped, started or not: the first may have started when the
		// second did not.
		slow_ok, fast_ok := mock_start(slow), mock_start(fast)
		defer mock_stop(slow)
		defer mock_stop(fast)
		if !slow_ok || !fast_ok {
			skip_case(r, "strategy: race", "cannot start the racing mocks")
		} else {
			udp_port := next_port(r)
			srv, ok := start_server(
				r,
				Server_Options {
					config = strategy_config(udp_port, "race", {slow_port, fast_port}, timeout = fmt.tprintf("%ds", UPSTREAM_PAST_CLIENT_S)),
					udp_port = udp_port,
				},
			)
			if ok {
				start_case(r, "strategy: race returns the first answer to arrive")
				{
					// Held until the next case's query comes, so the only answer
					// there is to wait for is the fast one's. The upstream timeout
					// is past the client's, so a race that waited on the slow
					// member would leave the client unanswered.
					mock_hold_until(slow, 2)
					res := query_udp(udp_port, build_query(QNAME, u16(dns.Type.A)))
					if check(r, res.ok, "no response") {
						check_eq_str(r, first_address(r, res.wire), "198.51.100.8", "winning upstream")
					}
					check(r, wait_held(slow, 1, &srv), "the slow upstream was never asked: %s", mock_hold_report(slow))
				}
				end_case(r)

				start_case(r, "strategy: race still answers when the fast upstream is the only one left")
				{
					// The next query reaching the slow member sends both held
					// answers, the lost race's first, while this race is still
					// open; neither may leak out or corrupt this query.
					res := query_udp(udp_port, build_query(QNAME, u16(dns.Type.A), id = 99))
					if check(r, res.ok, "no response") {
						h := parse_header(r, res.wire)
						check(r, h.id == 99, "wrong ID after a race: %04x", h.id)
					}
					check(r, wait_held(slow, 2, &srv), "the lost race's answer was never sent beside this one: %s", mock_hold_report(slow))
				}
				end_case(r)
				stop_server(&srv)
			}
		}
	}

	// --- failover past a dead upstream, and the health cooldown ---
	{
		dead_port := next_port(r)
		live_port := next_port(r)
		dead := mock_make("dead", dead_port)
		mock_silent(dead)
		live := mock_make("live", live_port)
		mock_reply_all(live, make_a_response(QNAME, {198, 51, 100, 7}, 60))

		// Both are stopped, started or not: the first may have started when the
		// second did not.
		dead_ok, live_ok := mock_start(dead), mock_start(live)
		defer mock_stop(dead)
		defer mock_stop(live)
		if !dead_ok || !live_ok {
			skip_case(r, "strategy: failover past a dead upstream", "cannot start the mocks")
		} else {
			udp_port := next_port(r)
			srv, ok := start_server(
				r,
				Server_Options {
					config = strategy_config(udp_port, "failover", {dead_port, live_port}),
					udp_port = udp_port,
				},
			)
			if ok {
				start_case(r, "upstream: a silent server is skipped and the next one answers")
				{
					res := query_udp(udp_port, build_query(QNAME, u16(dns.Type.A)))
					if check(r, res.ok, "no response") {
						check_eq_str(r, first_address(r, res.wire), "198.51.100.7", "answering upstream")
					}
				}
				end_case(r)

				start_case(r, "upstream: a repeatedly failing server is parked, and queries speed up")
				{
					// Three failures trip the cooldown; after that the dead
					// upstream is skipped without waiting for its timeout.
					for i in 0 ..< 3 {
						failing := query_udp(udp_port, build_query(QNAME, u16(dns.Type.A), id = u16(100 + i)))
						check(r, failing.ok, "query %d, while the first upstream failed, was not answered", i)
					}
					// Asserted on the parked upstream's query count, not the clock.
					asked := mock_total(dead)
					res := query_udp(udp_port, build_query(QNAME, u16(dns.Type.A), id = 200))
					if check(r, res.ok, "no response after the cooldown started") {
						check_eq_str(r, first_address(r, res.wire), "198.51.100.7", "answering upstream")
						check(r, mock_total(dead) == asked, "the parked upstream was still tried: %d queries, %d before", mock_total(dead), asked)
					}
					check(r, log_contains(&srv, "consecutive failures"), "no cooldown was logged")
				}
				end_case(r)
				stop_server(&srv)
			}
		}
	}

	/*
	--- failover past a refused upstream (issue #622) ---

	A port nothing listens on, on UDP or TCP: the kernel answers the datagram
	with ICMP port unreachable, and the TCP check that follows with a RST. The
	failover is in a syscall, not at the timeout, which is past the client's own:
	a failover that waited it out would leave the client unanswered.
	*/
	{
		closed_port := next_port(r)
		live_port := next_port(r)
		live := mock_make("live", live_port)
		mock_reply_all(live, make_a_response(QNAME, {198, 51, 100, 9}, 60))
		if mock_start_or_skip(r, live, "strategy: failover past a refused upstream") {
			defer mock_stop(live)
			udp_port := next_port(r)
			srv, ok := start_server(
				r,
				Server_Options {
					config = strategy_config(udp_port, "failover", {closed_port, live_port}, timeout = fmt.tprintf("%ds", UPSTREAM_PAST_CLIENT_S)),
					udp_port = udp_port,
				},
			)
			if ok {
				start_case(r, "upstream: a refused server fails over at once")
				{
					res := query_udp(udp_port, build_query(QNAME, u16(dns.Type.A), id = 622))
					if check(r, res.ok, "no response") {
						check_eq_str(r, first_address(r, res.wire), "198.51.100.9", "answering upstream")
					}
					// The refusal was seen, rather than the timeout coming early.
					check(r, log_contains(&srv, "Dial_Failed"), "the refused upstream was not reported as a refused dial")
				}
				end_case(r)
				stop_server(&srv)
			}
		}
	}
}

run_upstream_transport_cases :: proc(r: ^Runner) {
	fix := fixture("a")

	// --- upstream over TCP ---
	{
		upstream_port := next_port(r)
		mock := mock_make("tcp-upstream", upstream_port)
		mock_reply(mock, fix.qname, fix.qtype, testkit.unhex(fix.response, context.allocator))
		if mock_start_or_skip(r, mock, "upstream: tcp") {
			defer mock_stop(mock)
			udp_port := next_port(r)
			config := base_config(udp_port, upstreams_at({upstream_port}, scheme = "tcp://"), timeout = "3s")
			srv, ok := start_server(r, Server_Options{config = config, udp_port = udp_port})
			if ok {
				start_case(r, "upstream: forwards over TCP")
				{
					if _, h, answered := ask(r, udp_port, fix.qname, fix.qtype); answered {
						check_eq_int(r, h.ancount, fix.ancount, "answer count")
					}
					_, tcp_count, _ := mock_counts(mock)
					check(r, tcp_count >= 1, "the upstream was not reached over TCP")
				}
				end_case(r)

				start_case(r, "upstream: TCP connections are pooled across queries")
				{
					mock_reset_counts(mock)
					for i in 0 ..< 3 {
						res := query_udp(udp_port, build_query(fix.qname, fix.qtype, id = u16(300 + i)))
						check(r, res.ok, "query %d was not answered", i)
					}
					_, tcp_count, _ := mock_counts(mock)
					check_eq_int(r, tcp_count, 3, "queries seen by the upstream")
				}
				end_case(r)
				stop_server(&srv)
			}
		}
	}

	// --- upstream over DoT ---
	{
		upstream_port := next_port(r)
		mock := mock_make("dot-upstream", upstream_port)
		mock_reply(mock, fix.qname, fix.qtype, testkit.unhex(fix.response, context.allocator))
		if mock_start_or_skip(r, mock, "upstream: dot", r.cert_file, r.key_file) {
			defer mock_stop(mock)
			udp_port := next_port(r)
			// verify: false, because the mock uses the suite's self-signed cert.
			config := base_config(
				udp_port,
				fmt.tprintf(`[{{ name: dot, type: tls, address: 127.0.0.1, port: %d, hostname: elodin.local, verify: false }}]`, upstream_port),
				timeout = "5s",
			)
			srv, ok := start_server(r, Server_Options{config = config, udp_port = udp_port})
			if ok {
				start_case(r, "upstream: forwards over DNS-over-TLS")
				{
					if _, h, answered := ask(r, udp_port, fix.qname, fix.qtype); answered {
						check_eq_int(r, h.ancount, fix.ancount, "answer count")
					}
					_, _, tls_count := mock_counts(mock)
					check(r, tls_count >= 1, "the upstream was not reached over TLS")
				}
				end_case(r)

				start_case(r, "upstream: DoT sessions are reused, not renegotiated per query")
				{
					mock_reset_counts(mock)
					for i in 0 ..< 3 {
						res := query_udp(udp_port, build_query(fix.qname, fix.qtype, id = u16(400 + i)))
						check(r, res.ok, "query %d was not answered", i)
					}
					_, _, tls_count := mock_counts(mock)
					check_eq_int(r, tls_count, 3, "queries seen over the TLS session")
				}
				end_case(r)
				stop_server(&srv)
			}
		}
	}

	// --- truncated UDP answer retried over TCP ---
	{
		upstream_port := next_port(r)
		full := testkit.unhex(fixture("txt").response, context.allocator)
		mock := mock_make("truncating", upstream_port)
		mock_truncate_udp(mock, "google.com.", u16(dns.Type.TXT), full)
		if mock_start_or_skip(r, mock, "upstream: udp to tcp retry") {
			defer mock_stop(mock)
			tcp_port := next_port(r)
			config := base_config(0, upstream_at(upstream_port), timeout = "3s", udp = "{ enabled: false }", tcp = tcp_at(tcp_port))
			// The readiness probe uses UDP, so this server is checked directly.
			srv, ok := start_server_tcp_only(r, config, tcp_port)
			if ok {
				start_case(r, "upstream: a truncated UDP answer is retried over TCP")
				{
					res := query_tcp(tcp_port, build_query("google.com.", u16(dns.Type.TXT)))
					if check(r, res.ok, "no response") {
						h := parse_header(r, res.wire)
						check(r, !h.tc, "the client was handed a truncated answer")
						check(r, h.ancount > 1, "expected the full answer, got %d records", h.ancount)
					}
					udp_count, tcp_count, _ := mock_counts(mock)
					check(r, udp_count >= 1, "the upstream was not tried over UDP first")
					check(r, tcp_count >= 1, "the upstream was not retried over TCP")
				}
				end_case(r)
				stop_server(&srv)
			}
		}
	}

	// --- every upstream down ---
	{
		dead_port := next_port(r)
		dead := mock_make("all-dead", dead_port)
		mock_silent(dead)
		if mock_start_or_skip(r, dead, "upstream: total outage") {
			defer mock_stop(dead)
			udp_port := next_port(r)
			config := base_config(udp_port, upstream_at(dead_port), timeout = "1s", upstream_extra = "  attempts: 1")
			srv, ok := start_server(r, Server_Options{config = config, udp_port = udp_port})
			if ok {
				start_case(r, "upstream: a total outage yields SERVFAIL, not silence")
				{
					if _, h, answered := ask(r, udp_port, "anything.test.", u16(dns.Type.A), "the server went quiet instead of answering"); answered {
						check(r, h.rcode == int(dns.Rcode.Serv_Fail), "rcode %d, want SERVFAIL", h.rcode)
						check_eq_int(r, h.qdcount, 1, "the question was not echoed")
					}
				}
				end_case(r)
				stop_server(&srv)
			}
		}
	}

	/*
	--- a query's wait on black-holed upstreams is bounded ---

	Issue #327: failover gives up with SERVFAIL once two timeouts have been
	waited, and the third member is never asked - rather than `attempts` rounds
	over every member at the full timeout each, here 2 x 3 x 500ms = 3s for one
	query.
	*/
	{
		HOLE_TIMEOUT :: 500 * time.Millisecond
		ports: [3]int
		holes: [3]^Mock
		started_all := true
		for i in 0 ..< 3 {
			ports[i] = next_port(r)
			holes[i] = mock_make(fmt.tprintf("hole%d", i + 1), ports[i])
			mock_silent(holes[i])
			started_all = mock_start(holes[i]) && started_all
		}
		defer for m in holes {
			mock_stop(m)
		}
		if !started_all {
			skip_case(r, "upstream: bounded wait", "cannot start the mocks")
		} else {
			udp_port := next_port(r)
			config := base_config(
				udp_port,
				upstreams_at(ports[:3]),
				timeout = fmt.tprintf("%dms", int(HOLE_TIMEOUT / time.Millisecond)),
				upstream_extra = "  strategy: failover\n  attempts: 2",
			)
			srv, ok := start_server(r, Server_Options{config = config, udp_port = udp_port})
			if ok {
				start_case(r, "upstream: a query waits out two timeouts on black-holed upstreams, not every one twice")
				{
					for m in holes {
						mock_reset_counts(m)
					}
					started := time.tick_now()
					res := query_udp(udp_port, build_query("hole.example.test.", u16(dns.Type.A)))
					spent := time.tick_since(started)
					if check(r, res.ok, "no response") {
						h := parse_header(r, res.wire)
						check(r, h.rcode == int(dns.Rcode.Serv_Fail), "rcode %d, want SERVFAIL", h.rcode)
					}
					// Two timeouts spent on the first two members, each asked once: a
					// server refusing at once without forwarding is quicker and asks
					// nobody, and one going round the members again, as `attempts`
					// would have it, asks one of them twice. The floor allows the
					// timers a little early; no ceiling is read off a clock, which a
					// loaded runner would cross.
					check(r, spent >= 2 * HOLE_TIMEOUT - 100 * time.Millisecond, "the query took %v, short of the two timeouts of %v", spent, 2 * HOLE_TIMEOUT)
					check_eq_int(r, mock_total(holes[0]), 1, "queries reaching the first upstream")
					check_eq_int(r, mock_total(holes[1]), 1, "queries reaching the second upstream")
					check_eq_int(r, mock_total(holes[2]), 0, "queries reaching the third upstream")
				}
				end_case(r)
				stop_server(&srv)
			}
		}
	}
}

// A TCP-only server cannot be probed over UDP, so readiness is established by
// connecting instead.
@(private = "file")
start_server_tcp_only :: proc(r: ^Runner, config: string, tcp_port: int) -> (srv: Server, ok: bool) {
	srv, ok = start_server_raw(r, config, tcp_port)
	if !ok {
		return srv, false
	}
	if !wait_started(&srv, tcp_port, .Tcp) {
		// A failure, not a skip: the caller reads `!ok` as a server that never
		// started, which would hide this one (#468).
		fail(r, "server on port %d never answered over tcp; log:\n%s", tcp_port, read_log(&srv))
		stop_server(&srv)
		return srv, false
	}
	return srv, true
}

/*
Reusing a connection the server has already dropped.

Public DoT and DoH resolvers close connections a client has left idle. The
pooled connection is then dead, and the query that picks it up must be retried
on a fresh one rather than reported as an upstream failure — a spurious failure
also counts toward the health cooldown, so a few of them bench a server that was
working perfectly.
*/
run_stale_connection_cases :: proc(r: ^Runner) {
	fix := fixture("a")

	Case :: struct {
		name:   string,
		scheme: string,
		tls:    bool,
	}
	cases := []Case{{"tcp", "tcp://", false}, {"dot", "", true}}

	for c in cases {
		if c.tls && r.cert_file == "" {
			skip_case(r, fmt.tprintf("stale connection over %s", c.name), "no certificate")
			continue
		}

		upstream_port := next_port(r)
		mock := mock_make("stale", upstream_port)
		mock_reply(mock, fix.qname, fix.qtype, testkit.unhex(fix.response, context.allocator))
		// Drop connections after a beat of idleness.
		mock_close_idle_after(mock, 250 * time.Millisecond)

		cert, key := c.tls ? r.cert_file : "", c.tls ? r.key_file : ""
		if !mock_start_or_skip(r, mock, fmt.tprintf("stale connection over %s", c.name), cert, key) {
			continue
		}
		defer mock_stop(mock)

		udp_port := next_port(r)
		server_entry :=
			c.tls \
			? fmt.tprintf(
				"{{ name: up, type: tls, address: 127.0.0.1, port: %d, hostname: elodin.local, verify: false }}",
				upstream_port,
			) \
			: fmt.tprintf("\"%s127.0.0.1:%d\"", c.scheme, upstream_port)

		config := base_config(
			udp_port,
			fmt.tprintf("[%s]", server_entry),
			log = "{ level: debug }",
			timeout = "4s",
			upstream_extra = "  attempts: 1",
		)

		srv, ok := start_server(r, Server_Options{config = config, udp_port = udp_port})
		if !ok {
			continue
		}

		start_case(r, fmt.tprintf("upstream: a dropped %s connection is retried, not reported as failure", c.name))
		{
			// Counted from here, so a close from before the first query is not
			// taken for the pooled connection's.
			closed_before := sync.atomic_load(&mock.idle_closes)
			first := query_udp(udp_port, build_query(fix.qname, fix.qtype, id = 1))
			if check(r, first.ok, "the first query failed") {
				h := parse_header(r, first.wire)
				check_eq_int(r, h.ancount, fix.ancount, "answer count on the first query")
			}

			// The premise: the mock has dropped the pooled connection.
			if !check(r, mock_wait_idle_closes(mock, closed_before + 1, &srv), "the mock never dropped the idle connection") {
				end_case(r)
				stop_server(&srv)
				continue
			}

			second := query_udp(udp_port, build_query(fix.qname, fix.qtype, id = 2))
			if check(r, second.ok, "no response after the pooled connection went stale") {
				h := parse_header(r, second.wire)
				check(
					r,
					h.rcode == int(dns.Rcode.No_Error),
					"rcode %d after a stale pooled connection, want NOERROR",
					h.rcode,
				)
				check_eq_int(r, h.ancount, fix.ancount, "answer count after reconnecting")
			}

			// And it must not have been recorded as an upstream failure.
			check(
				r,
				!log_contains(&srv, "consecutive failures"),
				"a stale connection was counted against the upstream's health",
			)
		}
		end_case(r)
		stop_server(&srv)
	}
}

/*
RD, RA, AA and Z in a forwarded or cached answer are this server's, not the
upstream's (RFC 1035 section 4.1.1).

The upstream answers as a careless authoritative-only server does - AA set, RA
clear, the reserved Z bit set - and the premise is checked on the mock's own
reply. The client sees AA and Z clear and RA set on the forwarded answer and on
the cached one, and RD as its own query had it: an RD=0 query for the cached
name gets RD=0 back, not the RD=1 of the query that filled the entry.
*/
run_upstream_header_cases :: proc(r: ^Runner) {
	name :: "aa.example.test."
	upstream_port := next_port(r)
	mock := mock_make("authoritative-only", upstream_port)
	reply := make_a_response(name, {192, 0, 2, 1}, 300)
	reply[2], reply[3] = 0x85, 0x40 // QR, AA, RD; RA clear, reserved Z set
	mock_reply(mock, name, u16(dns.Type.A), reply)
	if !mock_start_or_skip(r, mock, "upstream: header bits") {
		return
	}
	defer mock_stop(mock)

	udp_port := next_port(r)
	config := base_config(
		udp_port,
		upstream_at(upstream_port),
		tcp = tcp_at(udp_port),
		cache = "{ enabled: true }",
		extra = DNSSEC_OFF,
	)
	srv, ok := start_server(r, Server_Options{config = config, udp_port = udp_port})
	if !ok {
		return
	}
	defer stop_server(&srv)

	expect :: proc(r: ^Runner, res: Query_Result, rd: bool, what: string) {
		if !check(r, res.ok, "no response to the %s query", what) {
			return
		}
		h := parse_header(r, res.wire)
		check_eq_int(r, h.ancount, 1, what)
		check(r, !h.aa, "%s: AA is set", what)
		check(r, h.ra, "%s: RA is clear", what)
		check(r, h.rd == rd, "%s: RD is %v, the query had %v", what, h.rd, rd)
		f, read := dns.peek_flags(res.wire)
		check(r, !read || !f.z, "%s: the reserved Z bit is set", what)
	}

	start_case(r, "upstream: a forwarded answer carries this server's AA, RA and Z")
	{
		expect(r, query_udp(udp_port, build_query(name, u16(dns.Type.A), id = 1)), true, "forwarded")
		up, replies := mock_last_reply(mock)
		if check(r, replies == 1, "the mock sent %d replies, not the one forwarded query's", replies) {
			f, read := dns.peek_flags(up)
			check(r, read && f.aa && f.z && !f.ra, "premise: the upstream set AA and Z and cleared RA")
		}
	}
	end_case(r)

	start_case(r, "upstream: a cached answer carries this server's AA, RA and Z, and this query's RD")
	{
		expect(r, query_udp(udp_port, build_query(name, u16(dns.Type.A), id = 2)), true, "cached")
		no_rd := build_query(name, u16(dns.Type.A), id = 3)
		no_rd[2] &~= 0x01
		expect(r, query_udp(udp_port, no_rd), false, "cached RD=0 over UDP")
		expect(r, query_tcp(udp_port, no_rd), false, "cached RD=0 over TCP")
		check_eq_int(r, mock_total(mock), 1, "queries the upstream saw")
	}
	end_case(r)
}
