package itest

import "core:fmt"
import "core:net"
import "core:slice"
import "core:time"
import "elodin:dns"

/*
Waits overlap on one event loop, against the running binary (#547).

Every query runs on a fiber, and a fiber waiting on the network or on another
query parks while the loop runs the others. What a client can see of that is
that one loop - one thread - still overlaps queries that each wait on a slow
upstream, and the cases here run a single loop while something waits in each of
the places a query waits: an upstream round trip, a coalesced follower, a DoH
reply parked on the client's flow-control window, its racers, a stale refresh. A
wait that blocked the loop thread instead of parking would keep the other
queries from the upstream. So the upstream holds every reply until all the
queries a case sends are waiting at it (`overlapped_burst`), which a blocked
loop reaches only once its upstream timeout has answered the first with
SERVFAIL; nothing is read off a clock.
*/

// How long the upstream takes over a reply nothing holds.
@(private = "file")
DELAY :: 600 * time.Millisecond

// The stale case's `stale_timeout`, in seconds: past `CLIENT_TIMEOUT`.
@(private = "file")
STALE_WAIT_S :: 9

#assert(STALE_WAIT_S * time.Second > CLIENT_TIMEOUT)

@(private = "file")
config_running :: proc(
	r: ^Runner,
	udp_port, doh_port, upstream_port: int,
	// More `server:` keys beside the rate limit, which is off: these cases
	// send bursts from one address.
	server_extra := "",
	// More `upstream:` keys, and the `servers:` value in place of the one
	// loopback upstream at `upstream_port`.
	upstream_extra := "",
	servers := "",
	cache := "{ enabled: false }",
) -> string {
	return base_config(
		udp_port,
		servers if servers != "" else upstream_at(upstream_port),
		log = "{ level: info }",
		timeout = "5s",
		upstream_extra = fmt.tprintf("  attempts: 1\n%s", upstream_extra),
		listeners_extra = doh_listener(r, doh_port) if doh_port > 0 else "",
		cache = cache,
		extra = fmt.tprintf("server:\n  rate_limit: {{ enabled: false }}\n%s", server_extra),
		readers = 1,
	)
}

// Queries sent at once, each from a socket of its own, for `burst_collect`.
@(private = "file")
Burst :: struct {
	sockets: []net.UDP_Socket,
	opened:  []bool,
	start:   time.Tick,
}

@(private = "file")
burst_send :: proc(udp_port: int, queries: [][]u8) -> (b: Burst) {
	b.sockets = make([]net.UDP_Socket, len(queries), context.temp_allocator)
	b.opened = make([]bool, len(queries), context.temp_allocator)
	endpoint := net.Endpoint {
		address = net.IP4_Loopback,
		port    = udp_port,
	}
	b.start = time.tick_now()
	for q, i in queries {
		s, err := net.make_unbound_udp_socket(.IP4)
		if err != nil {
			continue
		}
		b.sockets[i] = s
		b.opened[i] = true
		if _, serr := net.send_udp(s, q, endpoint); serr != nil {
			// Never sent, so never answered: counted as unanswered, not waited on.
			b.opened[i] = false
			net.close(s)
		}
	}
	return
}

/*
Wait for the answers to `b`'s queries, up to `CLIENT_TIMEOUT` from the send, and
close its sockets. How many were answered, how long the last one took, and the
answers by rcode.
*/
@(private = "file")
burst_collect :: proc(b: ^Burst) -> (answered: int, elapsed: time.Duration, rcodes: map[dns.Rcode]int) {
	rcodes = make(map[dns.Rcode]int, context.temp_allocator)
	defer for s, i in b.sockets {
		if b.opened[i] {
			net.close(s)
		}
	}
	deadline := time.tick_add(b.start, CLIENT_TIMEOUT)
	buf := make([]u8, dns.MAX_MESSAGE, context.temp_allocator)
	for s, i in b.sockets {
		if !b.opened[i] {
			continue
		}
		left := time.tick_diff(time.tick_now(), deadline)
		if left <= 0 {
			break
		}
		// A read that cannot be bounded would outlast the deadline: unanswered.
		if net.set_option(s, .Receive_Timeout, left) != nil {
			continue
		}
		n, _, rerr := net.recv_udp(s, buf)
		if rerr == nil && n >= dns.HEADER_SIZE {
			answered += 1
			rcodes[dns.peek_rcode(buf[:n])] += 1
		}
	}
	return answered, time.tick_since(b.start), rcodes
}

// Send every query at once and wait for them all; see `burst_collect`.
@(private = "file")
udp_burst :: proc(udp_port: int, queries: [][]u8) -> (answered: int, elapsed: time.Duration, rcodes: map[dns.Rcode]int) {
	b := burst_send(udp_port, queries)
	return burst_collect(&b)
}

/*
Whether `queries` were waiting on the upstream at once: each mock in `mocks`
holds every reply until `upstream` of them are waiting, which a loop that takes
them in turn never reaches before the server's own upstream timeout answers the
first with SERVFAIL. So all of them answered NOERROR is the overlap; no ceiling
is read off a clock. The holds are released either way, and `held` says whether
they were reached.
*/
@(private = "file")
overlapped_burst :: proc(
	srv: ^Server,
	udp_port: int,
	mocks: []^Mock,
	queries: [][]u8,
	upstream: int,
) -> (
	no_error: int,
	held: bool,
) {
	// From what each mock has held already: `held` counts every hold it has
	// made, and a case before this one may have used the same mock.
	base := make([]int, len(mocks), context.temp_allocator)
	for m, i in mocks {
		base[i] = mock_held(m)
		mock_hold_until(m, base[i] + upstream)
	}
	b := burst_send(udp_port, queries)
	// A query never sent can never be held, so the count is not waited for.
	held = !slice.contains(b.opened, false)
	for m, i in mocks {
		held = held && wait_held(m, base[i] + upstream, srv)
	}
	for m in mocks {
		mock_release_hold(m)
	}
	_, _, rcodes := burst_collect(&b)
	return rcodes[.No_Error], held
}

// The misses one burst sends at once, which the mock must hold whole.
@(private = "file")
HELD_BURST :: 500

@(private = "file")
burst_queries :: proc(prefix: string, n: int, first_id: u16) -> [][]u8 {
	queries := make([][]u8, n, context.temp_allocator)
	for i in 0 ..< n {
		queries[i] = build_query(
			fmt.tprintf("%s%d.example.", prefix, i),
			u16(dns.Type.A),
			id = first_id + u16(i),
			allocator = context.temp_allocator,
		)
	}
	return queries
}

run_one_loop_cases :: proc(r: ^Runner, cert_ok: bool) {
	upstream_port := next_port(r)
	mock := mock_make("running", upstream_port)
	// No payload: an empty NOERROR for whatever was asked, so every name is
	// its own question and its own round trip.
	mock_delay_all(mock, DELAY, nil)
	if !mock_start_or_skip(r, mock, "one loop") {
		return
	}
	defer mock_stop(mock)

	udp_port := next_port(r)
	doh_port := next_port(r) if cert_ok else 0
	srv, ok := start_server(
		r,
		Server_Options {
			config = config_running(
				r,
				udp_port,
				doh_port,
				upstream_port,
				server_extra = fmt.tprintf("  client_timeout: %ds", UPSTREAM_PAST_CLIENT_S),
			),
			udp_port = udp_port,
			doh_port = doh_port,
		},
	)
	if !ok {
		return
	}
	defer stop_server(&srv)

	start_case(r, "one loop: queries waiting on the upstream overlap")
	{
		check(
			r,
			log_contains(&srv, "loops=1"),
			"the sizing line does not report the one loop; log:\n%s",
			read_log(&srv),
		)
		no_error, held := overlapped_burst(&srv, udp_port, {mock}, burst_queries("overlap", 8, 0x5100), 8)
		check(r, held, "the 8 queries never all waited on the upstream at once: %s", mock_hold_report(mock))
		check_eq_int(r, no_error, 8, "queries answered NOERROR, the round trips overlapping on one loop")
	}
	end_case(r)

	start_case(r, "one loop: a coalesced follower does not hold the loop")
	{
		/*
		One name three times, then four of their own. The first is the leader
		and waits on the upstream; the next two wait on the leader, which is
		the wait under test. Blocking, it keeps the four behind it until the
		leader lands, and they reach the upstream a round trip late.
		*/
		same := build_query("coalesced.example.", u16(dns.Type.A), id = 0x5200, allocator = context.temp_allocator)
		queries := make([dynamic][]u8, context.temp_allocator)
		for _ in 0 ..< 3 {
			append(&queries, same)
		}
		append(&queries, ..burst_queries("beside", 4, 0x5210))
		// The leader and the four beside it reach the upstream; the followers
		// wait on the leader.
		no_error, held := overlapped_burst(&srv, udp_port, {mock}, queries[:], 5)
		check(r, held, "the queries behind the followers never reached the upstream beside the leader: %s", mock_hold_report(mock))
		check_eq_int(r, no_error, 7, "queries answered NOERROR")
	}
	end_case(r)

	if cert_ok {
		start_case(r, "one loop: a DoH reply parked on flow control does not hold the loop")
		{
			// A one-byte window: the reply's first DATA frame carries one byte
			// and the rest waits on credit this client never gives, up to the
			// write timeout (`client_timeout`), which is past the burst's own
			// wait: a loop held on the parked write leaves the burst unanswered.
			c, cok := h2_connect(doh_port, H2_Settings{initial_window = 1})
			if check(r, cok, "cannot open an h2 connection") {
				defer h2_close(c)
				q := build_query("parked.example.", u16(dns.Type.A), id = 0x5300, allocator = context.temp_allocator)
				check(r, h2_send_request(c, 1, "POST", "/dns-query", q), "cannot send")
				stalled := false
				deadline := time.tick_add(time.tick_now(), CLIENT_TIMEOUT)
				for time.tick_diff(time.tick_now(), deadline) > 0 {
					if res, found := h2_stream(c, 1); found && res.data_frames >= 1 {
						stalled = true
						break
					}
					if !h2_pump(c) {
						break
					}
				}
				if check(r, stalled, "the reply never started, so nothing is parked on the window") {
					no_error, held := overlapped_burst(&srv, udp_port, {mock}, burst_queries("past-parked", 2, 0x5310), 2)
					check(r, held, "the queries never both waited on the upstream while a DoH reply waited on flow control: %s", mock_hold_report(mock))
					check_eq_int(r, no_error, 2, "queries answered NOERROR")
				}
			}
		}
		end_case(r)
	}

	/*
	A query under `strategy: race` waits on its racers rather than on a socket,
	and the racers are fibers of the same loop.
	*/
	start_case(r, "one loop: a query waiting on its racers does not hold the loop")
	{
		second_port := next_port(r)
		second := mock_make("running-race", second_port)
		mock_delay_all(second, DELAY, nil)
		// Stopped whether or not it started: `mock_stop` frees a failed start too.
		defer mock_stop(second)
		if check(r, mock_start(second), "cannot start the second mock upstream") {
			race_port := next_port(r)
			race_config := config_running(
				r,
				race_port,
				0,
				upstream_port,
				upstream_extra = "  strategy: race",
				servers = upstreams_at({upstream_port, second_port}),
			)
			rsrv, rok := start_server(r, Server_Options{config = race_config, udp_port = race_port})
			if rok {
				defer stop_server(&rsrv)
				// Both racers hold, so neither can answer a query before all
				// four are out.
				no_error, held := overlapped_burst(&rsrv, race_port, {mock, second}, burst_queries("raced", 4, 0x5500), 4)
				check(r, held, "the 4 raced queries never all waited at once: %s / %s", mock_hold_report(mock), mock_hold_report(second))
				check_eq_int(r, no_error, 4, "raced queries answered NOERROR")
			}
		}
	}
	end_case(r)

	/*
	A client served from an expired entry waits up to `stale_timeout` for the
	refresh it started, and the refresh runs on this same loop. Blocking, the
	wait would leave the refresh unrun behind the very query waiting for it
	until the timer let it go. The timer here outlasts the client's own
	`CLIENT_TIMEOUT`, so that client would have no answer at all, where the
	refresh answers it a round trip in.
	*/
	start_case(r, "one loop: a client waiting on its stale refresh does not hold the loop")
	{
		qname := "stale-slot.example."
		stale_port := next_port(r)
		stale_mock := mock_make("running-stale", stale_port)
		mock_delay_all(stale_mock, 200 * time.Millisecond, make_a_response(qname, {203, 0, 113, 9}, 60, context.allocator))
		// Stopped whether or not it started: `mock_stop` frees a failed start too.
		defer mock_stop(stale_mock)
		if check(r, mock_start(stale_mock), "cannot start the stale mock upstream") {
			udp := next_port(r)
			stale_config := config_running(
				r,
				udp,
				0,
				stale_port,
				cache = fmt.tprintf("{{ enabled: true, max_entries: 100, max_ttl: 1, serve_stale: true, stale_timeout: %ds }}", STALE_WAIT_S),
			)
			ssrv, sok := start_server(r, Server_Options{config = stale_config, udp_port = udp})
			if sok {
				defer stop_server(&ssrv)
				first := query_udp(udp, build_query(qname, u16(dns.Type.A), id = 0x5600), context.temp_allocator)
				if check(r, first.ok, "no answer to fill the cache") {
					// Past `max_ttl`, which the entry was stored under.
					time.sleep(1300 * time.Millisecond) // lint:allow waits out a one-second TTL; nothing signals an entry expiring
					second := query_udp(udp, build_query(qname, u16(dns.Type.A), id = 0x5601), context.temp_allocator)
					check(r, second.ok, "no answer inside the client's timeout: the refresh ran only once the %ds stale timer let the slot go", STALE_WAIT_S)
				}
			}
		}
	}
	end_case(r)

	/*
	The burst case after this one reads its answer off the mock, so the mock has
	to hold a burst of `HELD_BURST` whatever pace it arrives at (#568). Sent back to back
	from one socket, faster than any server would forward them, so a mock that
	drains its socket more slowly than that drops datagrams and leaves the hold
	short.

	Only where the mock's socket has room for the whole burst, about 1 KiB a
	datagram on the queue: below that a busy machine drops some whatever the mock
	does. CI raises `net.core.rmem_max` so the case always runs there.
	*/
	held_name := fmt.tprintf("mock: holds a burst of %d sent back to back", HELD_BURST)
	if room := mock_udp_room(); room < HELD_BURST * 1024 {
		skip_case(
			r,
			held_name,
			fmt.tprintf("the mock's socket gets %d bytes, under the %d KiB the burst needs; raise net.core.rmem_max", room, HELD_BURST),
		)
	} else {
		start_case(r, held_name)
		burst_mock := mock_make("running-burst", next_port(r))
		mock_delay_all(burst_mock, 0, nil)
		// Stopped whether or not it started: `mock_stop` frees a failed start too.
		defer mock_stop(burst_mock)
		if check(r, mock_start(burst_mock), "cannot start the burst mock upstream") {
			mock_hold_until(burst_mock, HELD_BURST)
			s, err := net.make_unbound_udp_socket(.IP4)
			if check(r, err == nil, "cannot open a client socket") {
				defer net.close(s)
				to := net.Endpoint{address = net.IP4_Loopback, port = burst_mock.port}
				unsent := 0
				for q in burst_queries("held", HELD_BURST, 0x5700) {
					if _, serr := net.send_udp(s, q, to); serr != nil {
						unsent += 1
					}
				}
				check_eq_int(r, unsent, 0, "burst queries the client could not send")
				// Only on a failure: the report reads `/proc/net/udp`.
				if !wait_held(burst_mock, HELD_BURST) {
					fail(r, "the hold of %d was not reached: %s", HELD_BURST, mock_hold_report(burst_mock))
				}
			}
		}
		end_case(r)
	}

	/*
	What is in flight is not a thread count. One loop, with `max_pending` raised
	to 1024, carries a burst of `HELD_BURST` misses at once, all on one thread.

	Read off the upstream rather than a clock: a mock of its own holds every
	reply until all the questions are waiting on it, which only a server with all
	of them in flight at once can bring about. One that ran fewer would leave the
	hold unreached and the burst unanswered.
	*/
	start_case(r, fmt.tprintf("one loop: carries a burst of %d misses at once", HELD_BURST))
	{
		derived_mock := mock_make("running-derived", next_port(r))
		mock_delay_all(derived_mock, 0, nil)
		// Stopped whether or not it started: `mock_stop` frees a failed start too.
		defer mock_stop(derived_mock)
		if check(r, mock_start(derived_mock), "cannot start the derived mock upstream") {
			derived_port := next_port(r)
			dsrv, dok := start_server(
				r,
				Server_Options {
					config = config_running(r, derived_port, 0, derived_mock.port, server_extra = "  max_pending: 1024"),
					udp_port = derived_port,
				},
			)
			if dok {
				defer stop_server(&dsrv)
				mock_hold_until(derived_mock, HELD_BURST)
				answered, _, rcodes := udp_burst(derived_port, burst_queries("derived", HELD_BURST, 0x5400))
				if mock_held(derived_mock) < HELD_BURST {
					fail(
						r,
						"not every one of %d misses reached the upstream at once: %s; answers by rcode %v",
						HELD_BURST,
						mock_hold_report(derived_mock),
						rcodes,
					)
				}
				check_eq_int(r, answered, HELD_BURST, "queries answered")
			}
		}
	}
	end_case(r)
}
