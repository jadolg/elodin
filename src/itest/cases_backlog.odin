package itest

import "core:encoding/endian"
import "core:fmt"
import "core:net"
import "core:sync"
import "core:time"
import "elodin:dns"
import "elodin:upstream"

/*
A `udp` upstream's TCP retry turns away what its connection cannot answer in
time, against the running binary (issue #551).

Every truncated answer is asked again on one pipelined connection (RFC 7766
section 6.2.2), so when the answers asked for outrun the answers that
connection carries a second, the queue on it grows past the timeout. A caller
that gives up leaves its answer on the stream, so from there the connection
carries answers nobody reads and nearly every query fails. The mock here is
that connection: its TCP side answers one query at a time, `SERVICE` apart,
and the client asks twice as fast as that.

What shows the excess is turned away rather than queued is the failure kind
that names it. A quick SERVFAIL would not: three timeouts in a row park the one
member, and the quick refusals after that are the cooldown's.
*/

@(private = "file")
SERVICE :: 50 * time.Millisecond
@(private = "file")
PACE :: 25 * time.Millisecond
@(private = "file")
QUERIES :: 80

run_tc_backlog_cases :: proc(r: ^Runner) {
	name :: "upstream: a backed-up TCP retry turns the excess away"
	upstream_port := next_port(r)
	mock := mock_make("backlog", upstream_port)
	// Every name, since the queries are for names of their own: the same name
	// asked again while it is in flight would join it rather than the queue.
	mock_truncate_udp(mock, "", 0, nil, SERVICE)
	if !mock_start_or_skip(r, mock, name) {
		return
	}
	defer mock_stop(mock)

	udp_port := next_port(r)
	metrics_port := next_port(r)
	config := base_config(
		udp_port,
		fmt.tprintf("[{{ name: slow, type: udp, address: 127.0.0.1, port: %d }}]", upstream_port),
		timeout = "1s",
		upstream_extra = "  attempts: 1",
		extra = fmt.tprintf("metrics: {{ enabled: true, address: 127.0.0.1, port: %d }}", metrics_port),
	)
	srv, ok := start_server(r, Server_Options{config = config, udp_port = udp_port})
	if !ok {
		return
	}
	defer stop_server(&srv)

	start_case(r, name)
	answered := paced_big_queries(udp_port)
	check(r, answered > 0, "nothing was answered (%d; -1 is a client socket that failed)", answered)
	backlogged := metric_value(
		metrics_page(&srv, metrics_port),
		`elodin_upstream_failure_kind_total{upstream="slow",error="backlogged"}`,
	)
	check(r, backlogged > 0, "no failure was counted as backlogged: %d", backlogged)
	end_case(r)
}

/*
An unbound client socket whose reads wait 5 ms, and the server's loopback
endpoint at `udp_port`; false where the socket cannot be opened or bounded.
*/
@(private = "file")
paced_socket :: proc(udp_port: int) -> (socket: net.UDP_Socket, endpoint: net.Endpoint, ok: bool) {
	err: net.Network_Error
	socket, err = net.make_unbound_udp_socket(.IP4)
	if err != nil {
		return
	}
	if net.set_option(socket, .Receive_Timeout, 5 * time.Millisecond) != nil {
		net.close(socket)
		return
	}
	return socket, net.Endpoint{address = net.IP4_Loopback, port = udp_port}, true
}

// Whether `mock` has been asked an NS query, the gate's gauge.
@(private = "file")
mock_gauged :: proc(mock: ^Mock) -> bool {
	sync.mutex_lock(&mock.mu)
	defer sync.mutex_unlock(&mock.mu)
	return mock_saw_type(mock, int(dns.Type.NS))
}

/*
`QUERIES` truncated names, each its own, one every `PACE`, counting the answers
as they come; -1 when the client socket cannot be opened, bounded or sent from.
*/
@(private = "file")
paced_big_queries :: proc(udp_port: int) -> (answered: int) {
	socket, endpoint, opened := paced_socket(udp_port)
	if !opened {
		return -1
	}
	defer net.close(socket)

	sent := 0
	start := time.tick_now()
	buf := make([]u8, dns.MAX_MESSAGE, context.temp_allocator)
	// Every reply is in by the last query plus the timeout; the slack is the
	// server's own.
	for time.tick_since(start) < QUERIES * PACE + 2 * time.Second {
		if sent < QUERIES && time.tick_since(start) >= time.Duration(sent) * PACE {
			query := build_query(fmt.tprintf("q%d.backlog.test.", sent), u16(dns.Type.A), id = u16(sent))
			if _, serr := net.send_udp(socket, query, endpoint); serr != nil {
				return -1
			}
			sent += 1
		}
		n, _, rerr := net.recv_udp(socket, buf)
		if rerr != nil || n < dns.HEADER_SIZE {
			continue
		}
		if int(endian.unchecked_get_u16be(buf[:n])) < QUERIES && dns.Rcode(buf[3] & 0x0f) == .No_Error {
			answered += 1
		}
	}
	return
}

/*
One client's slow names do not shut a `tcp` upstream's connection to everybody
else (issue #799).

The mock answers names under `slow.test.` after `SLOW_NAME` and everything else
at once, out of order on the one connection (RFC 7766 section 7), so
nothing queues on it: a slow name holds up only its own answer. An attacker
asks `ATTACKS` slow names, a victim `VICTIMS` quick ones in among them, and
every one of the victim's must be answered. The gauge query the gate measures
the connection with is the premise: it goes out only once a slow reply is back.
Slow names take past half the timeout, as a queue would make them, and come
back a whole second inside it. A quick name asked first sets the connection's
floor, so the first slow reply is already past it and sends a gauge with the
next query. Until a gauge is back, the gate is judged on the replies alone, as
a queue is, so the victim starts only once one is (`attack_and_victim`), and
no earlier than a quarter of a second after the first slow reply.
*/

@(private = "file")
SLOW_NAME :: 2 * time.Second
@(private = "file")
ATTACK_PACE :: 10 * time.Millisecond
@(private = "file")
ATTACKS :: 300
@(private = "file")
VICTIM_PACE :: 100 * time.Millisecond
@(private = "file")
VICTIMS :: int(ATTACKS * ATTACK_PACE / VICTIM_PACE)
@(private = "file")
VICTIM_START :: SLOW_NAME + 250 * time.Millisecond
// The upstream's `timeout` in the case's config.
@(private = "file")
SLOW_NAME_TIMEOUT :: 3 * time.Second
/*
`server.max_pending`: twice the slow names the attack has in flight at once, so
the quarter kept back from upstream waits (`upstream_wait_ceiling`) leaves room
for them all, whatever the runner's memory would derive.
*/
@(private = "file")
SLOW_IN_FLIGHT_ROOM :: 2 * int(SLOW_NAME / ATTACK_PACE)
@(private = "file")
VICTIM_ID :: 0x8000
// The quick names that say the first gauge's verdict is in, from this ID up.
@(private = "file")
SYNC_ID :: 0x4000

run_slow_name_gate_cases :: proc(r: ^Runner) {
	slow_name_gate_case(r, tls = false)
	if r.cert_file == "" {
		skip_case(r, "upstream: one client's slow names do not shut a tls connection to others", "no certificate")
		return
	}
	slow_name_gate_case(r, tls = true)
}

@(private = "file")
slow_name_gate_case :: proc(r: ^Runner, tls: bool) {
	transport := "tls" if tls else "tcp"
	name := fmt.tprintf("upstream: one client's slow names do not shut a %s connection to others", transport)
	upstream_port := next_port(r)
	mock := mock_make("slownames", upstream_port)
	mock_synth_all(mock, {192, 0, 2, 1})
	// Freed after `mock_stop`, whose defer comes later and so runs first.
	slow_names: [ATTACKS]string
	defer for n in slow_names {
		delete(n)
	}
	for &n, i in slow_names {
		n = fmt.aprintf("a%d.slow.test.", i)
		mock_delay(mock, n, u16(dns.Type.A), SLOW_NAME, nil)
	}
	mock_tcp_out_of_order(mock)
	started := mock_start_or_skip(r, mock, name, r.cert_file, r.key_file) if tls else mock_start_or_skip(r, mock, name)
	if !started {
		return
	}
	defer mock_stop(mock)

	udp_port := next_port(r)
	metrics_port := next_port(r)
	// verify: false, because the mock uses the suite's self-signed certificate.
	tls_extra := ", hostname: elodin.local, verify: false" if tls else ""
	config := base_config(
		udp_port,
		fmt.tprintf("[{{ name: piped, type: %s, address: 127.0.0.1, port: %d%s }}]", transport, upstream_port, tls_extra),
		timeout = fmt.tprintf("%dms", int(SLOW_NAME_TIMEOUT / time.Millisecond)),
		extra = fmt.tprintf(
			"server:\n  max_pending: %d\nmetrics: {{ enabled: true, address: 127.0.0.1, port: %d }}",
			SLOW_IN_FLIGHT_ROOM,
			metrics_port,
		),
	)
	srv, ok := start_server(r, Server_Options{config = config, udp_port = udp_port})
	if !ok {
		return
	}
	defer stop_server(&srv)

	start_case(r, name)
	// Without it the floor is the first slow reply, and nothing is gauged until
	// the victim's first quick answer lowers it, with the window filling behind.
	floor := query_udp(udp_port, build_query("floor.quick.test.", u16(dns.Type.A)))
	if !check(r, floor.ok, "the quick name that sets the connection's floor was not answered") {
		end_case(r)
		return
	}
	answered, slow, failed := attack_and_victim(udp_port, mock)
	if !check(r, answered >= 0, "the client socket could not be opened, bounded or sent from") {
		end_case(r)
		return
	}
	check(r, slow >= upstream.PIPE_BACKLOG_SAMPLES, "only %d slow names were answered: the gate's window never filled", slow)
	check(r, mock_gauged(mock), "no gauge query reached the upstream, so the gate was never in question")
	backlogged := metric_value(
		metrics_page(&srv, metrics_port),
		`elodin_upstream_failure_kind_total{upstream="piped",error="backlogged"}`,
	)
	check(
		r,
		answered == VICTIMS,
		"%d of the victim's %d quick names were answered, %d failed (%d refused as backlogged)",
		answered,
		VICTIMS,
		failed,
		backlogged,
	)
	end_case(r)
}

/*
The attacker's slow names one every `ATTACK_PACE`, the victim's quick ones one
every `VICTIM_PACE` from `VICTIM_START` or the gauge's verdict if that is
later, from one socket told apart by ID, until every victim's name has its
answer or the last could have. `answered` is -1 when the client socket cannot
be opened, bounded or sent from.

The victim waits for the first gauge's verdict as well. From the first slow
reply on, fresh quick names are asked one at a time, so a gauge can go with one
even once the attack is over. The first answered that was asked after `mock`
saw the gauge says elodin has read the gauge's reply: the mock answered that
first, on the one stream. Where no gauge is sent, the victim never starts.
*/
@(private = "file")
attack_and_victim :: proc(udp_port: int, mock: ^Mock) -> (answered, slow, failed: int) {
	socket, endpoint, opened := paced_socket(udp_port)
	if !opened {
		return -1, 0, 0
	}
	defer net.close(socket)

	attacks, victims, syncs := 0, 0, 0
	gauged, synced, sync_out, sync_gauged := false, false, false, false
	start := time.tick_now()
	sync_asked, victims_from: time.Tick
	buf := make([]u8, dns.MAX_MESSAGE, context.temp_allocator)
	for {
		since := time.tick_since(start)
		// Every reply is in by its query plus the timeout; the slack is the
		// server's own. With no verdict, the attack's are the last.
		if synced {
			if answered + failed == VICTIMS || time.tick_since(victims_from) >= time.Duration(VICTIMS) * VICTIM_PACE + SLOW_NAME_TIMEOUT {
				break
			}
		} else if since >= time.Duration(ATTACKS) * ATTACK_PACE + SLOW_NAME + SLOW_NAME_TIMEOUT {
			break
		}
		if attacks < ATTACKS && since >= time.Duration(attacks) * ATTACK_PACE {
			query := build_query(fmt.tprintf("a%d.slow.test.", attacks), u16(dns.Type.A), id = u16(attacks))
			if _, serr := net.send_udp(socket, query, endpoint); serr != nil {
				return -1, 0, 0
			}
			attacks += 1
		}
		if !gauged {
			gauged = mock_gauged(mock)
		}
		// Paced as the attack is: a refusal comes back at once. One with no
		// answer in the timeout is lost, and another goes.
		sync_lost := sync_out && time.tick_since(sync_asked) >= SLOW_NAME_TIMEOUT
		if slow > 0 && !synced && (!sync_out || sync_lost) && time.tick_since(sync_asked) >= ATTACK_PACE {
			query := build_query(fmt.tprintf("s%d.quick.test.", syncs), u16(dns.Type.A), id = u16(SYNC_ID + syncs))
			if _, serr := net.send_udp(socket, query, endpoint); serr != nil {
				return -1, 0, 0
			}
			syncs += 1
			sync_out, sync_asked, sync_gauged = true, time.tick_now(), gauged
		}
		if synced && victims < VICTIMS && time.tick_since(victims_from) >= time.Duration(victims) * VICTIM_PACE {
			query := build_query(fmt.tprintf("v%d.quick.test.", victims), u16(dns.Type.A), id = u16(VICTIM_ID + victims))
			if _, serr := net.send_udp(socket, query, endpoint); serr != nil {
				return -1, 0, 0
			}
			victims += 1
		}
		n, _, rerr := net.recv_udp(socket, buf)
		if rerr != nil || n < dns.HEADER_SIZE {
			continue
		}
		id := int(endian.unchecked_get_u16be(buf[:n]))
		victim := id >= VICTIM_ID && id < VICTIM_ID + VICTIMS
		ok := dns.Rcode(buf[3] & 0x0f) == .No_Error
		switch {
		case victim && ok:
			answered += 1
		case victim:
			failed += 1
		case id < ATTACKS && ok:
			slow += 1
		case id == SYNC_ID + syncs - 1:
			// Refused while the gate is still judged on the replies, or asked
			// before the gauge: ask another.
			sync_out = false
			synced = ok && sync_gauged
			if synced {
				victims_from = time.tick_add(start, max(VICTIM_START, time.tick_since(start)))
			}
		}
	}
	return
}
