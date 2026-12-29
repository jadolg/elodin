package server

import "core:mem"
import "core:net"
import "core:sync"
import "core:sys/linux"
import "core:testing"
import "core:time"
import "elodin:config"
import "elodin:dns"
import "elodin:netx"
import "elodin:testkit"

/*
Bound listeners read nothing until `arm_listeners` (#681): no reader, accept
loop or metrics thread runs, while the kernel queues what arrives. Once armed,
the datagram and the connection that waited are served.
*/
@(test)
test_a_bound_listener_reads_nothing_until_armed :: proc(t: ^testing.T) {
	READERS :: 2
	cfg := arming_config(READERS)

	tl: Test_Loop
	if !testing.expect(t, start_test_loop(&tl), "no loop") {
		return
	}
	s := Server {
		cfg   = &cfg,
		loops = tl.loops[:],
	}
	l: Listeners
	started := start_listeners(&s, &l)
	defer {
		stop_listeners(&l)
		stop_metrics(&l)
		stop_test_loop(&tl)
		destroy_listeners(&l)
	}
	if !testing.expect(t, started, "could not bind the listeners") {
		return
	}
	sync.mutex_lock(&l.conns.mu)
	before := len(l.conns.entries)
	sync.mutex_unlock(&l.conns.mu)
	testing.expectf(t, before == 0, "%d read or accept loops run before arming", before)
	testing.expect(t, l.metrics_thread == nil, "the metrics endpoint is served before arming")

	// A header and no question, answered FORMERR without a lookup.
	query: [dns.HEADER_SIZE]u8
	query[1] = 0x42
	client, sent := send_to_listener(t, &l, query[:])
	if !sent {
		return
	}
	defer net.close(client)
	stream, dialled := dial_listener(t, &l)
	if !dialled {
		return
	}
	defer net.close(stream)

	// The premise: the datagram is waiting in a reader's socket. The kernel
	// picks the socket, so any of them.
	if !testing.expect(t, testkit.wait_until(&l, queued_in_a_reader, 5 * time.Second), "the datagram is not waiting in a reader's socket: read before arming") {
		return
	}

	if !testing.expect(t, arm_listeners(&s, &l), "could not arm the listeners") {
		return
	}
	testing.expect_value(t, sync.atomic_load(&l.conns.permanent), READERS + 1)
	testing.expect(t, l.metrics_thread != nil, "the metrics endpoint is not served once armed")

	expect_answered(t, client, query[:])
	testing.expect(t, testkit.wait_until(&l, accepted_one, 5 * time.Second), "the queued connection was not accepted once armed")
}

// A UDP listener with `readers` readers, a TCP listener and the metrics
// endpoint, all on loopback ports of the kernel's choosing.
@(private = "file")
arming_config :: proc(readers: int) -> config.Config {
	cfg := udp_listener_config(readers)
	cfg.server.max_pending = 8
	cfg.listeners.tcp = {
		enabled = true,
		address = "127.0.0.1",
		port    = 0,
	}
	cfg.metrics.enabled = true
	cfg.metrics.address = "127.0.0.1"
	cfg.metrics.port = 0
	return cfg
}

// That `client` reads an answer to `query`, by its ID.
@(private = "file")
expect_answered :: proc(t: ^testing.T, client: net.UDP_Socket, query: []u8) {
	answer: [dns.MAX_UDP_SIZE]u8
	n, _, rerr := net.recv_udp(client, answer[:])
	if testing.expectf(t, rerr == nil && n >= dns.HEADER_SIZE, "the queued datagram was not answered once armed: n=%d %v", n, rerr) {
		got, _ := dns.peek_id(answer[:n]) // lint:allow a whole header was read, checked above
		want, _ := dns.peek_id(query) // lint:allow the query is a whole header
		testing.expect_value(t, got, want)
	}
}

// Whether a datagram waits unread in any of `l`'s readers' sockets.
@(private = "file")
queued_in_a_reader :: proc(l: ^Listeners) -> bool {
	for reader in l.udp {
		if testkit.unread_bytes(linux.Fd(reader.socket)) > 0 {
			return true
		}
	}
	return false
}

// Whether `l` holds a connection beside its permanent loops.
@(private = "file")
accepted_one :: proc(l: ^Listeners) -> bool {
	cm := &l.conns
	sync.mutex_lock(&cm.mu)
	defer sync.mutex_unlock(&cm.mu)
	return len(cm.entries) > cm.permanent
}

/*
Arming with one allocation refused, at each in turn: a refusal fails the arm and
leaves nothing that `stop_listeners` and `destroy_listeners` do not release,
and the run where nothing is refused arms every listener.
*/
@(test)
test_listeners_armed_without_memory_are_refused :: proc(t: ^testing.T) {
	READERS :: 2
	SWEEP_LIMIT :: 1_000
	cfg := arming_config(READERS)
	for at in 1 ..= SWEEP_LIMIT {
		tl: Test_Loop
		if !testing.expect(t, start_test_loop(&tl), "no loop") {
			return
		}
		s := Server {
			cfg   = &cfg,
			loops = tl.loops[:],
		}
		l: Listeners
		f := testkit.Fail_Nth{backing = context.allocator, fail_at = at, fail_for = 1}
		started := start_listeners(&s, &l)
		armed: bool
		if started {
			context.allocator = testkit.fail_nth(&f)
			armed = arm_listeners(&s, &l)
		}
		stop_listeners(&l)
		stop_metrics(&l)
		stop_test_loop(&tl)
		destroy_listeners(&l)
		if !testing.expect(t, started, "could not bind the listeners") {
			return
		}
		if f.seen < at {
			testing.expectf(t, armed, "nothing refused, and the listeners were not armed (%d allocations)", f.seen)
			// A context for each reader and the accept loop, and their entries.
			testing.expectf(t, at > READERS + 1, "arming made %d allocations, fewer than its loops", at - 1)
			return
		}
		testing.expectf(t, !armed, "allocation %d refused, and the listeners were armed", at)
	}
	testing.fail_now(t, "the listeners were never armed")
}

/*
A connection accepted with no memory for its job is closed and counted failed,
as one whose fiber cannot be started is, and the accept loop goes on. The loop
runs on an allocator that refuses only what `accept_loop` itself asks for, once
the listeners are armed: the loop's own wakeups and teardown allocate too, and
refusing those would lose the wake this test waits on.
*/
@(test)
test_a_connection_accepted_without_memory_for_its_job_is_closed :: proc(t: ^testing.T) {
	cfg := arming_config(1)
	f := Refuse_In{backing = context.allocator, procedure = "accept_loop"}
	tl: Test_Loop
	started_loop: bool
	{
		context.allocator = mem.Allocator{refuse_in_proc, &f}
		started_loop = start_test_loop(&tl)
	}
	if !testing.expect(t, started_loop, "no loop") {
		return
	}
	s := Server {
		cfg   = &cfg,
		loops = tl.loops[:],
	}
	l: Listeners
	started := start_listeners(&s, &l)
	defer {
		stop_listeners(&l)
		stop_metrics(&l)
		stop_test_loop(&tl)
		destroy_listeners(&l)
	}
	if !testing.expect(t, started, "could not bind the listeners") {
		return
	}
	if !testing.expect(t, arm_listeners(&s, &l), "could not arm the listeners") {
		return
	}
	// Once every listener's fiber has parked on its socket, the loop holds all it
	// needs to accept and allocates nothing until a connection arrives.
	if !testing.expect(t, testkit.wait_until(&l, listeners_parked, 5 * time.Second), "the listeners' fibers did not park") {
		return
	}
	sync.atomic_store(&f.armed, true)
	stream, dialled := dial_listener(t, &l)
	if !dialled {
		return
	}
	defer net.close(stream)
	if !testing.expect(t, net.set_option(stream, .Receive_Timeout, 5 * time.Second) == nil, "cannot bound the read") {
		return
	}
	buf: [16]u8
	n, rerr := net.recv_tcp(stream, buf[:])
	testing.expectf(t, n == 0 && rerr == nil, "the connection was not closed: read %d bytes, %v", n, rerr)
	testing.expect_value(t, sync.atomic_load(&s.stats.conn_failed), u64(1))
	testing.expect(t, sync.atomic_load(&f.refused) >= 1, "premise: the accept loop was refused an allocation")
}

/*
An allocator over `backing` that refuses every allocation made from inside the
procedure named `procedure`, once `armed`, and serves the rest.
*/
@(private = "file")
Refuse_In :: struct {
	backing:   mem.Allocator,
	procedure: string,
	armed:     bool,
	refused:   int,
}

@(private = "file")
refuse_in_proc :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	loc := #caller_location,
) -> (
	[]byte,
	mem.Allocator_Error,
) {
	f := cast(^Refuse_In)data
	#partial switch mode {
	case .Alloc, .Alloc_Non_Zeroed, .Resize, .Resize_Non_Zeroed:
		if sync.atomic_load(&f.armed) && loc.procedure == f.procedure {
			sync.atomic_add(&f.refused, 1)
			return nil, .Out_Of_Memory
		}
	}
	return f.backing.procedure(f.backing.data, mode, size, alignment, old_memory, old_size, loc)
}

// Whether every loop `l` started is parked, waiting on its socket.
@(private = "file")
listeners_parked :: proc(l: ^Listeners) -> bool {
	cm := &l.conns
	sync.mutex_lock(&cm.mu)
	defer sync.mutex_unlock(&cm.mu)
	if len(cm.entries) != cm.permanent || cm.permanent == 0 {
		return false
	}
	for e in cm.entries {
		if sync.atomic_load(&e.handle.fiber.state) != .Parked {
			return false
		}
	}
	return true
}

/*
Starting every listener - UDP, TCP, DoT, DoH and the metrics endpoint - with one
allocation refused, at each in turn: a refusal fails the start, or is recovered
from with every listener open, and leaves nothing that `stop_listeners` and
`destroy_listeners` do not release.
*/
@(test)
test_listeners_started_without_memory_are_refused :: proc(t: ^testing.T) {
	SWEEP_LIMIT :: 1_000
	cert, key, ok := ensure_profile_certs(t)
	if !ok {
		return
	}
	cfg := arming_config(2)
	cfg.listeners.dot = {enabled = true, address = "127.0.0.1", port = 0, cert_file = cert, key_file = key}
	cfg.listeners.doh = {enabled = true, address = "127.0.0.1", port = 0, cert_file = cert, key_file = key, path = "/dns-query"}
	for at in 1 ..= SWEEP_LIMIT {
		tl: Test_Loop
		if !testing.expect(t, start_test_loop(&tl), "no loop") {
			return
		}
		s := Server {
			cfg   = &cfg,
			loops = tl.loops[:],
		}
		l: Listeners
		f := testkit.Fail_Nth{backing = context.allocator, fail_at = at, fail_for = 1}
		started: bool
		{
			context.allocator = testkit.fail_nth(&f)
			started = start_listeners(&s, &l)
		}
		// Read before the stop closes them.
		all_open := len(l.udp) == 2 && l.tcp_open && l.dot_open && l.doh_open && l.metrics_open
		stop_listeners(&l)
		stop_metrics(&l)
		stop_test_loop(&tl)
		bound := l.udp_bound
		destroy_listeners(&l)
		expect_udp_port_released(t, bound, at)
		if f.seen < at {
			testing.expectf(t, started && all_open, "nothing refused, and the listeners did not all start (%d allocations)", f.seen)
			return
		}
		// A refusal the start recovers from, as the connection table's first
		// append does for its reserve, must leave every listener open.
		testing.expectf(t, !started || all_open, "allocation %d refused, and the listeners started without all of them", at)
	}
	testing.fail_now(t, "the listeners never started")
}

/*
The readers' sockets are listed in the scratch before they are published. With
no scratch memory for that list, the start fails with every socket it bound
closed, rather than starting with fewer readers than the file asked for.
Refused only inside `start_udp`, so nothing else the start writes in the
scratch can fail it first and hide a list that stayed short.
*/
@(test)
test_udp_readers_listed_without_scratch_memory_are_refused :: proc(t: ^testing.T) {
	cfg := arming_config(2)
	tl: Test_Loop
	if !testing.expect(t, start_test_loop(&tl), "no loop") {
		return
	}
	s := Server {
		cfg   = &cfg,
		loops = tl.loops[:],
	}
	l: Listeners
	f := Refuse_In{backing = context.temp_allocator, procedure = "start_udp", armed = true}
	started: bool
	{
		context.temp_allocator = mem.Allocator{refuse_in_proc, &f}
		started = start_listeners(&s, &l)
	}
	readers := len(l.udp)
	stop_listeners(&l)
	stop_metrics(&l)
	stop_test_loop(&tl)
	destroy_listeners(&l)
	testing.expect(t, f.refused >= 1, "premise: start_udp asked the scratch for nothing")
	testing.expectf(t, !started, "the listeners started with %d of 2 UDP readers", readers)
}

/*
After the listeners are torn down, the UDP port their readers bound can be bound
again: a reader socket a failed start forgot to close would still hold it. The
probe binds without `SO_REUSEPORT`, so any socket left on the port refuses it.
*/
@(private = "file")
expect_udp_port_released :: proc(t: ^testing.T, bound: net.Endpoint, at: int, loc := #caller_location) {
	if bound.port == 0 {
		return
	}
	probe, err := netx.bound_udp_socket(bound.address, bound.port)
	if !testing.expectf(t, err == nil, "allocation %d refused, and a UDP reader was left holding port %d (%v)", at, bound.port, err, loc = loc) {
		return
	}
	net.close(probe)
}
