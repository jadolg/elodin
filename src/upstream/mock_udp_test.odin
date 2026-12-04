package upstream

import "core:fmt"
import "core:net"
import "core:sync"
import "core:sys/linux"
import "core:testing"
import "core:thread"
import "core:time"
import "elodin:config"
import "elodin:dns"
import "elodin:netx"

/*
Bind a loopback UDP socket and report the endpoint it landed on.
*/
@(private)
bind_loopback_udp :: proc(t: ^testing.T) -> (socket: net.UDP_Socket, endpoint: net.Endpoint, ok: bool) {
	sock, serr := netx.bound_udp_socket(net.IP4_Loopback, 0)
	if serr != nil {
		testing.expectf(t, false, "cannot bind a loopback responder: %v", serr)
		return {}, {}, false
	}
	bound, berr := net.bound_endpoint(sock)
	if berr != nil {
		net.close(sock)
		testing.expectf(t, false, "cannot read the responder's port: %v", berr)
		return {}, {}, false
	}
	return sock, bound, true
}

/*
A loopback TCP listener and a UDP socket on the same port number, for an
upstream that answers on both. The port is the kernel's pick for TCP, which
says nothing about UDP: another socket on the host may already hold that UDP
port, so a pick whose UDP side is taken is dropped and another one tried.
*/
@(private)
bind_loopback_tcp_and_udp :: proc(t: ^testing.T) -> (listener: net.TCP_Socket, udp: net.UDP_Socket, port: int, ok: bool) {
	err: net.Network_Error
	for _ in 0 ..< PORT_PAIR_TRIES {
		l, lerr := net.listen_tcp(net.Endpoint{address = net.IP4_Loopback, port = 0})
		if lerr != nil {
			err = lerr
			continue
		}
		bound, berr := net.bound_endpoint(l)
		if berr != nil {
			net.close(l)
			err = berr
			continue
		}
		u, uerr := netx.bound_udp_socket(net.IP4_Loopback, bound.port)
		if uerr != nil {
			net.close(l)
			err = uerr
			continue
		}
		return l, u, bound.port, true
	}
	testing.expectf(t, false, "no loopback port free on both TCP and UDP in %d tries: %v", PORT_PAIR_TRIES, err)
	return {}, {}, 0, false
}

// How many of the kernel's TCP picks a test tries for one whose UDP number is
// free too (`bind_loopback_tcp_and_udp`, `closed_port`). A pick is lost only to
// a UDP socket something else holds on that number, so a handful is far past
// enough.
@(private)
PORT_PAIR_TRIES :: 16

/*
Bind `m.socket` on loopback, or take `held`, a socket already bound, and start
`serve` on a thread of its own. `M` is any mock with a `socket` and a `stop`
flag: the socket's receive gives up every 50ms, which is how `serve` sees
`stop`. The caller ends it with `stop_udp_mock`. On a failed start nothing is
left to stop, `held` included, and `m.socket` is not set: a zero socket is fd
0, another test's under `odin test`.
*/
@(private)
serve_udp_mock :: proc(
	t: ^testing.T,
	m: ^$M,
	serve: proc(_: ^M),
	held: Maybe(net.UDP_Socket) = nil,
) -> (
	bound: net.Endpoint,
	worker: ^thread.Thread,
	ok: bool,
) {
	socket, given := held.?
	if given {
		berr: net.Network_Error
		if bound, berr = net.bound_endpoint(socket); berr != nil {
			net.close(socket)
			testing.expectf(t, false, "cannot read the responder's port: %v", berr)
			return {}, nil, false
		}
	} else {
		socket, bound = bind_loopback_udp(t) or_return
	}
	m.socket = socket
	set_socket_timeouts(socket, 50 * time.Millisecond)
	worker = thread.create_and_start_with_poly_data(m, serve)
	if !testing.expect(t, worker != nil, "cannot start the responder") {
		net.close(socket)
		m.socket = {}
		return {}, nil, false
	}
	return bound, worker, true
}

/*
Held by every test that puts entries in the package-global bootstrap cache: one
counts the entries and destroys the cache, which another's would upset.
*/
@(private)
bootstrap_cache_owner: sync.Mutex

// `serve_udp_mock`, and a UDP upstream named `name` pointing at it.
@(private)
start_udp_mock :: proc(
	t: ^testing.T,
	m: ^$M,
	serve: proc(_: ^M),
	name := "mock",
	timeout := time.Second,
	cookies := false,
	held: Maybe(net.UDP_Socket) = nil,
) -> (
	u: ^Upstream,
	worker: ^thread.Thread,
	ok: bool,
) {
	bound: net.Endpoint
	bound, worker = serve_udp_mock(t, m, serve, held = held) or_return
	err: Error
	u, err = make_upstream(
		config.Upstream_Spec{name = name, kind = .UDP, address = "127.0.0.1", port = bound.port},
		0,
		timeout,
		context.allocator,
		cookies = cookies,
	)
	if !testing.expectf(t, err == .None, "cannot build the upstream %s: %v", name, err) {
		stop_udp_mock(m, worker)
		return nil, nil, false
	}
	return u, worker, true
}

// Ends what `serve_udp_mock` or `start_udp_mock` started, and destroys `u` if
// one is given.
@(private)
stop_udp_mock :: proc(m: ^$M, worker: ^thread.Thread, u: ^Upstream = nil) {
	sync.atomic_store(&m.stop, true)
	thread.join(worker)
	thread.destroy(worker)
	net.close(m.socket)
	if u != nil {
		destroy(u)
	}
}

/*
A UDP upstream named `name` in front of a socket bound and never read: a member
that does not answer, which is a timeout. Closed, the port would refuse (issue
#622), so the caller holds `socket` open until it is done and then closes it.
*/
@(private)
silent_upstream :: proc(
	t: ^testing.T,
	name: string,
	timeout := time.Second,
) -> (
	u: ^Upstream,
	socket: net.UDP_Socket,
	ok: bool,
) {
	bound: net.Endpoint
	socket, bound = bind_loopback_udp(t) or_return
	err: Error
	u, err = make_upstream(
		config.Upstream_Spec{name = name, kind = .UDP, address = "127.0.0.1", port = bound.port},
		0,
		timeout,
		context.allocator,
	)
	if !testing.expectf(t, err == .None, "cannot build the upstream %s: %v", name, err) {
		net.close(socket)
		return nil, {}, false
	}
	return u, socket, true
}

// Returns once `stop` is set: a mock holding its connection open until the test
// is done with it.
@(private)
hold_until_stop :: proc(stop: ^bool) {
	for !sync.atomic_load(stop) {
		time.sleep(10 * time.Millisecond) // lint:allow the flag is set by every mock's own stopper, which posts nothing to wait on
	}
}

/*
The next connection on `listener`, or false once `stop` is set or `accept`
fails other than by the listener's receive timeout. That timeout bounds each
`accept` only so that `stop` is seen: a connect slower than it, which a loaded
machine makes, is waited for rather than taken for no connection at all.
*/
@(private)
accept_until_stop :: proc(listener: net.TCP_Socket, stop: ^bool) -> (net.TCP_Socket, bool) {
	for !sync.atomic_load(stop) {
		client, _, err := net.accept_tcp(listener)
		if err == nil {
			return client, true
		}
		if !netx.timed_out(err) {
			return {}, false
		}
	}
	return {}, false
}

/*
Whether `ready(data)` holds within `within`, polled every millisecond: for a
state another thread reaches, a pool worker or a reader, that signals nothing a
test can wait on.
*/
@(private)
wait_until :: proc(data: ^$T, ready: proc(data: ^T) -> bool, within: time.Duration) -> bool {
	start := time.tick_now()
	for !ready(data) && time.tick_since(start) < within {
		time.sleep(time.Millisecond) // lint:allow the poll interval of a deadline-bounded wait
	}
	return ready(data)
}

/*
Whether `m` has counted `n` queries within `within`. A mute mock sends nothing
back, so nothing orders its count before the caller's timeout: the caller can
be done while the mock's thread has yet to read what it was sent.
*/
@(private)
await_hits :: proc(m: ^Echo_Mock, n: int, within := 5 * time.Second) -> bool {
	Want :: struct {
		m: ^Echo_Mock,
		n: int,
	}
	want := Want{m, n}
	return wait_until(&want, proc(w: ^Want) -> bool {return sync.atomic_load(&w.m.hits) >= w.n}, within)
}

// `msg` behind its two-byte length prefix (RFC 1035 section 4.2.2), in `allocator`.
@(private)
frame_tcp :: proc(msg: []u8, allocator := context.temp_allocator) -> []u8 {
	framed := make([]u8, 2 + len(msg), allocator)
	framed[0], framed[1] = u8(len(msg) >> 8), u8(len(msg))
	copy(framed[2:], msg)
	return framed
}

/*
Echo mocks started together, an upstream in front of each, the mocks set up
beforehand. `live` counts the ones that started, which are all `stop_mock_set`
stops: a zero socket is fd 0, another test's under `odin test`.
*/
@(private)
Mock_Set :: struct($N: int) {
	mocks:   [N]Echo_Mock,
	servers: [N]^Upstream,
	workers: [N]^thread.Thread,
	live:    int,
}

// Starts the first `count` mocks of `s` (every one for a negative `count`), as
// members called `name` and their index, each waited on for `timeout`.
@(private)
start_mock_set :: proc(t: ^testing.T, s: ^Mock_Set($N), name: string, timeout := time.Second, count := -1) -> bool {
	for i in 0 ..< (N if count < 0 else count) {
		u, worker, ok := start_udp_mock(t, &s.mocks[i], echo_mock_loop, fmt.tprintf("%s%d", name, i), timeout)
		if !ok {
			return false
		}
		s.servers[i] = u
		s.workers[i] = worker
		s.live = i + 1
	}
	return true
}

@(private)
stop_mock_set :: proc(s: ^Mock_Set($N)) {
	for i in 0 ..< s.live {
		stop_udp_mock(&s.mocks[i], s.workers[i], s.servers[i])
	}
}

// A failover group over `servers`, which the caller owns.
@(private)
failover_group :: proc(servers: []^Upstream, timeout := time.Second, attempts := 1) -> Group {
	return Group{servers = servers, strategy = .Failover, timeout = timeout, attempts = attempts, allocator = context.allocator}
}

// Answers every query by echoing it back as a response after `delay`, or reads
// it and says nothing when `mute` is set. Counts what it was asked either way.
@(private)
Echo_Mock :: struct {
	socket: net.UDP_Socket,
	stop:   bool,
	mute:   bool,
	delay:  time.Duration,
	// The header rcode of the echo, NOERROR unless set.
	rcode:  u8,
	hits:   int,
}

@(private)
echo_mock_loop :: proc(m: ^Echo_Mock) {
	buf: [dns.MAX_UDP_SIZE]u8
	for !sync.atomic_load(&m.stop) {
		n, client, err := net.recv_udp(m.socket, buf[:])
		if err != nil || n < dns.HEADER_SIZE {
			continue
		}
		sync.atomic_add(&m.hits, 1)
		if m.mute {
			continue
		}
		if m.delay > 0 {
			time.sleep(m.delay) // lint:allow the delay is the latency the case gives this member
		}
		buf[2] |= 0x80
		buf[3] = 0x80 | (buf[3] & 0x70) | (m.rcode & 0xf)
		_, _ = net.send_udp(m.socket, buf[:n], client) // lint:allow a lost reply is the timeout the case would see anyway
	}
}

/*
UDP `port` on loopback held, but refusing: bound, so no other socket can be
handed it while a test runs, and connected to a peer that never sends, so a
datagram from anyone else matches no socket and draws ICMP port unreachable -
the closed port, without releasing it for a parallel test to take.
*/
@(private)
refusing_udp :: proc(t: ^testing.T, port: int) -> (linux.Fd, bool) {
	fd, err := linux.socket(.INET, .DGRAM, {.CLOEXEC}, .UDP)
	if !testing.expectf(t, err == .NONE, "cannot open a udp socket: %v", err) {
		return -1, false
	}
	at := linux.Sock_Addr_In{sin_family = .INET, sin_port = u16be(u16(port)), sin_addr = {127, 0, 0, 1}}
	peer := linux.Sock_Addr_In{sin_family = .INET, sin_port = 9, sin_addr = {127, 0, 0, 1}}
	if berr := linux.bind(fd, &at); berr != .NONE {
		linux.close(fd)
		return -1, false
	}
	if cerr := linux.connect(fd, &peer); !testing.expectf(t, cerr == .NONE, "cannot connect the refusing socket: %v", cerr) {
		linux.close(fd)
		return -1, false
	}
	return fd, true
}

// A loopback port closed on UDP and on TCP, held for the test: a TCP socket
// bound and never listening answers a SYN with a RST. The caller closes both.
@(private)
Closed_Port :: struct {
	port: int,
	tcp:  linux.Fd,
	udp:  linux.Fd,
}

@(private)
closed_port :: proc(t: ^testing.T) -> (c: Closed_Port, ok: bool) {
	// The TCP port is the kernel's pick; its UDP twin is usually free too, and
	// a few picks find one that is.
	for _ in 0 ..< PORT_PAIR_TRIES {
		fd, err := linux.socket(.INET, .STREAM, {.CLOEXEC}, .TCP)
		if !testing.expectf(t, err == .NONE, "cannot open a tcp socket: %v", err) {
			return
		}
		any := linux.Sock_Addr_In{sin_family = .INET, sin_addr = {127, 0, 0, 1}}
		bound: linux.Sock_Addr_Any
		if linux.bind(fd, &any) != .NONE || linux.getsockname(fd, &bound) != .NONE {
			linux.close(fd)
			continue
		}
		port := int(bound.sin_port)
		if udp, held := refusing_udp(t, port); held {
			return Closed_Port{port = port, tcp = fd, udp = udp}, true
		}
		linux.close(fd)
	}
	testing.expect(t, false, "no loopback port is free on both TCP and UDP")
	return
}

@(private)
release_port :: proc(c: Closed_Port) {
	linux.close(c.tcp)
	linux.close(c.udp)
}
