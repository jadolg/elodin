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
import "elodin:loop"
import "elodin:netx"
import "elodin:testkit"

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
	if serr := net.set_option(socket, .Receive_Timeout, 50 * time.Millisecond); !testing.expectf(t, serr == nil, "cannot bound the responder's reads: %v", serr) {
		net.close(socket)
		m.socket = {}
		return {}, nil, false
	}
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
fails other than by the listener's receive timeout, a signal, or a connection
reset while it queued. That timeout bounds each `accept` only so that `stop` is
seen: a connect slower than it, which a loaded machine makes, is waited for
rather than taken for no connection at all.
*/
@(private)
accept_until_stop :: proc(listener: net.TCP_Socket, stop: ^bool) -> (net.TCP_Socket, bool) {
	for !sync.atomic_load(stop) {
		client, _, err := net.accept_tcp(listener)
		if err == nil {
			return client, true
		}
		if !netx.timed_out(err) && err != .Aborted && err != .Interrupted {
			return {}, false
		}
	}
	return {}, false
}

/*
Fills `buf` from `socket`, or false once `stop` is set or a read fails other
than by the socket's receive timeout. That timeout bounds each read only so that
`stop` is seen.
*/
@(private)
read_full_until_stop :: proc(socket: net.TCP_Socket, buf: []u8, stop: ^bool) -> bool {
	got := 0
	for got < len(buf) {
		if sync.atomic_load(stop) {
			return false
		}
		n, err := net.recv_tcp(socket, buf[got:])
		if netx.timed_out(err) {
			continue
		}
		if err != nil || n <= 0 {
			return false
		}
		got += n
	}
	return true
}

/*
A query read off `socket` behind its two-byte length prefix (RFC 1035 section
4.2.2), in `allocator`: false once `stop` is set, when a read fails, or for a
length no DNS message has. Read as `read_full_until_stop` reads.
*/
@(private)
read_query_until_stop :: proc(socket: net.TCP_Socket, stop: ^bool, allocator := context.allocator) -> (query: []u8, ok: bool) {
	length_buf: [2]u8
	if !read_full_until_stop(socket, length_buf[:], stop) {
		return nil, false
	}
	length := tcp_length(length_buf[:])
	if length < dns.HEADER_SIZE || length > dns.MAX_MESSAGE {
		return nil, false
	}
	query = make([]u8, length, allocator)
	if !read_full_until_stop(socket, query, stop) {
		delete(query, allocator)
		return nil, false
	}
	return query, true
}

/*
A message read off `socket` behind its two-byte length prefix, into `buf`.
`Too_Large` for a message longer than `buf`; whatever `read_full_tcp` says when a
read fails.
*/
@(private)
read_framed_tcp :: proc(socket: net.TCP_Socket, buf: []u8) -> (msg: []u8, err: Error) {
	length_buf: [2]u8
	read_full_tcp(socket, length_buf[:]) or_return
	length := tcp_length(length_buf[:])
	if length > len(buf) {
		return nil, .Too_Large
	}
	read_full_tcp(socket, buf[:length]) or_return
	return buf[:length], .None
}

// The length a TCP message's two-byte prefix gives (RFC 1035 section 4.2.2).
@(private)
tcp_length :: proc(prefix: []u8) -> int {
	return int(prefix[0]) << 8 | int(prefix[1])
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
	return testkit.wait_until(&want, proc(w: ^Want) -> bool {return sync.atomic_load(&w.m.hits) >= w.n}, within)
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

// A DoH upstream named `name` that speaks plain HTTP over TCP to
// 127.0.0.1:`port`, so a mock can answer it without TLS.
@(private)
doh_test_upstream :: proc(t: ^testing.T, port: int, name: string) -> (u: ^Upstream, ok: bool) {
	err: Error
	u, err = make_upstream(
		config.Upstream_Spec{name = name, kind = .TCP, address = "127.0.0.1", port = port, hostname = "doh.invalid", path = "/dns-query"},
		8,
		30 * time.Second,
	)
	return u, testing.expectf(t, err == .None, "cannot make the upstream: %v", err)
}

// `wire` with its ID zeroed, the body DoH sends (RFC 8484 section 4.1).
@(private)
doh_body :: proc(wire: []u8) -> []u8 {
	body := make([]u8, len(wire), context.temp_allocator)
	copy(body, wire)
	dns.set_id_in_place(body, 0)
	return body
}

/*
Dial 127.0.0.1:`port` and make the connection `u`'s HTTP/2 one with its reader
started, as `get_h2_conn` does once ALPN says h2, minus the TLS. The reader's
reads wait at most `poll`. On failure the socket is closed, unless `u` already
owns it.
*/
@(private)
h2_test_conn :: proc(t: ^testing.T, u: ^Upstream, port: int, poll: time.Duration) -> (hc: ^H2_Conn, socket: net.TCP_Socket, ok: bool) {
	derr: Error
	socket, derr = dial_tcp_timeout(net.Endpoint{address = net.IP4_Loopback, port = port}, time.Second)
	if !testing.expectf(t, derr == .None, "cannot dial the peer: %v", derr) {
		return
	}
	if serr := net.set_option(socket, .Receive_Timeout, poll); !testing.expectf(t, serr == nil, "cannot bound the reader: %v", serr) {
		net.close(socket)
		return
	}
	sync.mutex_lock(&u.mu)
	u.proto = .H2
	hc = start_h2_conn(u, Stream{socket = socket})
	u.h2 = hc
	started := u.h2_readers > 0
	sync.mutex_unlock(&u.mu)
	if hc == nil {
		net.close(socket)
	}
	return hc, socket, testing.expect(t, hc != nil && started, "cannot start the h2 connection")
}

/*
Stop loop `l`, run on thread `th`, the way the server does (`loop.stop`, then
`loop.cancel_all`), and destroy both. True when `th` ended within `within`.
When it did not, it gets `STOP_GRACE` more before the loop is freed, so a
failing run reports rather than hangs. Past that the test fails and ends there
(`testing.fail_now`): a fiber may still be using the loop, the thread and the
caller's fixtures, and the runner keeps a stopped test's memory for it.
*/
@(private)
stop_loop_within :: proc(t: ^testing.T, l: ^loop.Loop, th: ^thread.Thread, within: time.Duration, loc := #caller_location) -> (stopped: bool) {
	STOP_GRACE :: 15 * time.Second
	Stopper :: struct {
		l:    ^loop.Loop,
		th:   ^thread.Thread,
		done: sync.Sema,
	}
	// On the heap: a waiter still blocked on `th` keeps using it after a return.
	s := new(Stopper)
	if s == nil {
		testing.fail_now(t, "no room to stop the loop", loc)
	}
	s.l, s.th = l, th
	waiter := thread.create_and_start_with_poly_data(s, proc(s: ^Stopper) {
		loop.stop(s.l)
		loop.cancel_all(s.l)
		thread.join(s.th)
		sync.sema_post(&s.done)
	})
	if waiter == nil {
		testing.fail_now(t, "cannot start the thread that stops the loop", loc)
	}
	stopped = sync.sema_wait_with_timeout(&s.done, within)
	if !stopped && !sync.sema_wait_with_timeout(&s.done, STOP_GRACE) {
		testing.fail_now(t, "the loop never stopped: a fiber is still running on it", loc)
	}
	thread.join(waiter)
	thread.destroy(waiter)
	thread.destroy(th)
	loop.destroy(l)
	free(s)
	return
}

// "example.com. A IN" under ID 0x1234, with RD set and no OPT record.
@(private)
EXAMPLE_QUERY :: []u8{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}

/*
"`name` A IN" under `id`, with RD set and, when `edns`, an OPT record offering
`dns.EDNS_UDP_SIZE`. A fixture that does not encode is a broken
test, so it panics.
*/
@(private)
example_query :: proc(id: u16, name := "example.com.", edns := true, allocator := context.temp_allocator) -> []u8 {
	q := dns.Message {
		id       = id,
		question = []dns.Question{{name = name, type = .A, class = .IN}},
	}
	q.flags.rd = true
	opt := [1]dns.Record{dns.make_opt(dns.EDNS_UDP_SIZE, false)}
	if edns {
		q.additional = opt[:]
	}
	wire, _, err := dns.encode_message(q, allocator)
	if err != .None {
		panic("cannot encode the example query")
	}
	return wire
}

// How many datagrams wait unread on `socket`, read off without waiting: what a
// silent upstream was sent. The socket is left non-blocking; -1, with the test
// failed, where it cannot be made so.
@(private)
queued_datagrams :: proc(t: ^testing.T, socket: net.UDP_Socket, loc := #caller_location) -> (n: int) {
	if !testing.expect(t, net.set_blocking(socket, false) == nil, "cannot make the socket non-blocking", loc = loc) {
		return -1
	}
	buf: [dns.MAX_UDP_SIZE]u8
	for {
		if _, _, err := net.recv_udp(socket, buf[:]); err != nil {
			return
		}
		n += 1
	}
}

/*
Set `option` on fixture socket `socket` to `value`, or fail the test and end it
there: a fixture that cannot bound its waits would hang the suite rather than
fail.
*/
@(private)
set_or_fail :: proc(t: ^testing.T, socket: net.Any_Socket, option: net.Socket_Option, value: time.Duration, loc := #caller_location) {
	if err := net.set_option(socket, option, value); err != nil {
		testing.fail_now(t, fmt.tprintf("cannot set %v on a fixture socket: %v", option, err), loc)
	}
}

/*
Bound a mock's reads on `client` to `d`, and its writes too when `send`. False
where the kernel refuses: the mock then drops the connection rather than wait
unbounded, which fails the query under test instead of hanging the suite.
*/
@(private)
mock_bound :: proc(client: net.TCP_Socket, d: time.Duration, send := false) -> bool {
	if net.set_option(client, .Receive_Timeout, d) != nil {
		return false
	}
	return !send || net.set_option(client, .Send_Timeout, d) == nil
}

// The endpoint fixture socket `socket` is bound to, or the test fails and ends
// there.
@(private)
endpoint_or_fail :: proc(t: ^testing.T, socket: net.Any_Socket, loc := #caller_location) -> net.Endpoint {
	bound, err := net.bound_endpoint(socket)
	if err != nil {
		testing.fail_now(t, fmt.tprintf("cannot read a fixture socket's port: %v", err), loc)
	}
	return bound
}

// `th`, a fixture thread just started, or the test fails and ends there: one
// that did not start would be joined as nil.
@(private)
must_start :: proc(t: ^testing.T, th: ^thread.Thread, loc := #caller_location) -> ^thread.Thread {
	if th == nil {
		testing.fail_now(t, "cannot start a fixture thread", loc)
	}
	return th
}
