package itest

import "base:runtime"
import "core:fmt"
import "core:net"
import "core:slice"
import "core:sync"
import "core:thread"
import "core:time"
import "elodin:dns"
import "elodin:metrics"
import "elodin:netx"
import "elodin:tlsx"

/*
A scriptable upstream resolver for the integration tests.

Pointing elodin at real public resolvers would make the suite slow, flaky and
dependent on someone else's uptime. This mock answers on UDP, TCP and optionally
TLS from a table of rules, so every behaviour under test — a timeout, a
truncated UDP reply, a delayed answer — is produced on demand instead of waited
for.
*/

Mock_Behaviour :: enum u8 {
	// Reply with `payload`, transaction ID patched to match the query.
	Reply,
	// Never answer. Used to exercise timeouts and failover.
	Silent,
	// Wait `delay` before replying. Used to exercise racing.
	Delayed,
	// Reply with TC=1 and no records over UDP, in full over TCP. This is what
	// a real resolver does when an answer will not fit in a datagram. `delay`
	// holds each TCP answer, and a connection is answered one query at a time,
	// so it is also a stream that carries so many answers a second.
	Truncate_UDP,
	// Reply with the given rcode and no records.
	Rcode_Only,
	// Synthesise an A answer for whatever name was asked, using `addr`.
	// A fixed payload cannot be used as a catch-all: elodin checks that a
	// reply's question matches the query it sent, so a canned answer for one
	// name is correctly rejected when a different name was asked.
	Synth_A,
	// Answer from the parity check's synthetic zone: any name, any type,
	// deterministically. See parity_mock.odin.
	Parity,
	// The same, with the wide scenarios' shapes. See parity_wide.odin.
	Parity_Wide,
}

Mock_Cookies :: enum u8 {
	// Ignore COOKIE options entirely, the way a server that predates RFC 7873
	// would.
	Off,
	// Echo the client cookie with a server cookie behind it.
	Echo,
	// The same, but refuse to answer anything until the query shows the server
	// cookie this mock issued.
	Require,
	// Answer BADCOOKIE to every UDP query, server cookie or not, and answer
	// over TCP: an anycast node holding a secret other than the one that
	// issued the cookie (RFC 7873 section 5.3).
	Refuse_Udp,
}

Mock_Rule :: struct {
	// Empty matches any name; otherwise compared case-insensitively with the
	// trailing dot included.
	qname:     string,
	// 0 matches any type.
	qtype:     u16,
	behaviour: Mock_Behaviour,
	payload:   []u8,
	delay:     time.Duration,
	rcode:     dns.Rcode,
	addr:      [4]u8,
	ttl:       u32,
}

Mock :: struct {
	name:        string,
	port:        int,
	rules:       [dynamic]Mock_Rule,
	// Answer used when no rule matches.
	fallback:    Mock_Rule,

	udp_socket:  net.UDP_Socket,
	tcp_socket:  net.TCP_Socket,
	tls_ctx:     ^tlsx.Context,
	threads:     [dynamic]^thread.Thread,
	stop:        bool,

	// When set, a connection is closed after this much idle time, the way a
	// public DoT resolver drops connections a client has stopped using.
	idle_close:  time.Duration,
	// Connections `idle_close` has closed, counted once each is closed. Bumped
	// under `mu` with a broadcast on `changed`, so `mock_wait_until` sees it;
	// read atomically outside it.
	idle_closes: int,

	// How this mock treats DNS cookies (RFC 7873).
	cookies:     Mock_Cookies,

	/*
	Set to stop answering anything, leaving the sockets open.

	`mock_silent` says so up front, for a mock that was never going to answer.
	This is the same thing decided part-way through a case: a mock that filled
	the cache and then went away, which is the outage `cache.serve_stale`
	exists for. Closing the sockets instead would not do it - a datagram to a
	port nobody is listening on draws an ICMP refusal and the exchange fails at
	once, which is the *fast* failure, not the blackhole.

	Atomic because the serving threads are already running by the time a case
	reaches for it.
	*/
	gone_silent: bool,

	/*
	Set to answer every TLS connection with a handshake that never finishes: a
	record header announcing a 512-byte message, then one byte of it every
	`DRIP_HANDSHAKE_INTERVAL`, each well inside any read timeout. `dripped`
	counts the bytes, so a case can see the trickle was still going when it
	got its answer.
	*/
	drip_handshake: bool,
	dripped:        int,

	/*
	Set to hold every delayed UDP reply until this many are waiting, then send
	them all at once, in place of their rule's delay: a barrier, so a case can
	ask whether queries were in flight at once without timing them. `held`
	counts the replies held, up to `hold_until`, and reaching it is the event
	the case reads; a reply after that keeps its rule's delay. Atomic, both:
	set once the server under test is up, so its startup probes are not held.
	`mock_release_hold` sends what is held without waiting for the count.
	*/
	hold_until:  int,
	held:        int,
	/*
	Set to answer a `Delayed` rule over TCP and TLS out of order, as RFC 7766
	section 7 lets a server: the reply waits on its connection while the
	queries behind it are answered. Unset, a connection answers one query at a
	time, so a delay holds up everything behind it. `idle_close` still counts
	from the last query: a connection holding a reply is not closed, but closes
	as soon as its last held reply has gone if that is past the deadline.
	*/
	tcp_out_of_order: bool,
	// Threads the mock could not start, each handled on the thread that asked.
	failed_starts: int,

	mu:          sync.Mutex,
	// Broadcast whenever a query arrives, a reply is held or an idle connection
	// is closed; see `mock_wait_until`.
	changed:     sync.Cond,
	udp_queries: int,
	// `udp_queries` when the hold was set, so a report counts only what came after.
	udp_before_hold: int,
	tcp_queries: int,
	tls_queries: int,
	// The most recent query as it arrived, so tests can assert on what elodin
	// actually forwarded rather than only on what came back.
	last_query:  []u8,
	// The most recent query of each type, by its QTYPE, for a case that needs
	// one that a later query of another type would have replaced.
	last_of_type: map[u16][]u8,
	replies:     Reply_Log,
}

/*
The most recent reply a mock sent, as it went out, and how many have gone out
since the last reset; under the owning mock's lock. The parity check holds
elodin's answer against these bytes, so it needs them exactly as the mock wrote
them - not as anything downstream re-encoded them - and needs the count to know
that one client query really did cause one upstream exchange.
*/
Reply_Log :: struct {
	last:  []u8,
	count: int,
	// Copies of the last `REPLY_LOG_KEPT` replies since the reset, oldest first,
	// for a check on one question that another question's reply may land after.
	kept:  [dynamic][]u8,
}

// Enough for an ask's own replies and a datagram's retry over TCP, with room
// for a background lookup's beside them. An answer with this many replies behind
// it is no longer kept, which the undrained diagnostic shows as a count past it.
REPLY_LOG_KEPT :: 8

// Keep a copy of `reply` as the last one sent, and count it.
@(private)
reply_log_record :: proc(l: ^Reply_Log, reply: []u8) {
	delete(l.last)
	l.last = make([]u8, len(reply))
	copy(l.last, reply)
	l.count += 1
	if len(l.kept) == REPLY_LOG_KEPT {
		delete(l.kept[0])
		ordered_remove(&l.kept, 0)
	}
	kept := make([]u8, len(reply))
	copy(kept, reply)
	append(&l.kept, kept)
}

// Start the count again from zero, and forget the kept replies, so none from
// before the reset is read as an answer after it. The last reply stays to be read.
@(private)
reply_log_reset :: proc(l: ^Reply_Log) {
	l.count = 0
	for kept in l.kept {
		delete(kept)
	}
	clear(&l.kept)
}

@(private)
reply_log_destroy :: proc(l: ^Reply_Log) {
	reply_log_reset(l)
	delete(l.kept)
	delete(l.last)
}

// Copies of the replies `reply_log_record` kept since the reset, oldest first.
@(private)
reply_log_kept :: proc(l: ^Reply_Log, allocator: runtime.Allocator) -> [][]u8 {
	out := make([][]u8, len(l.kept), allocator)
	for kept, i in l.kept {
		out[i] = make([]u8, len(kept), allocator)
		copy(out[i], kept)
	}
	return out
}

// A copy of the last reply, nil where none has gone out, and the count.
@(private)
reply_log_read :: proc(l: ^Reply_Log, allocator: runtime.Allocator) -> (reply: []u8, count: int) {
	if l.last == nil {
		return nil, l.count
	}
	out := make([]u8, len(l.last), allocator)
	copy(out, l.last)
	return out, l.count
}

@(private = "file")
MOCK_UDP_RCVBUF :: 1 << 20

/*
The room a mock's UDP socket gets on this machine, from a throwaway socket
asking for what `mock_start` asks for. A case that needs a burst to fit can
check it before relying on it, since the kernel's cap is not ours to set.
*/
mock_udp_room :: proc() -> int {
	s, err := net.make_unbound_udp_socket(.IP4)
	if err != nil {
		return 0
	}
	defer net.close(s)
	return netx.set_receive_buffer(s, MOCK_UDP_RCVBUF)
}

mock_make :: proc(name: string, port: int) -> ^Mock {
	m := new(Mock)
	m.name = name
	m.port = port
	m.rules = make([dynamic]Mock_Rule, 0, 8)
	m.threads = make([dynamic]^thread.Thread, 0, 4)
	m.fallback = Mock_Rule {
		behaviour = .Rcode_Only,
		rcode     = .NX_Domain,
	}
	return m
}

mock_reply :: proc(m: ^Mock, qname: string, qtype: u16, payload: []u8) {
	append(&m.rules, Mock_Rule{qname = qname, qtype = qtype, behaviour = .Reply, payload = payload})
}

// One name and type answered with a bare rcode, everything else left to the
// rules and the fallback around it. `mock_make`'s fallback is NXDOMAIN for the
// whole mock; this is for a mock that answers normally apart from one question.
mock_rcode :: proc(m: ^Mock, qname: string, qtype: u16, rcode: dns.Rcode) {
	append(&m.rules, Mock_Rule{qname = qname, qtype = qtype, behaviour = .Rcode_Only, rcode = rcode})
}

mock_silent :: proc(m: ^Mock) {
	m.fallback = Mock_Rule {
		behaviour = .Silent,
	}
}

// Stop answering from here on, without closing anything. See `Mock.gone_silent`.
mock_go_silent :: proc(m: ^Mock) {
	sync.atomic_store(&m.gone_silent, true)
}

// One name and type answered with `payload` after `delay`.
mock_delay :: proc(m: ^Mock, qname: string, qtype: u16, delay: time.Duration, payload: []u8) {
	append(&m.rules, Mock_Rule{qname = qname, qtype = qtype, behaviour = .Delayed, delay = delay, payload = payload})
}

mock_delay_all :: proc(m: ^Mock, delay: time.Duration, payload: []u8) {
	m.fallback = Mock_Rule {
		behaviour = .Delayed,
		delay     = delay,
		payload   = payload,
	}
}

// A `Delayed` answer over TCP or TLS holds up no other. See `Mock.tcp_out_of_order`.
mock_tcp_out_of_order :: proc(m: ^Mock) {
	m.tcp_out_of_order = true
}

// From here on, hold delayed UDP replies until `n` are waiting. See `Mock.hold_until`.
mock_hold_until :: proc(m: ^Mock, n: int) {
	sync.mutex_lock(&m.mu)
	m.udp_before_hold = m.udp_queries
	sync.mutex_unlock(&m.mu)
	sync.atomic_store(&m.hold_until, n)
}

// Send every held reply now and hold no more, whatever the count. See `Mock.hold_until`.
mock_release_hold :: proc(m: ^Mock) {
	sync.atomic_store(&m.hold_until, 0)
}

/*
What the mock can say about a hold left short, so a failure names its cause:
which mock, UDP queries received since the hold was set, those the kernel
dropped on its socket for want of room since the socket opened, and threads it
could not start.
*/
mock_hold_report :: proc(m: ^Mock) -> string {
	sync.mutex_lock(&m.mu)
	received := m.udp_queries - m.udp_before_hold
	sync.mutex_unlock(&m.mu)
	drops, known := mock_drops(m)
	// Unknown rather than 0 when the kernel would not say, so it is not read as none.
	dropped := fmt.tprint(drops) if known else "unknown"
	return fmt.tprintf(
		"mock %s held %d, received %d since the hold, dropped at its socket %s since it opened, failed thread starts %d",
		m.name,
		mock_held(m),
		received,
		dropped,
		sync.atomic_load(&m.failed_starts),
	)
}

// How many delayed replies have been held.
mock_held :: proc(m: ^Mock) -> int {
	return sync.atomic_load(&m.held)
}

mock_reply_all :: proc(m: ^Mock, payload: []u8) {
	m.fallback = Mock_Rule {
		behaviour = .Reply,
		payload   = payload,
	}
}

// Answer any name with an A record pointing at `addr`.
mock_synth_all :: proc(m: ^Mock, addr: [4]u8, ttl: u32 = 60) {
	m.fallback = Mock_Rule {
		behaviour = .Synth_A,
		addr      = addr,
		ttl       = ttl,
	}
}

mock_synth :: proc(m: ^Mock, qname: string, qtype: u16, addr: [4]u8, ttl: u32 = 60) {
	append(
		&m.rules,
		Mock_Rule{qname = qname, qtype = qtype, behaviour = .Synth_A, addr = addr, ttl = ttl},
	)
}

mock_truncate_udp :: proc(m: ^Mock, qname: string, qtype: u16, payload: []u8, tcp_delay := time.Duration(0)) {
	append(
		&m.rules,
		Mock_Rule{qname = qname, qtype = qtype, behaviour = .Truncate_UDP, payload = payload, delay = tcp_delay},
	)
}

mock_counts :: proc(m: ^Mock) -> (udp, tcp, tls: int) {
	sync.mutex_lock(&m.mu)
	defer sync.mutex_unlock(&m.mu)
	return m.udp_queries, m.tcp_queries, m.tls_queries
}

/*
Wait until `m` holds `want` replies, the queries coming from `srv`; false once
`stop_waiting(srv)` says to stop. No deadline of its own, as for `wait_started`.

With no server the queries are the case's own, sent once to a mock of its own,
so the wait also ends - false - once one of them is gone for good: dropped at the
mock's socket, or left without the thread that would have held it. A server's
query can be sent again, so those are waited out.
*/
wait_held :: proc(m: ^Mock, want: int, srv: ^Server = nil) -> bool {
	held :: proc(m: ^Mock, want: int) -> bool {return sync.atomic_load(&m.held) >= want}
	hang := wait_on(srv)
	for !mock_wait_until(m, held, want, POLL_INTERVAL) {
		if srv == nil && mock_lost(m) || stop_waiting(hang) {
			return mock_held(m) >= want
		}
	}
	return true
}

// Whether a query sent to `m` since it opened has gone unseen: dropped at its
// socket, or left without the thread that would have held it.
@(private = "file")
mock_lost :: proc(m: ^Mock) -> bool {
	drops, known := mock_drops(m)
	return sync.atomic_load(&m.failed_starts) > 0 || known && drops > 0
}

// The datagrams `m`'s UDP socket has dropped since it opened; `known` is false
// where the kernel does not say.
@(private = "file")
mock_drops :: proc(m: ^Mock) -> (n: u64, known: bool) {
	return metrics.socket_drops(int(m.udp_socket))
}

// Whether `m` has received more than `count` queries over any transport; for
// `mock_wait_until`, under `m.mu`.
asked_more_than :: proc(m: ^Mock, count: int) -> bool {
	return m.udp_queries + m.tcp_queries + m.tls_queries > count
}

mock_total :: proc(m: ^Mock) -> int {
	u, t, s := mock_counts(m)
	return u + t + s
}

mock_reset_counts :: proc(m: ^Mock) {
	sync.mutex_lock(&m.mu)
	defer sync.mutex_unlock(&m.mu)
	m.udp_queries, m.tcp_queries, m.tls_queries = 0, 0, 0
	for _, q in m.last_of_type {
		delete(q)
	}
	clear(&m.last_of_type)
}

// Close connections that have been idle this long, so a pooled connection goes
// stale exactly as it would against a real server.
mock_close_idle_after :: proc(m: ^Mock, d: time.Duration) {
	m.idle_close = d
}

// Wait until `idle_close` has closed `want` connections in all, as `mock_wait_for` does.
mock_wait_idle_closes :: proc(m: ^Mock, want: int, srv: ^Server) -> bool {
	return mock_wait_for(m, proc(m: ^Mock, want: int) -> bool {return m.idle_closes >= want}, want, srv)
}

// A copy of the last query the mock received, or nil if it has had none.
mock_last_query :: proc(m: ^Mock, allocator := context.temp_allocator) -> []u8 {
	sync.mutex_lock(&m.mu)
	defer sync.mutex_unlock(&m.mu)
	if m.last_query == nil {
		return nil
	}
	out := make([]u8, len(m.last_query), allocator)
	copy(out, m.last_query)
	return out
}

// Unlike `record_query` this takes the lock itself: replies are built on the
// delayed-reply thread and on every connection thread, none of which is holding
// it.
@(private)
record_reply :: proc(m: ^Mock, reply: []u8) {
	sync.mutex_lock(&m.mu)
	defer sync.mutex_unlock(&m.mu)
	reply_log_record(&m.replies, reply)
}

// A copy of the last reply the mock sent, or nil if it has sent none.
mock_last_reply :: proc(m: ^Mock, allocator := context.temp_allocator) -> (reply: []u8, count: int) {
	sync.mutex_lock(&m.mu)
	defer sync.mutex_unlock(&m.mu)
	return reply_log_read(&m.replies, allocator)
}

// Answer anything from the parity check's synthetic zone.
mock_parity_all :: proc(m: ^Mock, wide := false) {
	m.fallback = Mock_Rule {
		behaviour = .Parity_Wide if wide else .Parity,
	}
}

mock_reset_replies :: proc(m: ^Mock) {
	sync.mutex_lock(&m.mu)
	defer sync.mutex_unlock(&m.mu)
	reply_log_reset(&m.replies)
}

// The last replies the mock sent since the reset; see `Reply_Log.kept`.
mock_kept_replies :: proc(m: ^Mock, allocator := context.temp_allocator) -> [][]u8 {
	sync.mutex_lock(&m.mu)
	defer sync.mutex_unlock(&m.mu)
	return reply_log_kept(&m.replies, allocator)
}

@(private)
record_query :: proc(m: ^Mock, query: []u8) {
	// Called with m.mu already held.
	if m.last_query != nil {
		delete(m.last_query)
	}
	m.last_query = make([]u8, len(query))
	copy(m.last_query, query)
	if q, derr := dns.decode_message(query, context.temp_allocator); derr == .None && len(q.question) == 1 {
		qtype := u16(q.question[0].type)
		if old, had := m.last_of_type[qtype]; had {
			delete(old)
		}
		m.last_of_type[qtype] = slice.clone(query)
	}
	sync.cond_broadcast(&m.changed)
}

// A copy of the last query of `qtype` the mock received, or nil if none came.
mock_last_query_of :: proc(m: ^Mock, qtype: u16, allocator := context.temp_allocator) -> []u8 {
	sync.mutex_lock(&m.mu)
	defer sync.mutex_unlock(&m.mu)
	q, had := m.last_of_type[qtype]
	if !had {
		return nil
	}
	return slice.clone(q, allocator)
}

// Whether a query of type `qtype` has arrived, for `mock_wait_until`.
mock_saw_type :: proc(m: ^Mock, qtype: int) -> bool {
	return u16(qtype) in m.last_of_type
}

/*
Wait until `ready(m, want)` holds, rechecked each time a query arrives, a reply
is held or an idle connection is closed; false once `stop_waiting(srv)` says to
stop, `srv` being the server that should be asking. No deadline of its own, as
for `wait_started`. `ready` runs under `m.mu`, so it reads the counts directly.
*/
mock_wait_for :: proc(m: ^Mock, ready: proc(m: ^Mock, want: int) -> bool, want: int, srv: ^Server) -> bool {
	hang := wait_on(srv)
	for !mock_wait_until(m, ready, want, POLL_INTERVAL) {
		if stop_waiting(hang) {
			return false
		}
	}
	return true
}

/*
`mock_wait_for` for at most `timeout`; true when it held in time. For a case
whose claim is that something does not happen, or not before a time it is
about, and for the rechecks in `wait_held`.
*/
mock_wait_until :: proc(m: ^Mock, ready: proc(m: ^Mock, want: int) -> bool, want: int, timeout: time.Duration) -> bool {
	deadline := time.tick_add(time.tick_now(), timeout)
	sync.mutex_lock(&m.mu)
	defer sync.mutex_unlock(&m.mu)
	for !ready(m, want) {
		left := time.tick_diff(time.tick_now(), deadline)
		if left <= 0 || !sync.cond_wait_with_timeout(&m.changed, &m.mu, left) {
			return ready(m, want)
		}
	}
	return true
}

/*
How long a blocking recv or accept waits before looping.

Closing a socket does not wake a thread already blocked in recvfrom() or
accept() on Linux, so shutdown would deadlock waiting to join them. A receive
timeout gives every loop a regular chance to notice the stop flag.
*/
POLL_INTERVAL :: 200 * time.Millisecond

// How late a `tcp_out_of_order` connection may send a held reply to a peer that
// asks nothing more.
@(private = "file")
OUT_OF_ORDER_POLL :: 5 * time.Millisecond

/*
What a TLS handshake on one of these mocks may take in total.

`tlsx.server_handshake` bounds the whole handshake by the socket's receive
timeout rather than each read of it, so `POLL_INTERVAL` there would be a
handshake budget of 200ms from before the ClientHello arrives - and a loopback
handshake that crosses it on a loaded box, under AddressSanitizer or beside the
rest of the suite, fails as a timeout and reads as the upstream being broken.
A handshake cannot look at `Mock.stop` - it is inside OpenSSL and `poll` - so
this is also how long `mock_stop` may wait to join a thread whose peer went quiet
mid-handshake. That is what keeps it to a second rather than the ten a connection
gets: a loopback handshake is a few milliseconds even under AddressSanitizer, so
a second is two orders of magnitude of headroom, and a second is also the whole
of the delay it can cost a teardown. Put back to `POLL_INTERVAL` once the
handshake is done, so the reads after it keep noticing the stop flag at the old
cadence.
*/
HANDSHAKE_TIMEOUT :: 1 * time.Second

// `cert_file`/`key_file` turn on a TLS listener on the same port for DoT.
mock_start :: proc(m: ^Mock, cert_file := "", key_file := "") -> bool {
	if cert_file != "" {
		ctx, err := tlsx.server_context(cert_file, key_file, []string{"dot"})
		if err != .None {
			return false
		}

		sock, lerr := net.listen_tcp(net.Endpoint{address = net.IP4_Loopback, port = m.port})
		if lerr != nil {
			tlsx.context_destroy(ctx)
			return false
		}
		if net.set_option(sock, .Receive_Timeout, POLL_INTERVAL) != nil {
			net.close(sock)
			tlsx.context_destroy(ctx)
			return false
		}
		m.tls_ctx = ctx
		m.tcp_socket = sock
		if !track_thread(&m.mu, &m.threads, thread.create_and_start_with_poly_data(m, mock_tls_loop)) {
			m.tls_ctx = nil
			m.tcp_socket = 0
			net.close(sock)
			tlsx.context_destroy(ctx)
			return false
		}
		return true
	}

	udp, uerr := netx.bound_udp_socket(net.IP4_Loopback, m.port)
	if uerr != nil {
		return false
	}
	tcp, terr := net.listen_tcp(net.Endpoint{address = net.IP4_Loopback, port = m.port})
	if terr != nil {
		net.close(udp)
		return false
	}
	/*
	Room for a whole burst of small datagrams, about 1 KiB each on the receive
	queue, so a case's burst is not dropped while the read loop is off the CPU
	(#568). The kernel caps it at `net.core.rmem_max`, and `mock_hold_report`
	names what was dropped.
	*/
	_ = netx.set_receive_buffer(udp, MOCK_UDP_RCVBUF) // lint:allow `mock_udp_room` is what reports the room granted
	if net.set_option(udp, .Receive_Timeout, POLL_INTERVAL) != nil || net.set_option(tcp, .Receive_Timeout, POLL_INTERVAL) != nil {
		net.close(udp)
		net.close(tcp)
		return false
	}
	// Set only once both are open: `mock_stop` closes what is here, and a
	// number closed by a failed start may by then be another socket's.
	m.udp_socket = udp
	m.tcp_socket = tcp

	if !track_thread(&m.mu, &m.threads, thread.create_and_start_with_poly_data(m, mock_udp_loop)) ||
	   !track_thread(&m.mu, &m.threads, thread.create_and_start_with_poly_data(m, mock_tcp_loop)) {
		// A loop that did start is told to go and joined first, so the sockets
		// close under nothing that is still reading them: the loops read
		// `m.udp_socket` and `m.tcp_socket` each turn, and wake within
		// POLL_INTERVAL to see the flag.
		sync.atomic_store(&m.stop, true)
		join_threads(&m.mu, &m.threads)
		net.close(udp)
		net.close(tcp)
		m.udp_socket = 0
		m.tcp_socket = 0
		return false
	}
	return true
}

mock_stop :: proc(m: ^Mock) {
	sync.atomic_store(&m.stop, true)
	// Joined before the close: a loop still running could otherwise read, or a
	// delayed reply write, a descriptor number another socket has since been given.
	join_threads(&m.mu, &m.threads)
	if m.udp_socket != 0 {
		net.close(m.udp_socket)
	}
	if m.tcp_socket != 0 {
		net.close(m.tcp_socket)
	}
	delete(m.threads)
	delete(m.rules)
	if m.last_query != nil {
		delete(m.last_query)
	}
	for _, q in m.last_of_type {
		delete(q)
	}
	delete(m.last_of_type)
	reply_log_destroy(&m.replies)
	tlsx.context_destroy(m.tls_ctx)
	free(m)
}

/*
Join and destroy every thread on `threads`, the three mocks' stop step.

Connection threads add themselves to the list while running, so it is taken
under `mu` and the snapshot joined, until a pass finds it empty; anything
started after the stop flag is set sees it at once. `threads` is left empty
and allocated, for the caller to delete with the rest of its mock.
*/
@(private)
join_threads :: proc(mu: ^sync.Mutex, threads: ^[dynamic]^thread.Thread) {
	for {
		sync.mutex_lock(mu)
		pending := threads^
		threads^ = make([dynamic]^thread.Thread, 0, 4)
		sync.mutex_unlock(mu)

		if len(pending) == 0 {
			delete(pending)
			return
		}
		for t in pending {
			thread.join(t)
			thread.destroy(t)
		}
		delete(pending)
	}
}

/*
Keep `t` for the stop to join. False, and nothing kept, when it is nil - a
thread that could not start: `thread.join` on nil would crash the stop.
*/
@(private)
track_thread :: proc(mu: ^sync.Mutex, threads: ^[dynamic]^thread.Thread, t: ^thread.Thread) -> bool {
	if t == nil {
		return false
	}
	sync.mutex_lock(mu)
	append(threads, t)
	sync.mutex_unlock(mu)
	return true
}

@(private = "file")
match_rule :: proc(m: ^Mock, query: []u8) -> Mock_Rule {
	// Ahead of the rules and the fallback both: a mock that has gone silent
	// answers nothing, whatever was scripted for the name.
	if sync.atomic_load(&m.gone_silent) {
		return Mock_Rule{behaviour = .Silent}
	}
	q, ok := dns.peek_question(query, context.temp_allocator)
	if !ok {
		return m.fallback
	}
	for rule in m.rules {
		if rule.qname != "" && !dns.name_equal_fold(rule.qname, q.name) {
			continue
		}
		if rule.qtype != 0 && rule.qtype != u16(q.type) {
			continue
		}
		return rule
	}
	return m.fallback
}

/*
Turn a matched rule into the bytes to send back.

`ok` is false when the rule says to stay quiet. `over_tcp` selects the full
answer for a Truncate_UDP rule.
*/
@(private = "file")
build_reply :: proc(
	m: ^Mock,
	query: []u8,
	rule: Mock_Rule,
	over_tcp: bool,
	allocator := context.allocator,
) -> (
	reply: []u8,
	ok: bool,
) {
	defer if ok {
		record_reply(m, reply)
	}
	if m.cookies == .Off {
		return build_answer(query, rule, over_tcp, allocator)
	}
	sent, has_cookie := query_cookie(query)
	if !has_cookie {
		// A client that sends no cookie gets none back (RFC 7873 section 5.2.1).
		return build_answer(query, rule, over_tcp, allocator)
	}
	// Nothing but the cookie is looked at until the cookie is right.
	if (m.cookies == .Require && !cookie_is_ours(sent)) || (m.cookies == .Refuse_Udp && !over_tcp) {
		return with_cookie(sent, build_rcode_reply(query, .Bad_Cookie, allocator), allocator), true
	}
	answer := build_answer(query, rule, over_tcp, allocator) or_return
	return with_cookie(sent, answer, allocator), true
}

// The server cookie this mock hands out; fixed, so a test can recognise it.
MOCK_SERVER_COOKIE := []u8{0xc0, 0x0c, 0x1e, 0x5e, 0x5e, 0x1e, 0x0c, 0xc0}

@(private = "file")
query_cookie :: proc(query: []u8) -> (cookie: []u8, found: bool) {
	msg, err := dns.decode_message(query, context.temp_allocator)
	if err != .None {
		return nil, false
	}
	return dns.find_edns_option(msg, .Cookie)
}

@(private = "file")
cookie_is_ours :: proc(sent: []u8) -> bool {
	if len(sent) != dns.COOKIE_CLIENT_LEN + len(MOCK_SERVER_COOKIE) {
		return false
	}
	for b, i in MOCK_SERVER_COOKIE {
		if sent[dns.COOKIE_CLIENT_LEN + i] != b {
			return false
		}
	}
	return true
}

// Echo the client half back with this mock's server cookie behind it.
@(private = "file")
with_cookie :: proc(sent: []u8, reply: []u8, allocator := context.allocator) -> []u8 {
	option := make([]u8, dns.COOKIE_CLIENT_LEN + len(MOCK_SERVER_COOKIE), context.temp_allocator)
	copy(option[:dns.COOKIE_CLIENT_LEN], sent[:min(dns.COOKIE_CLIENT_LEN, len(sent))])
	copy(option[dns.COOKIE_CLIENT_LEN:], MOCK_SERVER_COOKIE)
	out, ok := dns.ensure_edns_option(reply, .Cookie, option, dns.EDNS_UDP_SIZE, allocator)
	if !ok {
		return reply
	}
	return out
}

@(private = "file")
build_answer :: proc(
	query: []u8,
	rule: Mock_Rule,
	over_tcp: bool,
	allocator := context.allocator,
) -> (
	reply: []u8,
	ok: bool,
) {
	switch rule.behaviour {
	case .Silent:
		return nil, false

	case .Delayed:
		time.sleep(rule.delay)
		if rule.payload == nil {
			return build_rcode_reply(query, .No_Error, allocator), true
		}
		out := clone_with_id(rule.payload, query, allocator)
		return out, true

	case .Reply:
		if rule.payload == nil {
			return build_rcode_reply(query, .No_Error, allocator), true
		}
		return clone_with_id(rule.payload, query, allocator), true

	case .Rcode_Only:
		return build_rcode_reply(query, rule.rcode, allocator), true

	case .Synth_A:
		return build_synth_a(query, rule.addr, rule.ttl, allocator), true

	case .Parity, .Parity_Wide:
		return parity_synth_reply(query, over_tcp, allocator, wide = rule.behaviour == .Parity_Wide), true

	case .Truncate_UDP:
		if over_tcp {
			time.sleep(rule.delay)
			// Without a payload, any name: an empty answer to whatever was asked.
			if rule.payload == nil {
				return build_rcode_reply(query, .No_Error, allocator), true
			}
			return clone_with_id(rule.payload, query, allocator), true
		}
		out := build_rcode_reply(query, .No_Error, allocator)
		// Set TC on the header we just produced.
		out[2] |= 0x02
		return out, true
	}
	return nil, false
}

// A copy of `payload` with its transaction ID set to `query`'s.
@(private)
clone_with_id :: proc(payload: []u8, query: []u8, allocator := context.allocator) -> []u8 {
	out := make([]u8, len(payload), allocator)
	copy(out, payload)
	if len(query) >= 2 && len(out) >= 2 {
		out[0], out[1] = query[0], query[1]
	}
	return out
}

// An A answer for whatever name the query asked about.
@(private = "file")
build_synth_a :: proc(query: []u8, addr: [4]u8, ttl: u32, allocator := context.allocator) -> []u8 {
	msg, err := dns.decode_message(query, context.temp_allocator)
	if err != .None || len(msg.question) == 0 {
		return build_rcode_reply(query, .Serv_Fail, allocator)
	}
	q := msg.question[0]

	resp := dns.make_response(msg, .No_Error, context.temp_allocator)
	if q.type == .A || q.type == .ANY {
		answers := make([]dns.Record, 1, context.temp_allocator)
		answers[0] = dns.Record {
			name  = q.name,
			type  = .A,
			class = .IN,
			ttl   = ttl,
			data  = dns.Rdata_A{addr = addr},
		}
		resp.answer = answers
	}
	wire, truncated, enc_err := dns.encode_message(resp, allocator)
	if enc_err != .None || truncated {
		return build_rcode_reply(query, .Serv_Fail, allocator)
	}
	return wire
}

// A minimal response echoing the question, for rules that carry no payload.
@(private = "file")
build_rcode_reply :: proc(query: []u8, rcode: dns.Rcode, allocator := context.allocator) -> []u8 {
	if msg, err := dns.decode_message(query, context.temp_allocator); err == .None {
		resp := dns.make_response(msg, rcode, context.temp_allocator)
		if wire, truncated, enc_err := dns.encode_message(resp, allocator); enc_err == .None && !truncated {
			return wire
		}
	}
	// A header alone, carrying the query's ID, QR, RD and the rcode, for a query
	// that cannot be decoded or a response that cannot be encoded.
	out := make([]u8, dns.HEADER_SIZE, allocator)
	copy(out, query[:min(len(query), dns.HEADER_SIZE)])
	out[2] = 0x81 // QR and RD
	out[3] = u8(rcode) & 0xf
	for i in 4 ..< dns.HEADER_SIZE {
		out[i] = 0
	}
	return out
}

@(private = "file")
mock_udp_loop :: proc(m: ^Mock) {
	buf := make([]u8, dns.MAX_MESSAGE)
	defer delete(buf)

	/*
	Held replies wait here rather than on a thread each. Starting a thread costs
	far more than a read, and a burst arriving faster than the reads overflows
	the socket's receive buffer: what is dropped there never reaches the hold,
	which then stays short of its count (#568).
	*/
	held := make([dynamic]^Delayed_Reply)
	defer {
		for job in held {
			delete(job.query)
			free(job)
		}
		delete(held)
	}

	for !sync.atomic_load(&m.stop) {
		// Released by `mock_release_hold`, noticed within a poll interval.
		if len(held) > 0 && sync.atomic_load(&m.hold_until) == 0 {
			send_held(&held)
		}
		n, client, err := net.recv_udp(m.udp_socket, buf)
		if err != nil {
			// Either the poll interval elapsed or the socket was closed; both
			// are handled by looping and re-testing the stop flag.
			continue
		}
		if n < dns.HEADER_SIZE {
			continue
		}
		sync.mutex_lock(&m.mu)
		m.udp_queries += 1
		record_query(m, buf[:n])
		sync.mutex_unlock(&m.mu)

		rule := match_rule(m, buf[:n])
		if rule.behaviour == .Delayed {
			job := new(Delayed_Reply)
			job.mock = m
			job.client = client
			job.rule = rule
			job.query = make([]u8, n)
			copy(job.query, buf[:n])

			// Only until the hold is reached: a reply after it keeps its delay.
			if hold := sync.atomic_load(&m.hold_until); hold > 0 && sync.atomic_load(&m.held) < hold {
				append(&held, job)
				reached := sync.atomic_add(&m.held, 1) + 1 >= hold
				sync.mutex_lock(&m.mu)
				sync.cond_broadcast(&m.changed)
				sync.mutex_unlock(&m.mu)
				if reached {
					send_held(&held)
				}
				free_all(context.temp_allocator)
				continue
			}

			if !track_thread(&m.mu, &m.threads, thread.create_and_start_with_poly_data(job, send_delayed_reply)) {
				// No thread to wait on its behalf, so it waits here: late, but
				// answered.
				sync.atomic_add(&m.failed_starts, 1)
				send_delayed_reply(job)
				continue
			}
			free_all(context.temp_allocator)
			continue
		}

		reply, ok := build_reply(m, buf[:n], rule, false, context.temp_allocator)
		if ok {
			_, _ = net.send_udp(m.udp_socket, reply, client) // lint:allow a send that fails is a reply the client never gets, which it reports
		}
		free_all(context.temp_allocator)
	}
}

// A delayed reply waits on a thread of its own, or under a hold in the read
// loop's list, so the delay does not serialise concurrent queries at the mock.
@(private = "file")
Delayed_Reply :: struct {
	mock:   ^Mock,
	client: net.Endpoint,
	query:  []u8,
	rule:   Mock_Rule,
}

// Send and free every reply in `held` at once: the hold stands in for their rules' delay.
@(private = "file")
send_held :: proc(held: ^[dynamic]^Delayed_Reply) {
	for h in held {
		h.rule.delay = 0
		send_delayed_reply(h)
	}
	clear(held)
}

@(private = "file")
send_delayed_reply :: proc(job: ^Delayed_Reply) {
	m := job.mock
	reply, ok := build_reply(m, job.query, job.rule, false, context.temp_allocator)
	if ok && !sync.atomic_load(&m.stop) {
		_, _ = net.send_udp(m.udp_socket, reply, job.client) // lint:allow a send that fails is a reply the client never gets, which it reports
	}
	delete(job.query)
	free(job)
	free_all(context.temp_allocator)
}

@(private = "file")
Mock_Conn :: struct {
	mock:   ^Mock,
	socket: net.TCP_Socket,
	tls:    bool,
}

@(private = "file")
mock_tcp_loop :: proc(m: ^Mock) {
	for !sync.atomic_load(&m.stop) {
		client, _, err := net.accept_tcp(m.tcp_socket)
		if err != nil {
			continue
		}
		if net.set_option(client, .Receive_Timeout, POLL_INTERVAL) != nil {
			net.close(client)
			continue
		}
		conn := new(Mock_Conn)
		conn.mock = m
		conn.socket = client
		start_conn_thread(m, conn)
	}
}

@(private = "file")
mock_tls_loop :: proc(m: ^Mock) {
	for !sync.atomic_load(&m.stop) {
		client, _, err := net.accept_tcp(m.tcp_socket)
		if err != nil {
			continue
		}
		if net.set_option(client, .Receive_Timeout, HANDSHAKE_TIMEOUT) != nil {
			net.close(client)
			continue
		}
		conn := new(Mock_Conn)
		conn.mock = m
		conn.socket = client
		conn.tls = true
		start_conn_thread(m, conn)
	}
}

@(private = "file")
start_conn_thread :: proc(m: ^Mock, conn: ^Mock_Conn) {
	if !track_thread(&m.mu, &m.threads, thread.create_and_start_with_poly_data(conn, mock_tcp_conn)) {
		// Turned away, as a server out of threads would: the client sees the
		// connection close.
		sync.atomic_add(&m.failed_starts, 1)
		net.close(conn.socket)
		free(conn)
	}
}

@(private = "file")
mock_tcp_conn :: proc(conn: ^Mock_Conn) {
	m := conn.mock
	defer free(conn)
	// Declared before the cleanup below, so it runs after it: the count says
	// the connection is closed, not about to be.
	idled := false
	defer if idled {
		sync.mutex_lock(&m.mu)
		sync.atomic_add(&m.idle_closes, 1)
		sync.cond_broadcast(&m.changed)
		sync.mutex_unlock(&m.mu)
	}

	tls_conn: ^tlsx.Conn
	if conn.tls && m.drip_handshake {
		drip_handshake(conn)
		net.close(conn.socket)
		return
	}
	if conn.tls {
		c, err := tlsx.server_accept(m.tls_ctx, conn.socket)
		if err != .None {
			net.close(conn.socket)
			return
		}
		// The handshake's budget was the long one; the reads after it are back on
		// the poll interval that lets this thread notice the stop flag.
		tlsx.set_read_timeout(c, POLL_INTERVAL)
		tls_conn = c
	}
	// Cleanup is deferred at function scope on purpose. An Odin `defer` fires
	// when its enclosing block ends, so putting these inside the branches above
	// would tear the connection down before it was ever read from.
	defer {
		if tls_conn != nil {
			tlsx.close(tls_conn)
		} else {
			net.close(conn.socket)
		}
	}

	// Replies a `tcp_out_of_order` connection holds back until they are due,
	// framed, on the heap: the per-query temp allocator is freed under them.
	held: [dynamic]Held_Tcp_Reply
	defer {
		for h in held {
			delete(h.framed)
		}
		delete(held)
	}
	// Each timeout sends what has come due, so a quiet peer still gets its
	// held replies on time.
	if m.tcp_out_of_order {
		if tls_conn != nil {
			tlsx.set_read_timeout(tls_conn, OUT_OF_ORDER_POLL)
		} else if err := net.set_option(conn.socket, .Receive_Timeout, OUT_OF_ORDER_POLL); err != nil {
			return
		}
	}

	// The socket carries a short receive timeout so shutdown can interrupt it.
	// An idle connection must survive that: elodin pools upstream connections
	// and expects to reuse one minutes later, so a timeout only means "nothing
	// yet", and the loop keeps waiting until the peer actually goes away.
	read_full :: proc(conn: ^Mock_Conn, tls: ^tlsx.Conn, held: ^[dynamic]Held_Tcp_Reply, buf: []u8, deadline: time.Tick) -> bool {
		got := 0
		for got < len(buf) {
			if sync.atomic_load(&conn.mock.stop) {
				return false
			}
			// Not idle while a held reply is still to go.
			if conn.mock.idle_close > 0 && len(held^) == 0 && time.tick_diff(time.tick_now(), deadline) < 0 {
				return false
			}
			n: int
			if tls != nil {
				v, err := tlsx.read(tls, buf[got:])
				if err == .Timeout {
					if !send_due(conn, tls, held) {
						return false
					}
					continue
				}
				if err != .None || v <= 0 {
					return false
				}
				n = v
			} else {
				v, err := net.recv_tcp(conn.socket, buf[got:])
				if netx.timed_out(err) {
					if !send_due(conn, tls, held) {
						return false
					}
					continue
				}
				if err != nil {
					return false
				}
				if v <= 0 {
					return false
				}
				n = v
			}
			got += n
		}
		return true
	}

	for !sync.atomic_load(&m.stop) {
		deadline := time.tick_add(time.tick_now(), m.idle_close)
		length_buf: [2]u8
		if !read_full(conn, tls_conn, &held, length_buf[:], deadline) {
			idled = m.idle_close > 0 && time.tick_diff(time.tick_now(), deadline) < 0
			return
		}
		length := int(length_buf[0]) << 8 | int(length_buf[1])
		if length < dns.HEADER_SIZE || length > dns.MAX_MESSAGE {
			return
		}
		query := make([]u8, length, context.temp_allocator)
		if !read_full(conn, tls_conn, &held, query, time.tick_add(time.tick_now(), 5 * time.Second)) {
			return
		}

		sync.mutex_lock(&m.mu)
		if conn.tls {
			m.tls_queries += 1
		} else {
			m.tcp_queries += 1
		}
		record_query(m, query)
		sync.mutex_unlock(&m.mu)

		rule := match_rule(m, query)
		due := time.tick_now()
		if m.tcp_out_of_order && rule.behaviour == .Delayed {
			due = time.tick_add(due, rule.delay)
			rule.delay = 0
		}
		reply, ok := build_reply(m, query, rule, true, context.temp_allocator)
		if !ok {
			free_all(context.temp_allocator)
			continue
		}
		framed := frame_all({reply})
		if time.tick_diff(time.tick_now(), due) > 0 {
			kept, cerr := slice.clone(framed)
			if cerr != nil {
				return
			}
			append(&held, Held_Tcp_Reply{due = due, framed = kept})
		} else if !send_framed(conn, tls_conn, framed) {
			return
		}
		ok = send_due(conn, tls_conn, &held)
		free_all(context.temp_allocator)
		if !ok {
			return
		}
	}
}

@(private = "file")
Held_Tcp_Reply :: struct {
	due:    time.Tick,
	framed: []u8,
}

// Send every held reply whose time has come; false once the connection is gone.
@(private = "file")
send_due :: proc(conn: ^Mock_Conn, tls: ^tlsx.Conn, held: ^[dynamic]Held_Tcp_Reply) -> bool {
	now := time.tick_now()
	for i := 0; i < len(held); {
		if time.tick_diff(now, held[i].due) > 0 {
			i += 1
			continue
		}
		h := held[i]
		ordered_remove(held, i)
		sent := send_framed(conn, tls, h.framed)
		delete(h.framed)
		if !sent {
			return false
		}
	}
	return true
}

@(private = "file")
send_framed :: proc(conn: ^Mock_Conn, tls: ^tlsx.Conn, framed: []u8) -> bool {
	return conn_write(&Test_Conn{socket = conn.socket, tls = tls}, framed)
}

@(private = "file")
DRIP_HANDSHAKE_INTERVAL :: 200 * time.Millisecond
@(private = "file")
DRIP_HANDSHAKE_BYTES :: 60
// The drip case reads an answer inside the client's timeout as one given up on
// before the trickle ended.
#assert(DRIP_HANDSHAKE_BYTES * DRIP_HANDSHAKE_INTERVAL > CLIENT_TIMEOUT)

@(private = "file")
drip_handshake :: proc(conn: ^Mock_Conn) {
	m := conn.mock
	// A handshake record, TLS 1.2 on the record layer as RFC 8446 5.1 has a
	// server send, whose body never arrives.
	head := [5]u8{0x16, 0x03, 0x03, 0x02, 0x00}
	if n, err := net.send_tcp(conn.socket, head[:]); err != nil || n != len(head) {
		return
	}
	body := [1]u8{0x02}
	for _ in 0 ..< DRIP_HANDSHAKE_BYTES {
		if sync.atomic_load(&m.stop) {
			return
		}
		time.sleep(DRIP_HANDSHAKE_INTERVAL)
		// Ends once the peer has gone: the send after its close draws a reset.
		if n, err := net.send_tcp(conn.socket, body[:]); err != nil || n != 1 {
			return
		}
		sync.atomic_add(&m.dripped, 1)
	}
}
