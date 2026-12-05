package itest

import "base:runtime"
import "core:fmt"
import "core:net"
import "core:os"
import "core:strings"
import "core:sys/posix"
import "core:time"
import "elodin:dns"
import "elodin:netx"
import "elodin:testkit"

/*
A held connection between queries keeps only the stack its parked frames are on
(#596).

Each stream connection is a fiber of its own, parked in its read between
queries. A query takes it many pages deeper than that park, and left resident
those pages are most of what a held connection costs. The loop hands them back
once an idle connection has been parked for `loop.IDLE_TRIM_AFTER`
(`loop.set_idle`).

Read from smaps: a fiber stack is an anonymous mapping of `loop.STACK_SIZE`, and
each held connection adds one. The case holds `IDLE_HELD` connections per
transport, each answered once, and counts the stacks resident past
`IDLE_STACK_KIB`. A stack that a finished fiber leaves to the loop's cache is
kept warm on purpose, so up to `IDLE_WARM` of them may be over. A connection's
own stack never may, so a server that keeps them has every held connection over.

The fiber's scratch goes back with the stack when nothing in it is live (#613),
and over TCP nothing else an idle connection holds is near a page: the fiber,
its fd watch and its connection entry are a few hundred bytes of malloc. So the
anonymous memory the held TCP connections add outside their stacks is read too,
per connection, against `IDLE_REST_BYTES`; a server that keeps each scratch's
first block mapped is a page over it.
*/
@(private = "file")
IDLE_HELD :: 200

// 256 KiB: `loop.STACK_SIZE` outside AddressSanitizer, which this case skips.
@(private = "file")
STACK_KIB :: 256

/*
What an idle connection's stack may keep: the frames it is parked under. Two
4 KiB pages on every transport in the debug build this suite runs, one in the
release build; a query takes the stack to 20 KiB and more. Raised to two of the
kernel's pages on a 16 or 64 KiB-page kernel, where the page the stack pointer is
in stays resident whole.
*/
@(private = "file")
IDLE_STACK_KIB :: 8

/*
What a held TCP connection may add outside its stack. This reading gives about
270 bytes (the fiber, its fd watch, its entry; the main thread's `[heap]` is a
named mapping and not counted), and 4.3 KiB with each scratch's first block kept
mapped, the page its header is in.
*/
@(private = "file")
IDLE_REST_BYTES :: 2048

// Warm stacks finished fibers may leave. The case runs one loop (`readers: 1`),
// which trims them to `loop.WARM_IDLE_KEEP` (8) within two `loop.TRIM_AFTER` of
// going quiet; the bound leaves room over that.
@(private = "file")
IDLE_WARM :: 64

@(private = "file")
Idle_Transport :: enum {
	TCP,
	DoT,
	DoH_HTTP1,
	DoH_H2,
}

run_idle_stack_cases :: proc(r: ^Runner) {
	NAME :: "conns: an idle stream connection gives back the stack its query touched"
	if built_with_asan(r, NAME, "the binary is built with AddressSanitizer, whose fiber stacks are four times the size and whose frames carry redzones") {
		return
	}
	start_case(r, NAME)
	defer end_case(r)

	s, started := start_idle_server(r, upstream_at(1), client_timeout = "60s", log = "{ level: info }", timeout = "")
	if !started {
		return
	}
	defer stop_server(&s.srv)

	// Answered locally, so the query runs the whole answer path with no upstream.
	query := build_query("version.bind.", u16(dns.Type.TXT), class = u16(dns.Class.CH))
	for transport in Idle_Transport {
		// The memory outside the stacks is bounded for TCP only: a TLS connection
		// holds OpenSSL's objects, tens of kilobytes of them.
		_, _, rest_before, before_ok := fiber_stacks(s.pid, s.bound_kib)
		if !check(r, before_ok, "cannot read the server's smaps") {
			return
		}
		conns := make([dynamic]Test_Conn, 0, IDLE_HELD, context.temp_allocator)
		defer for &c in conns {
			close_tls(&c)
			net.close(c.socket)
		}
		for _ in 0 ..< IDLE_HELD {
			c, answered := idle_hold_one(transport, s.tcp_port, s.dot_port, s.doh_port, query)
			// A dial that failed has no socket, and closing its zero one closes fd 0.
			if c.socket != 0 {
				append(&conns, c)
			}
			// The log is read only on a failure: an argument is read on every call.
			if !answered {
				fail(r, "%v connection %d was not answered; log:\n%s", transport, len(conns), read_log(&s.srv))
				return
			}
		}
		// `client_timeout` is set far past the time the connections take to open,
		// which on a loaded host is seconds, so none of the connections being
		// measured is closed for idling.
		held, over, rest, per, hok := read_stacks_until(&s, rest_before, high = IDLE_REST_BYTES if transport == .TCP else max(int))
		if !check(r, hok, "cannot read the server's smaps") {
			return
		}
		// The premise: every held connection is parked on a stack of its own. The
		// last transport's connections may have left theirs to the cache, where
		// this one's took them up again, so the count is of all of them.
		if !check(r, held >= IDLE_HELD, "%v: %d fiber stacks holding %d connections", transport, held, IDLE_HELD) {
			return
		}
		check(
			r,
			over <= IDLE_WARM,
			"%v: %d of %d fiber stacks hold more than %d KiB with %d idle connections",
			transport,
			over,
			held,
			s.bound_kib,
			IDLE_HELD,
		)
		if transport == .TCP {
			check(
				r,
				per <= IDLE_REST_BYTES,
				"TCP: each idle connection holds %d bytes outside its stack (%d KiB before, %d KiB held), over %d",
				per,
				rest_before,
				rest,
				IDLE_REST_BYTES,
			)
		}
	}
}

/*
A stream connection whose client stops reading while an answer is written to it
holds the answer, and not the scratch and stack it took to work out (#801).

Each connection asks once for `STUCK_NAME`, an answer of about 60 KB the server
has cached, over a socket that advertises a window of a few KB and never reads
(`testkit.stall_dial`), so the write stalls inside the answer. The fiber writing
it waits as idle (`loop.set_idle`), so its stack goes back as an idle
connection's does, and the answer waits off the fiber's scratch, so the scratch
goes back with it. Read from smaps as the idle case reads it: the stacks
resident past the bound, and what the held connections add outside the stacks,
per connection, against the answer and `STUCK_REST_BYTES` beside it - the
scratch an answer was built in holds it twice over, once as built and once as
copied to write.
*/
@(private = "file")
STUCK_NAME :: "big.stuck-write.test."

// TXT records of about 260 bytes: an answer of about 60 KB, many times what the
// stalled connection's window and the server's send buffer take of it.
@(private = "file")
STUCK_RECORDS :: 230

/*
What a TCP connection stuck writing may hold outside its stack beyond the
answer: the fiber and its entries, which read about 500 bytes. A scratch still
holding the answer adds it twice over, about 140 KB.
*/
@(private = "file")
STUCK_REST_BYTES :: 24 * 1024

/*
The same for a TLS connection, which holds OpenSSL's objects and the record
being written beside it, and over HTTP/2 the connection's state: 45 KB read
over DoT, 50 KB over DoH/1.1 and 65 KB over HTTP/2. A scratch kept through the
write reads 115 KB over HTTP/2 and 185 KB and more over the others.
*/
@(private = "file")
STUCK_TLS_REST_BYTES :: 88 * 1024

// Past `WAIT_HANG`, so the writes are still waiting when a poll gives up.
@(private = "file")
STUCK_CLIENT_TIMEOUT :: "10m"

run_stuck_write_cases :: proc(r: ^Runner) {
	NAME :: "conns: a stream connection stuck writing an answer holds the answer, not the scratch and stack that built it"
	if built_with_asan(r, NAME, "the binary is built with AddressSanitizer, whose fiber stacks are four times the size and whose frames carry redzones") {
		return
	}
	upstream_port := next_port(r)
	mock := mock_make("stuck-write", upstream_port)
	big := big_txt_answer(STUCK_NAME, STUCK_RECORDS, context.allocator)
	defer delete(big)
	// Truncated over UDP, so the server takes it over TCP whole.
	mock_truncate_udp(mock, STUCK_NAME, u16(dns.Type.TXT), big)
	if !mock_start_or_skip(r, mock, NAME) {
		return
	}
	defer mock_stop(mock)
	start_case(r, NAME)
	defer end_case(r)
	query := build_query(STUCK_NAME, u16(dns.Type.TXT))
	// A server of its own for each, since memory one transport's connections
	// gave back stays resident for the next one's to take up unseen.
	for transport in Idle_Transport {
		if !stuck_write_holds_the_answer(r, transport, upstream_port, query) {
			return
		}
	}
}

// `run_stuck_write_cases` on one transport; false where the case cannot go on.
@(private = "file")
stuck_write_holds_the_answer :: proc(r: ^Runner, transport: Idle_Transport, upstream_port: int, query: []u8) -> bool {
	metrics_port := next_port(r)
	s, started := start_idle_server(
		r,
		upstream_at(upstream_port),
		client_timeout = STUCK_CLIENT_TIMEOUT,
		log = "{ level: warn }",
		timeout = "5s",
		cache = "{ enabled: true }",
		extra = fmt.tprintf("metrics: {{ enabled: true, address: \"127.0.0.1\", port: %d }}", metrics_port),
	)
	if !started {
		return false
	}
	defer stop_server(&s.srv)
	srv := &s.srv

	warm := query_tcp(s.tcp_port, query, context.temp_allocator)
	answer := len(warm.wire)
	if !check(r, warm.ok && dns.peek_rcode(warm.wire) == .No_Error, "the large answer was not cached over tcp") ||
	   !check(r, answer > 4 * testkit.STALL_MSS, "the large answer is %d bytes, too small to stall a write", answer) {
		return false
	}
	_, _, rest_before, before_ok := fiber_stacks(s.pid, s.bound_kib)
	if !check(r, before_ok, "cannot read the server's smaps") {
		return false
	}
	asked_before := metric_value(metrics_page(srv, metrics_port), "elodin_queries_total")
	if !check(r, asked_before >= 0, "elodin_queries_total is not in the scrape") {
		return false
	}
	conns := make([dynamic]Stuck_Conn, 0, IDLE_HELD, context.temp_allocator)
	defer for &held in conns {
		close_tls(&held.c)
		net.close(held.c.socket)
	}
	for _ in 0 ..< IDLE_HELD {
		stuck, asked := stuck_hold_one(transport, s.tcp_port, s.dot_port, s.doh_port, query)
		// A dial that failed has no socket, and closing its zero one closes fd 0.
		if stuck.c.socket != 0 {
			append(&conns, stuck)
		}
		if !check(r, asked, "%v connection %d could not ask", transport, len(conns)) {
			return false
		}
	}
	// Every answer built, so no reading below is of a server still building some.
	took, total := wait_metric_at_least(srv, metrics_port, "elodin_queries_total", asked_before + IDLE_HELD)
	if !check(r, took, "%v: elodin_queries_total read %d, short of %d queries on top of %d", transport, total, IDLE_HELD, asked_before) {
		return false
	}
	allowed := STUCK_REST_BYTES if transport == .TCP else STUCK_TLS_REST_BYTES
	// Until the answers are built and held as well. `STUCK_CLIENT_TIMEOUT`
	// outlasts the wait, so a reading that never comes inside the bounds is
	// reported as it was, not after the writes gave up.
	held, over, rest, per, hok := read_stacks_until(&s, rest_before, low = answer / 2, high = answer + allowed)
	if !check(r, hok, "cannot read the server's smaps") {
		return false
	}
	// The premise: the answers are still being written, so the server holds
	// them; written, they would be gone and nothing here would be measured.
	if !check(r, per >= answer / 2, "%v: each connection holds %d bytes, short of its %d-byte answer, so the writes did not stall", transport, per, answer) {
		return true
	}
	check(r, held >= IDLE_HELD, "%v: %d fiber stacks holding %d connections", transport, held, IDLE_HELD)
	check(r, over <= IDLE_WARM, "%v: %d of %d fiber stacks hold more than %d KiB with %d connections stuck writing", transport, over, held, s.bound_kib, IDLE_HELD)
	check(
		r,
		per <= answer + allowed,
		"%v: each connection stuck writing a %d-byte answer holds %d bytes outside its stack (%d KiB before, %d KiB held), over %d",
		transport,
		answer,
		per,
		rest_before,
		rest,
		answer + allowed,
	)
	// And every answer still arrives whole once its client reads.
	whole := 0
	for &stuck in conns {
		whole += 1 if stuck_read_answer(&stuck, transport) == answer else 0
	}
	check(r, whole == IDLE_HELD, "%v: %d of %d answers arrived whole once read", transport, whole, IDLE_HELD)
	return true
}

// A connection `stuck_hold_one` opened; `h` is its HTTP/2 client over `c`.
@(private = "file")
Stuck_Conn :: struct {
	c: Test_Conn,
	h: ^H2_Client,
}

/*
One connection of `transport` that asks `query` and never reads; false where it
could not be opened or asked. Its writes and reads are bounded, so a case whose
answers never come fails rather than hangs.
*/
@(private = "file")
stuck_hold_one :: proc(transport: Idle_Transport, tcp_port, dot_port, doh_port: int, query: []u8) -> (s: Stuck_Conn, ok: bool) {
	port := tcp_port if transport == .TCP else dot_port if transport == .DoT else doh_port
	socket := testkit.stall_dial(port) or_return
	s.c = Test_Conn{socket = socket}
	if net.set_option(socket, .Receive_Timeout, CLIENT_TIMEOUT) != nil || net.set_option(socket, .Send_Timeout, CLIENT_TIMEOUT) != nil {
		return s, false
	}
	if transport != .TCP {
		// `tls_over` closes the socket where it fails, so a failed one leaves none to close.
		s.c = {}
	}
	switch transport {
	case .TCP:
		return s, conn_write(&s.c, frame_all({query}))
	case .DoT:
		s.c = tls_over(socket) or_return
		return s, conn_write(&s.c, frame_all({query}))
	case .DoH_HTTP1:
		s.c = tls_over(socket, []string{"http/1.1"}) or_return
		return s, conn_write(&s.c, build_http_request("POST", "/dns-query", "application/dns-message", query))
	case .DoH_H2:
		s.c = tls_over(socket, []string{"h2"}) or_return
		h, over := h2_over(s.c)
		if !over {
			// `h2_over` closed the session; the socket is left to close.
			s.c.tls = nil
			return s, false
		}
		s.h = h
		return s, h2_send_get(s.h, 1, "/dns-query", query)
	}
	return
}

// The length of the answer read off `s`, or -1 where none arrived.
@(private = "file")
stuck_read_answer :: proc(s: ^Stuck_Conn, transport: Idle_Transport) -> int {
	switch transport {
	case .TCP, .DoT:
		got := stream_read_answer(&s.c, context.temp_allocator)
		return len(got.wire) if got.ok else -1
	case .DoH_HTTP1:
		res := read_http_response(&s.c, context.temp_allocator)
		return len(res.body) if res.ok && res.status == 200 else -1
	case .DoH_H2:
		if !h2_collect(s.h, {1}) {
			return -1
		}
		res, found := s.h.results[1]
		return len(res.body) if found && res.status == 200 else -1
	}
	return -1
}

// One connection of `transport`, asked `query` once and left open.
@(private = "file")
idle_hold_one :: proc(transport: Idle_Transport, tcp_port, dot_port, doh_port: int, query: []u8) -> (c: Test_Conn, ok: bool) {
	switch transport {
	case .TCP:
		c = dial_tcp(tcp_port) or_return
		return c, stream_query(&c, query, context.temp_allocator).ok
	case .DoT:
		c = dial_tls(dot_port) or_return
		return c, stream_query(&c, query, context.temp_allocator).ok
	case .DoH_HTTP1:
		c = dial_tls(doh_port, []string{"http/1.1"}) or_return
		if !conn_write(&c, build_http_request("POST", "/dns-query", "application/dns-message", query)) {
			return c, false
		}
		res := read_http_response(&c, context.temp_allocator)
		return c, res.ok && res.status == 200
	case .DoH_H2:
		h := h2_connect(doh_port) or_return
		c = h.conn
		return c, h2_send_get(h, 1, "/dns-query", query) && h2_collect(h, {1})
	}
	return
}

// A kB figure from smaps, digits only: a field that is not one is a reading
// that cannot be trusted, not a zero.
@(private = "file")
kib_of :: proc(field: string) -> (kib: int, ok: bool) {
	n := netx.parse_decimal(field, u64(max(i32))) or_return
	return int(n), true
}

// A server on one loop (`readers: 1`) with the four stream listeners and room
// for twice `IDLE_HELD` connections; `bound_kib` is what one idle stack may keep.
@(private = "file")
Idle_Server :: struct {
	srv:                          Server,
	tcp_port, dot_port, doh_port: int,
	pid:                          int,
	bound_kib:                    int,
}

/*
Starts an `Idle_Server` asking `servers`, whose connections are closed after
`client_timeout` idle; `extra` is config after the `server:` block. False where
it did not start, which `start_server` reports.
*/
@(private = "file")
start_idle_server :: proc(
	r: ^Runner,
	servers: string,
	client_timeout: string,
	log: string,
	timeout: string,
	cache := "{ enabled: false }",
	extra := "",
) -> (
	s: Idle_Server,
	ok: bool,
) {
	udp_port := next_port(r)
	s.tcp_port = next_port(r)
	s.dot_port = next_port(r)
	s.doh_port = next_port(r)
	config := base_config(
		udp_port,
		servers,
		log = log,
		timeout = timeout,
		tcp = tcp_at(s.tcp_port),
		cache = cache,
		listeners_extra = fmt.tprintf("%s\n%s", dot_listener(r, s.dot_port), doh_listener(r, s.doh_port)),
		extra = fmt.tprintf(
			"server:\n  client_timeout: %s\n  max_connections: %d\n  max_connections_per_prefix: %d\n  rate_limit: {{ enabled: false }}\n%s",
			client_timeout,
			IDLE_HELD * 2,
			IDLE_HELD * 2,
			extra,
		),
		readers = 1,
	)
	s.srv, ok = start_server(
		r,
		Server_Options {
			config = config,
			udp_port = udp_port,
			tcp_port = s.tcp_port,
			dot_port = s.dot_port,
			doh_port = s.doh_port,
		},
	)
	if !ok {
		return
	}
	s.pid = s.srv.process.pid
	s.bound_kib = max(IDLE_STACK_KIB, 2 * int(posix.sysconf(._PAGESIZE)) / 1024)
	return
}

/*
Reads `s`'s fiber stacks until no more than `IDLE_WARM` are over `s.bound_kib`
and what each of `IDLE_HELD` connections adds outside them, against
`rest_before`, is from `low` to `high` bytes; returns the last reading, which is
outside the bounds only when `stop_waiting` ended a failing run. The stacks and
the scratches go back `loop.IDLE_TRIM_AFTER` into the wait.
*/
@(private = "file")
read_stacks_until :: proc(s: ^Idle_Server, rest_before: int, low := min(int), high := max(int)) -> (held, over, rest, per: int, ok: bool) {
	hang := wait_on(&s.srv)
	for {
		held, over, rest, ok = fiber_stacks(s.pid, s.bound_kib)
		per = (rest - rest_before) * 1024 / IDLE_HELD
		if !ok || over <= IDLE_WARM && low <= per && per <= high || stop_waiting(hang) {
			return
		}
		time.sleep(100 * time.Millisecond) // lint:allow a poll `stop_waiting` bounds: nothing signals a stack or a scratch handed back
	}
}

/*
The server's fiber stacks, and how many of them are resident past
`bound_kib`: anonymous mappings of `STACK_KIB`, read from smaps. Nothing else
the server maps is that size and anonymous; the guard below each is a
mapping of its own.

`rest_kib` is what every other anonymous mapping has resident, less what huge
pages back: a glibc arena that THP backs jumps 2 MiB at once, which is the
kernel's choice and not what a connection holds.
*/
@(private = "file")
fiber_stacks :: proc(pid: int, bound_kib: int) -> (count, over, rest_kib: int, ok: bool) {
	// Polled until the stacks go back, and the temp allocator is reset only when
	// the case ends: each reading's file and fields go when it returns.
	runtime.DEFAULT_TEMP_ALLOCATOR_TEMP_GUARD()
	data, err := os.read_entire_file(fmt.tprintf("/proc/%d/smaps", pid), context.temp_allocator)
	if err != nil {
		return 0, 0, 0, false
	}
	text := string(data)
	anonymous := false
	size := 0
	for line in strings.split_lines_iterator(&text) {
		fields := strings.fields(line, context.temp_allocator)
		if len(fields) == 0 {
			continue
		}
		switch {
		case strings.contains_rune(fields[0], '-') && !strings.has_suffix(fields[0], ":"):
			// A mapping's header: address range, perms, offset, device, inode, path.
			anonymous = len(fields) == 5
			size = 0
		case fields[0] == "Size:" && len(fields) >= 2:
			size = kib_of(fields[1]) or_return
		case fields[0] == "Rss:" && len(fields) >= 2 && anonymous && size == STACK_KIB:
			rss := kib_of(fields[1]) or_return
			count += 1
			over += 1 if rss > bound_kib else 0
		case anonymous && size != STACK_KIB && len(fields) >= 2 && (fields[0] == "Rss:" || fields[0] == "AnonHugePages:"):
			kib := kib_of(fields[1]) or_return
			rest_kib += kib if fields[0] == "Rss:" else -kib
		}
	}
	return count, over, rest_kib, true
}
