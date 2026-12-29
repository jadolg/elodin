package itest

import "core:c"
import "core:encoding/base64"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:strings"
import "core:time"
import "elodin:dns"
import "elodin:netx"
import "elodin:tlsx"

/*
Client side of the integration tests.

These deliberately do not go through elodin's own upstream package: the point is
to speak to the server the way an outside client would, from raw bytes upwards.
*/

CLIENT_TIMEOUT :: 8 * time.Second

// An upstream timeout, in seconds, past `CLIENT_TIMEOUT`: a client answered at
// all was answered before the upstream gave up, so a case reads no ceiling off
// a clock.
UPSTREAM_PAST_CLIENT_S :: 10

#assert(UPSTREAM_PAST_CLIENT_S * time.Second > CLIENT_TIMEOUT)

Query_Result :: struct {
	wire: []u8,
	ok:   bool,
	// Where a UDP answer came from. The socket is unconnected, so an answer from
	// an address other than the one asked is read, not filtered by the kernel.
	from: net.Endpoint,
}

/*
`query` to `address` at `udp_port`, and the first datagram back. With
`match_id`, a datagram carrying another transaction ID is skipped rather than
taken as the answer, for a resolver whose socket others may also answer to, and
the wait is one deadline of `timeout` over every datagram: the receive timeout
restarts on each `recv_udp`, so a stream of strangers' replies would otherwise
keep it alive.
*/
query_udp :: proc(
	udp_port: int,
	query: []u8,
	allocator := context.allocator,
	timeout := CLIENT_TIMEOUT,
	address: net.Address = net.IP4_Loopback,
	match_id := false,
) -> Query_Result {
	socket, err := net.make_unbound_udp_socket(net.family_from_address(address))
	if err != nil {
		return {}
	}
	defer net.close(socket)
	if net.set_option(socket, .Receive_Timeout, timeout) != nil || net.set_option(socket, .Send_Timeout, timeout) != nil {
		return {}
	}

	endpoint := net.Endpoint {
		address = address,
		port    = udp_port,
	}
	if _, serr := net.send_udp(socket, query, endpoint); serr != nil {
		return {}
	}

	buf := make([]u8, dns.MAX_MESSAGE, context.temp_allocator)
	deadline := time.tick_add(time.tick_now(), timeout)
	for {
		n, from, rerr := net.recv_udp(socket, buf)
		if rerr != nil || n < dns.HEADER_SIZE {
			return {}
		}
		if match_id && (len(query) < 2 || buf[0] != query[0] || buf[1] != query[1]) {
			// The next read waits only for what is left of the one deadline.
			left := time.tick_diff(time.tick_now(), deadline)
			if left <= 0 || net.set_option(socket, .Receive_Timeout, max(left, time.Millisecond)) != nil {
				return {}
			}
			continue
		}
		out := make([]u8, n, allocator)
		copy(out, buf[:n])
		return Query_Result{wire = out, ok = true, from = from}
	}
}

// Confirms the server sends nothing at all, which is the correct answer to some
// malformed input. Returns true when the wait times out.
expect_no_udp_reply :: proc(udp_port: int, query: []u8, wait := 400 * time.Millisecond) -> bool {
	socket, err := net.make_unbound_udp_socket(.IP4)
	if err != nil {
		return false
	}
	defer net.close(socket)
	if net.set_option(socket, .Receive_Timeout, wait) != nil {
		return false
	}

	endpoint := net.Endpoint {
		address = net.IP4_Loopback,
		port    = udp_port,
	}
	if _, serr := net.send_udp(socket, query, endpoint); serr != nil {
		return false
	}
	buf := make([]u8, 4096, context.temp_allocator)
	_, _, rerr := net.recv_udp(socket, buf)
	return rerr != nil
}

/*
A TCP connection to the server on loopback, or to `address`, with both socket
timeouts set: a dial that left either unset would hang the suite on a server
that stopped reading or writing. The caller closes `conn.socket`.
*/
dial_tcp :: proc(port: int, timeout := CLIENT_TIMEOUT, address: net.Address = net.IP4_Loopback) -> (conn: Test_Conn, ok: bool) {
	socket, err := net.dial_tcp_from_endpoint(net.Endpoint{address = address, port = port})
	if err != nil {
		return {}, false
	}
	if net.set_option(socket, .Receive_Timeout, timeout) != nil || net.set_option(socket, .Send_Timeout, timeout) != nil {
		net.close(socket)
		return {}, false
	}
	return Test_Conn{socket = socket}, true
}

query_tcp :: proc(
	tcp_port: int,
	query: []u8,
	allocator := context.allocator,
	timeout := CLIENT_TIMEOUT,
	address: net.Address = net.IP4_Loopback,
) -> Query_Result {
	conn, ok := dial_tcp(tcp_port, timeout, address)
	if !ok {
		return {}
	}
	defer net.close(conn.socket)
	return stream_query(&conn, query, allocator)
}

// Sends several queries on one connection, which is what a real TCP or DoT
// client does and what the server's per-connection loop has to handle.
query_tcp_multi :: proc(tcp_port: int, queries: [][]u8, allocator := context.allocator) -> []Query_Result {
	results := make([]Query_Result, len(queries), allocator)
	conn, ok := dial_tcp(tcp_port)
	if !ok {
		return results
	}
	defer net.close(conn.socket)
	for q, i in queries {
		results[i] = stream_query(&conn, q, allocator)
		if !results[i].ok {
			break
		}
	}
	return results
}

query_dot :: proc(dot_port: int, query: []u8, allocator := context.allocator) -> Query_Result {
	conn, ok := dial_tls(dot_port)
	if !ok {
		return {}
	}
	defer close_conn(&conn)
	return stream_query(&conn, query, allocator)
}

Test_Conn :: struct {
	socket: net.TCP_Socket,
	tls:    ^tlsx.Conn,
}

@(private)
dial_tls :: proc(
	port: int,
	alpn: []string = nil,
	ca_file := "",
	hostname := TLS_HOSTNAME,
) -> (
	conn: Test_Conn,
	ok: bool,
) {
	plain := dial_tcp(port) or_return
	return tls_over(plain.socket, alpn, ca_file, hostname)
}

// The name the suite's test certificate is issued for.
TLS_HOSTNAME :: "elodin.local"

/*
A TLS client session over `socket`, which is closed again if the handshake
fails. The peer is verified against `ca_file` under `hostname` when `ca_file`
is set; the suite's own certificate is self-signed, so without it nothing is
verified, and the cases are about the protocol, not the PKI.
*/
@(private)
tls_over :: proc(
	socket: net.TCP_Socket,
	alpn: []string = nil,
	ca_file := "",
	hostname := TLS_HOSTNAME,
) -> (
	conn: Test_Conn,
	ok: bool,
) {
	ctx, cerr := tlsx.client_context(ca_file != "", ca_file, alpn, context.temp_allocator)
	if cerr != .None {
		net.close(socket)
		return {}, false
	}
	defer tlsx.context_destroy(ctx)

	tls_conn, terr := tlsx.client_connect(ctx, socket, hostname)
	if terr != .None {
		net.close(socket)
		return {}, false
	}
	return Test_Conn{socket = socket, tls = tls_conn}, true
}

// Closes `conn`: its TLS session, whose close closes the socket as well, or
// the socket alone where there is none.
@(private)
close_conn :: proc(conn: ^Test_Conn) {
	if conn.tls != nil {
		tlsx.close(conn.tls)
		conn.tls = nil
	} else {
		net.close(conn.socket)
	}
}

@(private)
conn_write :: proc(c: ^Test_Conn, buf: []u8) -> bool {
	if c.tls != nil {
		_, err := tlsx.write(c.tls, buf)
		return err == .None
	}
	_, err := net.send_tcp(c.socket, buf)
	return err == nil
}

@(private)
conn_read :: proc(c: ^Test_Conn, buf: []u8) -> (n: int, ok: bool) {
	if c.tls != nil {
		v, err := tlsx.read(c.tls, buf)
		return v, err == .None && v > 0
	}
	v, err := net.recv_tcp(c.socket, buf)
	return v, err == nil && v > 0
}

@(private)
conn_read_full :: proc(c: ^Test_Conn, buf: []u8) -> bool {
	got := 0
	for got < len(buf) {
		n, ok := conn_read(c, buf[got:])
		if !ok {
			return false
		}
		got += n
	}
	return true
}

// `queries`, each behind its two-byte length prefix (RFC 1035 section 4.2.2), in
// one buffer for one write, in the temp arena.
frame_all :: proc(queries: [][]u8) -> []u8 {
	out := make([dynamic]u8, 0, 64 * len(queries), context.temp_allocator)
	for q in queries {
		dns.append_u16(&out, u16(len(q)))
		append(&out, ..q)
	}
	return out[:]
}

@(private)
stream_query :: proc(c: ^Test_Conn, query: []u8, allocator: mem.Allocator) -> Query_Result {
	if !conn_write(c, frame_all({query})) {
		return {}
	}
	return stream_read_answer(c, allocator)
}

// The next length-prefixed message on the stream.
@(private)
stream_read_answer :: proc(c: ^Test_Conn, allocator: mem.Allocator) -> Query_Result {
	length_buf: [2]u8
	if !conn_read_full(c, length_buf[:]) {
		return {}
	}
	length := int(length_buf[0]) << 8 | int(length_buf[1])
	if length < dns.HEADER_SIZE || length > dns.MAX_MESSAGE {
		return {}
	}
	out := make([]u8, length, allocator)
	if !conn_read_full(c, out) {
		return {}
	}
	return Query_Result{wire = out, ok = true}
}

Flood_Result :: struct {
	answered:  int,
	truncated: int,
	bytes:     int,
	// Set when the server's close arrived as a reset rather than as the end of the
	// stream, which is what a close over unread bytes sends. Only
	// `tcp_pipeline_flood` fills it in; a datagram has nothing to reset.
	reset:     bool,
}

/*
Send `count` queries from one socket as fast as they go out, then read whatever
comes back until the wire goes quiet.

One socket and one draining pass, because the point is what the server sends in
answer to a burst: asking query by query and waiting for each would let the
budget refill between them, and waiting out a timeout for the ones that are
never answered would take the rest of the afternoon.

`want` ends the drain once that many answers are in, rather than on the quiet:
what a caller waiting on the answers themselves passes, with `drain` its ceiling.
*/
udp_flood :: proc(udp_port: int, query: []u8, count: int, drain := 700 * time.Millisecond, want := 0) -> Flood_Result {
	socket, err := net.make_unbound_udp_socket(.IP4)
	if err != nil {
		return {}
	}
	defer net.close(socket)
	if net.set_option(socket, .Receive_Timeout, 50 * time.Millisecond) != nil || net.set_option(socket, .Send_Timeout, time.Second) != nil {
		return {}
	}
	_ = netx.set_receive_buffer(socket, 4 << 20) // lint:allow a client buffer the kernel may cap; the cases do not depend on its size

	send_burst(socket, query, count, net.Endpoint{address = net.IP4_Loopback, port = udp_port})
	return drain_answers(socket, drain, want)
}

/*
`count` copies of `query` from `socket` to `to`, each with a transaction ID of
its own as a real client's would be, stopping at the first send that fails.
Hands back the copy it sent, for a caller that sends it again.
*/
@(private = "file")
send_burst :: proc(socket: net.UDP_Socket, query: []u8, count: int, to: net.Endpoint) -> []u8 {
	out := make([]u8, len(query), context.temp_allocator)
	copy(out, query)
	for i in 0 ..< count {
		dns.set_id_in_place(out, u16(i))
		if _, serr := net.send_udp(socket, out, to); serr != nil {
			break
		}
	}
	return out
}

// Count the answers that reach `socket` until `drain` is over, or until `want`
// are in when it is set.
@(private = "file")
drain_answers :: proc(socket: net.UDP_Socket, drain: time.Duration, want := 0) -> (res: Flood_Result) {
	buf := make([]u8, dns.MAX_MESSAGE, context.temp_allocator)
	deadline := time.tick_add(time.tick_now(), drain)
	for time.tick_diff(time.tick_now(), deadline) > 0 && (want == 0 || res.answered < want) {
		n, _, rerr := net.recv_udp(socket, buf)
		if rerr != nil {
			// The receive timeout expiring is how this notices the quiet.
			continue
		}
		if n < dns.HEADER_SIZE {
			continue
		}
		res.answered += 1
		res.bytes += n
		if truncated(buf[:n]) {
			res.truncated += 1
		}
	}
	return res
}

/*
Send `count` queries down one TCP connection back to back, then read the answers
until the server has no more to give.

The flood a datagram limiter never sees. Nothing here waits for an answer before
sending the next query - which RFC 7766 6.2.1.1 explicitly allows a client to do -
so one connection out of `max_connections` carries as fast a query rate as the
socket does. All of it goes out before anything is read: a few dozen bytes per
query is far short of what a send buffer holds, so the server needs not have read a
byte for the write to finish.

The reading ends on the server closing the connection, which is what being over
the budget looks like on a stream: there is nothing to truncate, so an answer that
does not arrive arrives as the end of the connection. A run that is never cut off
ends on the receive timeout instead.
*/
tcp_pipeline_flood :: proc(tcp_port: int, query: []u8, count: int, drain := 700 * time.Millisecond) -> Flood_Result {
	conn, dialed := dial_tcp(tcp_port)
	if !dialed {
		return {}
	}
	socket := conn.socket
	defer net.close(socket)
	// As a failed dial: unbounded, the read below could wait for ever.
	if net.set_option(socket, .Receive_Timeout, drain) != nil {
		return {}
	}

	copies := make([][]u8, count, context.temp_allocator)
	for i in 0 ..< count {
		// A transaction ID of its own per query, as a real client would.
		copies[i] = clone_with_id(query, nil, context.temp_allocator)
		dns.set_id_in_place(copies[i], u16(i))
	}
	// What did not go out is read as what was not answered.
	_, _ = net.send_tcp(socket, frame_all(copies)) // lint:allow a send that fails is read as the answers that never came

	res: Flood_Result
	buf := make([]u8, dns.MAX_MESSAGE, context.temp_allocator)
	for {
		length_buf: [2]u8
		ok, reset := flood_read_full(socket, length_buf[:])
		if !ok {
			res.reset = reset
			break
		}
		length := int(length_buf[0]) << 8 | int(length_buf[1])
		if length < dns.HEADER_SIZE || length > dns.MAX_MESSAGE {
			break
		}
		ok, reset = flood_read_full(socket, buf[:length])
		if !ok {
			res.reset = reset
			break
		}
		res.answered += 1
		res.bytes += 2 + length
		if truncated(buf[:length]) {
			res.truncated += 1
		}
	}
	return res
}

/*
Open `count` connections at once, ask one question on each, and count the
answers.

Every connection is opened before any question is asked, and that order is the
whole of it. A connection that is answered and then closed hands its slot back,
so a run that opened and finished them one at a time would find room for every
one however small a share of the table its client is allowed - which is a client
using connections rather than holding them, and not the thing being measured.

A refusal is not visible at the moment it happens: the kernel completes the
handshake out of the listen backlog before the server sees the connection, so
the dial succeeds whether or not there was room. It shows up as the question on
that connection going unanswered - a reset, usually, since the server closes
with the query still unread.
*/
tcp_hold_and_query :: proc(
	tcp_port: int,
	query: []u8,
	count: int,
	timeout := CLIENT_TIMEOUT,
) -> (
	answered: int,
	opened: int,
) {
	conns := make([]Test_Conn, count, context.temp_allocator)
	for i in 0 ..< count {
		conn, ok := dial_tcp(tcp_port, timeout)
		if !ok {
			break
		}
		conns[i] = conn
		opened += 1
	}
	defer {
		for i in 0 ..< opened {
			net.close(conns[i].socket)
		}
	}

	for i in 0 ..< opened {
		if stream_query(&conns[i], query, context.temp_allocator).ok {
			answered += 1
		}
	}
	return
}

/*
`conn_read_full` for a plain socket, and also how the read ended.

The end of the stream and a reset are the same "no more answers" to the loop
above, and a world apart to the client: a server that closes with queries still
unread in its receive queue sends an RST rather than a FIN (RFC 1122 4.2.2.13),
and the RST has this kernel throw away answers it had already been handed. That
difference is the whole of what the server's drain before the close is for, so it
is worth carrying back rather than flattening into `break`. `core:net` spells a
graceful end as no bytes and no error, and names the other thing
`Connection_Closed`.
*/
@(private)
flood_read_full :: proc(socket: net.TCP_Socket, buf: []u8) -> (ok: bool, reset: bool) {
	got := 0
	for got < len(buf) {
		n, err := net.recv_tcp(socket, buf[got:])
		if err != nil {
			return false, err == net.TCP_Recv_Error.Connection_Closed
		}
		if n == 0 {
			return false, false
		}
		got += n
	}
	return true, false
}

// --- DoH ------------------------------------------------------------------

Http_Result :: struct {
	status:  int,
	body:    []u8,
	headers: string,
	ok:      bool,
}

doh_post :: proc(doh_port: int, path: string, query: []u8, allocator := context.allocator) -> Http_Result {
	req := build_http_request("POST", path, "application/dns-message", query)
	return http_roundtrip(doh_port, req, allocator)
}

doh_get :: proc(doh_port: int, path: string, query: []u8, allocator := context.allocator) -> Http_Result {
	// RFC 8484 wants base64url with the padding stripped.
	encoded, err := base64.encode(query, base64.ENC_URL_TABLE, context.temp_allocator)
	if err != nil {
		return {}
	}
	trimmed := strings.trim_right(encoded, "=")
	target := strings.concatenate({path, "?dns=", trimmed}, context.temp_allocator)
	req := build_http_request("GET", target, "", nil)
	return http_roundtrip(doh_port, req, allocator)
}

// Sends a request built by the caller, for the malformed and unsupported cases.
doh_raw :: proc(doh_port: int, request: string, allocator := context.allocator) -> Http_Result {
	return http_roundtrip(doh_port, transmute([]u8)request, allocator)
}

/*
One raw request, then everything the server says until it hangs up.

For the framing cases, where the question is not what any one reply says but how
many of them there are: a body framed differently from the way it was written
leaves bytes in the connection, and those bytes being read as a request and
answered is the thing to catch. Read reply by reply this is invisible - two
answers usually arrive in one record, and a reader that takes them one at a time
throws away whatever it over-read.
*/
doh_raw_until_close :: proc(doh_port: int, request: string, allocator := context.allocator) -> (data: string, ok: bool) {
	conn, dialled := dial_tls(doh_port, []string{"http/1.1"})
	if !dialled {
		return "", false
	}
	defer close_conn(&conn)

	if !conn_write(&conn, transmute([]u8)request) {
		return "", false
	}

	buf := make([dynamic]u8, 0, 8192, allocator)
	for len(buf) < 64 * 1024 {
		chunk: [4096]u8
		n, read_ok := conn_read(&conn, chunk[:])
		if !read_ok {
			break
		}
		append(&buf, ..chunk[:n])
	}
	return string(buf[:]), true
}

// Two POSTs down one connection, to prove keep-alive works.
doh_post_twice :: proc(doh_port: int, path: string, query: []u8, allocator := context.allocator) -> (a, b: Http_Result) {
	conn, ok := dial_tls(doh_port, []string{"http/1.1"})
	if !ok {
		return {}, {}
	}
	defer close_conn(&conn)

	req := build_http_request("POST", path, "application/dns-message", query)
	if !conn_write(&conn, req) {
		return {}, {}
	}
	a = read_http_response(&conn, allocator)
	if !a.ok {
		return a, {}
	}
	if !conn_write(&conn, req) {
		return a, {}
	}
	b = read_http_response(&conn, allocator)
	return a, b
}

@(private)
build_http_request :: proc(method, target, content_type: string, body: []u8) -> []u8 {
	b := strings.builder_make(context.temp_allocator)
	strings.write_string(&b, method)
	strings.write_byte(&b, ' ')
	strings.write_string(&b, target)
	strings.write_string(&b, " HTTP/1.1\r\nHost: elodin.local\r\nConnection: keep-alive\r\n")
	strings.write_string(&b, "Accept: application/dns-message\r\n")
	if content_type != "" {
		strings.write_string(&b, "Content-Type: ")
		strings.write_string(&b, content_type)
		strings.write_string(&b, "\r\n")
	}
	if len(body) > 0 {
		strings.write_string(&b, "Content-Length: ")
		strings.write_int(&b, len(body))
		strings.write_string(&b, "\r\n")
	}
	strings.write_string(&b, "\r\n")
	head := strings.to_string(b)

	out := make([]u8, len(head) + len(body), context.temp_allocator)
	copy(out, transmute([]u8)head)
	copy(out[len(head):], body)
	return out
}

@(private)
http_roundtrip :: proc(doh_port: int, request: []u8, allocator: mem.Allocator) -> Http_Result {
	conn, ok := dial_tls(doh_port, []string{"http/1.1"})
	if !ok {
		return {}
	}
	defer close_conn(&conn)

	if !conn_write(&conn, request) {
		return {}
	}
	return read_http_response(&conn, allocator)
}

@(private)
read_http_response :: proc(conn: ^Test_Conn, allocator: mem.Allocator) -> Http_Result {
	buf := make([dynamic]u8, 0, 8192, context.temp_allocator)
	header_end := -1

	for header_end < 0 {
		chunk: [4096]u8
		n, ok := conn_read(conn, chunk[:])
		if !ok {
			return {}
		}
		append(&buf, ..chunk[:n])
		header_end = find_header_end(buf[:])
		if len(buf) > 64 * 1024 {
			return {}
		}
	}

	head := string(buf[:header_end])
	status := parse_status_line(head) or_else 0
	if status == 0 {
		return {}
	}
	content_length := header_int(head, "content-length")

	body_start := header_end + 4
	for len(buf) - body_start < content_length {
		chunk: [4096]u8
		n, ok := conn_read(conn, chunk[:])
		if !ok {
			break
		}
		append(&buf, ..chunk[:n])
	}

	available := min(content_length, len(buf) - body_start)
	body := make([]u8, max(0, available), allocator)
	if available > 0 {
		copy(body, buf[body_start:body_start + available])
	}
	return Http_Result{status = status, body = body, headers = strings.clone(head, allocator), ok = true}
}

@(private)
find_header_end :: proc(b: []u8) -> int {
	for i in 0 ..< max(0, len(b) - 3) {
		if b[i] == '\r' && b[i + 1] == '\n' && b[i + 2] == '\r' && b[i + 3] == '\n' {
			return i
		}
	}
	return -1
}

// The most a mock reads of a request head before giving up on the connection.
@(private)
REQUEST_HEAD_MAX :: 16 * 1024

// Where the head ends in `req`, -1 until it has arrived, looking only at the
// `added` bytes the last read appended and the three before them.
@(private)
request_head_end :: proc(req: []u8, added: int) -> int {
	from := max(0, len(req) - added - 3)
	end := find_header_end(req[from:])
	return end if end < 0 else from + end
}

// The method and target of the request line `head` starts with.
@(private)
request_line :: proc(head: string) -> (method, target: string, ok: bool) {
	line_end := strings.index(head, "\r\n")
	line := head if line_end < 0 else head[:line_end]
	space := strings.index_byte(line, ' ')
	if space < 0 {
		return
	}
	rest := line[space + 1:]
	if end := strings.index_byte(rest, ' '); end >= 0 {
		rest = rest[:end]
	}
	return line[:space], rest, true
}

@(private)
parse_status_line :: proc(head: string) -> (status: int, ok: bool) {
	line_end := strings.index(head, "\r\n")
	line := head if line_end < 0 else head[:line_end]
	space := strings.index_byte(line, ' ')
	if space < 0 || space + 4 > len(line) {
		return 0, false
	}
	code := netx.parse_decimal(line[space + 1:space + 4], 999) or_return
	return int(code), true
}

@(private)
header_int :: proc(head: string, name: string) -> int {
	v, ok := netx.parse_decimal(header_value(head, name), u64(max(i32)))
	return int(v) if ok else 0
}

// The first field called `name`, trimmed; "" when there is none.
header_value :: proc(head: string, name: string) -> string {
	rest := head
	for {
		idx := strings.index(rest, "\r\n")
		if idx < 0 {
			return ""
		}
		rest = rest[idx + 2:]
		colon := strings.index_byte(rest, ':')
		if colon < 0 {
			return ""
		}
		// ASCII case only: `strings.equal_fold` folds Unicode, where U+017F is an `s`.
		if dns.name_equal_fold(rest[:colon], name) {
			line_end := strings.index(rest, "\r\n")
			value := rest[colon + 1:] if line_end < 0 else rest[colon + 1:line_end]
			return strings.trim_space(value)
		}
	}
}

// Whether `needle` appears in `head`, ASCII case ignored, as `header_value` compares.
header_contains :: proc(head: string, needle: string) -> bool {
	for i in 0 ..= len(head) - len(needle) {
		if dns.name_equal_fold(head[i:i + len(needle)], needle) {
			return true
		}
	}
	return false
}

// --- plain HTTP -----------------------------------------------------------

/*
One HTTP/1.1 request over plain TCP.

The metrics endpoint is the only thing this server speaks HTTP to without TLS in
front of it, so this is `http_roundtrip` without the handshake. It answers one
request per connection and closes, which is why nothing here tries to reuse the
socket.
*/
http_request :: proc(port: int, method: string, target: string, allocator := context.allocator) -> Http_Result {
	conn, ok := dial_tcp(port)
	if !ok {
		return {}
	}
	defer net.close(conn.socket)
	if !conn_write(&conn, build_http_request(method, target, "", nil)) {
		return {}
	}
	return read_http_response(&conn, allocator)
}

// Whether anything is listening at all, which is what the "off by default" case
// is asking.
tcp_port_open :: proc(port: int) -> bool {
	conn := dial_tcp(port) or_return
	net.close(conn.socket)
	return true
}

/*
Whether a `::` listener here takes IPv4 as well: not where
`net.ipv6.bindv6only` is set, or IPv6 is off. A case that asks a `::` or
`::ffff:0.0.0.0` listener over IPv4 needs it, and so does the readiness probe,
which asks over IPv4.
*/
dual_stack_available :: proc() -> bool {
	// The host setting that keeps IPv4 off `::`, read rather than waited out.
	if netx.bindv6only() {
		return false
	}
	server, err := netx.bound_udp_socket(net.IP6_Address{}, 0)
	if err != nil {
		return false
	}
	defer net.close(server)
	// Anywhere else the datagram is let take as long as any client's would, so
	// a loaded host does not read as one without dual stack and skip the cases.
	if net.set_option(server, .Receive_Timeout, CLIENT_TIMEOUT) != nil {
		return false
	}
	bound, berr := net.bound_endpoint(server)
	if berr != nil {
		return false
	}
	client, cerr := net.make_unbound_udp_socket(.IP4)
	if cerr != nil {
		return false
	}
	defer net.close(client)
	if _, serr := net.send_udp(client, []u8{0}, {net.IP4_Loopback, bound.port}); serr != nil {
		return false
	}
	buf: [1]u8
	_, _, rerr := net.recv_udp(server, buf[:])
	return rerr == nil
}

/*
Whether this machine can be an IPv6 client at all.

Asked before a case that needs one, so a container without IPv6 skips it rather
than failing it: that is a property of the machine, not of the server.
*/
ipv6_loopback_available :: proc() -> bool {
	socket, err := netx.bound_udp_socket(net.IP6_Loopback, 0)
	if err != nil {
		return false
	}
	net.close(socket)
	return true
}

Wildcard_Flood_Result :: struct {
	v4_answered: int,
	v6_answered: bool,
	// False when this machine could not send the IPv6 query at all, which the
	// caller has to tell apart from an answer that was withheld.
	v6_sent:     bool,
}

/*
An IPv4 flood and then one IPv6 query, both to one port a `::` bind is serving.

Interleaved in one procedure because the order is the whole point. A `::` bind is
a single dual-stack socket, so both families' datagrams land in one queue and the
server reads them in the order they were sent - the IPv6 query is therefore read
after the flood has spent whatever budget it is charged to, with no time in
between for tokens to accrue. Sent after a pause instead, it would be answered
out of whatever refilled during the pause whether the two clients share a bucket
or not, and the case would prove nothing.

The IPv4 side is drained first and the IPv6 reply read afterwards: it has been
waiting in its own socket since the server sent it, so reading it last costs
nothing and keeps the drain loop from spending its time on two timeouts.
*/
wildcard_flood :: proc(udp_port: int, query: []u8, count: int, drain := 700 * time.Millisecond) -> Wildcard_Flood_Result {
	res: Wildcard_Flood_Result

	v4, v4_err := net.make_unbound_udp_socket(.IP4)
	if v4_err != nil {
		return res
	}
	defer net.close(v4)
	v6, v6_err := net.make_unbound_udp_socket(.IP6)
	if v6_err != nil {
		return res
	}
	defer net.close(v6)
	for socket in ([]net.UDP_Socket{v4, v6}) {
		if net.set_option(socket, .Receive_Timeout, 50 * time.Millisecond) != nil || net.set_option(socket, .Send_Timeout, time.Second) != nil {
			return res
		}
		_ = netx.set_receive_buffer(socket, 4 << 20) // lint:allow a client buffer the kernel may cap; the cases do not depend on its size
	}

	out := send_burst(v4, query, count, net.Endpoint{address = net.IP4_Loopback, port = udp_port})

	// Straight after it, same port, other family.
	out[0], out[1] = 0xff, 0xff
	to_v6 := net.Endpoint {
		address = net.IP6_Loopback,
		port    = udp_port,
	}
	if _, serr := net.send_udp(v6, out, to_v6); serr != nil {
		return res
	}
	res.v6_sent = true

	res.v4_answered = drain_answers(v4, drain).answered
	buf := make([]u8, dns.MAX_MESSAGE, context.temp_allocator)
	if n, _, rerr := net.recv_udp(v6, buf); rerr == nil && n >= dns.HEADER_SIZE {
		res.v6_answered = true
	}
	return res
}

/*
Two TLS handshakes on `port` at `version`, the second offering the session the
first was given, each writing `request` and reading a reply before it closes.
The read is what brings in a TLS 1.3 server's tickets, which follow the
handshake. Driven on the raw `SSL`, because `tlsx.client_connect` never resumes.
*/
@(private)
tls_resumes :: proc(port: int, version: int, alpn: []string, request: []u8) -> (reused, ok: bool) {
	ctx := raw_tls_context(version, alpn) or_return
	defer tlsx.context_destroy(ctx)
	session: ^tlsx.SSL_SESSION
	defer if session != nil {tlsx.SSL_SESSION_free(session)}
	for round in 0 ..< 2 {
		conn := raw_tls_connect(ctx, port, session) or_return
		// close_notify only after a round that went through: SSL_shutdown(3)
		// is not to follow a fatal error.
		completed := false
		defer raw_tls_close(conn, shutdown = completed)
		if tlsx.SSL_write(conn.ssl, raw_data(request), c.int(len(request))) != c.int(len(request)) {
			return
		}
		b: [1]u8
		if tlsx.SSL_read(conn.ssl, &b, 1) != 1 {
			return
		}
		completed = true
		reused = tlsx.SSL_session_reused(conn.ssl) == 1
		if round == 0 {
			session = tlsx.SSL_get1_session(conn.ssl)
		}
	}
	return reused, true
}

/*
The TLS version a handshake with `port` settles on, offering every version up to
TLS 1.3, so the answer is the server's ceiling.
*/
tls_version_at :: proc(port: int) -> (version: int, ok: bool) {
	ctx := raw_tls_context(tlsx.TLS1_3_VERSION, nil) or_return
	defer tlsx.context_destroy(ctx)
	conn := raw_tls_connect(ctx, port) or_return
	defer raw_tls_close(conn)
	return int(tlsx.SSL_version(conn.ssl)), true
}

// A client session driven on the raw `SSL`, for what `tlsx.Conn` does not
// offer: resumption and the negotiated version. See `raw_tls_connect`.
@(private)
Raw_TLS :: struct {
	ssl:    ^tlsx.SSL,
	socket: net.TCP_Socket,
}

// An unverified client context offering at most `max_version`.
@(private)
raw_tls_context :: proc(max_version: int, alpn: []string) -> (ctx: ^tlsx.Context, ok: bool) {
	cerr: tlsx.Error
	ctx, cerr = tlsx.client_context(false, "", alpn, context.temp_allocator)
	if cerr != .None {
		return nil, false
	}
	if !tlsx.ssl_ctx_set_max_proto_version(ctx.ptr, c.long(max_version)) {
		tlsx.context_destroy(ctx)
		return nil, false
	}
	return ctx, true
}

/*
A completed handshake with `port` from `ctx`, offering `session` when it is not
nil. Everything is released on failure; on success the caller hands the result
to `raw_tls_close`.
*/
@(private)
raw_tls_connect :: proc(ctx: ^tlsx.Context, port: int, session: ^tlsx.SSL_SESSION = nil) -> (conn: Raw_TLS, ok: bool) {
	dialed, dial_ok := dial_tcp(port)
	if !dial_ok {
		return
	}
	ssl := tlsx.SSL_new(ctx.ptr)
	if ssl == nil {
		net.close(dialed.socket)
		return
	}
	conn = Raw_TLS{ssl = ssl, socket = dialed.socket}
	if tlsx.SSL_set_fd(ssl, c.int(net.Socket(dialed.socket))) != 1 ||
	   (session != nil && tlsx.SSL_set_session(ssl, session) != 1) ||
	   tlsx.SSL_connect(ssl) != 1 {
		raw_tls_close(conn, shutdown = false)
		return {}, false
	}
	return conn, true
}

// Send close_notify (unless `shutdown` is false, for a session that never
// completed its handshake), free the session and close the connection.
@(private)
raw_tls_close :: proc(conn: Raw_TLS, shutdown := true) {
	if shutdown {
		tlsx.SSL_shutdown(conn.ssl)
	}
	tlsx.SSL_free(conn.ssl)
	net.close(conn.socket)
}

/*
One TLS 1.2 handshake with `port` offering `offered`, or a TLS 1.3 one with
`tls13`, and the suite and ALPN protocol agreed; an empty suite is a handshake
the server refused. `groups`, when given, are the only key-exchange groups
offered. `failed` says why no handshake could be attempted at all - the client
could not be built, could not offer that list, or could not reach the port -
which says nothing about the server's suites.
*/
tls_handshake :: proc(port: int, offered: cstring, alpn: []string, tls13 := false, groups: cstring = nil) -> (chosen, agreed, failed: string) {
	version := tlsx.TLS1_3_VERSION if tls13 else tlsx.TLS1_2_VERSION
	ctx, built := raw_tls_context(version, alpn)
	if !built {
		return "", "", fmt.tprintf("a TLS %x client context could not be built", version)
	}
	defer tlsx.context_destroy(ctx)
	if tls13 {
		if !tlsx.ssl_ctx_set_min_proto_version(ctx.ptr, c.long(version)) || tlsx.SSL_CTX_set_ciphersuites(ctx.ptr, offered) != 1 {
			return "", "", fmt.tprintf("this client cannot offer %s over TLS 1.3 alone", offered)
		}
	} else if tlsx.SSL_CTX_set_cipher_list(ctx.ptr, offered) != 1 {
		return "", "", fmt.tprintf("this client cannot offer %s", offered)
	}
	if groups != nil && !tlsx.ssl_ctx_set1_groups_list(ctx.ptr, groups) {
		return "", "", fmt.tprintf("this client cannot offer the groups %s", groups)
	}
	if !tcp_port_open(port) {
		return "", "", fmt.tprintf("nothing listens on port %d", port)
	}
	tlsx.ERR_clear_error()
	conn, connected := raw_tls_connect(ctx, port)
	if !connected {
		// A refusal is the server's alert; anything else is no answer at all.
		refused := false
		for e := tlsx.ERR_get_error(); e != 0; e = tlsx.ERR_get_error() {
			reason := e & ERR_REASON_MASK
			refused ||= reason == SSL_R_SSLV3_ALERT_HANDSHAKE_FAILURE || reason == SSL_R_TLSV1_ALERT_PROTOCOL_VERSION
		}
		if !refused {
			return "", "", "the handshake failed without the server refusing it with an alert"
		}
		return "", "", ""
	}
	defer raw_tls_close(conn)
	data: [^]u8
	n: c.uint
	tlsx.SSL_get0_alpn_selected(conn.ssl, &data, &n)
	chosen = strings.clone_from_cstring(tlsx.SSL_CIPHER_get_name(SSL_get_current_cipher(conn.ssl)), context.temp_allocator)
	return chosen, strings.clone(string(data[:n]), context.temp_allocator), ""
}

// From `<openssl/err.h>` and `<openssl/sslerr.h>`: the reason in an error code,
// and the two alerts a server refuses a handshake with - no suite in common, or
// a version it will not speak.
@(private = "file")
ERR_REASON_MASK :: 0x7FFFFF
@(private = "file")
SSL_R_SSLV3_ALERT_HANDSHAKE_FAILURE :: 1040
@(private = "file")
SSL_R_TLSV1_ALERT_PROTOCOL_VERSION :: 1070

foreign import cipher_ssl "system:ssl"

@(default_calling_convention = "c")
foreign cipher_ssl {
	// Only what this suite asks of a session; `tlsx` binds the rest.
	@(private = "file")
	SSL_get_current_cipher :: proc(ssl: ^tlsx.SSL) -> ^tlsx.SSL_CIPHER ---
}
