package itest

import "core:fmt"
import "core:net"
import "core:strings"
import "core:sync"
import "core:thread"
import "elodin:h2"
import "elodin:loop"
import "elodin:tlsx"

/*
A DoH upstream, for testing elodin's HTTP/2 upstream client
(src/upstream/h2client.odin) against a real server rather than only against
elodin's own listener — cases_h2.odin and cases_transport.odin exercise that
side, with elodin as the server.

Answers over whichever protocol ALPN selects: HTTP/2 reuses the h2 package's
own server-side Conn (the same code the doh2 listener runs), and HTTP/1.1 is a
small POST-only responder, since httpmock.odin's is GET-only and unencrypted.
By default both paths reply 200 with `payload`, transaction ID patched to match
the query, and the fields below change that — elodin's own request encoding is
already covered elsewhere, so this only needs to look like a real DoH resolver
from the outside.
*/

Doh2_Mock :: struct {
	port:      int,
	path:      string,
	payload:   []u8,
	tls_ctx:   ^tlsx.Context,
	listener:  net.TCP_Socket,
	threads:   [dynamic]^thread.Thread,
	stop:      bool,

	mu:        sync.Mutex,
	h2_hits:   int,
	h1_hits:   int,
	// Connections accepted, so a case can tell one connection carrying every
	// query from one per query.
	accepts:   int,

	// Answer from the parity check's synthetic zone rather than with
	// `payload`, and keep the last reply for it to compare against, as
	// `Mock.replies` does for the plain mock.
	parity:     bool,
	// And its wide shapes with it.
	wide:       bool,
	replies:    Reply_Log,

	// Answer every query with this status instead, as a resolver behind a
	// maintenance page or over its rate limit does: over HTTP/1.1 with a short
	// text body, over h2 with none. Zero for 200.
	status:     int,
	// With `status`, the `Retry-After` value to send with it. Empty for none.
	retry_after: string,
	// Over HTTP/1.1, stretch each 200's body to this many bytes with zeros after
	// the real reply, so it still answers the query's header and question.
	pad:        int,
	// Over h2, answer with this `:status` and end the stream with a trailer
	// section of `trailers` after the body (RFC 9113 8.1). Zero for none.
	trailer_head: int,
	trailers:     []h2.Header_Field,
	// With a 200, the `Age` value to send with it (RFC 9111 5.1). Empty for none.
	age:          string,
	// Over h2, a 200 carrying this `content-length`, whatever the body's is.
	// Empty for none.
	content_length: string,
	// Over h2, GOAWAY(NO_ERROR) naming each stream just before it is answered,
	// as a resolver draining its connections sends.
	goaway:         bool,
}

doh2_mock_make :: proc(port: int, path: string, payload: []u8) -> ^Doh2_Mock {
	m := new(Doh2_Mock)
	m.port = port
	m.path = path
	m.payload = payload
	m.threads = make([dynamic]^thread.Thread, 0, 4)
	return m
}

// `alpn` lists what the mock offers, most preferred first. Pass {"http/1.1"}
// to test elodin falling back cleanly when a resolver has no h2 support.
doh2_mock_start :: proc(m: ^Doh2_Mock, cert_file, key_file: string, alpn: []string = {"h2", "http/1.1"}) -> bool {
	ctx, terr := tlsx.server_context(cert_file, key_file, alpn)
	if terr != .None {
		return false
	}

	// Nothing goes on `m` until the start has succeeded: a caller that stops
	// every mock it made, started or not, frees `m.tls_ctx` in `doh2_mock_stop`.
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
	m.listener = sock
	if !track_thread(&m.mu, &m.threads, thread.create_and_start_with_poly_data(m, doh2_mock_loop)) {
		m.tls_ctx = nil
		m.listener = 0
		net.close(sock)
		tlsx.context_destroy(ctx)
		return false
	}
	return true
}

doh2_mock_stop :: proc(m: ^Doh2_Mock) {
	sync.atomic_store(&m.stop, true)
	join_threads(&m.mu, &m.threads) // before the close, as in `mock_stop`
	if m.listener != 0 {
		net.close(m.listener)
	}
	delete(m.threads)
	reply_log_destroy(&m.replies)
	tlsx.context_destroy(m.tls_ctx)
	free(m)
}

// A copy of the last reply, and how many have gone out since the last reset.
doh2_mock_last_reply :: proc(m: ^Doh2_Mock, allocator := context.temp_allocator) -> (reply: []u8, count: int) {
	sync.mutex_lock(&m.mu)
	defer sync.mutex_unlock(&m.mu)
	return reply_log_read(&m.replies, allocator)
}

doh2_mock_reset_replies :: proc(m: ^Doh2_Mock) {
	sync.mutex_lock(&m.mu)
	defer sync.mutex_unlock(&m.mu)
	reply_log_reset(&m.replies)
}

// The last replies the mock sent since the reset; see `Reply_Log.kept`.
doh2_mock_kept_replies :: proc(m: ^Doh2_Mock, allocator := context.temp_allocator) -> [][]u8 {
	sync.mutex_lock(&m.mu)
	defer sync.mutex_unlock(&m.mu)
	return reply_log_kept(&m.replies, allocator)
}

// Requests answered over h2 and over HTTP/1.1, so a test can tell which
// protocol ALPN actually picked rather than only that a query was answered.
doh2_mock_counts :: proc(m: ^Doh2_Mock) -> (h2_hits, h1_hits: int) {
	sync.mutex_lock(&m.mu)
	defer sync.mutex_unlock(&m.mu)
	return m.h2_hits, m.h1_hits
}

// Connections the mock has accepted.
doh2_mock_accepts :: proc(m: ^Doh2_Mock) -> int {
	sync.mutex_lock(&m.mu)
	defer sync.mutex_unlock(&m.mu)
	return m.accepts
}

@(private = "file")
doh2_mock_loop :: proc(m: ^Doh2_Mock) {
	for !sync.atomic_load(&m.stop) {
		client, _, err := net.accept_tcp(m.listener)
		if err != nil {
			continue
		}
		sync.mutex_lock(&m.mu)
		m.accepts += 1
		sync.mutex_unlock(&m.mu)
		// The handshake is bounded by this as a whole, not per read - see
		// `HANDSHAKE_TIMEOUT`.
		if net.set_option(client, .Receive_Timeout, HANDSHAKE_TIMEOUT) != nil {
			net.close(client)
			continue
		}
		conn := new(Doh2_Conn)
		conn.mock = m
		conn.socket = client
		if !track_thread(&m.mu, &m.threads, thread.create_and_start_with_poly_data(conn, doh2_mock_conn)) {
			net.close(client)
			free(conn)
		}
	}
}

@(private = "file")
Doh2_Conn :: struct {
	mock:   ^Doh2_Mock,
	socket: net.TCP_Socket,
	tls:    ^tlsx.Conn,
}

@(private = "file")
doh2_mock_conn :: proc(conn: ^Doh2_Conn) {
	m := conn.mock
	defer free(conn)

	tls_conn, terr := tlsx.server_accept(m.tls_ctx, conn.socket)
	if terr != .None {
		net.close(conn.socket)
		return
	}
	// Back to the poll interval now the handshake is done, so this thread keeps
	// noticing the stop flag.
	tlsx.set_read_timeout(tls_conn, POLL_INTERVAL)
	conn.tls = tls_conn
	defer tlsx.close(tls_conn)

	if tlsx.alpn_protocol(tls_conn) == "h2" {
		doh2_serve_h2(conn)
		return
	}
	doh2_serve_http1(conn)
}

// --- HTTP/2 ------------------------------------------------------------

@(private = "file")
doh2_io_read :: proc(user: rawptr, buf: []u8) -> (n: int, ok: bool) {
	conn := cast(^Doh2_Conn)user
	for {
		if sync.atomic_load(&conn.mock.stop) {
			return 0, false
		}
		got, err := tlsx.read(conn.tls, buf)
		#partial switch err {
		case .None:
			return got, true
		case .Timeout:
			continue
		case:
			return 0, false
		}
	}
}

@(private = "file")
doh2_io_write :: proc(user: rawptr, buf: []u8) -> bool {
	conn := cast(^Doh2_Conn)user
	_, err := tlsx.write(conn.tls, buf)
	return err == .None
}

@(private = "file")
doh2_serve_h2 :: proc(conn: ^Doh2_Conn) {
	io := h2.IO{user = conn, read = doh2_io_read, write = doh2_io_write}
	hc := h2.make_conn(io, doh2_handler, conn)
	if hc == nil {
		return
	}
	h2.serve(hc)
	h2.conn_wait_idle(hc)
	h2.conn_unref(hc)
}

@(private = "file")
doh2_handler :: proc(hc: ^h2.Conn, req: ^h2.Request) {
	conn := cast(^Doh2_Conn)hc.user
	m := conn.mock
	defer h2.request_destroy(hc, req)

	path := req.path
	if idx := strings.index_byte(path, '?'); idx >= 0 {
		path = path[:idx]
	}
	if path != m.path || req.method != "POST" || len(req.body) < 2 {
		_ = h2.respond(hc, req.stream_id, h2.Response{status = 404}) // lint:allow a refusal that fails leaves the client a short read, which it reports
		return
	}

	sync.mutex_lock(&m.mu)
	m.h2_hits += 1
	sync.mutex_unlock(&m.mu)

	if m.status != 0 {
		doh2_respond_status(hc, req.stream_id, m.status, m.retry_after)
		return
	}
	body := doh2_reply_body(m, req.body, context.temp_allocator)
	if m.goaway {
		h2.shutdown(hc)
	}
	if m.trailer_head != 0 {
		doh2_respond_raw(hc, req.stream_id, m.trailer_head, body, nil, m.trailers, with_trailers = true)
		return
	}
	if m.content_length != "" {
		doh2_respond_raw(hc, req.stream_id, 200, body, []h2.Header_Field{{name = "content-length", value = m.content_length}}, nil, with_trailers = false)
		return
	}
	if m.age != "" {
		doh2_respond_raw(hc, req.stream_id, 200, body, []h2.Header_Field{{name = "age", value = m.age}}, nil, with_trailers = false)
		return
	}
	_ = h2.respond(hc, req.stream_id, h2.Response{status = 200, content_type = "application/dns-message", body = body}) // lint:allow a reply that fails leaves the client a short read, which it reports
}

/*
A response with header fields `extra` and, when `with_trailers`, a trailer
section of `trailers` (empty or not), which `h2.respond` never sends, written as raw frames under the
connection's lock as `respond` writes its own. Literals without indexing, so the
client's HPACK table is left as the server's encoder expects. The stream stays
in the mock's table until the connection goes.
*/
@(private = "file")
doh2_respond_raw :: proc(hc: ^h2.Conn, stream_id: u32, status: int, body: []u8, extra, trailers: []h2.Header_Field, with_trailers: bool) {
	head := make([dynamic]u8, 0, 64, context.temp_allocator)
	h2.encode_header(&head, ":status", fmt.tprint(status))
	h2.encode_header(&head, "content-type", "application/dns-message")
	for f in extra {
		h2.encode_header(&head, f.name, f.value)
	}
	tail := make([dynamic]u8, 0, 64, context.temp_allocator)
	for f in trailers {
		h2.encode_header(&tail, f.name, f.value)
	}
	out := make([dynamic]u8, 0, len(head) + len(body) + len(tail) + 3 * h2.FRAME_HEADER_SIZE, context.temp_allocator)
	h2.write_frame_header(&out, len(head), .Headers, h2.FLAG_END_HEADERS, stream_id)
	append(&out, ..head[:])
	h2.write_frame_header(&out, len(body), .Data, 0 if with_trailers else h2.FLAG_END_STREAM, stream_id)
	append(&out, ..body)
	if with_trailers {
		h2.write_frame_header(&out, len(tail), .Headers, h2.FLAG_END_HEADERS | h2.FLAG_END_STREAM, stream_id)
		append(&out, ..tail[:])
	}
	loop.lock(&hc.mu)
	_ = hc.io.write(hc.io.user, out[:]) // lint:allow frames that fail leave the client a short read, which it reports
	loop.unlock(&hc.mu)
}

/*
A bodiless `status`, with `retry-after` when that is not empty, which
`h2.Response` has no field for: raw frames, as `doh2_respond_raw`
writes them.
*/
@(private = "file")
doh2_respond_status :: proc(hc: ^h2.Conn, stream_id: u32, status: int, retry_after: string) {
	head := make([dynamic]u8, 0, 64, context.temp_allocator)
	h2.encode_header(&head, ":status", fmt.tprint(status))
	if retry_after != "" {
		h2.encode_header(&head, "retry-after", retry_after)
	}
	out := make([dynamic]u8, 0, len(head) + h2.FRAME_HEADER_SIZE, context.temp_allocator)
	h2.write_frame_header(&out, len(head), .Headers, h2.FLAG_END_HEADERS | h2.FLAG_END_STREAM, stream_id)
	append(&out, ..head[:])
	loop.lock(&hc.mu)
	_ = hc.io.write(hc.io.user, out[:]) // lint:allow frames that fail leave the client a short read, which it reports
	loop.unlock(&hc.mu)
}

// --- HTTP/1.1 ------------------------------------------------------------

@(private = "file")
doh2_serve_http1 :: proc(conn: ^Doh2_Conn) {
	m := conn.mock

	req := make([dynamic]u8, 0, 2048, context.temp_allocator)
	header_end := -1
	for header_end < 0 {
		if sync.atomic_load(&m.stop) {
			return
		}
		chunk: [1024]u8
		n, err := tlsx.read(conn.tls, chunk[:])
		if err == .Timeout {
			continue
		}
		if err != .None || n <= 0 {
			return
		}
		append(&req, ..chunk[:n])
		header_end = request_head_end(req[:], n)
		if header_end < 0 && len(req) > REQUEST_HEAD_MAX {
			return
		}
	}

	head := string(req[:header_end])
	body := req[header_end + 4:]

	method, path, parsed := request_line(head)
	if !parsed || method != "POST" {
		return
	}

	content_length := header_int(head, "content-length")

	for len(body) < content_length {
		if sync.atomic_load(&m.stop) {
			return
		}
		chunk: [1024]u8
		n, err := tlsx.read(conn.tls, chunk[:])
		if err == .Timeout {
			continue
		}
		if err != .None || n <= 0 {
			return
		}
		append(&req, ..chunk[:n])
		body = req[header_end + 4:]
	}

	if path != m.path || content_length < 2 {
		_, _ = tlsx.write(conn.tls, transmute([]u8)string("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")) // lint:allow a refusal that fails leaves the client a short read, which it reports
		return
	}

	sync.mutex_lock(&m.mu)
	m.h1_hits += 1
	sync.mutex_unlock(&m.mu)

	if m.status != 0 {
		page := fmt.tprintf(
			"HTTP/1.1 %d Unavailable\r\nContent-Type: text/plain\r\n%sContent-Length: 11\r\nConnection: close\r\n\r\nmaintenance",
			m.status,
			fmt.tprintf("Retry-After: %s\r\n", m.retry_after) if m.retry_after != "" else "",
		)
		_, _ = tlsx.write(conn.tls, transmute([]u8)page) // lint:allow a page that fails leaves the client a short read, which it reports
		return
	}

	reply := doh2_reply_body(m, body[:content_length], context.temp_allocator)
	if m.pad > len(reply) {
		padded := make([]u8, m.pad, context.temp_allocator)
		copy(padded, reply)
		reply = padded
	}
	b := strings.builder_make(context.temp_allocator)
	strings.write_string(&b, "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: ")
	strings.write_int(&b, len(reply))
	if m.age != "" {
		strings.write_string(&b, "\r\nAge: ")
		strings.write_string(&b, m.age)
	}
	strings.write_string(&b, "\r\nConnection: close\r\n\r\n")
	out := transmute([]u8)strings.to_string(b)

	// `tlsx.write` writes the whole slice or fails.
	if _, err := tlsx.write(conn.tls, out); err == .None {
		_, _ = tlsx.write(conn.tls, reply) // lint:allow a body that fails leaves the client a short read, which it reports
	}
}

// A copy of the mock's canned payload with the transaction ID patched to
// match the query that asked for it - or, for a parity mock, the synthetic
// zone's answer, whole: DoH has no datagram to truncate for.
@(private = "file")
doh2_reply_body :: proc(m: ^Doh2_Mock, query: []u8, allocator := context.allocator) -> []u8 {
	if m.parity {
		out := parity_synth_reply(query, true, allocator, wide = m.wide)
		sync.mutex_lock(&m.mu)
		defer sync.mutex_unlock(&m.mu)
		reply_log_record(&m.replies, out)
		return out
	}
	return clone_with_id(m.payload, query, allocator)
}
