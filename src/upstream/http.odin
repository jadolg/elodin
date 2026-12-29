package upstream

import "core:mem"
import "core:net"
import "core:slice"
import "core:strings"
import "core:time"
import "elodin:dns"
import "elodin:h2"
import "elodin:logx"
import "elodin:loop"
import "elodin:netx"
import "elodin:quote"
import "elodin:tlsx"

/*
A small HTTP/1.1 client.

It exists to serve two callers: blocklist downloads, which have no HTTP/2
server to talk to, and DoH upstream queries (RFC 8484) against a resolver that
ALPN showed does not speak h2 — see h2client.odin for the one that does.
*/

// Either half of a connection: plain TCP or TLS-wrapped.
Stream :: struct {
	socket: net.TCP_Socket,
	tls:    ^tlsx.Conn,
	// `Upstream.epoch` when the address dialled was read, which a refresh
	// may since have moved away from (`dialled_current_locked`).
	epoch:  int,
}

@(private)
stream_read :: proc(s: ^Stream, buf: []u8) -> (n: int, err: Error) {
	if s.tls != nil {
		got, terr := tlsx.read(s.tls, buf)
		if terr == .Closed {
			return 0, .None
		}
		// A read that ran out of time is a timeout on either half: `IO_Error`
		// says the peer broke, not that it was slow.
		if terr != .None {
			return 0, roundtrip_failure(terr)
		}
		return got, .None
	}
	got, nerr := loop.recv_tcp(s.socket, buf)
	if nerr != nil {
		return 0, .Timeout if netx.timed_out(nerr) else .IO_Error
	}
	return got, .None
}

/*
`deadline`, when set, bounds the write, and `idle` any one write under it, as
`reader_fill` does for reads. Either way the bound is on the whole call, not on
each send: `tlsx.write` holds a call to one timeout, and so does
`loop.send_tcp`, whose clock runs from the call and does not restart when a
short send makes progress.
*/
@(private)
stream_write :: proc(s: ^Stream, buf: []u8, deadline := time.Tick{}, idle := time.Duration(0)) -> Error {
	if !stream_set_write_deadline(s, deadline, idle = idle) {
		return .Timeout
	}
	if s.tls != nil {
		if _, err := tlsx.write(s.tls, buf); err != .None {
			return roundtrip_failure(err)
		}
		return .None
	}
	// One call: `loop.send_tcp` writes the whole buffer or says why not.
	_, err := loop.send_tcp(s.socket, buf)
	if err != nil {
		return .Timeout if netx.timed_out(err) else .IO_Error
	}
	return .None
}

// The least a stream wait is handed: see `stream_set_read_deadline`.
@(private)
MIN_SOCKET_WAIT :: time.Millisecond

/*
Bound the next read to `deadline`, and to `idle` from now if that ends sooner,
on whichever half the stream reads through. With neither, nothing is set and
the socket's own timeouts apply. False, with nothing set, once `deadline` has
passed.

What is left is never put under `MIN_SOCKET_WAIT`, and that is not rounding.
`SO_RCVTIMEO` is a `timeval`, so core:net turns a duration under a microsecond
into a zero one - which on Linux does not mean "expire at once" but "no timeout
at all", and the read that was meant to be the shortest of all would be the one
that never returned. A caller reaching here with a sliver of its deadline left
is ordinary: a waiter that woke a hair before its own expiry.
*/
@(private)
stream_set_read_deadline :: proc(s: ^Stream, deadline: time.Tick, idle := time.Duration(0)) -> bool {
	wait, bounded := stream_wait_left(deadline, idle) or_return
	if !bounded {
		return true
	}
	if s.tls != nil {
		tlsx.set_read_timeout(s.tls, wait) // lint:allow the setter, past `stream_wait_left`
	} else {
		_ = net.set_option(s.socket, .Receive_Timeout, wait) // lint:allow the setter, past `stream_wait_left`
	}
	return true
}

// The same for the next write, with the same floor for the same reason:
// `SO_SNDTIMEO` is a `timeval` too.
@(private)
stream_set_write_deadline :: proc(s: ^Stream, deadline: time.Tick, idle := time.Duration(0)) -> bool {
	wait, bounded := stream_wait_left(deadline, idle) or_return
	if !bounded {
		return true
	}
	if s.tls != nil {
		tlsx.set_write_timeout(s.tls, wait) // lint:allow the setter, past `stream_wait_left`
	} else {
		_ = net.set_option(s.socket, .Send_Timeout, wait) // lint:allow the setter, past `stream_wait_left`
	}
	return true
}

/*
How long the next wait may run: what is left of `deadline`, or `idle` if that
is shorter, floored at `MIN_SOCKET_WAIT` and noted for the tests
(`note_stream_wait`). `bounded` is false with neither set; `ok` is false once
`deadline` has passed. Both bounds are taken from one clock read, so a thread
held up on its way here has spent its deadline but not its idle bound, which
is a wait for the peer.
*/
@(private)
stream_wait_left :: proc(deadline: time.Tick, idle: time.Duration) -> (wait: time.Duration, bounded, ok: bool) {
	if deadline == {} && idle <= 0 {
		return 0, false, true
	}
	now := loop.tick_now()
	wait = idle
	if deadline != {} {
		left := time.tick_diff(now, deadline)
		if left <= 0 {
			return 0, true, false
		}
		if idle <= 0 || left < idle {
			wait = left
		}
	}
	wait = max(wait, MIN_SOCKET_WAIT)
	note_stream_wait(now, time.tick_add(now, wait))
	return wait, true, true
}

@(private)
stream_close :: proc(s: ^Stream) {
	if s.tls != nil {
		tlsx.close(s.tls)
		s.tls = nil
		return
	}
	net.close(s.socket)
}

/*
Not `core:bufio`: every read here is held to the exchange's deadline, through
`stream_set_read_deadline`, and a line ends at CRLF with a bare CR or LF in it
refused (RFC 9112 2.2), where `bufio.reader_read_string` splits on a bare LF.
*/
@(private)
Buf_Reader :: struct {
	stream:   ^Stream,
	buf:      [dynamic]u8,
	pos:      int,
	// When the whole exchange must be over, and how long any one read may
	// wait; either may be zero for no such bound, and with both zero the
	// timeouts already on the socket apply. See `reader_fill`.
	deadline: time.Tick,
	idle:     time.Duration,
	// The peer has closed: what `reader_to_end` waits for, and the only thing
	// that ends a body with no framing.
	closed:   bool,
	// Some of the response has arrived, whether or not `buf` still holds it.
	received: bool,
}

/*
Read once more from the stream into `buf`. `unread`, when given, is how many
bytes past the cursor the caller is waiting for, so the buffer grows to hold
exactly that rather than doubling past it.
*/
@(private)
reader_fill :: proc(r: ^Buf_Reader, unread := 0) -> Error {
	/*
	A timeout per read bounds a silent peer and nothing else: a peer sending a
	line just inside it, again and again, would hold the exchange for as long as
	the field limit and the body limit let it (#445). So each read waits for what
	is left of the deadline at most.
	*/
	if !stream_set_read_deadline(r.stream, r.deadline, idle = r.idle) {
		return .Timeout
	}
	chunk: [HTTP_READ_CHUNK]u8
	// What has been read past is dropped rather than grown over, or a chunked
	// body would be held twice: here, and in the body its chunks are copied to.
	// A view into `buf` lasts only until the next read, so nothing points here.
	if r.pos > 0 && len(r.buf) + len(chunk) > cap(r.buf) {
		kept := copy(r.buf[:], r.buf[r.pos:])
		resize(&r.buf, kept)
		r.pos = 0
	}
	// No more than a waiting read needs once the buffer is full, so the buffer
	// grown for it holds what arrives: bytes the peer sent behind it would grow
	// the whole thing again. Room already there is filled, or what follows a
	// chunk would take a read of its own.
	size := len(chunk)
	if unread > 0 {
		size = clamp(max(unread - (len(r.buf) - r.pos), cap(r.buf) - len(r.buf)), 1, len(chunk))
	}
	n, err := stream_read(r.stream, chunk[:size])
	if err != .None {
		return err
	}
	/*
	Nothing read and no error is the peer having closed.

	`Peer_Closed` only when it closed without having said anything at all,
	which on a pooled connection is routine - it is what `Connection:
	keep-alive` costs when the server's idle timer is shorter than ours - and
	is the one thing `record_failure` must not read as an outage. Once a byte
	of the response has arrived the same close is a reply cut in half, which is
	the server breaking and has to be counted as one, which is what `received`
	answers.

	`reader_to_end` reaches here for the opposite reason, as the close that
	ends a body with no length, and discards whichever of the two it gets.
	*/
	if n == 0 {
		r.closed = true
		return .Peer_Closed if !r.received else .IO_Error
	}
	r.received = true
	// Doubled as bytes arrive, but never past what a waiting read needs - the
	// drop above runs on any read that could grow `buf`, so the cursor is at
	// zero here and that is `unread`.
	// Not reserved to `unread` outright: a length the peer declares and never
	// sends must not cost more than twice what it did send.
	if need := len(r.buf) + n; need > cap(r.buf) {
		grow := max(2 * cap(r.buf), need)
		if unread > 0 {
			grow = min(grow, max(unread, need))
		}
		reserve(&r.buf, grow)
	}
	// Bytes taken off the socket cannot be put back: dropped, the response
	// would go on with a gap in it rather than fail.
	if _, aerr := append(&r.buf, ..chunk[:n]); aerr != nil {
		return .Too_Large
	}
	return .None
}

/*
Read up to and including the next CRLF, returning the line without it.

The result is a view into `r.buf`, which a later read may shift down over the
bytes already consumed, or past its capacity move to a different block. So a
line is good until the next read and no longer: `http_exchange` finishes with
each one inside the iteration that produced it, and clones the one thing it
keeps. Anything added here that holds a line across a read has to copy it first.
*/
@(private)
reader_line :: proc(r: ^Buf_Reader) -> (line: string, err: Error) {
	for {
		if idx := index_crlf(r.buf[r.pos:]); idx >= 0 {
			start := r.pos
			r.pos += idx + 2
			line = string(r.buf[start:start + idx])
			/*
			A bare CR or LF, or a NUL, is refused (RFC 9112 2.2, RFC 9110 5.5),
			as the server's `http_line` does (#432). Kept, `Connection:
			keep-alive\nConnection: close` would be one field with no `close` in
			it where a peer taking the LF for a line end sent two (#437).
			*/
			for i in 0 ..< len(line) {
				if line[i] == '\r' || line[i] == '\n' || line[i] == 0 {
					return "", .HTTP_Error
				}
			}
			return line, .None
		}
		if len(r.buf) - r.pos > MAX_HTTP_LINE {
			return "", .HTTP_Error
		}
		reader_fill(r) or_return
	}
}

@(private)
index_crlf :: proc(b: []u8) -> int {
	for i in 0 ..< max(0, len(b) - 1) {
		if b[i] == '\r' && b[i + 1] == '\n' {
			return i
		}
	}
	return -1
}

@(private)
reader_exact :: proc(r: ^Buf_Reader, n: int) -> (data: []u8, err: Error) {
	// A count no read can satisfy. Falling through would step the cursor
	// backwards and return a slice ending before it starts; the bounds check
	// behind that is a crash a peer can reach, so refuse it as an error here.
	if n < 0 {
		return nil, .HTTP_Error
	}
	for len(r.buf) - r.pos < n {
		reader_fill(r, n) or_return
	}
	start := r.pos
	r.pos += n
	return r.buf[start:start + n], .None
}

/*
`data`, the body as read into `r.buf`, as the caller's own. A list is up to
`max_body` bytes, and a copy out of the buffer holds it twice at the peak - a 64
MB list costing 128 MB on top of the rule sets a refresh builds (#414). So when
the buffer is in the caller's allocator it is the body: moved to its start, cut
to its length, and `r.buf` left empty for the exchange's deferred delete. An
empty body is nil, which `shrink` to nothing leaves. A copy the caller's
allocator cannot hold is `Too_Large`, as a buffer that cannot grow is in
`reader_fill`, not an empty body read as a success.
*/
@(private)
reader_take :: proc(r: ^Buf_Reader, data: []u8, allocator: mem.Allocator) -> ([]u8, Error) {
	if r.buf.allocator != allocator {
		out, err := slice.clone(data, allocator)
		return out, .Too_Large if err != nil else .None
	}
	// A body read past a shift already starts the buffer.
	if raw_data(data) != raw_data(r.buf) {
		copy(r.buf[:], data)
	}
	resize(&r.buf, len(data))
	// In place: a heap block cut short is not moved.
	shrink(&r.buf)
	body := r.buf[:]
	r.buf = {}
	return body, .None
}

// How much of a chunk is read before it is copied into the body; see `read_chunked`.
@(private)
CHUNK_PIECE :: 64 * 1024

/*
Read until the peer closes, for responses with no length information.

Bounded by `limit`, like every other framing path: the head is at most
`MAX_HTTP_HEADERS` lines of at most `MAX_HTTP_LINE` each, and both the chunked
and the Content-Length readers check the exchange's `max_body`.
This one has nothing to check against, so without `limit` a peer that never
sent a length - by omitting both headers, or by sending a Content-Length that is
not a length - would decide on its own how much of our memory to take.
*/
@(private)
reader_to_end :: proc(r: ^Buf_Reader, limit: int) -> (data: []u8, err: Error) {
	for {
		// Checked before the next read rather than after, so the buffer is never
		// grown past the limit it is about to be refused for.
		if len(r.buf) - r.pos > limit {
			return nil, .Too_Large
		}
		/*
		The close is the end of the body, and nothing else is. Were any failed
		read to end it, a deadline or a read timeout would cut it short and the
		part that had arrived would come back as the whole, with no error - for
		a list, a partial copy written over the good cached one (#445).
		*/
		if ferr := reader_fill(r, limit + 1); ferr != .None {
			if r.closed {
				break
			}
			return nil, ferr
		}
	}
	return r.buf[r.pos:], .None
}

Http_Response :: struct {
	status:   int,
	body:     []u8,
	location: string,
	// Whether the server agreed to keep the connection open.
	keep_alive: bool,
	// The final response's `Retry-After` in seconds from its arrival, when its
	// status is one `h2.status_asks_to_wait` names; zero for none, or one that
	// did not parse. See `h2.retry_after_of`.
	retry_after: u32,
	// The final response's `Age` (RFC 9111 5.1) in seconds; zero for none, or one
	// that did not parse. See `h2.age_of`.
	age:         u32,
	// The final response's header section was read to its end and its framing
	// accepted, so `status` and its fields are the server's whole word whatever
	// became of the body.
	whole_head:  bool,
}

Http_Request :: struct {
	method:       string,
	path:         string,
	host:         string,
	body:         []u8,
	content_type: string,
	accept:       string,
}

/*
RFC 9110 5.5: a field value an HTTP/1.1 request can carry. `h2.field_value_is_valid`
holds RFC 9113's rule, which refuses only what ends a field (NUL, CR, LF) and
the whitespace a reader trims; RFC 9110 also refuses every other control but
HTAB, which may sit between `field-vchar`s, and DEL.
*/
@(private = "file")
request_field_value_is_valid :: proc(value: string) -> bool {
	for i in 0 ..< len(value) {
		if (value[i] < ' ' && value[i] != '\t') || value[i] == 0x7f {
			return false
		}
	}
	return h2.field_value_is_valid(value)
}

// What `http_exchange` takes for a body unless told otherwise: a blocklist. A
// DoH reply is a DNS message and passes `dns.MAX_MESSAGE` instead (#525).
MAX_HTTP_BODY :: 64 * 1024 * 1024

/*
How many header fields — or trailer fields, which are read by the same loop —
one exchange may carry. Interim (1xx) responses draw on the headers' budget,
each one costing a field on top of its own, so a budget per response would let a
run of interim responses go on a hundred times as long. Trailers have a budget
of their own.

`reader_line` bounds a line at 64 KB but says nothing about how many lines
follow, so without this a peer sending short fields forever would be read for
as long as it kept the socket open. A hundred is well past what any list host or DoH resolver
sends; the largest seen in practice is around twenty.
*/
@(private)
MAX_HTTP_HEADERS :: 100

// How many redirects `fetch_url` follows before it gives up on a list.
@(private)
MAX_REDIRECTS :: 5

// The longest field or status line `reader_line` reads: with `MAX_HTTP_HEADERS`,
// what bounds the head.
@(private)
MAX_HTTP_LINE :: 64 * 1024

// What one read off the wire takes at most, and what a body or a response
// buffer starts at.
@(private)
HTTP_READ_CHUNK :: 8192

/*
Perform one request/response exchange on `stream`.

The returned body is allocated from `allocator`; everything else borrows from
scratch memory and must be copied if it needs to outlive the call. The response
is read through a buffer from `context.allocator`, freed before returning or,
when `allocator` is that same allocator, handed over as the body (see
`reader_take`). So it has to be an allocator that frees: in an arena, every
block the buffer outgrew would stay.

`deadline`, when set, bounds the request's writes and the reading of the whole
response, and `idle` any one read or write under it; see `stream_write` and
`reader_fill`. Without one, only the timeouts already on
the stream apply, and those are per read.

`max_body` is the most the body may be, in every framing, and so the most
`allocator` is asked to hold for it; the reader's buffer holds the fields as
well. A longer body is `Too_Large`, and a declared length past it is refused
before any of the body is read.
*/
http_exchange :: proc(
	stream: ^Stream,
	req: Http_Request,
	allocator := context.allocator,
	deadline := time.Tick{},
	idle := time.Duration(0),
	max_body := MAX_HTTP_BODY,
) -> (
	resp: Http_Response,
	err: Error,
) {
	write_http_request(stream, req, deadline, idle) or_return

	// On the heap rather than in scratch, which keeps every block the buffer
	// outgrows until the caller's `free_all` - for a blocklist refresh, every
	// list's download until the last one has loaded.
	r := Buf_Reader {
		stream   = stream,
		buf      = make([dynamic]u8, 0, HTTP_READ_CHUNK),
		deadline = deadline,
		idle     = idle,
	}
	defer delete(r.buf)

	head: Http_Head
	if herr := read_http_head(&r, &resp, &head, max_body); herr != .None {
		return resp, herr
	}
	// Called before the return: a `return resp, call()` would hand back the
	// copy of `resp` taken before the body went into it.
	berr := read_http_body(&r, &resp, head, allocator, max_body)
	return resp, berr
}

/*
Write `req` onto `stream`: the request line, its fields, and its body.
`.HTTP_Error`, with nothing written, for a field the wire cannot carry as given;
`.Out_Of_Memory`, with nothing written, where the head could not be built whole.
*/
@(private)
write_http_request :: proc(stream: ^Stream, req: Http_Request, deadline: time.Tick, idle: time.Duration) -> Error {
	/*
	Every field goes onto the wire verbatim, so a byte there the request line or
	a header cannot hold is a request of this client's making that a server reads
	some other way - or, given a CR LF, one carrying fields nobody meant to send.
	Checked here, where every request is written: a list url comes from config,
	and a redirect's from whoever answered (#438). The method and the two header
	values are held to the same rule, so that a caller passing one through cannot
	open the same hole.
	*/
	// An empty target is none at all (RFC 9112 3.2), and `target_is_valid` lets
	// "" through.
	if !h2.is_token(req.method) ||
	   req.path == "" ||
	   !h2.target_is_valid(req.path) ||
	   !h2.authority_is_valid(req.host) ||
	   !request_field_value_is_valid(req.accept) ||
	   !request_field_value_is_valid(req.content_type) {
		return .HTTP_Error
	}
	// A builder refused a growth drops that write and carries on, so a head
	// built short would go out as a prefix the server cannot read.
	dry := false
	watch := dns.Dry_Watch{context.temp_allocator, &dry}
	b := strings.builder_make(dns.dry_watch_allocator(&watch))
	strings.write_string(&b, req.method)
	strings.write_byte(&b, ' ')
	strings.write_string(&b, req.path)
	strings.write_string(&b, " HTTP/1.1\r\nHost: ")
	strings.write_string(&b, req.host)
	strings.write_string(&b, "\r\nUser-Agent: elodin\r\nConnection: keep-alive\r\n")
	if req.accept != "" {
		strings.write_string(&b, "Accept: ")
		strings.write_string(&b, req.accept)
		strings.write_string(&b, "\r\n")
	}
	if len(req.body) > 0 {
		if req.content_type != "" {
			strings.write_string(&b, "Content-Type: ")
			strings.write_string(&b, req.content_type)
			strings.write_string(&b, "\r\n")
		}
		strings.write_string(&b, "Content-Length: ")
		strings.write_int(&b, len(req.body))
		strings.write_string(&b, "\r\n")
	}
	strings.write_string(&b, "\r\n")
	if dry {
		return .Out_Of_Memory
	}

	stream_write(stream, transmute([]u8)strings.to_string(b), deadline, idle) or_return
	if len(req.body) > 0 {
		stream_write(stream, req.body, deadline, idle) or_return
	}
	return .None
}

// What a response's head says about its framing, and the count of field lines
// read so far across every response of the exchange.
@(private)
Http_Head :: struct {
	http_1_0:       bool,
	content_length: int,
	chunked:        bool,
	headers:        int,
	seen_retry:     bool,
	seen_age:       bool,
}

/*
Read the response's head into `resp` and `head`: the status line and fields,
past every interim response. On a refusal `resp` holds what was read so far.
*/
@(private)
read_http_head :: proc(r: ^Buf_Reader, resp: ^Http_Response, head: ^Http_Head, max_body: int) -> Error {
	/*
	Interim (1xx) responses come first and are passed over: their fields are
	read under the same rules, then dropped, and the next status line is the
	response's own (RFC 9110 15.2). Each one counts against the field limit,
	or a peer could send them forever (#442).
	*/
	// A close announced by any response of the exchange, interim ones included,
	// holds for the connection: keeping it costs a dial at most.
	resp.keep_alive = true
	for {
		status_line := reader_line(r) or_return
		resp.status, head.http_1_0 = parse_status(status_line) or_return
		// HTTP/1.0 closes unless it says otherwise (RFC 9112 9.3), and saying so
		// is not worth honouring for one saved dial: only 1.1 and later are pooled.
		if head.http_1_0 {
			resp.keep_alive = false
		}
		// A 101 is an answer to an upgrade this client never asks for.
		if resp.status == 101 {
			return .HTTP_Error
		}
		head.content_length = -1
		head.chunked = false
		read_http_fields(r, resp, head, max_body) or_return
		if resp.status >= 200 {
			break
		}
		/*
		A 1xx may not frame a body (RFC 9110 8.6, RFC 9112 6.1). Passed over,
		one that did would have what it framed read as the answer - a 200 of the
		peer's choosing - with the real one left on the connection for the next
		query.
		*/
		if head.chunked || head.content_length >= 0 {
			return .HTTP_Error
		}
		head.headers += 1
		if head.headers > MAX_HTTP_HEADERS {
			return .HTTP_Error
		}
	}

	/*
	RFC 9112 6.1: an HTTP/1.0 message with a Transfer-Encoding has faulty
	framing. Alongside a Content-Length the chunks win (6.3), but where the
	other framing would have ended is not a place to read another response
	from, so the connection goes no further.
	*/
	if head.chunked && head.http_1_0 {
		return .HTTP_Error
	}
	if head.chunked && head.content_length >= 0 {
		resp.keep_alive = false
	}
	// The head has been read and its framing accepted; what follows is the body.
	resp.whole_head = true
	return .None
}

// One response's field lines, up to the blank line that ends them.
@(private)
read_http_fields :: proc(r: ^Buf_Reader, resp: ^Http_Response, head: ^Http_Head, max_body: int) -> Error {
	for {
		line := reader_line(r) or_return
		if line == "" {
			return .None
		}
		head.headers += 1
		if head.headers > MAX_HTTP_HEADERS {
			return .HTTP_Error
		}
		name, value, ok := h2.split_field_line(line)
		if !ok {
			return .HTTP_Error
		}
		take_http_field(resp, head, name, value, max_body) or_return
	}
}

// One field line of a response, into `resp` or `head`.
@(private)
take_http_field :: proc(resp: ^Http_Response, head: ^Http_Head, name, value: string, max_body: int) -> Error {
	switch {
	/*
	Names and the `close` option compare without regard to ASCII case and no
	other: `strings.equal_fold` folds Unicode, where the long s (U+017F) is
	an `s`, so `Tran\u017ffer-Encoding` would frame the body as chunked
	(#432).
	*/
	case dns.name_equal_fold(name, "content-length"):
		// RFC 9112 6.3: more than one of these and the message is invalid,
		// agreeing or not.
		if head.content_length >= 0 {
			return .HTTP_Error
		}
		v, cl_ok := h2.parse_content_length(value, max_body)
		// A value that is not a length is refused here rather than left to
		// fall past `read_http_body`'s `== 0` and `> 0` cases onto the
		// read-to-end path, which is not what the peer asked for.
		if !cl_ok {
			return .HTTP_Error
		}
		// Past `max_body` it reads as `max_body + 1`, and is refused by
		// `read_http_body` once the status says a body follows: a 304's is its
		// representation's length, and a 1xx's is refused for framing.
		head.content_length = v
	case dns.name_equal_fold(name, "transfer-encoding"):
		/*
		`chunked` alone, once, or the response is refused (#437). This
		client asks for no codings, so any other is one it cannot undo -
		`chunked, gzip` framed as chunks would hand the gzip on as the
		answer - and RFC 9112 6.1 forbids chunked anywhere but last, or
		twice. Read as a substring, `xchunked` would take chunk framing
		out of a plain body.
		*/
		if head.chunked || !dns.name_equal_fold(value, "chunked") {
			return .HTTP_Error
		}
		head.chunked = true
	case dns.name_equal_fold(name, "connection"):
		// A list of options (RFC 9110 7.6.1): `keep-alive, close` closes.
		if h2.list_has_token(value, "close") {
			resp.keep_alive = false
		}
	case dns.name_equal_fold(name, "location"):
		// Scratch, as `http_exchange`'s doc promises: only the body is the
		// caller's to free. Taking the first of a repeated header rather than
		// the last also stops a server orphaning a string per copy.
		// An interim response's Location is not the answer's.
		if resp.location == "" && resp.status >= 200 {
			resp.location = strings.clone(value, context.temp_allocator)
		}
	case dns.name_equal_fold(name, "age"):
		// A singleton (RFC 9111 5.1): the first one is the one, as for
		// Retry-After. One that does not parse is ignored.
		if !head.seen_age && resp.status >= 200 {
			head.seen_age = true
			if seconds, parsed := h2.age_of(value); parsed {
				resp.age = seconds
			}
		}
	case dns.name_equal_fold(name, "retry-after"):
		// Not a list (RFC 9110 10.2.3), so the first one is the one. An
		// interim response's has no status that asks to wait.
		if !head.seen_retry && resp.status >= 200 {
			head.seen_retry = true
			resp.retry_after = h2.retry_after_of(resp.status, value)
		}
	}
	return .None
}

// The body the head framed, into `allocator`.
@(private)
read_http_body :: proc(r: ^Buf_Reader, resp: ^Http_Response, head: Http_Head, allocator: mem.Allocator, max_body: int) -> Error {
	switch {
	case resp.status == 204 || resp.status == 304:
		// No body, whatever the fields say (RFC 9112 6.3): read by them, a 204
		// on a kept-alive connection would wait for a close that never comes
		// (#442).
		// A 204 may not frame a body (RFC 9110 8.6, 6.1); one that does may have
		// sent it, and the next response would be read from inside it. A 304's
		// framing fields describe its representation, and nothing follows it.
		if resp.status == 204 && (head.chunked || head.content_length >= 0) {
			resp.keep_alive = false
		}
	case head.chunked:
		resp.body = read_chunked(r, allocator, max_body) or_return
	case head.content_length == 0:
		resp.body = nil
	case head.content_length > max_body:
		// Before a byte of the body is read.
		return .Too_Large
	case head.content_length > 0:
		resp.body = reader_take(r, reader_exact(r, head.content_length) or_return, allocator) or_return
	case:
		// No framing information: the body ends when the connection does.
		resp.body = reader_take(r, reader_to_end(r, max_body) or_return, allocator) or_return
		resp.keep_alive = false
	}
	return .None
}

/*
The status line: `HTTP/1.<DIGIT> SP 3DIGIT`, then optionally a space and a
reason phrase (RFC 9112 4), and whether its version is 1.0.

Not parsed with `strconv`'s detected base, which would read `HTTP/1.1 0x1 OK`
as 1 and `1_0` as 10. The three characters are also checked for what follows
them, since `HTTP/1.1 2000 OK` is not a status line at all and would otherwise
read as 200. And the version is held to `HTTP/1.<DIGIT>`: with only the `HTTP/`
prefix checked, `HTTP/1.1x` would be a version, one this client would go on to
pool as 1.1 (#437).
*/
@(private)
parse_status :: proc(line: string) -> (status: int, http_1_0: bool, err: Error) {
	V :: len("HTTP/1.1")
	if len(line) < V + 4 || line[V] != ' ' {
		return 0, false, .HTTP_Error
	}
	// Major version 1 is the only one spoken on this wire (RFC 9112 2.3).
	if major, _, ok := h2.http1_version(line[:V]); !ok || major != 1 {
		return 0, false, .HTTP_Error
	}
	// A reason phrase is optional, but if anything follows the code it is the
	// space in front of one.
	if len(line) > V + 4 && line[V + 4] != ' ' {
		return 0, false, .HTTP_Error
	}
	// Three digits or 0, which the range check below refuses.
	v := h2.parse_status(line[V + 1:V + 4])
	// RFC 9110 15: a status is 100 to 599. Below that it is not even an interim
	// response to pass over, which is what `099` would otherwise be read as
	// (#442).
	if v < 100 || v > 599 {
		return 0, false, .HTTP_Error
	}
	return v, line[:V] == "HTTP/1.0", .None
}

@(private)
read_chunked :: proc(r: ^Buf_Reader, allocator: mem.Allocator, limit: int) -> (body: []u8, err: Error) {
	// Never more than `limit` from the start, as never more than it on the way.
	out := make([dynamic]u8, 0, min(HTTP_READ_CHUNK, limit), allocator)
	// A body assembled only in part is of no use to anyone, and every `or_return`
	// below is a way to end up holding one.
	defer if err != .None {
		delete(out)
	}
	for {
		line := reader_line(r) or_return
		size, chunk := h2.parse_chunk_line(line, limit)
		if !chunk {
			return nil, .HTTP_Error
		}
		if size == 0 {
			// Trailers, then the final CRLF: field lines (RFC 9112 7.1.2), counted
			// like the headers they are.
			trailers := 0
			for {
				trailer := reader_line(r) or_return
				if trailer == "" {
					break
				}
				if _, _, field := h2.split_field_line(trailer); !field {
					return nil, .HTTP_Error
				}
				trailers += 1
				if trailers > MAX_HTTP_HEADERS {
					return nil, .HTTP_Error
				}
			}
			break
		}
		if len(out) + size > limit {
			return nil, .Too_Large
		}
		/*
		Read in pieces, each copied out before the next, so `r.buf` holds a
		piece rather than the chunk: a list sent as one chunk is held once, in
		`out`, not twice (#414).
		*/
		for left := size; left > 0; {
			data := reader_exact(r, min(left, CHUNK_PIECE)) or_return
			// Doubled, but never past `limit`: `append` grows by more than twice,
			// which would hold a body just under the limit in more than it allows.
			if need := len(out) + len(data); need > cap(out) {
				reserve(&out, min(max(2 * cap(out), need), limit))
			}
			// Dropped, the piece would leave a gap in the body rather than fail it.
			if _, aerr := append(&out, ..data); aerr != nil {
				return nil, .Too_Large
			}
			left -= len(data)
		}
		// The data ends in CRLF and nothing else (RFC 9112 7.1). Thrown away,
		// the line would let `helloEXTRA` read as `hello` on a connection kept
		// for the next response (#437).
		if tail := reader_line(r) or_return; tail != "" {
			return nil, .HTTP_Error
		}
	}
	// The caller holds the body for as long as it needs it - a list, through
	// parsing - so not in the capacity its doubling left behind.
	if cap(out) > len(out) {
		shrink(&out)
	}
	return out[:], .None
}

// Whether `open_stream` makes its one retry: only from the first attempt, and only
// inside the deadline, if there is one. Out of time, the first attempt's failure
// is the one reported, not a `Timeout` that hides it. `now` is passed in so a test
// can put it either side of the deadline.
@(private)
retry_due :: proc(deadline, now: time.Tick, attempt: int) -> bool {
	return attempt == 0 && (deadline == {} || time.tick_diff(now, deadline) > 0)
}

/*
Open a stream to `endpoint`, optionally wrapping it in TLS.

`tls_ctx` is nil for a plain stream: HTTP, `tcp`, and a `udp` upstream's retry.
`hostname` is used for SNI and certificate verification. `u` names the upstream
in the log when there is one to name, and dials through `Upstream.dial` when
that is set; the bootstrap resolver has none.

A handshake the transport killed - a peer that reset the connection partway
through - is retried once on a new socket. Some resolvers do this to a share of
connections while the very next attempt goes through: Quad9 reset roughly a
fifth of the handshakes offered to it from one network, and a single retry
recovered two thirds of those. Left alone they accumulate into the consecutive
failure count and park an upstream that answers perfectly well.

Only that case is retried. A certificate that did not check out will not check
out on a second look, and a handshake that ran out of time has already spent the
caller's budget - retrying it would spend it twice. A reset comes back
immediately, so the retry costs a round trip.

The same reset can also surface before the handshake starts: `dial_tcp_until`
reports `Dial_Reset` when the peer closed before this side finished connecting,
which is retried on the same terms.

`deadline` is the caller's, over all of it - both dials, both handshakes - so
each step waits to it, and a peer slow to accept, slow to shake hands, or
resetting the first attempt just short of the deadline costs the caller its
budget once rather than once per step (#346). A zero `deadline` is none. A TLS
stream leaves carrying whatever was left of it, and a plain one no timeout at
all; every caller sets its own timeouts on the stream before using it.
*/
open_stream :: proc(
	endpoint: net.Endpoint,
	tls_ctx: ^tlsx.Context,
	hostname: string,
	deadline: time.Tick,
	u: ^Upstream = nil,
	// What `endpoint_of` gave with `endpoint`; the stream carries it.
	epoch := 0,
) -> (
	stream: Stream,
	err: Error,
) {
	dial := dialler_of(u)
	for attempt in 0 ..< 2 {
		socket, derr := dial(endpoint, deadline)
		if derr != .None {
			if derr != .Dial_Reset || !retry_due(deadline, loop.tick_now(), attempt) {
				return {}, derr
			}
			continue
		}
		_ = net.set_option(socket, .TCP_Nodelay, true)
		if tls_ctx == nil {
			return Stream{socket = socket, epoch = epoch}, .None
		}
		// The handshake's deadline is the socket's receive timeout - see
		// `tlsx.handshake_loop` - so this is what bounds it. A dial that used the
		// last of the budget still gets one bounded attempt: `dial_wait` floors
		// what is left at `MIN_SOCKET_WAIT`.
		wait, _ := dial_wait(deadline)
		set_socket_timeouts(socket, wait) // lint:allow the handshake's bound, noted by `dial_wait`
		conn, terr := tlsx.client_connect(tls_ctx, socket, hostname)
		if terr == .None {
			return Stream{socket = socket, tls = conn, epoch = epoch}, .None
		}
		// OpenSSL keeps its reason on a per-thread queue, so it has to be read
		// here rather than at the point the error surfaces.
		detail := tlsx.describe_error(terr, context.temp_allocator)
		net.close(socket)
		if terr == .Closed && retry_due(deadline, loop.tick_now(), attempt) {
			logx.debugf("TLS handshake with %q failed: %s, retrying once", quote.Quoted(hostname), detail)
			continue
		}
		ferr := handshake_failure(terr)
		log_handshake_failure(u, hostname, detail, ferr)
		return {}, ferr
	}
	return {}, .TLS_Failed
}

// How `u` dials: through `Upstream.dial` when that is set, else `dial_tcp_until`.
@(private)
dialler_of :: proc(u: ^Upstream) -> type_of(dial_tcp_until) {
	if u != nil && u.dial != nil {
		return u.dial
	}
	return dial_tcp_until
}

/*
Say why a handshake with `hostname` failed: once a window per upstream per kind
of failure, and at `debug` between. The reason is the whole diagnosis of a
failing DoT or DoH upstream and `Error` has nowhere to carry it, so an operator
who never sees this line has `TLS_Failed` and nothing else to go on. With no
upstream `u` to name - the bootstrap resolver, a download - it is `debug` only.
*/
@(private)
log_handshake_failure :: proc(u: ^Upstream, hostname, detail: string, ferr: Error) {
	if loud, held := handshake_failure_due(u, ferr); loud {
		logx.warnf_held(held, "upstream %s: TLS handshake with %q failed: %s", u.spec.name, quote.Quoted(hostname), detail)
	} else if u != nil {
		logx.debugf("upstream %s: TLS handshake with %q failed: %s", u.spec.name, quote.Quoted(hostname), detail)
	} else {
		logx.debugf("TLS handshake with %q failed: %s", quote.Quoted(hostname), detail)
	}
}
