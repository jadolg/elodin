package upstream

import "core:fmt"
import "core:mem"
import "core:net"
import "core:strings"
import "core:sync"
import "core:time"
import "elodin:config"
import "elodin:dns"
import "elodin:h2"
import "elodin:logx"
import "elodin:loop"
import "elodin:netx"
import "elodin:tlsx"

/*
DNS over HTTPS (RFC 8484).

The query is POSTed as application/dns-message. The transaction ID is zeroed on
the way out, as the RFC recommends, so that intermediaries can cache by body;
the caller restores the client's ID from the response afterwards.

Which transport carries it — HTTP/2, multiplexed onto one shared connection, or
pooled HTTP/1.1 connections — is decided by get_h2_conn from what ALPN showed
on this upstream's first connection; see h2client.odin.
*/
@(private)
exchange_doh :: proc(
	u: ^Upstream,
	query: []u8,
	timeout: time.Duration,
	deadline: time.Tick,
	allocator: mem.Allocator,
) -> (
	response: []u8,
	err: Error,
) {
	if len(query) < dns.HEADER_SIZE {
		return nil, .Bad_Response
	}
	body, built := dns.alloc_slice([]u8, len(query), context.temp_allocator)
	if !built {
		return nil, .Out_Of_Memory
	}
	copy(body, query)
	dns.set_id_in_place(body, 0)

	return exchange_doh_h2(u, query, body, timeout, deadline, allocator)
}

@(private)
exchange_doh_h2 :: proc(
	u: ^Upstream,
	query: []u8,
	body: []u8,
	// The upstream's own, which a shared connection this dials keeps.
	timeout: time.Duration,
	// The exchange's, which bootstrap resolution may have spent part of.
	deadline: time.Tick,
	allocator: mem.Allocator,
) -> (
	response: []u8,
	err: Error,
) {
	/*
	One deadline for both attempts and for the fallback, for the reason
	`exchange_doh_h1` gives: a retry that starts a clock of its own costs the
	caller twice the timeout it was promised. A peer sending GOAWAY late into
	the first attempt is exactly the case that reaches the second.

	The fallback carries what is left too, because the dial that discovered
	HTTP/1.1 was made on this query's budget and spent part of it.
	*/

	// A stale shared connection dying between get_h2_conn handing it out and
	// this call reaching the server is retried once, on a fresh one; see
	// exchange_pipelined for why that must not count as an upstream failure.
	// A refused stream is retried once too, on whatever get_h2_conn hands out
	// next - usually the same, still healthy, connection.
	for attempt in 0 ..< 2 {
		if time.tick_diff(loop.tick_now(), deadline) <= 0 {
			return nil, .Timeout
		}
		conn, is_h2, cerr := get_h2_conn(u, timeout, deadline)
		if cerr != .None {
			return nil, cerr
		}
		// Again after the dial and the wait in front of it: a caller queued
		// behind somebody else's handshake may have spent its budget by the
		// time it gets a connection.
		if time.tick_diff(loop.tick_now(), deadline) <= 0 {
			if is_h2 {
				h2.client_unref(conn)
			}
			return nil, .Timeout
		}
		again: bool
		if is_h2 {
			response, err, again = doh_h2_post(u, conn, query, body, deadline, allocator)
		} else {
			response, err, again = doh_h1_fallback(u, query, body, deadline, allocator)
		}
		if !again || attempt > 0 {
			return
		}
	}
	// Unreachable: the second attempt always returns above.
	return nil, .IO_Error
}

/*
`exchange_doh_h1` for an upstream that turned out to speak HTTP/1.1. `again` is
a connection the peer closed before the protocol was settled: the next attempt
asks ALPN afresh.
*/
@(private)
doh_h1_fallback :: proc(
	u: ^Upstream,
	query: []u8,
	body: []u8,
	deadline: time.Tick,
	allocator: mem.Allocator,
) -> (
	response: []u8,
	err: Error,
	again: bool,
) {
	response, err = exchange_doh_h1(u, query, body, deadline, allocator)
	sync.mutex_lock(&u.mu)
	again = err == .Peer_Closed && u.proto == .Unknown
	sync.mutex_unlock(&u.mu)
	return
}

/*
POST `body` on the shared h2 connection `conn`, whose reference this gives up.
`again` is a stream the connection lost or the server refused unprocessed: one
more attempt is due, and `err` is what a last attempt reports.
*/
@(private)
doh_h2_post :: proc(
	u: ^Upstream,
	conn: ^h2.Client,
	query: []u8,
	body: []u8,
	deadline: time.Tick,
	allocator: mem.Allocator,
) -> (
	response: []u8,
	err: Error,
	again: bool,
) {
	resp, herr := h2.client_request(
		conn,
		h2.Client_Request {
			method = "POST",
			scheme = "https",
			authority = u.authority,
			path = u.spec.path,
			content_type = "application/dns-message",
			accept = "application/dns-message",
			body = body,
		},
		deadline,
		allocator,
	)
	h2.client_unref(conn)
	if herr == .None {
		response, err = doh_h2_answer(u, query, resp, allocator)
		return response, err, false
	}
	err, again = doh_h2_failure(u, resp, herr)
	return nil, err, again
}

/*
What an h2 exchange that ended in `herr` reports, from the head `resp` carries
if one came. `again` is a stream lost with its connection or refused
unprocessed, which one more attempt may ask again; `err` is what a last attempt
reports.
*/
@(private)
doh_h2_failure :: proc(u: ^Upstream, resp: h2.Client_Response, herr: h2.Client_Error) -> (err: Error, again: bool) {
	#partial switch herr {
	case .Closed, .Refused:
		// A refusal's head that came before the connection went is the
		// server's word, not a stale connection to ask again on. A refused
		// stream is never one: RFC 9113 8.7 has it unprocessed.
		if herr == .Closed && h2.status_asks_to_wait(resp.status) {
			return doh_refusal(u, resp.status, resp.retry_after), false
		}
		/*
		REFUSED_STREAM is a server at its stream limit saying it never
		processed the request (RFC 9113 8.7), so it is asked again the same
		way. The client already keeps under the advertised limit, so this
		mostly catches streams opened before the peer's SETTINGS arrived,
		or a limit the peer lowered with streams already open.

		Both attempts hung up or were turned away: still the peer under load
		rather than the upstream being down - a server sending GOAWAY or
		refusing streams does this - so it is reported as such and does not
		park it.
		*/
		return .Peer_Closed, true
	case .Reset:
		// A refusal's head that came before the reset is still the
		// server's word, as on HTTP/1.1.
		return doh_refusal(u, resp.status, resp.retry_after), false
	case .Out_Of_Memory:
		return .Out_Of_Memory, false
	case .Too_Large:
		// Reported as HTTP/1.1 reports it, so health and the failure kind do
		// not depend on what ALPN chose: a non-200 is the server's answer
		// whatever the size of the body nobody reads.
		return .Too_Large if resp.status == 200 else doh_refusal(u, resp.status, resp.retry_after), false
	case .Timeout:
		if h2.status_asks_to_wait(resp.status) {
			return doh_refusal(u, resp.status, resp.retry_after), false
		}
		return .Timeout, false
	}
	// `.None` is `doh_h2_answer`'s. The switch is partial to stay within the
	// complexity limit, so a new `h2.Client_Error` must be given a case above.
	#assert(len(h2.Client_Error) == 7)
	return .IO_Error, false
}

/*
A completed h2 exchange's reply to `query`, its TTLs aged by the response's
`Age`; or the refusal a non-200 or a short body is, or `Bad_Response` for a
reply to another question. A body not returned is freed.
*/
@(private)
doh_h2_answer :: proc(u: ^Upstream, query: []u8, resp: h2.Client_Response, allocator: mem.Allocator) -> (response: []u8, err: Error) {
	if resp.status != 200 || len(resp.body) < dns.HEADER_SIZE {
		if len(resp.body) > 0 {
			delete(resp.body, allocator)
		}
		return nil, doh_refusal(u, resp.status, resp.retry_after)
	}
	if !doh_reply_matches(query, resp.body) {
		delete(resp.body, allocator)
		return nil, .Bad_Response
	}
	// RFC 8484 section 5.1: "DoH clients MUST account for the Age response
	// header field's value [RFC7234] when calculating the DNS TTL".
	dns.age_ttls(resp.body, resp.age)
	return resp.body, .None
}

@(private)
exchange_doh_h1 :: proc(
	u: ^Upstream,
	query: []u8,
	body: []u8,
	deadline: time.Tick,
	allocator: mem.Allocator,
) -> (
	response: []u8,
	err: Error,
) {
	/*
	One deadline for both attempts, for the reason `exchange_pipelined` gives:
	a retry that starts a clock of its own costs the caller twice the timeout
	it was promised, with a query in flight held for all of it. Widening which
	failures reach the second attempt is what makes that reachable here.

	A `Tick` rather than a `Time`, because it is a bound on waiting rather than
	a moment anyone reads off a clock, and the wall clock steps.
	*/
	endpoint, epoch := endpoint_of(u) or_return

	// Pooled connection first, then a fresh one; see exchange_pipelined for why a
	// dead pooled connection must not count as an upstream failure.
	for attempt in 0 ..< 2 {
		if time.tick_diff(loop.tick_now(), deadline) <= 0 {
			return nil, .Timeout
		}
		stream, reused := doh_h1_stream(u, attempt, endpoint, epoch, deadline) or_return

		resp, herr := http_exchange(
			&stream,
			Http_Request {
				method = "POST",
				path = u.spec.path,
				host = u.authority,
				body = body,
				content_type = "application/dns-message",
				accept = "application/dns-message",
			},
			allocator,
			deadline = deadline,
			// RFC 8484 6: application/dns-message is at most 65535 bytes, the
			// bound the HTTP/2 path holds it to, not the 64 MB a blocklist may
			// be, which every query in flight could hold twice over (#525).
			max_body = dns.MAX_MESSAGE,
		)
		if out, done, derr := doh_h1_settle(u, query, &stream, resp, herr, reused, attempt, allocator); done {
			return out, derr
		}
	}
	// Unreachable: the second attempt always returns above.
	return nil, .IO_Error
}

/*
The stream the `attempt`th try of `exchange_doh_h1` sends on: a pooled one on
the first, else a fresh dial. `reused` says which. A dial that finds the server
now speaks h2 is closed and refused.
*/
@(private)
doh_h1_stream :: proc(u: ^Upstream, attempt: int, endpoint: net.Endpoint, epoch: int, deadline: time.Tick) -> (stream: Stream, reused: bool, err: Error) {
	conn: Idle_Conn
	if attempt == 0 {
		conn, reused = take_idle(u)
	}
	if reused {
		// The timeouts it carries are whatever the query that dialled it
		// had; `http_exchange` replaces them with this query's deadline
		// before every write and read.
		return conn.stream, true, .None
	}
	stream = open_stream(endpoint, u.tls_ctx, u.spec.hostname, deadline, u, epoch = epoch) or_return
	/*
	A server that now picks h2 - another address after a move, or the
	same one changed - would read HTTP/1.1 as a broken h2 preface. The
	protocol is to be learned again; `exchange_doh` asks once more
	through `get_h2_conn`.
	*/
	if stream.tls != nil && tlsx.alpn_protocol(stream.tls) == "h2" {
		stream_close(&stream)
		sync.mutex_lock(&u.mu)
		u.proto = .Unknown
		sync.mutex_unlock(&u.mu)
		return {}, false, .Peer_Closed
	}
	return stream, false, .None
}

/*
What one try of `exchange_doh_h1` comes to: `done` with the answer or the
error to report, or not done for a try worth one more. The stream is pooled or
closed either way.
*/
@(private)
doh_h1_settle :: proc(
	u: ^Upstream,
	query: []u8,
	stream: ^Stream,
	resp: Http_Response,
	herr: Error,
	reused: bool,
	attempt: int,
	allocator: mem.Allocator,
) -> (
	response: []u8,
	done: bool,
	err: Error,
) {
	if herr == .None && resp.status == 200 && len(resp.body) >= dns.HEADER_SIZE {
		if !doh_reply_matches(query, resp.body) {
			delete(resp.body, allocator)
			stream_close(stream)
			return nil, true, .Bad_Response
		}
		if resp.keep_alive {
			put_idle(u, stream^)
		} else {
			stream_close(stream)
		}
		// RFC 8484 section 5.1: "DoH clients MUST account for the Age response
		// header field's value [RFC7234] when calculating the DNS TTL".
		dns.age_ttls(resp.body, resp.age)
		return resp.body, true, .None
	}

	// Whatever the status, the body came from `allocator`, which on the race
	// path is the heap; the HTTP/2 twin above frees it the same way.
	if len(resp.body) > 0 {
		delete(resp.body, allocator)
	}
	stream_close(stream)
	// A 429 or 503 whose head arrived whole and whose body was then lost -
	// broken off, stalled, framed wrongly, or with no room here to hold it -
	// is still the server asking to be left alone, as on HTTP/2 where the
	// connection fails after the head: it is not asked again on a fresh
	// dial, and its `Retry-After` is kept. Not a head `http_exchange` refused,
	// which is no response, nor one cut off partway, whose `Retry-After` may
	// not have come yet.
	if resp.whole_head && herr != .None && h2.status_asks_to_wait(resp.status) {
		return nil, true, doh_refusal(u, resp.status, resp.retry_after)
	}
	// A non-200 is the server's answer whatever the size of its body, which
	// nobody reads: a 408 is still retried, and an error page is still what
	// `doh_refusal` makes of its status, as on HTTP/2.
	if herr == .None || (herr == .Too_Large && resp.status != 200) {
		/*
		A 408 on a pooled connection is the server closing one it found
		idle, written before this request arrived; the client may repeat
		the request (RFC 9110 15.5.9), and a fresh dial is what it gets.
		The connection `get_h2_conn` dialled to learn the server speaks
		HTTP/1.1 is pooled too, so at worst a server answering 408 to
		everything costs one more dial inside the same deadline.
		*/
		if resp.status == 408 && reused {
			return nil, false, .None
		}
		// Any other whole reply that is not a usable 200 - another status, or
		// a body too short to be a DNS message - is the server's answer, so
		// it is not retried; and it is the kind the HTTP/2 twin reports, so
		// health does not depend on what ALPN chose.
		return nil, true, doh_refusal(u, resp.status, resp.retry_after)
	}
	/*
	A hang-up is retried whether this query found the connection or dialled
	it, which is the shape `exchange_pipelined` settled on. Excluding the
	dial rested on a fresh connection failing meaning the server is broken,
	and a peer that limits how often a source may connect refuses one just
	as readily - leaving the query that paid for the dial as the only one
	with no second chance. Everything else is still reported on the spot:
	a pooled connection is retried because it may simply be stale, and a
	fresh one failing any other way has said what it has to say.
	*/
	/*
	A timeout is the deadline spent - `http_exchange` holds every read and
	write to it - so it is not retried. Said here rather than left to the
	deadline check at the top of each attempt in `exchange_doh_h1`, which a socket
	timeout firing a hair early would slip past, dialling the upstream with a
	sliver it cannot use.

	Nor is a reply past the size of a DNS message: that is what the server
	sent, not a stale connection.
	*/
	if attempt == 1 || herr == .Timeout || herr == .Too_Large || (!reused && herr != .Peer_Closed) {
		return nil, true, herr
	}
	return nil, false, .None
}

/*
Fetch a URL over HTTP or HTTPS, following redirects.

Used to download blocklists. Kept here rather than in the filter package so the
HTTP and TLS machinery has exactly one implementation.

`timeout` bounds the dial and any one read; `total` bounds the whole fetch,
redirects included. Per read alone, a host sending a line or a chunk just
inside `timeout` would hold the fetch for as long as the body limit let it
(#445).
*/
fetch_url :: proc(
	url: string,
	bootstrap: []string,
	timeout: time.Duration,
	total: time.Duration,
	allocator := context.allocator,
) -> (
	body: []u8,
	err: Error,
) {
	deadline := time.tick_add(loop.tick_now(), total)
	current := url
	origin: Fetch_Origin

	for _ in 0 ..< MAX_REDIRECTS {
		// Before the lookup, so a spent budget does not start one. The lookup
		// itself is bounded by the bootstrap resolver's own timeout.
		if time.tick_diff(loop.tick_now(), deadline) <= 0 {
			return nil, .Timeout
		}
		next: string
		follow: bool
		body, next, follow, err = fetch_hop(current, bootstrap, &origin, timeout, deadline, allocator)
		if err != .None || !follow {
			return
		}
		current = next
	}
	return nil, .HTTP_Error
}

/*
`location` resolved against `current`, in the temp arena; `.Out_Of_Memory` where
it could not be resolved whole, since a target resolved short would be fetched
as some other path.
*/
@(private)
resolve_redirect :: proc(current, location: string) -> (target: string, err: Error) {
	dry := false
	watch := dns.Dry_Watch{context.temp_allocator, &dry}
	context.temp_allocator = dns.dry_watch_allocator(&watch)
	target = netx.resolve_reference(current, location)
	if dry {
		return "", .Out_Of_Memory
	}
	return target, .None
}

/*
`split_http_url` of `url`: `.HTTP_Error` where it is no url to fetch, and
`.Out_Of_Memory` where its request target could not be built whole, since a
target built short would be fetched as some other path, or as none.
*/
@(private)
split_fetch_url :: proc(url: string) -> (scheme, host, path: string, port: int, host_only: string, err: Error) {
	dry := false
	watch := dns.Dry_Watch{context.temp_allocator, &dry}
	context.temp_allocator = dns.dry_watch_allocator(&watch)
	ok: bool
	scheme, host, path, port, host_only, ok = split_http_url(url)
	switch {
	case dry:
		return "", "", "", 0, "", .Out_Of_Memory
	case !ok:
		return "", "", "", 0, "", .HTTP_Error
	}
	return
}

/*
What the operator configured, which is what every later hop is judged against -
rather than the hop before it, so a chain cannot walk itself down one step at a
time. `set` once the first hop has filled it in.
*/
@(private)
Fetch_Origin :: struct {
	scheme: string,
	public: bool,
	set:    bool,
}

/*
One hop of `fetch_url`: `current` asked once. A 200 gives its `body`; a redirect
is `follow`, with the target to ask next as `next`, resolved against `current`
and checked by the next hop as any url is; anything else is an error.
*/
@(private)
fetch_hop :: proc(
	current: string,
	bootstrap: []string,
	origin: ^Fetch_Origin,
	timeout: time.Duration,
	deadline: time.Tick,
	allocator: mem.Allocator,
) -> (
	body: []u8,
	next: string,
	follow: bool,
	err: Error,
) {
	scheme, host, path, host_only, endpoint := fetch_endpoint(current, bootstrap, origin) or_return

	tls_ctx: ^tlsx.Context
	if scheme == "https" {
		tls_ctx = fetch_tls_context(host_only) or_return
	}
	defer if tls_ctx != nil {
		tlsx.context_destroy(tls_ctx)
	}

	dial_by, live := fetch_dial_by(timeout, deadline)
	if !live {
		return nil, "", false, .Timeout
	}
	stream := open_stream(endpoint, tls_ctx, host_only, dial_by) or_return
	defer stream_close(&stream)

	resp := http_exchange(
		&stream,
		Http_Request{method = "GET", path = path, host = host, accept = "text/plain, */*"},
		allocator,
		deadline = deadline,
		idle = timeout,
	) or_return
	return fetch_outcome(current, resp, allocator)
}

/*
What a hop's response `resp` to `current` gives `fetch_url`: a 200's body, or a
redirect to follow, or `HTTP_Error`. The body of any other status came from
`allocator`, which for a list refresh is the heap, and is freed.
*/
@(private)
fetch_outcome :: proc(
	current: string,
	resp: Http_Response,
	allocator: mem.Allocator,
) -> (
	body: []u8,
	next: string,
	follow: bool,
	err: Error,
) {
	if resp.status == 200 {
		return resp.body, "", false, .None
	}
	if len(resp.body) > 0 {
		delete(resp.body, allocator)
	}
	switch resp.status {
	case 301, 302, 303, 307, 308:
		if resp.location == "" {
			return nil, "", false, .HTTP_Error
		}
		// RFC 9110 10.2.2: a URI-reference, resolved against the target it
		// answered (RFC 3986 5.2), then checked by the next hop's
		// `fetch_endpoint` as any url is. A target that could not be resolved
		// whole is `resolve_redirect`'s `.Out_Of_Memory`, never followed.
		target := resolve_redirect(current, resp.location) or_return
		return nil, target, true, .None
	}
	return nil, "", false, .HTTP_Error
}

/*
Where `current` is to be asked: its parts, checked, and its host resolved. The
first hop fills in `origin`; a later one is refused unless `redirect_allowed`
lets it follow from there.
*/
@(private)
fetch_endpoint :: proc(
	current: string,
	bootstrap: []string,
	origin: ^Fetch_Origin,
) -> (
	scheme, host, path, host_only: string,
	endpoint: net.Endpoint,
	err: Error,
) {
	port: int
	scheme, host, path, port, host_only = split_fetch_url(current) or_return
	// Before the lookup and the dial, not only where `http_exchange` writes
	// the request line: a redirect's host is also a DNS query and an SNI.
	if !h2.target_is_valid(current) || !h2.authority_is_valid(host) {
		return "", "", "", "", {}, .HTTP_Error
	}

	addr, resolved := resolve_address(host_only, bootstrap)
	if !resolved {
		return "", "", "", "", {}, .Not_Resolved
	}

	if !origin.set {
		origin^ = {scheme = scheme, public = config.origin_is_public(addr), set = true}
	} else if !redirect_allowed(origin.scheme, origin.public, scheme, addr) {
		return "", "", "", "", {}, .HTTP_Error
	}
	return scheme, host, path, host_only, net.Endpoint{address = addr, port = port}, .None
}

// A TLS context for one hop of a download, offering HTTP/1.1.
@(private)
fetch_tls_context :: proc(host_only: string) -> (ctx: ^tlsx.Context, err: Error) {
	c, terr := tlsx.client_context(true, "", []string{"http/1.1"}, context.temp_allocator)
	if terr != .None {
		logx.warnf("fetch %s: cannot create TLS context: %s", host_only, tlsx.describe_error(terr, context.temp_allocator))
		return nil, .TLS_Failed
	}
	return c, .None
}

/*
The deadline a hop's connect and handshake are held to: the fetch's total, or
`timeout` from now if that ends first, since each is a wait on the host. `live`
is false once the total is spent.
*/
@(private)
fetch_dial_by :: proc(timeout: time.Duration, deadline: time.Tick) -> (dial_by: time.Tick, live: bool) {
	now := loop.tick_now()
	left := time.tick_diff(now, deadline)
	if left <= 0 {
		return {}, false
	}
	if timeout < left {
		return time.tick_add(now, timeout), true
	}
	return deadline, true
}

/*
Whether a redirect may be followed.

Judged against the URL the operator configured rather than against the previous
hop, so a chain cannot walk itself down one step at a time.
*/
@(private)
redirect_allowed :: proc(origin_scheme: string, origin_public: bool, scheme: string, addr: net.Address) -> bool {
	// TLS the operator asked for is not a redirect's to drop. The certificate
	// checking below is sound, but it only applies to a hop that still uses it.
	if origin_scheme == "https" && scheme != "https" {
		return false
	}
	/*
	A list host on the public internet has no business moving the fetch onto an
	address only this machine can reach: that is the shape of an SSRF, and a
	resolver sits somewhere with a view of a network the list author does not
	have. An operator who configured such an address to begin with plainly meant
	it - a local mirror is an ordinary thing to run - and is left alone.
	*/
	if origin_public && !config.address_is_public(addr) {
		return false
	}
	return true
}

/*
What a whole DoH reply that is not a usable answer reports: `Throttled` for a
429 (RFC 6585 4) and `Unavailable` for a 503 (RFC 9110 15.6.4), each with its
`Retry-After` noted against `u`, and `HTTP_Error` for anything else, a 200 too
short to be a DNS message included.
*/
@(private)
doh_refusal :: proc(u: ^Upstream, status: int, retry_after: u32) -> Error {
	if !h2.status_asks_to_wait(status) {
		return .HTTP_Error
	}
	kind: Error = .Throttled if status == 429 else .Unavailable
	note_throttled(u, kind, status, retry_after)
	return kind
}

/*
RFC 3986 3.2.2: an IPv6 literal goes in brackets in the authority, or a server
reading `host:port` takes `2606` for the host. The TLS name check takes it bare,
so `spec.hostname` is kept without them. RFC 9110 7.2: the port goes with it
unless it is https's own, and it is the url's: `port:` is where to dial, which
the target the url names does not change. A url that will not split, which
config refuses before this runs, names no port. Built once, by `make_upstream`,
into `allocator`; false when it has no room.
*/
@(private)
doh_authority :: proc(hostname, url: string, allocator: mem.Allocator) -> (authority: string, ok: bool) {
	_, is6 := netx.parse_ip6_address(hostname)
	_, url_host, _, split := netx.split_url(url)
	_, port, ported := netx.split_port(url_host)
	bare := !split || !ported || port == dns.DOH_DEFAULT_PORT || port == 0
	// Formatted into scratch sized once for the longest - the brackets and a
	// port `split_port` keeps within 65535 - and then copied whole: a builder
	// that grows could be refused partway and hand back a prefix.
	buf, err := make([]u8, len(hostname) + len("[]:65535"), context.temp_allocator)
	if err != nil {
		return "", false
	}
	text: string
	switch {
	case is6 && bare:
		text = fmt.bprintf(buf, "[%s]", hostname)
	case is6:
		text = fmt.bprintf(buf, "[%s]:%d", hostname, port)
	case bare:
		text = fmt.bprintf(buf, "%s", hostname)
	case:
		text = fmt.bprintf(buf, "%s:%d", hostname, port)
	}
	cerr: mem.Allocator_Error
	authority, cerr = strings.clone(text, allocator)
	return authority, cerr == nil
}

/*
Whether a DoH reply body answers `query`, once the ID the caller sent is put
back in it: RFC 8484 4.1 has the query go out with ID 0, so the usual matching
applies only after. `exchange_doh` turned away a query shorter than a header,
and both callers a body shorter than one.
*/
@(private)
doh_reply_matches :: proc(query, body: []u8) -> bool {
	id, _ := dns.peek_id(query)
	dns.set_id_in_place(body, id)
	return response_matches(query, body)
}
