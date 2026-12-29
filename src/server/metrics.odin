package server

import "core:fmt"
import "core:net"
import "core:strings"
import "core:sync"
import "core:time"
import "elodin:cache"
import "elodin:dns"
import "elodin:dnssec"
import "elodin:filter"
import "elodin:logx"
import "elodin:loop"
import "elodin:metrics"
import "elodin:netx"
import "elodin:quote"
import "elodin:upstream"

/*
The Prometheus endpoint: one socket, one thread, and no share of anything a
query needs.

Off unless `metrics.enabled` is set. What it publishes is what the process was
counting anyway - every number here is an atomic the query path increments for
the `msg=stats` log line, or a figure `/proc` keeps about this process - so a
scrape adds no work to answering a query and turning the endpoint off removes
none. There is no timing histogram and no per-name label for that reason: both
would mean measuring on the path being measured.

The isolation is structural rather than a promise. This listener is served
inline on a thread of its own, off the event loops:

  - It never runs on a loop, so a scrape cannot wait behind, or delay, a query,
    and a loop that is behind does not stop the scrape that would show it.
  - It never starts a fiber or a thread per connection, so nothing reaching
    this port can spend the budget `server.max_connections` keeps for clients.
  - It answers one request per connection and closes, so a scraper holding a
    connection open cannot keep the loop from the next scrape.

The cost of that last point is that two scrapers arrive one after the other
rather than at once. A scrape is a few hundred microseconds of formatting, and
the alternative - a thread per scraper - is the resource this endpoint is meant
not to spend.

Its own thread, and its own stop flag, rather than one more entry in `Listeners.conns`.
Shutdown closes the DNS listeners and then waits out every client connection
before this endpoint is told to stop - see `stop_metrics` in listeners.odin - so
a scrape during that wait sees the drain in progress instead of a closed port.
*/

/*
The `msg=stats` line, built here rather than in `main`.

Every other figure this server reports at startup or on a schedule is built by a
procedure that returns it - `connection_limits_line`, `udp_readers_line`,
`rate_limit_override_lines` - and each of them says the same reason: returned so
a test can hold it, and so two wordings of one fact cannot drift apart. A line
built inline in `main` is the one that drifts: a counter reaches the struct, the
endpoint, the docs and every hint that points an operator at this line, and not
the line.

So it is here, beside `render` - which the endpoint's own guard test already
covers - and `test_the_stats_line_carries_every_counter` holds it to the same
standard: a counter added to `Stats` and left out of this format string is a
failing test rather than a figure that reads zero forever.

`main` still decides *when* to say it, which is the part that belongs there.
*/
stats_line :: proc(
	st: Stats,
	cs: cache.Stats,
	cache_entries, cache_bytes: int,
	limited, slipped, conn_limited: u64,
) -> string {
	return fmt.tprintf(
		"queries=%d blocked=%d cached=%d forwarded=%d failed=%d rewritten=%d dropped=%d refused=%d conn_refused=%d conn_rate_limited=%d conn_failed=%d accept_backoff=%d handshakes=%d limited=%d truncated=%d secure=%d bogus=%d rebind=%d special_use=%d cache_entries=%d cache_bytes=%d cache_hits=%d cache_withheld=%d cache_misses=%d cache_stale=%d cache_evictions=%d unreadable_rcode=%d coalesced=%d cache_prefetches=%d cache_prefetch_failures=%d upstream_shed=%d",
		st.queries,
		st.blocked,
		st.cached,
		st.forwarded,
		st.failed,
		// The endpoint publishes it as `outcome="rewritten"`.
		st.rewritten,
		st.dropped,
		st.refused,
		st.conn_refused,
		// Beside `conn_refused` because the pair is the diagnosis: a table that
		// is full and a client arriving too fast are different problems with
		// different settings behind them, and the second shows up in
		// neither of the other two figures.
		conn_limited,
		st.conn_failed,
		// Not a connection, which is why it is last of this group rather than
		// folded into one of them: it counts the times a listener could not
		// accept at all.
		st.accept_backoff,
		st.handshakes,
		limited,
		slipped,
		st.secure,
		st.bogus,
		st.rebind,
		st.special_use,
		cache_entries,
		cache_bytes,
		cs.hits,
		// Beside `cache_hits` because it qualifies it: `get` counts a hit when it
		// hands the bytes over, and the resolver may then refuse them. Without
		// this the line shows `cache_hits` and `cached=` drifting apart with
		// nothing to account for the gap.
		cs.withheld,
		cs.misses,
		cs.stale,
		cs.evictions,
		// Placed where the line keeps its order stable rather than grouped by
		// meaning: a scraper reading positions rather than names is not something
		// this line owes anything to, but an operator's eye reading the same line
		// every day is.
		st.unreadable_rcode,
		st.coalesced,
		cs.prefetches,
		cs.prefetch_failures,
		st.upstream_shed,
	)
}

@(private)
Metrics_Context :: struct {
	server:          ^Server,
	listeners:       ^Listeners,
	// As on `Stream_Context`, and for its reason.
	accept_reported: bool,
}

/*
How long a scrape may take to send its request or read its answer.

Short on purpose, and the reason the single-threaded loop above is safe: the
worst a peer on this port can do is hold the endpoint for this long. It is not
`server.client_timeout`, which is sized for a DNS client on a slow link; a
scraper is a local process or a sidecar, and one that cannot finish a request
inside five seconds is one whose scrape has already timed out at its end.
*/
@(private)
METRICS_TIMEOUT :: 5 * time.Second

// A scrape is a request line and a handful of short headers.
@(private)
METRICS_REQUEST_BUF :: 2048
// The Allow of a 405 (RFC 9110 15.5.6): the methods `serve_metrics` answers.
METRICS_METHODS :: "GET, HEAD"

@(private)
start_metrics :: proc(s: ^Server, l: ^Listeners) -> bool {
	cfg := startup_config(s).metrics
	endpoint, ok := parse_bind(cfg.address, cfg.port)
	if !ok {
		logx.errorf("metrics.address: %q is not a valid bind address", quote.Quoted(cfg.address))
		return false
	}
	sock, err := net.listen_tcp(endpoint)
	if err != nil {
		report_bind_failure("metrics", cfg.address, cfg.port, err)
		return false
	}
	// So the accept loop wakes up now and then and can see `stop`, which a
	// blocked accept would otherwise never get back to.
	if serr := net.set_option(sock, .Receive_Timeout, LISTENER_POLL); serr != nil {
		net.close(sock)
		logx.errorf("metrics: cannot set the listening socket's poll timeout (%v)", serr)
		return false
	}
	l.metrics_socket = sock
	l.metrics_open = true

	return true
}

// Start the accept loop of the endpoint `start_metrics` bound, on a thread of
// its own.
@(private)
arm_metrics :: proc(s: ^Server, l: ^Listeners) -> bool {
	ctx := new(Metrics_Context)
	if ctx == nil {
		logx.errorf("metrics: no memory for the accept loop")
		return false
	}
	ctx.server = s
	ctx.listeners = l
	// Not `conn_spawn`: that would put it in `l.conns`, waited on by
	// `conn_manager_shutdown` along with every client connection, which is
	// exactly the wait this loop is meant to survive. See `stop_metrics`.
	t := loop.spawn_thread(rawptr(ctx), metrics_accept_loop)
	if t == nil {
		logx.errorf("metrics: cannot start the accept loop")
		// Nothing was ever handed it, so it is ours to release.
		free(ctx)
		return false
	}
	l.metrics_loop_ctx = ctx
	l.metrics_thread = t

	cfg := startup_config(s).metrics
	logx.infof("serving metrics on %s:%d%s", cfg.address, cfg.port, cfg.path)
	/*
	Said once, at the volume it deserves.

	Nothing on this endpoint is a secret in the way an answer is, but together
	the numbers describe a network: how much it queries, how much of that is
	blocked, which upstreams are reachable, how close the process is to its
	connection limit. There is no authentication in front of them, so a bind
	beyond loopback is a decision, and an operator who reached it by copying an
	address from the DNS listeners should read this line.
	*/
	if !is_loopback(netx.parse_address(cfg.address)) {
		logx.warnf(
			"metrics.address is %s rather than a loopback address: the endpoint is served to anything that can reach it, without authentication",
			cfg.address,
		)
	}
	return true
}

@(private)
metrics_accept_loop :: proc(data: rawptr) {
	ctx := cast(^Metrics_Context)data
	l := ctx.listeners

	// `metrics_stop` rather than `stop`: this loop outlives the DNS listeners
	// and the connections they leave behind. See `stop_metrics`.
	run: Accept_Run
	for !sync.atomic_load(&l.metrics_stop) {
		client_socket, client, err := net.accept_tcp(l.metrics_socket)
		if err != nil && sync.atomic_load(&l.metrics_stop) {
			break
		}
		/*
		The DNS listeners' handling, `accept_settle`, which reads every field of
		the action on every path - this is the quietest socket in the process, so
		the poll tick is almost the only thing that ever takes its run to zero,
		and a re-arm read only after a successful accept would be one this loop
		never performs.

		`accept_backoff=` counts the waiting rather than a connection, which is
		what lets this loop share it without putting a scraper into a
		client-facing counter.
		*/
		if accept_settle(ctx.server, &run, err, "metrics", &ctx.accept_reported) {
			continue
		}
		serve_metrics(ctx.server, l, client_socket, client)
		net.close(client_socket)
		// This loop is the one place that never resets the arena otherwise, and
		// the rendered page is the largest thing in it.
		free_all(context.temp_allocator)
	}
	// `ctx` is not released here; `destroy_listeners` has it, for the reason
	// the DNS loops give.
}

@(private)
serve_metrics :: proc(s: ^Server, l: ^Listeners, socket: net.TCP_Socket, client: net.Endpoint) {
	_ = net.set_option(socket, .Receive_Timeout, METRICS_TIMEOUT)
	_ = net.set_option(socket, .Send_Timeout, METRICS_TIMEOUT)

	// `peer` is filled in although nothing here charges the rate limiter, so that
	// it is not a zero endpoint waiting for something that does: `prefix_key` maps
	// an address it cannot read to one bucket, which would put every scrape in the
	// prefix of nobody.
	conn := Conn {
		socket = socket,
		peer   = client,
	}
	r := Http_Reader {
		conn   = conn,
		buf    = make([dynamic]u8, 0, METRICS_REQUEST_BUF, context.temp_allocator),
		// The socket options above bound one read each and are restarted by every
		// byte; this bounds the request as a whole. One request is read here, so
		// this is also the bound on the connection - see `Http_Reader.budget`.
		budget = Read_Budget{idle = METRICS_TIMEOUT},
	}
	req, status, ok := read_http_request(&r)
	if !ok {
		logx.debugf("metrics: unreadable request from %v", client)
		// A scraper is a program, and one whose request line this endpoint will
		// not read is one whose author has something to fix: the status says
		// which half of it was wrong instead of leaving a bare closed connection
		// to be read as the endpoint being down. The close is the accept loop's.
		refuse_http_request(conn, "metrics", status, req.method)
		return
	}

	/*
	`req.keep_alive` is not consulted anywhere below: every answer says
	`Connection: close` and the caller closes the socket, whatever the client
	asked for. A keep-alive honoured on a single-threaded loop is a scraper
	deciding how long the next scrape waits - see the note at the top of this
	file.
	*/
	if req.path != startup_config(s).metrics.path {
		_ = send_http_error(conn, "metrics", 404, "not found", keep_alive = false, head = req.method == "HEAD")
		return
	}
	if req.method != "GET" && req.method != "HEAD" {
		_ = send_http_error(conn, "metrics", 405, "method not allowed", keep_alive = false, allow = METRICS_METHODS)
		return
	}

	body, rendered := render_metrics(s, l, context.temp_allocator)
	if !rendered {
		_ = send_http_error(conn, "metrics", 503, "metrics unavailable", keep_alive = false, head = req.method == "HEAD")
		return
	}
	// Nothing here may be cached: a scraper that re-read a stored copy would
	// draw a flat line over a server that had stopped answering.
	_ = send_http_ok(
		s,
		conn,
		metrics.CONTENT_TYPE,
		transmute([]u8)body,
		false,
		"Cache-Control",
		"no-store",
		head = req.method == "HEAD",
	)
}

/*
Render everything this process knows about itself, in the exposition format.

Read straight from the live counters rather than from a snapshot taken on a
timer: a scrape is the snapshot. Each counter is read on its own, so two of them
can be a query apart - which is what every Prometheus exporter does, and what
`rate()` over a counter is already tolerant of.

`ok` is false where the page could not be built whole: a page built short would
read as series that stopped.
*/
render_metrics :: proc(s: ^Server, l: ^Listeners, allocator := context.allocator) -> (page: string, ok: bool) #optional_ok {
	// One generation for the whole scrape, so its figures add up.
	pin_scope(s)
	// A builder refused a growth drops that write and carries on.
	dry := false
	held := dns.Dry_Watch{allocator, &dry}
	temp := dns.Dry_Watch{context.temp_allocator, &dry}
	context.temp_allocator = dns.dry_watch_allocator(&temp)
	b := strings.builder_make(dns.dry_watch_allocator(&held))

	metrics.family(&b, "elodin_build_info", .Gauge, "The version of the running binary, as a label.")
	metrics.sample(&b, "elodin_build_info", u64(1), metrics.Label{"version", VERSION})

	metrics.scalar(
		&b,
		"elodin_uptime_seconds",
		.Gauge,
		"Seconds since this process finished starting up.",
		time.duration_seconds(loop.moment_since(s.up_since)),
	)

	st := stats_of(s)

	metrics.scalar(
		&b,
		"elodin_queries_total",
		.Counter,
		"Queries accepted from clients, whatever became of them.",
		st.queries,
	)

	/*
	The same words the `msg=query` log line uses in its `outcome=` field, so
	that a PromQL query and a Loki query about the same event are written the
	same way.

	These do not add up to `elodin_queries_total`. A query `max_pending` or the
	allow list turned away never reached an outcome, and one answered from a
	local zone is not among these either; the difference is the `dropped` and
	`refused` counters below. Of the local answers only the reserved-name table
	is counted at all, in `elodin_special_use_total` below - a stopped `.onion`
	query being the one an operator watches for - while the CHAOS replies, the
	DDR probe and the private reverse zones are answered here and counted
	nowhere, the last because every LAN PTR lands there.

	An answer withheld by the rebinding guard is in none of these either, though
	the query log calls it `outcome=blocked`. `blocked` here is what the sink
	lists did to names clients asked for, which is a number meant to be large and
	is what a dashboard graphs as such; a rebind refusal is either an attack or a
	split horizon nobody exempted, and adding a handful of those into a figure in
	the tens of thousands would hide both. `elodin_rebind_refused_total` below is
	where it is counted. Same reasoning, and the same shape, as `outcome=refused
	detail=rd` not adding to `elodin_queries_refused_total`.
	*/
	metrics.family(&b, "elodin_answers_total", .Counter, "Queries by how they were answered.")
	metrics.sample(&b, "elodin_answers_total", st.forwarded, metrics.Label{"outcome", outcome_name(.Forwarded)})
	metrics.sample(&b, "elodin_answers_total", st.cached, metrics.Label{"outcome", outcome_name(.Cached)})
	metrics.sample(&b, "elodin_answers_total", st.blocked, metrics.Label{"outcome", outcome_name(.Blocked)})
	metrics.sample(&b, "elodin_answers_total", st.rewritten, metrics.Label{"outcome", outcome_name(.Rewritten)})
	metrics.sample(&b, "elodin_answers_total", st.failed, metrics.Label{"outcome", outcome_name(.Failed)})
	metrics.scalar(
		&b,
		"elodin_answers_coalesced_total",
		.Counter,
		"Queries given an identical in-flight query's upstream outcome rather than asking again - its answer, counted as cached, its failure, counted as failed or, where an expired copy was served, as a stale cached answer, or the refusal it stored.",
		st.coalesced,
	)

	metrics.scalar(
		&b,
		"elodin_queries_dropped_total",
		.Counter,
		"Queries turned away before any work was done: server.max_pending was reached, the query could not be started, the source could not be answered, or the message was a response (QR set).",
		st.dropped,
	)
	metrics.scalar(
		&b,
		"elodin_queries_upstream_shed_total",
		.Counter,
		"Queries answered from an expired entry or SERVFAIL without asking an upstream, because the queries already waiting on upstreams held all of server.max_pending but its reserved quarter.",
		st.upstream_shed,
	)
	metrics.scalar(
		&b,
		"elodin_queries_refused_total",
		.Counter,
		"Datagrams and connections turned away by server.allow_from.",
		st.refused,
	)

	metrics.scalar(
		&b,
		"elodin_connections_refused_total",
		.Counter,
		"Connections turned away for want of a slot: server.max_connections was full, or the client's prefix already held its share of it.",
		st.conn_refused,
	)
	metrics.scalar(
		&b,
		"elodin_connections_failed_total",
		.Counter,
		"Connections turned away because the OS would not map a stack for one, or give the memory to track it.",
		st.conn_failed,
	)
	metrics.scalar(
		&b,
		"elodin_accept_backoffs_total",
		.Counter,
		"Times a listener waited before retrying an accept it could not complete; a few while a burst clears, then steadily for as long as it does not - about one a second per listener out of descriptors, about twenty for one meeting a stream of per-connection errors.",
		st.accept_backoff,
	)
	metrics.scalar(
		&b,
		"elodin_connections_active",
		.Gauge,
		"Client connections being served, one fiber each.",
		i64(active_connections(&l.conns)),
	)
	metrics.scalar(
		&b,
		"elodin_connections_max",
		.Gauge,
		"What server.max_connections allows.",
		i64(startup_config(s).server.max_connections),
	)
	// Published beside the total because `_active` against `_max` alone cannot
	// say whether a server refusing connections is full or is refusing one
	// client that has filled its own share - which are different problems with
	// different settings behind them.
	metrics.scalar(
		&b,
		"elodin_connections_max_per_prefix",
		.Gauge,
		"How many of server.max_connections one client prefix (/24, /64) may hold; equal to the total when there is no such cap.",
		i64(startup_config(s).server.max_connections_per_prefix),
	)
	/*
	The cost of arriving, which the two series above cannot show.

	`_refused_total` is the table saying it has no room and `_active` is what it
	is holding, and a client that dials, handshakes and hangs up moves neither:
	it holds one slot for the length of a handshake, out of a table it never
	comes close to filling. These two are that load, from both sides - what got
	through and what the arrival budget turned away.

	Not labelled per prefix, though the budget is kept per prefix. What a series
	per /24 costs is cardinality an attacker chooses, on the one endpoint whose
	whole design is that nothing reaching it decides how much work it is - see
	the note on the metrics listener in docs/metrics.md. A rate on these two says the
	same thing about whether it is happening, and the `debug` log says who.
	*/
	metrics.scalar(
		&b,
		"elodin_tls_handshakes_total",
		.Counter,
		"TLS handshakes completed on the DoT and DoH listeners.",
		st.handshakes,
	)

	limited, slipped, conn_limited := rate_limit_stats(live(s).limiter)
	metrics.scalar(
		&b,
		"elodin_connections_rate_limited_total",
		.Counter,
		"Connections turned away because the client's prefix was opening them faster than server.rate_limit.responses_per_second allows.",
		conn_limited,
	)
	metrics.scalar(
		&b,
		"elodin_rate_limited_total",
		.Counter,
		"Queries the rate limiter withheld an answer from.",
		limited,
	)
	metrics.scalar(
		&b,
		"elodin_rate_limit_slipped_total",
		.Counter,
		"Rate-limited queries answered truncated instead of dropped, to send a real client to TCP.",
		slipped,
	)

	metrics.scalar(
		&b,
		"elodin_rebind_refused_total",
		.Counter,
		"Answers withheld because a public name was pointed into private address space, or because the rebinding guard could not read them.",
		st.rebind,
	)

	metrics.scalar(
		&b,
		"elodin_special_use_total",
		.Counter,
		"Queries answered from the reserved-name table instead of being forwarded.",
		st.special_use,
	)

	/*
	Only on a server that serves the profile, so the lines appearing at all says
	the endpoint is on.

	Two failure series rather than one, because the two are answered differently.
	`refused` is the endpoint declining to work: a certificate outside its
	validity window, a spent signing budget, or no memory to build or sign a
	profile. `unknown` is a request naming a host the certificate does not
	cover, which is a 400 and usually means a renewal dropped a name that
	devices are still asking for. Both sit at zero on
	a healthy server and both can start climbing with nobody having touched
	anything, which is what makes them worth an alert.
	*/
	if s.profiles != nil {
		signed, refused, unknown := profile_signer_stats(s.profiles)
		metrics.scalar(
			&b,
			"elodin_mobileconfig_signed_total",
			.Counter,
			"Apple configuration profiles signed. One per host the certificate covers, until the certificate is renewed.",
			signed,
		)
		metrics.scalar(
			&b,
			"elodin_mobileconfig_refused_total",
			.Counter,
			"Profile requests answered 503: the certificate was outside its validity window, the signing budget was spent, or this server had no memory to build or sign one.",
			refused,
		)
		metrics.scalar(
			&b,
			"elodin_mobileconfig_unknown_host_total",
			.Counter,
			"Profile requests answered 400: an authority this listener could not have been reached at - a host the certificate does not cover, or a port it does not answer on.",
			unknown,
		)
	}

	// The help names `ZONE_GATES` by its value, a constant string being what
	// `metrics.family` takes.
	#assert(ZONE_GATES == 16)
	metrics.family(
		&b,
		"elodin_dnssec_answers_total",
		.Counter,
		"Answers by what validation made of them. `bogus` counts queries refused for failing to validate rather than validations run: a verdict is remembered for a minute (see cache.BOGUS_TTL), and every query refused from that memory is counted here, which keeps the figure honest where the log has at most one warning a minute for each verdict (for bogus, for each of 16 slots zones share).",
	)
	metrics.sample(&b, "elodin_dnssec_answers_total", st.secure, metrics.Label{"result", "secure"})
	metrics.sample(&b, "elodin_dnssec_answers_total", st.bogus, metrics.Label{"result", "bogus"})
	// The only aggregate evidence that a rise in SERVFAIL is this server shedding
	// rather than an upstream going away - the more so because the log line for
	// it is said once. What it cannot say is why the bound was reached: an
	// attack and honest saturation are the same from in here, and a single slow
	// upstream reaches it as readily as a flood. Emitted
	// with validation off as well, like the two above it: a series that
	// disappears is a dashboard that breaks, and `queries_shed` reads a nil
	// validator as nought. See `Validator.walks` in src/dnssec.
	metrics.scalar(
		&b,
		"elodin_dnssec_queries_shed_total",
		.Counter,
		"Questions whose chain-of-trust walk stopped short of an upstream, because as many were already waiting on one as this server allows at once. One per question, however many of its walks were turned away.",
		dnssec.queries_shed(live(s).validator),
	)
	// The other half of what a flood does to validation, and the only sign of
	// it: a zone whose DNSKEY set is too large to cache is validated and then
	// re-walked on every question about it. Not a fault - no answer is refused
	// over this - so it is counted rather than logged, and a rising figure
	// means either a zone that has published something extraordinary or
	// somebody making the point. See issue #336.
	metrics.scalar(
		&b,
		"elodin_dnssec_oversized_key_sets_total",
		.Counter,
		"DNSKEY sets the zone cache declined to store because they were larger than one zone may hold. The answer still validated; what is lost is the caching, so every question about such a zone walks the chain again.",
		dnssec.oversized_key_sets(live(s).validator),
	)

	render_udp_metrics(&b, l)

	render_cache_metrics(&b, s)
	render_filter_metrics(&b, s)
	render_upstream_metrics(&b, s)
	render_loop_metrics(&b, s)
	render_process_metrics(&b, s.started)

	return strings.to_string(b), !dry
}

/*
The UDP readers: what each one took off its socket, and what the kernel threw
away before it could.

Two series that only mean something beside each other. `received` is this
process counting; `drops` is the kernel counting datagrams that never reached a
read, which is the one loss no counter on the query path can see - a query
dropped in the receive queue looks exactly like a query nobody sent. An operator
watching a client complain about timeouts while `elodin_queries_total` looks
healthy is looking for this number.

Labelled per reader rather than summed because the imbalance is the diagnosis.
The kernel picks a reader by hashing the datagram's 4-tuple, so a flood from one
source port is one reader's problem and ordinary traffic spreads over all of
them: one reader carrying everything, or dropping while the others do not, says
which of the two is happening.

The drops family is omitted entirely when `/proc` could not be read or a
socket's line was not found in it, rather than published as zeros - the same
reasoning as the process family below. A flat zero for "nothing was dropped" and
a flat zero for "this cannot be measured here" are indistinguishable in a graph
and differ completely in what they are worth.
*/
@(private)
render_udp_metrics :: proc(b: ^strings.Builder, l: ^Listeners) {
	if len(l.udp) == 0 {
		return
	}
	metrics.family(b, "elodin_udp_datagrams_total", .Counter, "Datagrams read off each UDP reader's socket.")
	for &reader, i in l.udp {
		metrics.sample(
			b,
			"elodin_udp_datagrams_total",
			sync.atomic_load(&reader.received),
			metrics.Label{"reader", index_label(i)},
		)
	}

	drops, measured := udp_reader_drops(l)
	if !measured {
		return
	}
	metrics.family(
		b,
		"elodin_udp_receive_drops_total",
		.Counter,
		"Datagrams the kernel dropped on each reader's receive queue before they could be read.",
	)
	for n, i in drops {
		metrics.sample(b, "elodin_udp_receive_drops_total", n, metrics.Label{"reader", index_label(i)})
	}
}

/*
A reader's or a loop's index as a label value.

Formatted into the temporary arena, which the metrics loop resets after every
scrape - the same arena the rendered page itself is built in. The label is
copied into the builder by `metrics.sample` before it returns, so nothing here
outlives the reset.
*/
@(private)
index_label :: proc(i: int) -> string {
	return fmt.tprintf("%d", i)
}

/*
The cache families are written whether or not there is a cache.

A missing series and a zero read the same way in a graph and not at all the same
way in an alert: `absent()` fires on the first and never on the second. With
caching off these are zeros that say so, which is the honest answer to "how many
entries does the cache hold".
*/
@(private)
render_cache_metrics :: proc(b: ^strings.Builder, s: ^Server) {
	cs := cache.stats(live(s).answers)
	metrics.scalar(b, "elodin_cache_entries", .Gauge, "Answers held in the cache.", i64(cache.len_entries(live(s).answers)))
	metrics.scalar(b, "elodin_cache_bytes", .Gauge, "Heap the cache holds, as max_bytes counts it.", i64(cache.bytes_used(live(s).answers)))
	metrics.scalar(b, "elodin_cache_hits_total", .Counter, "Lookups answered from the cache.", cs.hits)
	metrics.scalar(b, "elodin_cache_misses_total", .Counter, "Lookups the cache could not answer.", cs.misses)
	metrics.scalar(
		b,
		"elodin_cache_withheld_total",
		.Counter,
		"Answers the cache handed over - a fresh hit or a stale lend - that the resolver then refused instead of serving.",
		cs.withheld,
	)
	/*
	The one series that shows `cache.serve_stale` working.

	A stale lookup is counted a miss - the cache did not answer it, the query went
	to an upstream - and the answer that comes back when that upstream fails is
	counted a cached query one package away, in `elodin_answers_total`. Neither
	says the data was expired, and the only other trace the failure behind it
	leaves is `elodin_upstream_failures_total`, which every exchange that fails
	raises, including the ones a second upstream or a retry went on to cover.
	Without this an operator watching an outage covered by expired data sees only
	the absence of the traffic that stopped.

	Counted where the answer reaches a client rather than where an upstream
	fails.
	*/
	metrics.scalar(
		b,
		"elodin_cache_stale_total",
		.Counter,
		"Expired answers served because no fresh one could be got.",
		cs.stale,
	)
	/*
	What `cache.prefetch` costs, and how often it came to nothing.

	A prefetch is not a query anybody sent, so it is in neither
	`elodin_answers_total` nor the hit and miss counts; the client whose hit
	started it is counted there, as the cache hit it was. Its exchange is in the
	upstream series like any other, which is where the extra traffic shows.

	A failure is a prefetch that left the entry as it was - no answer, one with
	nothing to store, or one that ends no later than the old entry, which is
	what an upstream that is a cache itself hands back when its copy counted
	down alongside ours. That entry expires as it would have without
	prefetching and is not tried again.
	*/
	metrics.scalar(
		b,
		"elodin_cache_prefetches_total",
		.Counter,
		"Entries refreshed in the background because a query reached them near expiry.",
		cs.prefetches,
	)
	metrics.scalar(
		b,
		"elodin_cache_prefetch_failures_total",
		.Counter,
		"Prefetches that left the entry unrenewed.",
		cs.prefetch_failures,
	)
	metrics.scalar(
		b,
		"elodin_cache_evictions_total",
		.Counter,
		"Entries dropped to stay inside max_entries or max_bytes.",
		cs.evictions,
	)
}

@(private)
render_filter_metrics :: proc(b: ^strings.Builder, s: ^Server) {
	// A running server always has an engine, whether or not blocking is on;
	// this is for the tests, which build a `Server` with only the parts they
	// are asking about.
	if s.filters == nil {
		return
	}
	fs := filter.engine_stats(s.filters)
	metrics.family(b, "elodin_filter_rules", .Gauge, "Rules loaded, by which set they are in.")
	metrics.sample(b, "elodin_filter_rules", i64(fs.block_rules), metrics.Label{"list", "block"})
	metrics.sample(b, "elodin_filter_rules", i64(fs.allow_rules), metrics.Label{"list", "allow"})
}

/*
Per-upstream, labelled by the name in the configuration.

The name is the one label here whose bytes come from a file rather than from
this source, which is what the escaping in `metrics.write_label_value` is for.

Every upstream this server has, the routed ones included: an operator watching
whether their domain controller is answering wants the same series for it
that they get for the public resolvers, and a route that is failing is exactly
the thing that goes unnoticed otherwise, since it affects only the internal
names.

A name that appears in more than one group is emitted once, with the groups'
figures added together. Two samples with identical label sets in one family is
malformed exposition, and Prometheus rejects the whole scrape for it - so the
one arrangement that would silently break the endpoint is the ordinary one of
listing the router in `upstream.servers` and in a route for its own zone.

Added rather than the first one kept, which is the difference between a merged
view and a missing one. The two entries are separate `Upstream` values with
separate counters and separate failure cooldowns, so keeping the first would
report the default group's traffic under a name the route is also using and
leave the route's queries, failures and latency out of the endpoint entirely -
which is exactly the "a failing route goes unnoticed" case above, rebuilt by
the de-duplication meant to serve it. `up` is the same reasoning in gauge form:
the name is up while any of the upstreams wearing it is usable, so an operator
sees zero only once the server really has nowhere to send those names.
*/
@(private)
render_upstream_metrics :: proc(b: ^strings.Builder, s: ^Server) {
	if live(s).group == nil && len(live(s).routes) == 0 {
		return
	}

	// One series per configured name, gathered once and walked once per family, so
	// the de-duplication happens in one place rather than in each family below.
	Series :: struct {
		name:       string,
		queries:    u64,
		failures:   u64,
		latency:    u64,
		unreadable: u64,
		swept:      u64,
		kinds:      [upstream.Error]u64,
		up:         bool,
	}
	all := make([dynamic]Series, 0, 8, context.temp_allocator)
	at := make(map[string]int, context.temp_allocator)
	add :: proc(all: ^[dynamic]Series, at: ^map[string]int, g: ^upstream.Group) {
		if g == nil {
			return
		}
		for u in g.servers {
			us := upstream.stats_of(u)
			up := upstream.healthy(u)
			if i, found := at[u.spec.name]; found {
				all[i].queries += us.queries
				all[i].failures += us.failures
				all[i].latency += us.latency_ns_total
				all[i].unreadable += us.unreadable_rcode
				all[i].swept += us.swept_rcode
				for n, e in us.failure_kinds {
					all[i].kinds[e] += n
				}
				if up {
					all[i].up = true
				}
				continue
			}
			at[u.spec.name] = len(all^)
			append(
				all,
				Series {
					name = u.spec.name,
					queries = us.queries,
					failures = us.failures,
					latency = us.latency_ns_total,
					unreadable = us.unreadable_rcode,
					swept = us.swept_rcode,
					kinds = us.failure_kinds,
					up = up,
				},
			)
		}
	}
	add(&all, &at, live(s).group)
	for route in live(s).routes {
		add(&all, &at, route.group)
	}

	metrics.family(b, "elodin_upstream_queries_total", .Counter, "Queries sent to each upstream.")
	for u in all {
		metrics.sample(b, "elodin_upstream_queries_total", u.queries, metrics.Label{"upstream", u.name})
	}

	metrics.family(b, "elodin_upstream_failures_total", .Counter, "Exchanges with each upstream that did not produce a usable answer.")
	for u in all {
		metrics.sample(b, "elodin_upstream_failures_total", u.failures, metrics.Label{"upstream", u.name})
	}

	/*
	The family above, split by what went wrong.

	`elodin_upstream_failures_total` says an upstream is failing and never
	which way, and the log cannot fill that gap: each kind is warned about
	once a minute, so a window of it shows whichever kinds were new in that
	window and nothing about how often any of them happen. An operator looking
	at a failure rate needs the split to know what to do about it - a
	`timeout` against a server is a different problem from a `tls_failed`, and
	a `bad_response` is this resolver refusing answers that arrived.

	Left as a second family rather than a label on the first, because adding a
	label to a counter that is already being graphed splits every existing
	series and breaks the panels and rules built on it. The two agree by
	construction: `sum by (upstream) (elodin_upstream_failure_kind_total)`
	is `elodin_upstream_failures_total`.

	Only the kinds that have happened. A kind an upstream has never produced
	is not a fact worth a series per upstream to state, and Prometheus is
	content for one to appear the first time it does - the same reasoning that
	keeps zeroes out of the label sets elsewhere on this page, rather than the
	one that keeps counters on it.
	*/
	metrics.family(
		b,
		"elodin_upstream_failure_kind_total",
		.Counter,
		"Exchanges with each upstream that did not produce a usable answer, by what went wrong. Sums by upstream to elodin_upstream_failures_total.",
	)
	for u in all {
		for n, e in u.kinds {
			if n == 0 {
				continue
			}
			metrics.sample(
				b,
				"elodin_upstream_failure_kind_total",
				n,
				metrics.Label{"upstream", u.name},
				metrics.Label{"error", upstream.error_label(e)},
			)
		}
	}

	/*
	Which upstream sent an rcode no client could read, which is not in the
	family above.

	`resolve_insisting` deliberately does not count one of these as a failure -
	those bits are two bytes an on-path attacker can write, and a failure would
	let it park the group - so a server doing this holds a clean
	`elodin_upstream_failures_total` and an `elodin_upstream_up` of 1. Without
	this series the name is only in the one `warn` line the server says before
	demoting the rest to debug.
	*/
	metrics.family(
		b,
		"elodin_upstream_unreadable_rcode_total",
		.Counter,
		"Replies from each upstream refused because their rcode is one a client would read as a different rcode: the extended half lives in the OPT record and a stub reads the header.",
	)
	for u in all {
		metrics.sample(b, "elodin_upstream_unreadable_rcode_total", u.unreadable, metrics.Label{"upstream", u.name})
	}

	/*
	Which upstream answered something another member of its group had to answer
	instead - a SERVFAIL, a REFUSED, an rcode no client could read, a referral, a
	malformed OPT record, or, on a chain lookup, anything that is not an answer
	about the name.

	The same reasoning as the family above, for the case that is far more
	common. `resolve_insisting` sweeps past such a reply without counting a
	failure, so the member that is doing it holds a clean
	`elodin_upstream_failures_total` and an `elodin_upstream_up` of 1 while
	every query through the group costs an extra exchange. This is the figure
	that names it. One per reply the group could not use - not one per exchange
	the sweep then made, and counted whether or not there was anybody left to
	ask, since a group with nowhere to go is the arrangement breaking the most
	queries.
	*/
	metrics.family(
		b,
		"elodin_upstream_swept_rcode_total",
		.Counter,
		"Replies from each upstream that its group could not use, one per reply and whether or not another member was left to ask: for a client's own question a SERVFAIL, a REFUSED, an rcode it could not read, a referral or a malformed OPT record; for a DNSSEC chain lookup a referral, a malformed OPT record or anything that is not NOERROR or NXDOMAIN.",
	)
	for u in all {
		metrics.sample(b, "elodin_upstream_swept_rcode_total", u.swept, metrics.Label{"upstream", u.name})
	}

	/*
	Seconds spent waiting on each upstream, as a running total.

	A total rather than an average, because an average since start stops moving:
	divided by the query counter beside it under `rate()`, this gives the mean
	round trip over whatever window the query asks for, which is what an
	operator comparing two upstreams wants.
	*/
	metrics.family(b, "elodin_upstream_latency_seconds_total", .Counter, "Cumulative round-trip time to each upstream.")
	for u in all {
		metrics.sample(
			b,
			"elodin_upstream_latency_seconds_total",
			f64(u.latency) / f64(time.Second),
			metrics.Label{"upstream", u.name},
		)
	}

	metrics.family(b, "elodin_upstream_up", .Gauge, "1 while an upstream is being used, 0 while it is in its failure cooldown or skipped for a Retry-After.")
	for u in all {
		metrics.sample(b, "elodin_upstream_up", u64(1) if u.up else u64(0), metrics.Label{"upstream", u.name})
	}
}

/*
The event loops, and the queries in flight on them.

`elodin_queries_inflight` is the one number here that says whether this server
is keeping up: every UDP and HTTP/2 query, every TCP or DoT query beyond its
connection's own place, and every refresh is counted from the
moment it is admitted until its answer is built, and a figure that sits at
`elodin_queries_inflight_max` is `server.max_pending` turning queries away: a
datagram or an HTTP/2 request is dropped and counted in
`elodin_queries_dropped_total`, and a TCP or DoT query waits for its
connection's own place, which nothing counts since nothing is lost. `elodin_fibers` is
everything each loop is running: those queries, the connections it serves, and
the racers and upstream readers they started.
*/
@(private)
render_loop_metrics :: proc(b: ^strings.Builder, s: ^Server) {
	if len(s.loops) == 0 {
		return
	}
	metrics.family(b, "elodin_loops", .Gauge, "Event loops, one thread each.")
	metrics.sample(b, "elodin_loops", i64(len(s.loops)))

	metrics.family(b, "elodin_fibers", .Gauge, "Fibers running on each event loop.")
	for l, i in s.loops {
		metrics.sample(b, "elodin_fibers", i64(loop.fibers_alive(l)), metrics.Label{"loop", index_label(i)})
	}

	metrics.family(b, "elodin_queries_inflight", .Gauge, "Queries admitted on fibers of their own whose answer is not yet built.")
	metrics.sample(b, "elodin_queries_inflight", i64(queries_pending(s)))
	metrics.family(
		b,
		"elodin_queries_inflight_max",
		.Gauge,
		"The most queries that may be in flight at once, server.max_pending; 0 is no limit.",
	)
	metrics.sample(b, "elodin_queries_inflight_max", i64(live(s).cfg.server.max_pending))

	/*
	The requests reading past their ordinary allowance, against the slots there
	are for them (`dns.REQUEST_ORDINARY_DECODE`). Held at the maximum is answers
	being refused as over budget - which is what a flood of answers built to
	expand looks like, and what the SERVFAILs it causes are made of.
	*/
	held, limit := dns.heavy_decodes()
	metrics.family(b, "elodin_decode_heavy_requests", .Gauge, "Requests decoding past the ordinary allowance now.")
	metrics.sample(b, "elodin_decode_heavy_requests", i64(held))
	metrics.family(b, "elodin_decode_heavy_requests_max", .Gauge, "Requests that may decode past the ordinary allowance at once; 0 is no limit.")
	metrics.sample(b, "elodin_decode_heavy_requests_max", i64(limit))
}

/*
CPU, memory and descriptors, under the names every Prometheus client library
uses for them.

Left out entirely when `/proc` could not be read, rather than published as
zeros: a process using no CPU and no memory is not a thing, and a dashboard
showing it flat is worse than one showing a gap where the data is missing.
*/
@(private)
render_process_metrics :: proc(b: ^strings.Builder, started: time.Time) {
	/*
	Taken from when this process began serving rather than from `/proc`.

	Prometheus's own clients derive it from the kernel's boot time plus the
	process's start ticks, which is exact and needs `/proc/stat` - a file whose
	interrupt line runs to several kilobytes on an ordinary host, for one number
	near the end of it. The difference between the two answers is the few
	milliseconds this process spent loading its configuration, and nothing
	`process_start_time_seconds` is used for - "has it restarted", "how long has
	it been up" - can tell them apart.
	*/
	metrics.scalar(
		b,
		"process_start_time_seconds",
		.Gauge,
		"Unix time at which this process began serving.",
		f64(time.time_to_unix_nano(started)) / f64(time.Second),
	)

	p := metrics.process_stats()
	if !p.ok {
		return
	}
	metrics.scalar(
		b,
		"process_cpu_seconds_total",
		.Counter,
		"Total user and system CPU time spent, in seconds.",
		p.cpu_seconds,
	)
	metrics.scalar(b, "process_resident_memory_bytes", .Gauge, "Resident memory size, in bytes.", p.resident_bytes)
	metrics.scalar(b, "process_virtual_memory_bytes", .Gauge, "Virtual memory size, in bytes.", p.virtual_bytes)
	metrics.scalar(b, "process_threads", .Gauge, "Threads in this process.", p.threads)
	if p.open_fds >= 0 {
		metrics.scalar(b, "process_open_fds", .Gauge, "Open file descriptors.", p.open_fds)
	}
	if p.max_fds > 0 {
		metrics.scalar(b, "process_max_fds", .Gauge, "Maximum number of open file descriptors.", p.max_fds)
	}
}
