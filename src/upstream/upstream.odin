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
import "elodin:quote"
import "elodin:tlsx"

Error :: enum u8 {
	None,
	Not_Resolved,
	Dial_Failed,
	// The peer reset the connection before the handshake even began - a dial
	// that never really failed so much as landed on a socket the other side
	// had already decided to drop. Kept distinct from `Dial_Failed` so it can
	// be retried the same way a reset mid-handshake is.
	Dial_Reset,
	Timeout,
	IO_Error,
	/*
	The peer closed or reset a connection without answering on it.

	Kept apart from `IO_Error` because it is not evidence the server is down,
	and `record_failure` reads it that way. Every DNS-over-TCP peer recycles
	connections - both of the public resolvers this was measured against close
	an idle one inside fifteen seconds - so a query landing on one that has
	just been recycled is ordinary operation, not an outage. Counting it
	towards the health cooldown parks a server that is answering perfectly
	well, and with it every query that would have gone there.

	What still counts is everything that says the server itself is not
	reachable or not answering: a dial that failed, a handshake that failed, a
	connection that went quiet until the timeout.
	*/
	Peer_Closed,
	Bad_Response,
	TLS_Failed,
	// The peer's certificate did not check out, as distinct from a handshake
	// that failed outright. Worth separating: one is a configuration or trust
	// problem, the other is usually the network.
	Verify_Failed,
	HTTP_Error,
	/*
	A DoH upstream answered 429 Too Many Requests (RFC 6585 4): it is up, and
	refusing this server for the rate it asks at. Kept apart from `HTTP_Error`
	so the figures tell an upstream turning this server away from one that is
	broken. It counts towards the cooldown as any failure does, and one that
	carries a `Retry-After` parks the member at once (see `note_throttled`).
	*/
	Throttled,
	/*
	A DoH upstream answered 503 Service Unavailable (RFC 9110 15.6.4): it cannot
	serve anyone for now - overloaded, in maintenance, or a proxy in front of
	it with no backend left (HAProxy's own 503). Apart from `Throttled`, which is
	about this server, and from `HTTP_Error`; parked like `Throttled`.
	*/
	Unavailable,
	Too_Large,
	Unhealthy,
	/*
	The client question this call was made for had no waiting left to give it,
	so nobody was asked (issue #439). Not a statement about any upstream: no
	exchange was made, and nothing is recorded against a member for it.
	*/
	Deadline,
	/*
	The pipelined connection's recent replies all queued for at least half of
	what this query had left, and no gauge of it came back quicker, so it was
	not put on it (issues #551 and #799; see `pipe_gauge_quick`).
	A statement about the path to the upstream rather than the upstream, and
	not charged towards its cooldown: a `udp` member's datagram answers are
	still arriving.
	*/
	Backlogged,
	/*
	This server could not allocate what the exchange needed - the request's
	arena could not grow (issue #620): the query was not sent, or its reply could
	not be copied out. A statement about this server, not the upstream, and not
	charged towards its cooldown.
	*/
	Out_Of_Memory,
}

/*
Whether a failure moves the upstream towards its cooldown. Not the ones that
say nothing about it: a timeout on an exchange whose hostname lookup spent part
of the member's time (see `exchange`), a backlog on the path to it, or this
server's own memory.
*/
@(private)
charges_member :: proc "contextless" (err: Error, resolving: bool) -> bool {
	return !(resolving && err == .Timeout) && err != .Backlogged && err != .Out_Of_Memory
}

@(private)
Idle_Conn :: struct {
	stream: Stream,
	// A `loop.Moment`, which neither steps nor stops while the machine sleeps; see
	// `loop.Moment` for why.
	since:  loop.Moment,
}

// Which protocol an HTTPS upstream turned out to speak, discovered from ALPN
// on the first connection and then treated as sticky.
@(private)
Protocol :: enum u8 {
	Unknown,
	H1,
	H2,
}

/*
A shared HTTP/2 connection plus what owns it.

`stopping` exists because closing a socket does not reliably wake a reader
already waiting in a read on it (the same reason itest/mock.odin polls rather
than relying on close to interrupt a loop): the reader's socket carries
a short receive timeout so it wakes on its own and can notice this flag. The
`shutdown(2)` in `retire_h2_conn` is what normally wakes it; the flag and the
timeout bound a reader that shutdown missed. `refs` counts the two owners,
`Upstream.h2` and the reader; see `start_h2_reader`.
*/
@(private)
H2_Conn :: struct {
	stream:    Stream,
	client:    ^h2.Client,
	allocator: mem.Allocator,
	refs:      int,
	stopping:  bool,
	// Whose `h2_readers` the reader is counted in; see `h2_reader`.
	upstream:  ^Upstream,
}

Upstream :: struct {
	spec:         config.Upstream_Spec,
	// The `:authority` and `Host` a DoH request carries (`doh_authority`),
	// built once from `spec`; empty for the other kinds.
	authority:    string,
	// Written by `resolve_endpoint` under `mu` and read through `endpoint_of`;
	// `resolved`, once set, is never cleared, and is read with an acquire load.
	endpoint:     net.Endpoint,
	resolved:     bool,
	// When a hostname's address is to be asked for again (`bootstrap_ttl`);
	// zero for an IP literal. Atomic.
	expires:      loop.Moment,
	// Held by the one exchange refreshing the address (see `exchange`). Atomic.
	refreshing:   bool,
	// A refresh has failed since the last that succeeded; see
	// `resolve_endpoint`. Atomic.
	refresh_failing: bool,
	// How many times the address has moved; under `mu`. A connection dialled
	// in an earlier one is not used again (`dialled_current_locked`).
	epoch:        int,
	tls_ctx:      ^tlsx.Context,
	// What `open_stream` dials this upstream's connections with; nil is
	// `dial_tcp_until`. Set by tests, to stand in for a peer that resets a
	// dial, which a real one does only by the luck of the scheduler.
	dial:         proc(endpoint: net.Endpoint, deadline: time.Tick) -> (net.TCP_Socket, Error),

	mu:           sync.Mutex,
	// HTTP/1.1 only, which is the one transport left that can do nothing but
	// one request per connection at a time. See `pipe` below for the rest.
	idle:         [dynamic]Idle_Conn,
	max_idle:     int,
	idle_timeout: time.Duration,
	// The shortest idle gap after which this upstream was found to have hung
	// up, or zero while it never has; see `note_idle_death`. Under `mu`.
	idle_died:    time.Duration,
	// When that figure was last learned, so it can be forgotten and learned
	// again; see `pipe_relearn_idle_locked`. Under `mu`.
	idle_learned: loop.Moment,
	// Consecutive exchanges that ended in `Peer_Closed` after the retry had
	// also been hung up on; see `record_failure`. Under `mu`.
	closed_run:   int,

	// `conn_cond` and `connecting` make concurrent first callers share one
	// handshake instead of each racing to open their own. Used by both shared
	// connections below, which no upstream has at once - `spec.kind` picks one.
	conn_cond:  loop.Cond,
	connecting: bool,

	// HTTPS only. `proto` is set once ALPN has settled it and never changes
	// back.
	proto:      Protocol,
	h2:         ^H2_Conn,
	// The shared connections moves left with streams still open on them, let
	// finish rather than cut off; each retired once idle (`close_idle`), all
	// at teardown. In `allocator`, under `mu`.
	h2_draining: [dynamic]^H2_Conn,
	/*
	Readers still running, `h2`'s and those of connections it replaced, and the
	cond the last of them broadcasts on as it leaves. Under `mu`. A reader is a
	fiber of the loop that dialled its connection, and nothing joins a fiber:
	`teardown_h2` waits for this to reach zero instead, since a reader frees
	into `allocator` and a TLS one uses `tls_ctx`. See `start_h2_reader`.
	*/
	h2_readers:      int,
	h2_readers_done: loop.Cond,

	// The one connection everything this upstream sends over a stream is
	// pipelined onto: `tcp` and `tls` throughout, and a `udp` upstream's retry
	// of a truncated answer. See pipeline.odin.
	pipe:       ^Pipe_Conn,
	// Queries that connection may carry at once, from
	// `PIPELINE_MAX_OUTSTANDING`. Per upstream rather than a constant read
	// where it is used, so a test can reach the overflow path without the
	// hundreds of callers the shipped figure would need, and so the server can
	// derive it from what may be in flight (`pipeline_outstanding`). Atomic: a
	// reload that keeps the group moves it (`set_max_outstanding`).
	max_outstanding: int,

	// Whether queries to this server carry a DNS cookie. The client half is
	// fixed at construction; the server half is learned and lives under `mu`.
	cookies:      bool,
	cookie:       Cookie,

	// Consecutive failures; a run of them parks the upstream for a cooldown so
	// a dead server stops costing every query a full timeout.
	failures:     u32,
	// A `loop.Moment`, so a step of the wall clock neither holds a member parked
	// for the length of the step nor lets it out early.
	down_until:   loop.Moment,
	// Until when this upstream's 429s and 503s asked to be left alone, a
	// `loop.Moment` as `down_until` is; and when the latest of them arrived, a
	// `time.Tick` because all it is compared with is the tick a query was sent
	// at. See `note_throttled`.
	throttled_until:  loop.Moment,
	refused_at:       time.Tick,
	// One gate per kind of failure, so each is said at `warn` once a window and
	// left to `debug` between; see `record_failure`.
	reported:     [Error]logx.Gate,
	// The same for a TLS handshake failure's reason, which has its own line, per
	// kind it maps to; see `handshake_failure_due`.
	handshake:    [Error]logx.Gate,
	/*
	The same for the three lines that name this upstream for a reply it sent
	rather than a failure: a REFUSED swept to another member, an rcode a client
	cannot read, and an OPT record a client cannot be handed. Per upstream, so a
	line's `held=` is this upstream's and one member's stream cannot keep
	another's first one from `warn`.
	*/
	swept:        logx.Gate,
	unreadable:   logx.Gate,
	stray_opt:    logx.Gate,

	stats:        Stats,
	allocator:    mem.Allocator,
}

Stats :: struct {
	queries:  u64,
	failures: u64,
	latency_ns_total: u64,
	// Replies from this server that the caller could not pass on because their
	// rcode is not one a client can read; see `note_unreadable_rcode`.
	unreadable_rcode: u64,
	// Replies from this server that another member of its group answered
	// instead; see `note_swept_rcode`.
	swept_rcode:      u64,
	/*
	The same failures as `failures`, split by what went wrong.

	`failures` alone says an upstream is failing and never which way, and the
	log cannot fill the gap: a kind is warned about once a minute, so an
	operator reading a window of it sees whichever kinds happened to be new in
	that window and nothing about the rate of any of them. Which kind
	dominates is the whole diagnosis - a `Timeout` and a `TLS_Failed` against
	the same server are different problems with different fixes - so it is
	kept here, where a scrape can carry it continuously.

	Indexed by `Error`, so it sums to `failures` by construction rather than
	by a second call site remembering to keep the two in step.
	*/
	failure_kinds:    [Error]u64,
}

// After this many consecutive failures an upstream is skipped for COOLDOWN.
FAILURE_THRESHOLD :: 3
COOLDOWN :: 10 * time.Second
// The longest a `Retry-After` parks an upstream for; see `note_throttled`.
MAX_RETRY_AFTER :: 5 * time.Minute

make_upstream :: proc(
	spec: config.Upstream_Spec,
	max_idle: int,
	idle_timeout: time.Duration,
	allocator := context.allocator,
	cookies := false,
	// `max_outstanding`; zero takes `PIPELINE_MAX_OUTSTANDING`.
	outstanding := 0,
	// Whether a hostname is looked up here; otherwise by `resolve_group` or
	// the first exchange.
	resolve := true,
) -> (
	u: ^Upstream,
	err: Error,
) {
	u = new(Upstream, allocator)
	if u == nil {
		return nil, .Out_Of_Memory
	}
	u.allocator = allocator
	// An upstream kept with a field cut short would fail every query, or send
	// a wrong Host or `:authority`, until a reload.
	spec_ok, authority_ok, idle_err := true, true, mem.Allocator_Error.None
	u.spec, spec_ok = clone_spec(spec, allocator)
	if spec.kind == .HTTPS && spec_ok {
		u.authority, authority_ok = doh_authority(u.spec.hostname, u.spec.url, allocator)
	}
	u.idle, idle_err = make([dynamic]Idle_Conn, 0, max(max_idle, 1), allocator)
	if !spec_ok || !authority_ok || idle_err != nil {
		destroy(u)
		return nil, .Out_Of_Memory
	}
	u.max_idle = max(max_idle, 0)
	u.idle_timeout = idle_timeout
	u.max_outstanding = outstanding if outstanding > 0 else PIPELINE_MAX_OUTSTANDING
	u.cookies = cookies
	init_cookie(u)

	#partial switch spec.kind {
	case .TLS, .HTTPS:
		// h2 first for DoH: preferring it is what lets a resolver that only
		// accepts HTTP/2 be used at all, and ALPN falls back to http/1.1 for the
		// ones that do not offer h2. DoT offers no ALPN.
		alpn := []string{"h2", "http/1.1"} if spec.kind == .HTTPS else nil
		ctx, terr := tlsx.client_context(spec.verify, "", alpn, allocator)
		if terr != .None {
			logx.errorf("upstream %s: cannot create TLS context: %s", spec.name, tlsx.describe_error(terr, context.temp_allocator))
			destroy(u)
			return nil, .Out_Of_Memory if terr == .Out_Of_Memory else .TLS_Failed
		}
		u.tls_ctx = ctx
	}

	if resolve {
		resolve_endpoint(u)
	}
	return u, .None
}

destroy :: proc(u: ^Upstream) {
	if u == nil {
		return
	}
	close_idle(u, all = true)
	delete(u.idle)
	teardown_h2(u)
	tlsx.context_destroy(u.tls_ctx)
	free_spec(u.spec, u.allocator)
	delete(u.authority, u.allocator)
	free(u, u.allocator)
}

/*
The spec with every string in it copied into `allocator`.

An upstream can outlive the configuration it was built from: a reload that
leaves the upstream section alone hands the running groups to the next
configuration and releases the one they were read from. So it holds its own
copy rather than views into a file that is about to be freed.

False when `allocator` had no room for a copy. What was copied is in `out`
either way, for `free_spec`.
*/
@(private)
clone_spec :: proc(spec: config.Upstream_Spec, allocator: mem.Allocator) -> (out: config.Upstream_Spec, ok: bool) {
	clone :: proc(s: string, allocator: mem.Allocator, ok: ^bool) -> string {
		c, err := strings.clone(s, allocator)
		ok^ &&= err == nil
		return c
	}
	out = spec
	ok = true
	out.name = clone(spec.name, allocator, &ok)
	out.address = clone(spec.address, allocator, &ok)
	out.hostname = clone(spec.hostname, allocator, &ok)
	out.url = clone(spec.url, allocator, &ok)
	out.path = clone(spec.path, allocator, &ok)
	berr: mem.Allocator_Error
	out.bootstrap, berr = make([]string, len(spec.bootstrap), allocator)
	if berr != nil {
		return out, false
	}
	for b, i in spec.bootstrap {
		out.bootstrap[i] = clone(b, allocator, &ok)
	}
	return out, ok
}

@(private)
free_spec :: proc(spec: config.Upstream_Spec, allocator: mem.Allocator) {
	for b in spec.bootstrap {
		delete(b, allocator)
	}
	delete(spec.bootstrap, allocator)
	delete(spec.name, allocator)
	delete(spec.address, allocator)
	delete(spec.hostname, allocator)
	delete(spec.url, allocator)
	delete(spec.path, allocator)
}

/*
Work out the address to dial.

An IP literal is used as-is. A hostname is resolved through the configured
bootstrap resolvers rather than the system resolver, because on a machine where
elodin *is* the system resolver, asking it to resolve its own upstream would
deadlock at boot.

The address is held for the TTL it was answered with (RFC 1035 section 3.2.1,
`bootstrap_ttl`), and `exchange` asks again once that is past. Each lookup that
succeeds writes the endpoint under `mu`, then sets `resolved` with release
ordering. An address that moves starts a new `epoch`: connections to the old
one are not handed out again (`dialled_current_locked`), and idle ones close as
they are reached for or idle out. A lookup that fails leaves alone whatever was
published, and an address already held is kept and asked for again
`BOOTSTRAP_MIN_TTL` later. `Not_Resolved` where the bootstrap servers gave no
address and none is held, `Out_Of_Memory` where this server could not ask them.
*/
@(private)
resolve_endpoint :: proc(
	u: ^Upstream,
	// The exchange's, which the bootstrap queries spend; zero at startup, where
	// each has `BOOTSTRAP_TIMEOUT` of its own.
	deadline := time.Tick{},
	// Asking again past the TTL, which may replace the address held. A first
	// lookup that finds one already published by a lookup racing it leaves
	// that one, rather than counting the difference as a move.
	refresh := false,
	// How long a query sent before a move may still be waiting on its reply:
	// the exchange's timeout. Cookies are owed on those replies that long.
	in_flight := time.Duration(0),
) -> Error {
	keep: net.Address
	if refresh {
		sync.mutex_lock(&u.mu)
		keep = u.endpoint.address
		sync.mutex_unlock(&u.mu)
	}
	addr, ttl, err := bootstrap_resolve(u.spec.bootstrap, u.spec.address, deadline, keep)
	if err != .None {
		// Held already, by an earlier lookup or another thread's: kept, and
		// the upstream is not unresolvable. Asked again `BOOTSTRAP_MIN_TTL`
		// on, unless another lookup has just set a later time.
		if sync.atomic_load_explicit(&u.resolved, .Acquire) {
			if expires := sync.atomic_load(&u.expires); expires != 0 && loop.moment_since(expires) >= 0 {
				_, _ = sync.atomic_compare_exchange_strong(&u.expires, expires, loop.moment_add(loop.moment_now(), BOOTSTRAP_MIN_TTL)) // lint:allow lost only to a lookup that set the time itself
				// At warn the first time in a run, so a bootstrap that stays
				// down is not a line every `BOOTSTRAP_MIN_TTL` for good.
				if _, first_failure := sync.atomic_compare_exchange_strong(&u.refresh_failing, false, true); first_failure {
					logx.warnf("upstream %s: cannot resolve %q again via bootstrap resolvers (%v); keeping the address held", u.spec.name, quote.Quoted(u.spec.address), err)
				} else {
					logx.debugf("upstream %s: still cannot resolve %q again (%v)", u.spec.name, quote.Quoted(u.spec.address), err)
				}
			}
			return .None
		}
		if err == .Not_Resolved {
			logx.warnf("upstream %s: cannot resolve %q via bootstrap resolvers", u.spec.name, quote.Quoted(u.spec.address))
		}
		return err
	}
	endpoint := net.Endpoint {
		address = addr,
		port    = u.spec.port,
	}
	sync.mutex_lock(&u.mu)
	first := !sync.atomic_load_explicit(&u.resolved, .Relaxed)
	if !first && !refresh {
		sync.mutex_unlock(&u.mu)
		return .None
	}
	sync.atomic_store(&u.refresh_failing, false)
	moved := !first && !came_from(endpoint, u.endpoint)
	if moved {
		u.epoch += 1
		// A server cookie is the old address's (RFC 7873 section 5.1), and the
		// client cookie is drawn afresh for the new one (RFC 9018 section 3).
		// With the epoch, so a connection dialled from here on carries the new
		// ones; a query that attached its cookie just before may still take
		// the old ones to the new address, which answers BADCOOKIE and is
		// asked again (`exchange_with_cookie`).
		// A second move with no cookie learned since leaves the first's
		// window as it is: it is a time, not a flag the move could clear.
		renew_cookie_locked(u, in_flight, moved = true)
		// What ALPN chose, and when idle connections were found hung up on,
		// were the old address's.
		u.proto = .Unknown
		u.idle_died, u.idle_learned = 0, 0
	}
	u.endpoint = endpoint
	sync.atomic_store(&u.expires, 0 if ttl == 0 else loop.moment_add(loop.moment_now(), ttl))
	sync.atomic_store_explicit(&u.resolved, true, .Release)
	sync.mutex_unlock(&u.mu)
	if moved {
		// Connections to the old address go as each is next reached for
		// (`dialled_current_locked`), so none dialled to the new one is lost.
		logx.infof("upstream %s: %s now resolves to %s", u.spec.name, u.spec.address, net.address_to_string(addr, context.temp_allocator))
	} else if first && ttl != 0 {
		logx.debugf("upstream %s: resolved %s to %s", u.spec.name, u.spec.address, net.address_to_string(addr, context.temp_allocator))
	}
	return .None
}

/*
The address to dial, or `Not_Resolved` while there is none yet, and the `epoch`
it belongs to, for a connection to carry. A copy, taken under `mu` since a
refresh may write it, so one exchange sends to and checks replies against the
same address.
*/
@(private)
endpoint_of :: proc(u: ^Upstream) -> (endpoint: net.Endpoint, epoch: int, err: Error) {
	if !sync.atomic_load_explicit(&u.resolved, .Acquire) {
		return {}, 0, .Not_Resolved
	}
	sync.mutex_lock(&u.mu)
	defer sync.mutex_unlock(&u.mu)
	return u.endpoint, u.epoch, .None
}

/*
Whether `stream` was dialled to the address held now, rather than one a refresh
has since moved away from: a connection to the old address is not handed out or
pooled again (`get_pipe`, `get_h2_conn`, `put_idle`, `take_idle`). Under `u.mu`.
*/
@(private)
dialled_current_locked :: proc(u: ^Upstream, stream: Stream) -> bool {
	return stream.epoch == u.epoch
}

// The part of an exchange's timeout a refresh of the address may spend: one in
// this many.
@(private)
REFRESH_SHARE :: 4

/*
Whether this exchange is the one to ask for a held address again: its TTL is
past, and no other exchange is asking. The caller clears `refreshing` after.
*/
@(private)
refresh_due :: proc(u: ^Upstream) -> bool {
	expires := sync.atomic_load(&u.expires)
	if expires == 0 || loop.moment_since(expires) < 0 {
		return false
	}
	if _, won := sync.atomic_compare_exchange_strong(&u.refreshing, false, true); !won {
		return false
	}
	// Read again once claimed: a refresh that finished between the two reads
	// has set a time still ahead.
	if loop.moment_since(sync.atomic_load(&u.expires)) < 0 {
		sync.atomic_store(&u.refreshing, false)
		return false
	}
	return true
}

/*
Whether `u` is out of its cooldown: fewer than `FAILURE_THRESHOLD` failures in a
row or that run's `COOLDOWN` over, and no `Retry-After` still asking to be left
alone (`note_throttled`).
*/
healthy :: proc(u: ^Upstream) -> bool {
	sync.mutex_lock(&u.mu)
	defer sync.mutex_unlock(&u.mu)
	if throttled_locked(u) {
		return false
	}
	if u.failures < FAILURE_THRESHOLD {
		return true
	}
	return loop.moment_since(u.down_until) >= 0
}

// Whether a `Retry-After` from `u` still asks to be left alone; see `note_throttled`.
@(private)
throttled :: proc(u: ^Upstream) -> bool {
	sync.mutex_lock(&u.mu)
	defer sync.mutex_unlock(&u.mu)
	return throttled_locked(u)
}

// `throttled`, for a caller that holds `u.mu`.
@(private = "file")
throttled_locked :: proc(u: ^Upstream) -> bool {
	return loop.moment_since(u.throttled_until) < 0
}

// What is left of `u`'s `Retry-After` window, to the second, for the lines that
// say how long it is skipped; zero or less when none is open. The caller holds
// `u.mu`.
@(private = "file")
window_left_locked :: proc(u: ^Upstream) -> time.Duration {
	return time.duration_round(-loop.moment_since(u.throttled_until), time.Second)
}

/*
Whether `u` is known to be answering: it has answered at least once, no
failure that counts toward its cooldown has come since its last answer, and no
`Retry-After` still asks to be left alone.

The ones that do not count are not the repeated wait this guards against: a
hang-up below `record_failure`'s run and a dial refused for a full queue fail at
once, and a timeout on the exchange that first looked the hostname up happens
once - every exchange after it is judged on the whole timeout, and counts.

Stricter than `healthy`, which is true of a member nobody has asked yet and of
one with two timeouts behind it. `resolve_insisting` asks it of a member before
holding out for a proof past a reply the caller can already use, where waiting
`g.timeout` on a dead member costs a client that already has an answer; see
there.
*/
@(private)
answering :: proc(u: ^Upstream) -> bool {
	sync.mutex_lock(&u.mu)
	defer sync.mutex_unlock(&u.mu)
	return u.failures == 0 && u.stats.queries > u.stats.failures && !throttled_locked(u)
}

/*
Count an answer from `u`, `elapsed` after the query was sent at `sent`. An
answer to a query sent after its latest 429 or 503 ends what that asked for: the
server is taking queries again. One sent before it says nothing of the sort.
*/
@(private)
record_success :: proc(u: ^Upstream, elapsed: time.Duration, sent: time.Tick) {
	sync.mutex_lock(&u.mu)
	defer sync.mutex_unlock(&u.mu)
	if time.tick_diff(u.refused_at, sent) > 0 {
		u.throttled_until = {}
	}
	u.failures = 0
	u.closed_run = 0
	u.stats.queries += 1
	u.stats.latency_ns_total += u64(elapsed)
}

/*
Whether this failure is the one of its kind to say something about this window.

`true` at the first of a kind and then once per `logx.GATE_WINDOW` per upstream
per member of `Error`, with the number passed over in between, so a caller with
something to say about a failure says it often enough to be found and rarely
enough to be bounded however often the failure comes back. The caller holds
`u.mu`.

Except a kind that a handshake line has just been written for, which stays
quiet: that line carries the reason, and a second one saying only the kind is
the same event twice. Only that kind: a handshake that timed out says nothing
about a `TLS_Failed`. Counted in the kind's own `held` all the same, since the
handshake line counts only handshakes and a failure of the kind on a live
connection would otherwise be in neither number. So a kind's `held=` is every
failure of that kind its own line did not say, whether or not a handshake line
said it, and the two lines' counts overlap by the handshakes.
*/
@(private)
note_failure_kind :: proc(u: ^Upstream, err: Error) -> (loud: bool, held: u64) {
	return note_failure_kind_at(u, err, loop.tick_now()._nsec)
}

// `note_failure_kind` against a clock the caller names.
@(private)
note_failure_kind_at :: proc(u: ^Upstream, err: Error, now: i64) -> (loud: bool, held: u64) {
	if logx.gate_shut(&u.handshake[err], now) {
		sync.atomic_add(&u.reported[err].held, 1)
		return false, 0
	}
	return logx.gate_pass(&u.reported[err], now)
}

/*
The same, for the transports that know more about a failure than its kind.

A TLS handshake carries a reason string that `Error` has no room for, and it is
worth more than the enum is: "certificate has expired" and "no application
protocol" are different problems that both arrive here as `TLS_Failed`. Asked
where the reason is still in hand, with a gate of its own per kind, so the one
line this failure gets in a window is the one with the reason on it:
`note_failure_kind` holds back its own line for that kind while this one's window
is open.

Not the kind's gate, which `record_failure` passes for the same event a moment
later: one event asking the same gate twice would count itself twice and could
hand the line to the one without the reason.
*/
@(private)
handshake_failure_due :: proc(u: ^Upstream, err: Error) -> (loud: bool, held: u64) {
	if u == nil {
		return false, 0
	}
	return logx.gate_pass_now(&u.handshake[err])
}

/*
Count one failed exchange, and say why the first time each kind happens in a window.

The `warn` is once a window per upstream per kind of failure rather than per exchange:
an upstream that intermittently fails never reaches the threshold below, so
without it the only trace it left would be a `debug` line nobody has on and a
counter nobody is scraping - which is how a member of a group can be failing
every few queries, with the rest of the group covering for it, and nothing in
the log says so. Once a window per kind bounds the output at the size of `Error` per
window, whatever the query rate does, and a recurrence between warns is still
on the `debug` line `exchange` writes for every one.
*/
@(private)
record_failure :: proc(
	u: ^Upstream,
	err: Error,
	// False for a failure that is counted but must not move the upstream
	// towards the cooldown; see `exchange`.
	charge := true,
) {
	sync.mutex_lock(&u.mu)
	defer sync.mutex_unlock(&u.mu)
	u.stats.queries += 1
	u.stats.failures += 1
	u.stats.failure_kinds[err] += 1
	// A refusal's line is `note_throttled`'s, which has the reply's own
	// status and `Retry-After` in hand, and asks this kind's gate for it.
	if err != .Throttled && err != .Unavailable {
		if loud, held := note_failure_kind(u, err); loud {
			logx.warnf_held(held, "upstream %s (%v %s): %v", u.spec.name, u.spec.kind, u.spec.address, err)
		}
	}
	if !charge {
		return
	}
	/*
	A recycled connection is not a reason to bench the server.

	`Peer_Closed` is the peer hanging up without answering, and this query has
	already been asked again on a connection of its own by the time it gets
	here - so what reaches this line is a second connection closed as well, on
	an upstream that may still be answering everything else. (A DoH stream the
	peer refused twice lands here too, retried on the same connection rather
	than a fresh one: a server at its stream limit, which is load, not an
	outage - see `exchange_doh_h2`.) Every DNS-over-TCP
	server recycles connections; letting that trip the cooldown takes a working
	upstream out of service for `COOLDOWN` and sends every query in that window
	somewhere else, which is a far larger outage than the one query that failed.

	Measured on the instance this came from: three of these in a row happened
	often enough to park the preferred upstream roughly every two and a half
	minutes, while it was answering 97% of what it was asked.

	The trade, stated plainly: hang-ups cost a failover each instead of the
	upstream being skipped for ten seconds, and only a sustained run of them
	parks it - see the block below for where the exemption stops. That is the
	same bargain `note_unreadable_rcode` makes, and the figure that names such a
	server is `elodin_upstream_failure_kind_total{error="peer_closed"}` - which
	is why it has a kind of its own. Health is still tripped at once by
	everything that says the server is unreachable or silent: a failed dial, a
	failed handshake, a timeout.
	*/
	if err == .Peer_Closed {
		u.closed_run += 1
		/*
		Except when that is all the server ever does.

		A run of these is no longer one recycled connection: what reaches this
		line already had its retry on a connection of its own hung up on too,
		so `FAILURE_THRESHOLD` of them in a row is a server closing everything
		it accepts. Left exempt it would never be parked, and - because the
		retry dials - it would be asked for two connections per query for as
		long as it kept doing it, which is the opposite of kind to the peer
		whose limit on connections started this.

		So the exemption is for a run rather than forever: the first
		`FAILURE_THRESHOLD - 1` are exempt and each one past them counts like any
		other failure, so the upstream is parked on the `2 * FAILURE_THRESHOLD - 1`th
		in a row, and a single success anywhere in between clears the run. A resolver recycling an idle connection never gets near it -
		one hang-up costs a retry that works, and never reaches here at all.
		*/
		if u.closed_run < FAILURE_THRESHOLD {
			return
		}
	} else {
		u.closed_run = 0
	}
	u.failures += 1
	if u.failures >= FAILURE_THRESHOLD {
		u.down_until = loop.moment_add(loop.moment_now(), COOLDOWN)
		// A server that stopped sending cookies is a server whose every reply is
		// now discarded for the want of one, and that arrives here looking like
		// any other outage. Let the cooldown decide what it does rather than
		// hold it to what it did before.
		forget_cookie(u)
	}
	if u.failures == FAILURE_THRESHOLD {
		// What the member is skipped for, which a `Retry-After` may make longer.
		pause := max(COOLDOWN, window_left_locked(u))
		logx.warnf("upstream %s: %d consecutive failures (last: %v), pausing it for %v", u.spec.name, u.failures, err, pause)
	}
}

/*
Note that `u` refused this server with `status`, the failure of kind `kind` it
is reported as, asking by its `Retry-After` to be left alone for `retry_after`
seconds from now - zero when it did not say.

A wait parks `u` at once, apart from the run of failures that parks it for
`COOLDOWN`: RFC 9110 10.2.3 has the client wait before asking again, so the next
queries go to the rest of the group rather than to a server that has said it
will refuse them, however many in between it answers. For no less than
`COOLDOWN`, which is compliant - longer than asked - and keeps a server asking
for a second from being asked again a second later, and no more than
`MAX_RETRY_AFTER`, so a server asking for days does not bench a member for the
life of the process - nor, under `attempts: 1`, leave a group whose every
member is parked answering nothing for longer than that. The longest wait any
reply asks for stands until it is over, or until an answer to a query sent
after the latest refusal (see `record_success`).

A parked member is still asked when the rest of its group cannot answer, as for
the cooldown (see `resolve_sequential`).

Writes the kind's line, once a `logx.GATE_WINDOW`, with this reply's own status
and `Retry-After` and how long the member is skipped for: one gate however often
a window opens, which an answer between refusals can make as often as the
server answers.
*/
@(private)
note_throttled :: proc(u: ^Upstream, kind: Error, status: int, retry_after: u32) {
	asked := time.Duration(retry_after) * time.Second
	sync.mutex_lock(&u.mu)
	defer sync.mutex_unlock(&u.mu)
	// Read under the lock, so refusals land in the order of their moments and
	// `refused_at` only moves forward.
	now := loop.moment_now()
	u.refused_at = loop.tick_now()
	if retry_after > 0 {
		u.throttled_until = max(u.throttled_until, loop.moment_add(now, clamp(asked, COOLDOWN, MAX_RETRY_AFTER)))
	}
	if loud, held := note_failure_kind(u, kind); loud {
		// Which refusal, what it asked for, and what that does to the member is
		// the diagnosis: an operator over quota and one whose upstream is in
		// maintenance act differently.
		said := fmt.tprintf(", Retry-After %v", asked) if retry_after > 0 else ""
		// The pause only on a reply that asked for one, so a bare refusal's line
		// does not read as the cause of a window another reply opened.
		pause := window_left_locked(u)
		pausing := fmt.tprintf(", pausing it for %v", pause) if retry_after > 0 && pause > 0 else ""
		logx.warnf_held(held, "upstream %s (%v %s): %v, HTTP %d%s%s", u.spec.name, u.spec.kind, u.spec.address, kind, status, said, pausing)
	}
}

/*
Count a reply from `u` whose rcode the caller could not hand to a client.

Kept per upstream because that is the question the count has to answer. The line
the server logs for one of these is said once a window and demoted to debug
between - the bytes behind it being ones an on-path attacker can write - so
without a figure carrying the name, an operator whose group has one broken
member has no way to tell which of them it is.

Health is deliberately untouched, for the reason `resolve_insisting` gives: a
reply like this arriving is not evidence the server is down, and treating it as
such would let a forged packet per query park every member of the group. So this
is the *only* trace such a server leaves in the numbers: `failures` stays where
it was and `healthy` goes on reporting it up.

Not counted by this package, which has no opinion about what a client can read -
`resolve_readable` sweeps past such a reply but a chain lookup may go on to use
one. The caller that refuses it is the caller that counts it.

Which means it names the server whose reply was refused, and only that one. A
sweep that found every member answering unreadably discarded the rest without
counting them, so a group with two broken members shows one of them - the first
asked - and the count is of refusals rather than of replies. That is the figure
the caller has to explain: one query, one refusal, one server to look at. The
second member surfaces the next time it is the one asked first.
*/
note_unreadable_rcode :: proc(u: ^Upstream) {
	if u == nil {
		return
	}
	sync.mutex_lock(&u.mu)
	defer sync.mutex_unlock(&u.mu)
	u.stats.unreadable_rcode += 1
}

/*
Count a reply from `u` that another member of its group answered instead.

The trace a swept member leaves, and the only one. `resolve_insisting` sweeps
past a SERVFAIL, a REFUSED or an unreadable rcode without touching health - the
server replied, and parking it over what it replied is what `note_unreadable_rcode`
argues against - so `failures` stays at zero, `healthy` goes on reporting it up,
and the client's query is answered and counted as forwarded. An upstream that
has stopped being able to answer anything is then invisible in every other
figure, while the group behind it quietly runs at two exchanges per query.

Counted by this package rather than by the caller, unlike `unreadable_rcode`:
the sweep is where the decision is made and where the member that was passed
over is known. It names that member and not the one that answered, which is the
question an operator has - which of these should I go and look at.

One per reply the group could not use, which is the figure to read it as, and
not the number of extra exchanges it caused: a group of four counts one for a
sweep that asks three of them, and a lone upstream counts one for a reply there
was nobody else to improve on. That last case is deliberate rather than
tolerated - the arrangement that most needs naming is a member REFUSING
everything beside a member in its cooldown, where the sweep finds nowhere to go
and every client query breaks while `failures` and `up` both look healthy. What
the sweep spends is a different question, and `elodin_upstream_queries_total`
per member already answers it.

Not confined to the rcodes a client's own question refuses, either.
`resolve_insisting` is shared with the chain lookups, where `answerable` will
take only NOERROR and NXDOMAIN, so a FORMERR or a NOTIMP to a `DS` lookup lands
here too.
*/
note_swept_rcode :: proc(u: ^Upstream) {
	if u == nil {
		return
	}
	sync.mutex_lock(&u.mu)
	defer sync.mutex_unlock(&u.mu)
	u.stats.swept_rcode += 1
}

/*
What a kind of failure is called on the metrics endpoint.

Spelled out rather than taken from `%v`, because these are label values an
operator's dashboards and alerting rules match on. Deriving them from the enum
would make renaming a member - an ordinary refactor with no outward meaning -
silently rename a label and break every query using it, with nothing in this
package to say so.
*/
error_label :: proc(e: Error) -> string {
	switch e {
	case .None:
		return "none"
	case .Not_Resolved:
		return "not_resolved"
	case .Dial_Failed:
		return "dial_failed"
	case .Dial_Reset:
		return "dial_reset"
	case .Timeout:
		return "timeout"
	case .IO_Error:
		return "io_error"
	case .Peer_Closed:
		return "peer_closed"
	case .Bad_Response:
		return "bad_response"
	case .TLS_Failed:
		return "tls_failed"
	case .Verify_Failed:
		return "verify_failed"
	case .HTTP_Error:
		return "http_error"
	case .Throttled:
		return "throttled"
	case .Unavailable:
		return "unavailable"
	case .Too_Large:
		return "too_large"
	case .Unhealthy:
		return "unhealthy"
	case .Deadline:
		return "deadline"
	case .Backlogged:
		return "backlogged"
	case .Out_Of_Memory:
		return "out_of_memory"
	}
	return "unknown"
}

stats_of :: proc(u: ^Upstream) -> Stats {
	sync.mutex_lock(&u.mu)
	defer sync.mutex_unlock(&u.mu)
	return u.stats
}

/*
Send one query and return the response bytes.

`query` is the message to send; the caller owns its transaction ID and is
responsible for restoring the client's on the way back out. The returned buffer belongs
to `allocator`.
*/
exchange :: proc(
	u: ^Upstream,
	query: []u8,
	timeout: time.Duration,
	allocator := context.allocator,
) -> (
	response: []u8,
	err: Error,
) {
	/*
	One deadline for the whole exchange, set before anything else and spent by
	every stage: resolving the hostname, the cookie retry, a truncated reply's
	retry over TCP. Each starting a timeout of its own would let one exchange
take several, and every bound above - a group's budget, a question's
	deadline, a follower's patience - allows for one exchange crossing its line
	on the promise that it takes one timeout (issue #449). A stage left with
	nothing fails as a timeout, which it is: the upstream had the whole of it.
	On the tick clock, which an NTP step cannot move.
	*/
	entered := loop.tick_now()
	deadline := time.tick_add(entered, timeout)
	/*
	A hostname the bootstrap resolvers were asked about and did not resolve is a
	failure like any other, recorded so it counts towards the cooldown. With a
	bootstrap resolver gone quiet, finding that out takes the timeout, and
	a member that never parked would be asked - and waited on - by every query
	for as long as the bootstrap stayed down (issue #327). With no bootstrap
servers to ask the refusal costs nothing, and is left unrecorded. A lookup this
	server had no memory for is counted and not charged (`charges_member`).
	*/
	resolving := !sync.atomic_load_explicit(&u.resolved, .Acquire)
	if resolving {
		if rerr := resolve_endpoint(u, deadline); rerr != .None {
			if len(u.spec.bootstrap) > 0 {
				record_failure(u, rerr, charge = charges_member(rerr, resolving))
			}
			return nil, rerr
		}
	} else if refresh_due(u) {
		/*
		One exchange asks; the rest dial the address held. Held to a share
		of this exchange's time, so a bootstrap gone quiet does not cost the
		query its answer from the address held. A failure keeps that address,
		so only the time it spent shows, as `resolving` does.
		*/
		resolving = true
		share := time.tick_add(entered, timeout / REFRESH_SHARE)
		_ = resolve_endpoint(u, share, refresh = true, in_flight = timeout) // lint:allow a failed refresh keeps the address held, which resolve_endpoint logs
		sync.atomic_store(&u.refreshing, false)
	}

	start := loop.tick_now()
	// Never both: a cookie is for the transports with nothing authenticating
	// the peer, padding for the transports where a length is the only thing
	// left showing. `cookies_wanted` and `padding_wanted` name disjoint kinds.
	switch {
	case cookies_wanted(u):
		response, err = exchange_with_cookie(u, query, timeout, deadline, allocator)
	case padding_wanted(u):
		response, err = exchange_padded(u, query, timeout, deadline, allocator)
	case:
		response, err = send(u, query, timeout, deadline, allocator)
	}

	if err != .None {
		/*
		Except a timeout on an exchange that looked the hostname up: the
		bootstrap servers spent part of the member's timeout, so the member was
		not given the whole of it, and a member cut short must not be parked for
		it - the rule `resolve_sequential` states. Only the exchanges that found
		it unresolved, several when they arrive together, since the address is
		then held and every later exchange gives the member its whole timeout
		and judges it on that. Still counted, so the figures show the query.
		*/
		record_failure(u, err, charge = charges_member(err, resolving))
		logx.debugf(
			"upstream %s (%v %s:%d) failed after %v: %v",
			u.spec.name,
			u.spec.kind,
			u.spec.address,
			u.spec.port,
			// From entry rather than `start`: bootstrap resolution is part of
			// what the exchange's timeout covers.
			loop.tick_since(entered),
			err,
		)
		return nil, err
	}
	record_success(u, loop.tick_since(start), sent = start)
	return response, .None
}

/*
One round trip over whichever transport this upstream speaks, by `deadline`.

`timeout` is the upstream's own, which a shared connection - pipelined or
HTTP/2 - keeps for its life: a connection dialled by a query with little left
must not be a short one for every query after it. `deadline` is this
exchange's.
*/
@(private)
send :: proc(
	u: ^Upstream,
	query: []u8,
	timeout: time.Duration,
	deadline: time.Tick,
	allocator: mem.Allocator,
) -> (
	response: []u8,
	err: Error,
) {
	if time.tick_diff(loop.tick_now(), deadline) <= 0 {
		return nil, .Timeout
	}
	switch u.spec.kind {
	case .UDP:
		return exchange_udp(u, query, timeout, deadline, allocator)
	case .TCP, .TLS:
		return exchange_pipelined(u, query, timeout, deadline, allocator)
	case .HTTPS:
		return exchange_doh(u, query, timeout, deadline, allocator)
	}
	return nil, .Bad_Response
}

/*
Whether a reply is one to act on: it answers the query we sent, and it carries
our cookie if it carries one at all.

Split from `response_matches` because the cookie needs the upstream's state and
the bootstrap resolver has no upstream to hand.
*/
@(private)
response_accepted :: proc(u: ^Upstream, query, response: []u8) -> bool {
	if !response_matches(query, response) {
		return false
	}
	return cookie_matches(u, query, response)
}

// Confirm a reply belongs to the query we sent: matching ID, the QR bit set, and
// the same question. Without this an off-path packet could be taken as an answer.
@(private)
response_matches :: proc(query, response: []u8) -> bool {
	if len(response) < dns.HEADER_SIZE || len(query) < dns.HEADER_SIZE {
		return false
	}
	query_id, _ := dns.peek_id(query)
	if response_id, _ := dns.peek_id(response); response_id != query_id || !dns.peek_is_response(response) {
		return false
	}

	// A query with no question (a bare NOTIFY, say) has nothing to compare.
	qd, counted := dns.peek_qdcount(query)
	if !counted {
		return false
	}
	if qd == 0 {
		return true
	}
	/*
	Compared in place rather than decoded: a decode needs memory, and a reader
	that had none would have to either wave every reply carrying the right ID
	through, or refuse a genuine one as `Bad_Response` and charge the upstream
	for this server's memory.
	*/
	return dns.same_question(query, response)
}

@(private)
take_idle :: proc(u: ^Upstream) -> (conn: Idle_Conn, ok: bool) {
	now := loop.moment_now()
	for {
		sync.mutex_lock(&u.mu)
		if len(u.idle) == 0 {
			sync.mutex_unlock(&u.mu)
			return {}, false
		}
		conn = pop(&u.idle)
		current := dialled_current_locked(u, conn.stream)
		sync.mutex_unlock(&u.mu)
		if current && time.Duration(now - conn.since) < u.idle_timeout {
			return conn, true
		}
		// Closed with the lock let go, for the reason `close_idle` gives.
		stream_close(&conn.stream)
	}
}

@(private)
put_idle :: proc(u: ^Upstream, stream: Stream) {
	c := Idle_Conn {
		stream = stream,
	}
	sync.mutex_lock(&u.mu)
	if len(u.idle) >= u.max_idle || !dialled_current_locked(u, stream) {
		sync.mutex_unlock(&u.mu)
		stream_close(&c.stream)
		return
	}
	c.since = loop.moment_now()
	append(&u.idle, c)
	sync.mutex_unlock(&u.mu)
}

// Drop idle connections, either the expired ones or every one of them.
@(private)
close_idle :: proc(u: ^Upstream, all := false) -> (closed: int) {
	sync.mutex_lock(&u.mu)
	pipe_relearn_idle_locked(u)
	closed += close_pipe(u, all)

	now := loop.moment_now()
	// Reserved whole: a connection the list dropped would be taken off `idle`
	// below and never closed. Without the room, each is closed here, under the
	// lock.
	stale, listed := dns.alloc_list([dynamic]Idle_Conn, len(u.idle), context.temp_allocator)
	kept := 0
	for &conn in u.idle {
		if all || time.Duration(now - conn.since) >= u.idle_timeout {
			if listed {
				append(&stale, conn)
			} else {
				stream_close(&conn.stream)
				closed += 1
			}
		} else {
			u.idle[kept] = conn
			kept += 1
		}
	}
	resize(&u.idle, kept)

	stale_h2 := take_idle_h2_locked(u, all)
	// Reserved whole; with no room, all are left for the next sweep rather
	// than retired under the lock: retiring writes a GOAWAY under the h2
	// client's own lock (`h2.client_goaway`), which can park.
	drained, drained_listed := dns.alloc_list([dynamic]^H2_Conn, len(u.h2_draining), context.temp_allocator)
	#reverse for hc, i in u.h2_draining {
		if !drained_listed {
			break
		}
		if _, busy := h2.client_idle_for(hc.client); busy && !h2.client_closed(hc.client) {
			continue
		}
		unordered_remove(&u.h2_draining, i)
		append(&drained, hc)
	}
	sync.mutex_unlock(&u.mu)
	for hc in drained {
		retire_h2_conn(hc)
	}
	closed += len(drained)
	// Closed once the lock is let go, as `get_h2_conn` retires the h2
	// connection it replaces: a TLS close writes a close_notify, nothing in
	// closing needs `u.mu`, and every query on this upstream waits on it to
	// get a connection.
	for &conn in stale {
		stream_close(&conn.stream)
	}
	closed += len(stale)
	if stale_h2 != nil {
		retire_h2_conn(stale_h2)
		closed += 1
	}
	return
}
