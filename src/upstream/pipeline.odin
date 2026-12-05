package upstream

import "core:mem"
import "core:sync"
import "core:time"
import "elodin:dns"
import "elodin:logx"
import "elodin:loop"
import "elodin:netx"
import "elodin:tlsx"

/*
Query pipelining for the stream transports, RFC 7766 section 6.2.

A `tcp://` or `tls://` upstream that wrote one query and blocked reading its
reply would leave the connection unavailable to anyone else until that
returned, and N concurrent queries would cost N connections. Section 6.2.1.1
asks for the opposite - a client SHOULD NOT wait for an outstanding reply
before sending the next query - and section 6.2.2 requires keeping concurrent
connections to a minimum (MUST) and recommends one for regular queries. It matters in practice as well
as on paper. A resolver that rate-limits *new* connections (Quad9 measurably
does) refuses a share of them while answering perfectly well on one already
established, so connection churn would itself be the failure.

The shape is the DoH one, arrived at through the DNS message ID rather than an
HTTP/2 stream ID. One connection per upstream is held and shared; every caller
puts its query on it and blocks on its own reply; replies are matched back to
their caller by ID, in whatever order they arrive - section 7 recommends
servers answer out of order, so nothing here may assume FIFO.

What reads the socket is the difference from `h2client.odin`, and it is the
laziness this file is worth: there is no reader of its own. Whichever caller
finds nobody reading does the reading, for everyone, until its own reply turns
up; the others wait on `cond`, on whichever loop they are. A connection with
nothing outstanding therefore has nobody waiting on it and needs no poll
interval, no stopping flag and no reader to wait for - the whole of `H2_Conn`'s
lifecycle problem does not arise.

Two properties matter besides. A pooled connection found dead is retried once on
a fresh one, which is what makes an upstream closing an idle connection
invisible rather than a failure. And `exchange`'s contract that the
caller owns the transaction ID still holds: the ID on the wire is this
connection's, since two queries in flight on one connection cannot share one,
and the caller's is put back on the answer before it is returned.
*/

/*
How many queries may be outstanding on one connection at once, at least.

A backstop, and deliberately not a throughput limit. Past it a caller dials a
connection for its own query and closes it again afterwards, which is a fresh
handshake per query and worse churn than a pool of connections - so the figure
has to sit above every number of callers the server can actually put in
`exchange` at once, or the backstop becomes the churn it exists to prevent.

That number is what may be in flight: every query a fiber of its own runs
(`server.max_pending`) and every connection's (`server.max_connections`), all of
which may be calling `exchange` on the same upstream at once, and under a race
every leg the racer budget allows, `max_pending` per member of the widest racing
group, each of which may be the one left asking a slow member after its query has
gone. So the figure is derived from those (`pipeline_outstanding`), and this is
its floor.

Which leaves the bound doing what it was asked to do and nothing else: a server
that has stopped answering cannot pile up waiters without limit, and one that
is merely busy never reaches it.
*/
@(private)
PIPELINE_MAX_OUTSTANDING :: 256

/*
The most a connection's 16-bit IDs allow with room to spare: a reply arriving
after its caller gave up must not be taken for a later query that reused its ID
(`pipe_take_id`), so the figure stays well short of 65,536.
*/
@(private)
PIPELINE_OUTSTANDING_CEILING :: 1 << 15

/*
`Upstream.max_outstanding` for a server that may have `in_flight` queries and
`connections` connections asking at once; see `PIPELINE_MAX_OUTSTANDING`.
*/
pipeline_outstanding :: proc(in_flight, connections: int) -> int {
	return clamp(in_flight + connections, PIPELINE_MAX_OUTSTANDING, PIPELINE_OUTSTANDING_CEILING)
}

/*
Move what each of `g`'s pipelined connections may carry, for a reload that keeps
the group - and with it its connections, health and learned idle ceilings - but
changes what may be in flight. A connection already carrying more drains to the
new figure as its replies come in.
*/
set_max_outstanding :: proc(g: ^Group, n: int) {
	if g == nil {
		return
	}
	for u in g.servers {
		sync.atomic_store(&u.max_outstanding, n)
	}
}

/*
Callers in a row that have to run out of time on a silent connection before it
is treated as gone rather than slow. See the argument in `pipe_wait`: one lone
timeout is what a slow name looks like on a quiet forwarder, and dialling on it
would spend a new connection per slow name.

Two, because the thing being told apart is "nothing at all, twice" from "one
late answer", and a third would only delay the recovery. What it costs is one
extra timeout before a connection that really has gone is replaced, against the
fifteen minutes the kernel takes to give up (see `pipe_wait`).
*/
@(private)
PIPE_SILENT_TIMEOUTS :: 2

/*
What a peer gets to finish a message it has already begun.

Neither the reader's deadline nor the connection's whole timeout is the right
bound here. A reader with a sliver of its deadline left must not abandon a
message it has committed the framing to - giving up partway leaves the stream
unreadable and costs every other caller on the connection its answer - so the
budget cannot be the reader's. But the connection's budget is the whole
configured timeout, and handing that to a reader that is already out of time is
how one `send` comes to cost two.

The two are different quantities and conflating them gives one failure or the
other. What a peer may spend finishing a message is a transmission on an
established connection, measured in round trips; what a query may spend being
answered is a resolution, measured in seconds and set by the operator. This is
the first of those, and `Pipe_Conn.timeout` remains the ceiling - the grace can
never let a read outlast the connection's own budget.

A second, because a DNS message is at most 64 KB and the peer has already sent
its length, so a working one is finishing inside a round trip and this is two
orders of magnitude of headroom. What it bounds is the overrun: a reader at its
deadline holds on for this rather than for `upstream.timeout`, which on a
default configuration is five times as long.
*/
@(private)
PIPE_FRAMING_GRACE :: 1 * time.Second

/*
The shortest idle timeout this will believe of a peer, and the floor the
learned ceiling is held at. See `note_idle_death`.
*/
@(private)
PIPE_IDLE_FLOOR :: 2 * time.Second

/*
How long a learned idle timeout is trusted before it is forgotten and learned
again.

What `note_idle_death` learns only ever comes down and never back up, so a
hang-up that had nothing to do with an idle timer - a server restarting, a load
balancer draining, a deploy rolling - is remembered as if it did, for the life
of the process. The gap it was observed at can be short: with the ceiling
already down at a few seconds, a restart while the connection sat idle takes
what is learned to `PIPE_IDLE_FLOOR`, and from then on nearly every query on a
quiet forwarder dials afresh - against the upstream whose limit on how often a
source may connect is what this was all written for.

Forgetting it costs one dead query an hour per upstream, which the retry in
`exchange_pipelined` makes invisible, and bounds the damage of a bad sample to
an hour rather than to the uptime.
*/
@(private)
PIPE_IDLE_RELEARN :: time.Hour

/*
How many of a connection's latest replies `pipe_window_slow` judges it by.

A queue on a byte stream holds up every message behind it, so a standing one
shows in every reply; a slow name holds up only its own, since a server may
answer out of order (RFC 7766 section 7). A slow newest one is worth gauging
(`PIPE_GAUGE`). All of them slow is not yet a queue: a client choosing names
an upstream is slow on fills the window as well.
*/
PIPE_BACKLOG_SAMPLES :: 8

/*
The query a connection is gauged with (`pipe_gauge_quick`): `. IN NS`, which a
recursive server answers from the root priming it keeps (RFC 8109) and an
authoritative one answers or refuses itself, so what it waits is the
connection's and not a name's. A forwarder that caches no NS (dnsmasq) passes
it on, and there it is as quick as an uncached name. Sent under an ID of the
connection's own.
*/
@(private)
PIPE_GAUGE :: [17]u8{0, 0, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, u8(dns.Type.NS), 0, u8(dns.Class.IN)}

// The longest between gauges while a connection's replies look queued (`pipe_gauge_every`).
@(private)
PIPE_GAUGE_EVERY :: time.Second

// How long a connection's latest replies waited, newest at `next - 1`.
@(private)
Pipe_Backlog :: struct {
	waited:   [PIPE_BACKLOG_SAMPLES]time.Duration,
	next:     int,
	// When each one's query was asked, beside its wait.
	asked:    [PIPE_BACKLOG_SAMPLES]time.Tick,
	// When the newest was taken.
	at:       time.Tick,
	/*
	The latest any query was asked whose caller gave up on it: a reply that
	comes for nobody answers one of those, so its query was asked no later.
	*/
	given_up_asked: time.Tick,
	/*
	The shortest wait of any reply this connection has handed to its caller:
	the round trip and the server's quickest answer, with nobody queued in
	front. What a reply waited beyond it is what the queue cost it.

	ponytail: the lowest for the connection's life, so a route that gets
	slower for good reads as a queue of the difference until the connection is
	redialled; a floor taken per window is the upgrade if that ever shows.
	*/
	floor:    time.Duration,
	/*
	The query let on past a shut gate, while it is still on the connection
	(`pipe_admit`). Only compared with `Pipe_Conn.waiters`, never followed: it
	is the caller's, and gone once that caller returns. A later query can wait
	in the same frame under the same ID once the IDs come round, so the one
	`waiters` holds there is the probe only if it was asked when the probe was.
	*/
	probe:       ^Pipe_Waiter,
	probe_id:    u16,
	probe_asked: time.Tick,
	// Whether a `PIPE_GAUGE` is on the connection, under `gauge_id`, which no
	// query is given while it is.
	gauge_out:    bool,
	gauge_id:     u16,
	// When the latest gauge went out.
	gauge_sent:   time.Tick,
	/*
	The latest gauge to come back: what it waited, and when it went out, which
	is the moment it speaks for. Zero `gauge_went` when none has come back.
	*/
	gauge_waited: time.Duration,
	gauge_went:   time.Tick,
}

@(private)
Pipe_Waiter :: struct {
	/*
	The query as it went out, under the ID this connection gave it.

	Read by whichever caller is reading the socket, which is not the caller
	that owns these bytes and may not be in this fiber's scratch. Safe because
	it is only ever reached through `Pipe_Conn.waiters` under `Pipe_Conn.mu`,
	and a caller takes itself out of that map before it returns.
	*/
	query: []u8,
	// From the connection's allocator, so the reader can allocate it without
	// knowing whose arena it is for. The waiter copies it out and frees it.
	reply: []u8,
	done:  bool,
	err:   Error,
	// `Pipe_Conn.replies` as it stood when this waiter registered, so a caller
	// that runs out of time can tell "my reply never came" from "nothing at
	// all is coming". See `pipe_wait`.
	seen:  u64,
	// When it joined the connection, for `Pipe_Backlog`.
	asked: time.Tick,
	// When its caller stops waiting: the exchange's own, handed down unchanged
	// from `exchange` so every stage spends the one timeout (issue #449).
	deadline: time.Tick,
	/*
	What this waiter parks on, under `Pipe_Conn.mu`: signalled when its reply
	lands, when the reading is handed to it, and when the connection dies. One
	per waiter rather than one for the connection, so a reply wakes the caller
	it is for and not every caller on the connection - thousands of them, at
	`pipeline_outstanding` - each to take the lock and park again.
	*/
	cond:   loop.Cond,
	/*
	Whether this waiter is parked on `cond` in `pipe_wait`, under `Pipe_Conn.mu`.
	A waiter still writing its query is in `waiters` too, but nobody is on its
	`cond` to hear a hand-on, and its write may fail and leave without reading;
	`pipe_hand_on` passes it over, and it looks at `reading` itself when it
	arrives in `pipe_wait`.
	*/
	parked: bool,
}

@(private)
Pipe_Conn :: struct {
	stream:    Stream,
	// Held for the whole of one message going out, so two queries written at
	// once cannot interleave their bytes on the wire.
	wmu:       loop.Mutex,

	mu:        sync.Mutex,
	waiters:   map[u16]^Pipe_Waiter,
	// Whether some caller is reading the socket on everyone's behalf.
	reading:   bool,
	// Set once the connection cannot carry another query; `err` is what to
	// tell the callers still on it.
	dead:      bool,
	err:       Error,
	next_id:   u16,
	// When the last query on this connection finished, for the idle reaper.
	// A `loop.Moment`; see `loop.Moment` for why.
	last:      loop.Moment,
	// Messages read off this connection, for anyone at all. What a caller that
	// timed out compares against its own `Pipe_Waiter.seen`.
	replies:   u64,
	// Callers in a row that ran out of time on a connection that had nothing
	// to say to anybody. Back to zero the moment anything is read off it.
	silent:    int,
	backlog:   Pipe_Backlog,
	/*
	What this connection was dialled with: its socket timeouts, and the ceiling
	on what a message already started is finished on. `pipe_framing_deadline`
	gives that message the reader's own time left or `PIPE_FRAMING_GRACE`,
	whichever is larger, and never more than this.
	*/
	timeout:   time.Duration,

	refs:      int,
	allocator: mem.Allocator,
}

// Whether the shared connection can take this caller's query.
@(private)
Pipe_State :: enum u8 {
	// Ready for another query.
	Ready,
	// Alive, but already carrying `Upstream.max_outstanding`.
	Full,
	// Dead, or idle for longer than the upstream's idle timeout.
	Gone,
}

@(private)
pipe_ref :: proc(c: ^Pipe_Conn) {
	sync.atomic_add(&c.refs, 1)
}

/*
Drop one reference, tearing the connection down at the last.

Nobody is reading or writing it by then, which is what makes closing the socket
here safe: on Linux a close does not interrupt a read already blocked on the
socket, and the reference every caller holds for the length of its query is
what guarantees there is no such read.
*/
@(private)
pipe_unref :: proc(c: ^Pipe_Conn) -> (closed: bool) {
	if c == nil || sync.atomic_sub(&c.refs, 1) != 1 {
		return false
	}
	stream_close(&c.stream)
	delete(c.waiters)
	free(c, c.allocator)
	return true
}

/*
How long this connection had been sitting unused when the caller took it.

Zero while anything is in flight on it, because then it was not idle and
whatever happens next says nothing about the peer's idle timeout. Read before
the query goes out, since `pipe_query` moves `last` forward.
*/
@(private)
pipe_idle_for :: proc(c: ^Pipe_Conn) -> time.Duration {
	sync.mutex_lock(&c.mu)
	defer sync.mutex_unlock(&c.mu)
	if len(c.waiters) != 0 {
		return 0
	}
	d := loop.moment_since(c.last)
	return d if d > 0 else 0
}

/*
The shortest idle gap after which this upstream was found to have hung up.

Neither of the public resolvers this was measured against advertises
edns-tcp-keepalive (RFC 7828), which is the option that would simply state the
figure, so the only way to know how long a peer will hold a connection is to
be hung up on and remember it. Quad9 was measured closing an idle DoT
connection between ten and fifteen seconds, Cloudflare between five and ten,
against a shipped `upstream.idle_timeout` of thirty - so out of the box every
gap longer than the peer's timeout lands a query on a connection that is
already gone.

Only gaps past `PIPE_IDLE_FLOOR` are believed. Below it a death is far more
likely to be the peer refusing this particular connection than a timer, and
taking the ceiling down there would have the reaper closing connections faster
than they can be used.

Deliberately one-way. A peer that shortens its timeout is followed; one that
lengthens it is not, and holds a ceiling lower than it needs until
`PIPE_IDLE_RELEARN` forgets it. The asymmetry is the cheap direction to be
wrong in: too low costs a dial that would not have been needed, too high costs
a query.
*/
@(private)
note_idle_death :: proc(u: ^Upstream, idled: time.Duration) {
	if idled < PIPE_IDLE_FLOOR {
		return
	}
	sync.mutex_lock(&u.mu)
	defer sync.mutex_unlock(&u.mu)
	if u.idle_died == 0 || idled < u.idle_died {
		u.idle_died = idled
		u.idle_learned = loop.moment_now()
		logx.debugf(
			"upstream %s: hung up after %v idle, reaping its connection at %v from now on",
			u.spec.name,
			idled,
			pipe_idle_ceiling_locked(u),
		)
	}
}

// The caller holds `u.mu`.
@(private)
pipe_idle_ceiling_locked :: proc(u: ^Upstream) -> time.Duration {
	if u.idle_died == 0 {
		return u.idle_timeout
	}
	// Three quarters of the shortest gap that was hung up on, so the reaper
	// gets there first rather than racing the peer for the same instant.
	learned := max(u.idle_died - u.idle_died / 4, PIPE_IDLE_FLOOR)
	return min(u.idle_timeout, learned)
}

/*
Forget a learned idle timeout once it is `PIPE_IDLE_RELEARN` old.

Called from `close_idle`, which every maintenance tick reaches for every
upstream and which already holds `u.mu`. See `PIPE_IDLE_RELEARN` for why a
figure that only ever comes down has to be allowed to go back up somehow.
*/
@(private)
pipe_relearn_idle_locked :: proc(u: ^Upstream) {
	if u.idle_died == 0 {
		return
	}
	if loop.moment_since(u.idle_learned) < PIPE_IDLE_RELEARN {
		return
	}
	logx.debugf(
		"upstream %s: forgetting the %v idle timeout learned of it, to learn it again",
		u.spec.name,
		u.idle_died,
	)
	u.idle_died = 0
}

@(private)
pipe_state :: proc(c: ^Pipe_Conn, idle_timeout: time.Duration, limit: int) -> Pipe_State {
	sync.mutex_lock(&c.mu)
	defer sync.mutex_unlock(&c.mu)
	if c.dead {
		return .Gone
	}
	if len(c.waiters) == 0 && loop.moment_since(c.last) >= idle_timeout {
		return .Gone
	}
	if len(c.waiters) >= limit {
		return .Full
	}
	return .Ready
}

/*
Whether the connection's own `PIPE_GAUGE` says the replies in the window
queued for nothing, which keeps the gate (`pipe_admit`) open to a query with
`left` to wait however slow they are: the latest gauge back waited less than
half of `left` beyond the floor and went out no earlier than any query in the
window was asked, and no gauge out now has waited that long. Called with
`c.mu`.

One connection carries a server's queries (RFC 7766 section 6.2.2), and on a
lossy path its window shrinks to a few segments, so the answers it can carry
a second can fall below the answers asked for (issue #551). Past that point
everything put on it waits behind everything before it. A caller that gives up
does not take its answer off the stream - the server sends it anyway - so a
queue longer than the timeout spends the connection on answers nobody reads,
and nearly every query fails, where turning the excess away keeps the rest
answered.

A queue is "waited at least half of what the query has left *beyond the
connection's floor*" - the quickest reply it has delivered, which is the round
trip and the server's own time with nobody in front. A path that is merely far
away, or a server that is merely slow, waits that long with no queue at all,
and is not one. Half rather than all of it, because a reply describes the queue
as it stood when it was asked, and under too much load it has grown since; the
other half is room for that growth and for a stall of the stream, where one
retransmission holds up every message behind it. On the path #551 was measured
on, at ten truncated answers a second this keeps 62% of them answered against
37% with no gate, and at twenty 19% against 3.5%.

The replies to clients' queries (`pipe_window_slow`) show a queue only until a
gauge says otherwise: the clients choose the names, and a server answers a name
it is slow on out of order (RFC 7766 section 7), holding up nobody else's. A
gauge back quickly is a connection that queued nothing when it went, however
slow the names on it are (issue #799). It speaks for the queries asked before
then and for no later one, which may be behind a queue formed since, so while
any reply in the window is one of those the window decides, until the next
gauge is back. A gauge not back, given up or never sent says nothing either
way, so a queue shuts the gate as soon as the replies show it rather than once
a gauge has waited as long, and a server that never answers `. IN NS` is
judged on its replies alone.
*/
@(private)
pipe_gauge_quick :: proc(c: ^Pipe_Conn, left: time.Duration) -> bool {
	b := &c.backlog
	if b.gauge_out && loop.tick_since(b.gauge_sent) - b.floor >= left / 2 {
		return false
	}
	if b.gauge_went == {} || b.gauge_waited - b.floor >= left / 2 {
		return false
	}
	for asked in b.asked {
		if time.tick_diff(asked, b.gauge_went) < 0 {
			return false
		}
	}
	return true
}

/*
The least time between gauges while a connection's replies look queued:
`PIPE_GAUGE_EVERY`, or a quarter of the timeout where that is shorter. A reply
looks queued once it has waited half of what its query had left, so a slow name
asked after one gauge went comes back after the next one has (`pipe_gauge_quick`).
*/
@(private)
pipe_gauge_every :: proc(c: ^Pipe_Conn) -> time.Duration {
	return min(PIPE_GAUGE_EVERY, c.timeout / 4)
}

/*
Whether the last `PIPE_BACKLOG_SAMPLES` replies all waited at least half of
`left` beyond the connection's floor, the newest no older than the
connection's timeout. A queue on a byte stream holds up every message behind
it, so it shows in every reply; that they are all slow is still no proof of
one, since the names they answer may all be slow ones. Called with `c.mu`.
*/
@(private)
pipe_window_slow :: proc(c: ^Pipe_Conn, left: time.Duration) -> bool {
	b := &c.backlog
	if left <= 0 || loop.tick_since(b.at) >= c.timeout {
		return false
	}
	// A slot never written holds zero, which is below any floor: a connection
	// with fewer replies than the window has not shown a queue.
	for waited in b.waited {
		if waited - b.floor < left / 2 {
			return false
		}
	}
	return true
}

/*
Whether the query about to go on as `id` may, and if the gate is shut, make it
the probe. Called with `c.mu`.

A shut gate lets one query through at a time. The gate opens only on a reply
that waited less, and a query turned away is never asked, so without one the
gate would stay shut as long as anything was on the connection - a run of slow
names answered out of order (RFC 7766 section 7) would shut out every quick
one behind them. One at a time rather than one per reply, because a probe
waits behind the whole queue: admitting as fast as replies come would hold the
queue where it is rather than let it drain. The probe also takes the next
gauge with it.

`gauge` when the query admitted is to take a `PIPE_GAUGE` with it: the newest
reply, within the timeout, waited as long as a queue would make it, none is
out, and none went within `pipe_gauge_every`. A gauge out a whole timeout
is given up first. The newest rather than the whole window, because a
queue shows there first: gauged from then, the gauge has waited as long as the
queue by the time every reply in the window shows it, and the gate shuts then
rather than half a timeout later.
*/
@(private)
pipe_admit :: proc(c: ^Pipe_Conn, w: ^Pipe_Waiter, id: u16, left: time.Duration) -> (admitted, gauge: bool) {
	b := &c.backlog
	// Not back in a whole timeout: a queue longer than any query waits, or a
	// server that dropped it. Either way the next one may go.
	if b.gauge_out && loop.tick_since(b.gauge_sent) >= c.timeout {
		pipe_gauge_give_up(c)
	}
	newest := b.waited[(b.next + PIPE_BACKLOG_SAMPLES - 1) % PIPE_BACKLOG_SAMPLES]
	// The clock last: a healthy connection's newest reply is quick.
	gauge = left > 0 && newest - b.floor >= left / 2 && !b.gauge_out && loop.tick_since(b.at) < c.timeout && loop.tick_since(b.gauge_sent) >= pipe_gauge_every(c)
	if !pipe_window_slow(c, left) || pipe_gauge_quick(c, left) {
		return true, gauge
	}
	if held := c.waiters[b.probe_id]; held != nil && held == b.probe && held.asked == b.probe_asked {
		return false, false
	}
	b.probe, b.probe_id, b.probe_asked = w, id, w.asked
	return true, gauge
}

/*
Note how long the reply just read waited and when its query was `asked`,
`answered` when its caller was still there to take it. Called with `c.mu`. Only
an answered one can lower the floor: one nobody waits for is sampled as the
whole timeout, not as what it took.

A window whose newest reply is older than the timeout describes a queue long
gone, so it is emptied first: one slow name after a quiet spell is not eight.
*/
@(private)
pipe_note_wait :: proc(c: ^Pipe_Conn, waited: time.Duration, asked: time.Tick, answered: bool) {
	b := &c.backlog
	if loop.tick_since(b.at) >= c.timeout {
		b.waited = {}
	}
	b.waited[b.next], b.asked[b.next] = waited, asked
	b.next = (b.next + 1) % PIPE_BACKLOG_SAMPLES
	b.at = loop.tick_now()
	if answered && (b.floor == 0 || waited < b.floor) {
		b.floor = waited
	}
}

// `w`'s caller gives up on its query, whose reply is nobody's from now. Called with `c.mu`.
@(private)
pipe_note_gave_up :: proc(c: ^Pipe_Conn, w: ^Pipe_Waiter) {
	if b := &c.backlog; time.tick_diff(b.given_up_asked, w.asked) > 0 {
		b.given_up_asked = w.asked
	}
}

@(private)
pipe_dead :: proc(c: ^Pipe_Conn) -> (err: Error, dead: bool) {
	sync.mutex_lock(&c.mu)
	defer sync.mutex_unlock(&c.mu)
	return c.err, c.dead
}

// Kill the connection and everyone still waiting on it. Called with `c.mu`.
@(private)
pipe_kill :: proc(c: ^Pipe_Conn, err: Error) {
	if c.dead {
		return
	}
	c.dead = true
	c.err = err
	// Everybody on it, which is the one time everybody is woken.
	for _, w in c.waiters {
		loop.cond_signal(&w.cond)
	}
}

/*
Under `c.mu`, as a reader leaves: wake one parked waiter, so that somebody takes
the reading on. One rather than all: the rest are not needed for it, and whoever
is woken and finds the reading taken again parks again. `self` is skipped; it is
awake. A waiter not yet parked is skipped too (see `Pipe_Waiter.parked`); with
none parked nobody needs waking, since each takes the reading on arrival.
*/
@(private)
pipe_hand_on :: proc(c: ^Pipe_Conn, self: ^Pipe_Waiter) {
	for _, w in c.waiters {
		if w != self && w.parked {
			loop.cond_signal(&w.cond)
			return
		}
	}
}

/*
Dial one connection.

`timeout` is what this upstream is configured with and what the connection
keeps - its socket timeouts, and the ceiling `pipe_framing_deadline` puts on
finishing a message half read.
`budget` is what this particular dial may spend, which is whatever the caller
has left of its own deadline and so may be a good deal less. Kept apart because
a caller dialling with a sliver left must not leave every later reader on that
connection holding a sliver too.
*/
@(private)
dial_pipe :: proc(u: ^Upstream, timeout, budget: time.Duration) -> (c: ^Pipe_Conn, err: Error) {
	// A caller whose deadline went while it was getting here still makes one
	// bounded attempt rather than handing a negative timeval to the socket.
	spend := max(budget, time.Millisecond)
	endpoint, epoch := endpoint_of(u) or_return
	// `tls_ctx` is nil for `tcp` and for a `udp` upstream's retry, which then
	// dial plain, with the same retry of a reset dial as `tls`.
	stream := open_stream(endpoint, u.tls_ctx, u.spec.hostname, spend, u, epoch = epoch) or_return
	// `open_stream` left the stream on the dial's budget; what it carries from
	// here is the connection's.
	if stream.tls != nil {
		tlsx.set_timeouts(stream.tls, timeout, timeout)
	} else {
		set_socket_timeouts(stream.socket, timeout)
	}

	c = new(Pipe_Conn, u.allocator)
	if c == nil {
		stream_close(&stream)
		return nil, .Out_Of_Memory
	}
	waiters, werr := make(map[u16]^Pipe_Waiter, 16, u.allocator)
	if werr != nil {
		free(c, u.allocator)
		stream_close(&stream)
		return nil, .Out_Of_Memory
	}
	c.stream = stream
	c.allocator = u.allocator
	c.refs = 1
	// Drawn rather than started at zero: the first ID on a fresh connection is
	// the one an off-path attacker would have the easiest time guessing, and
	// `tcp://` upstreams are the ones with nothing else authenticating the
	// peer. From there it counts, since on one connection what matters is only
	// that two queries in flight differ.
	c.next_id = dns.random_id()
	c.waiters = waiters
	c.last = loop.moment_now()
	c.timeout = timeout
	return c, .None
}

/*
The shared connection for `u`, dialling one if there is none or the last died.

Only one caller dials at a time, for the reason `get_h2_conn` gives: a burst of
concurrent first queries shares one handshake rather than each opening - and
all but one of them discarding - a connection of its own. Which is the whole
point here, so the losers wait on `u.conn_cond` and pick up the winner's.

Whether the connection was dialled here or found open is deliberately not
reported: a peer refuses a new connection as readily as it recycles an old
one, so the query that paid for the dial needs the retry just as much.
*/
@(private)
get_pipe :: proc(
	u: ^Upstream,
	timeout: time.Duration,
	deadline: time.Tick,
	/*
	False for a caller that may not dial a connection of its own past a full
	shared one, and is turned away as `Backlogged` instead: `exchange_udp`'s
	check of an ICMP error (issue #622). Its trigger is a datagram an off-path
	sender can forge for every exchange in flight at once, and a connection per
	query would let a spray of them turn the forwarder's UDP into a TCP
	handshake per query against the upstream. A shared connection open enough
	to be full is the answer the check was for - the server's TCP is there - so
	`exchange_udp` goes back to waiting for the UDP answer.
	*/
	private := true,
) -> (
	c: ^Pipe_Conn,
	err: Error,
) {
	sync.mutex_lock(&u.mu)
	for {
		/*
		Ahead of everything below, and that is not belt and braces.

		A dial against a blackholed upstream takes the whole timeout and fails.
		Unbounded, the caller that was waiting for it then starts a dial of its
		own with the next one waiting behind that, so a burst of N callers
		dials N times end to end and the last of them returns at N times the
		budget it was given - holding a query in flight for all of it, long
		past the point its own caller stopped waiting. Guarding only the wait
		would leave the same queue one dial shorter, and guarding only the
		shared dial would still spend a connect on every caller that came out
		of the queue past its deadline and found the connection full.

		A caller that breaks out with a sliver left dials on that sliver, since
		`exchange_pipelined` hands every stage the same deadline: what it is
		owed is its timeout, not one per stage it passes through.
		*/
		remaining := time.tick_diff(loop.tick_now(), deadline)
		if remaining <= 0 {
			sync.mutex_unlock(&u.mu)
			return nil, .Timeout
		}
		if u.pipe != nil {
			state := pipe_state(u.pipe, pipe_idle_ceiling_locked(u), sync.atomic_load(&u.max_outstanding))
			if !dialled_current_locked(u, u.pipe.stream) {
				state = .Gone
			}
			switch state {
			case .Ready:
				c = u.pipe
				pipe_ref(c)
				sync.mutex_unlock(&u.mu)
				return c, .None
			case .Full:
				if !private {
					sync.mutex_unlock(&u.mu)
					return nil, .Backlogged
				}
				// A connection of this caller's own, left out of `u.pipe` so
				// it is closed again the moment this query is done with it.
				// The shared one stays where it is for everyone else.
				sync.mutex_unlock(&u.mu)
				c, err = dial_pipe(u, timeout, time.tick_diff(loop.tick_now(), deadline))
				return c, err
			case .Gone:
			}
		}
		if !u.connecting {
			break
		}
		loop.cond_wait_with_timeout(&u.conn_cond, &u.mu, remaining)
	}

	u.connecting = true
	stale := u.pipe
	u.pipe = nil
	sync.mutex_unlock(&u.mu)
	// Only the upstream's own reference; a caller still on that connection
	// holds its own and tears it down when it is finished with it.
	_ = pipe_unref(stale)

	dialled, derr := dial_pipe(u, timeout, time.tick_diff(loop.tick_now(), deadline))

	sync.mutex_lock(&u.mu)
	u.connecting = false
	if derr != .None {
		loop.cond_broadcast(&u.conn_cond)
		sync.mutex_unlock(&u.mu)
		return nil, derr
	}
	// This caller's, on top of the upstream's.
	pipe_ref(dialled)
	u.pipe = dialled
	loop.cond_broadcast(&u.conn_cond)
	sync.mutex_unlock(&u.mu)
	return dialled, .None
}

/*
One query over a pipelined connection: TCP, DoT, and a UDP upstream's retry of
an answer that would not fit a datagram.

The retry is narrowed to the case it exists for. A resolver closes connections its client has left idle, so a
shared one is quite normally dead by the time a query lands on it; that is not
an upstream failure and must not be reported as one, since a handful of them
would trip the health cooldown and bench a working server. Anything else - a
timeout, a reply that did not check out - leaves the connection alone, because
it is now everyone's: tearing it down over one slow query would take every
other query in flight with it.
*/
@(private)
exchange_pipelined :: proc(
	u: ^Upstream,
	query: []u8,
	// The upstream's own, which a connection this dials keeps.
	timeout: time.Duration,
	// This exchange's, which a UDP reply's retry has already spent part of.
	deadline: time.Tick,
	allocator: mem.Allocator,
	// Whether a full shared connection may be stepped round with one of this
	// query's own; see `get_pipe`.
	private := true,
) -> (
	response: []u8,
	err: Error,
) {
	/*
	One deadline for the whole of this, set by `exchange` and handed to every
	stage. Waiting for somebody else's dial, dialling, asking, writing and
retrying each starting a clock of its own would let a query cost several
times the timeout its caller was promised - with a query in flight held for
all of it.

	A `Tick` rather than a `Time`, for the reason `tlsx.wait_ready` gives: this
	is a bound on waiting rather than a moment anyone reads off a clock, and
	the wall clock steps. An NTP correction backwards extends every deadline in
	flight by the size of the step - here that is queries parked past their
	timeout, and, through `pipe_framing_deadline`, a bound whose blast radius
	is the shared connection rather than one query.
	*/
	c, gerr := get_pipe(u, timeout, deadline, private)
	if gerr != .None {
		return nil, gerr
	}
	idled := pipe_idle_for(c)
	response, err = pipe_query(u, c, query, deadline, allocator)
	_, dead := pipe_dead(c)
	if err == .None {
		_ = pipe_unref(c)
		return response, err
	}
	// Only a hang-up teaches the ceiling. A timeout is the opposite evidence -
	// the peer took the query and went quiet, so the connection was still
	// there - and `pipe_wait` kills the connection over a run of those. Since
	// what is learned only ever comes down, letting a slow server in here
	// would walk the ceiling to `PIPE_IDLE_FLOOR` and leave it there for the
	// life of the process, dialling afresh for nearly every query.
	if dead && idled > 0 && err == .Peer_Closed {
		note_idle_death(u, idled)
	}
	if !dead {
		_ = pipe_unref(c)
		return response, err
	}
	/*
	The retry is for a connection found dead before this query spent anything
	on it - a write that failed, or a read that came back closed - where the
	budget is whole and the whole point is that a server recycling an idle
	connection costs nobody an answer. A connection that went dead by running
	this query's clock out has already had the time, so there is none to spend
	again; the query after this one finds the connection dead and dials afresh,
	which is what makes a server that vanished recoverable.

	A connection this query dialled itself is retried too. The case for excluding
	it would be that a brand new connection failing says the server is broken
	rather than that we picked up a stale one - but a peer that limits how often a
	source may connect refuses the new connection exactly as readily, and then the
	query that paid for the dial would be the only one with no second chance. On the instance this came
	from, that was most of what the failure rate was made of: the shared
	connection recycled every fourteen seconds or so, and whichever query had
	to replace it wore the failure alone.

	`get_pipe` would refuse the redial on the same deadline anyway, so what
	this adds is the error: it reports what actually went wrong with this query
	rather than the `Timeout` a refused redial would report, and
	`elodin_upstream_failure_kind_total` is only worth reading if a reply that
	could not be used is counted as one.
	*/
	if time.tick_diff(loop.tick_now(), deadline) <= 0 {
		_ = pipe_unref(c)
		return nil, err
	}

	// Held until the redial is done, so `get_pipe` sees the dead connection it
	// has to replace rather than an address something else has since reused.
	retry, rerr := get_pipe(u, timeout, deadline, private)
	_ = pipe_unref(c)
	if rerr != .None {
		return nil, rerr
	}
	response, err = pipe_query(u, retry, query, deadline, allocator)
	_ = pipe_unref(retry)
	return response, err
}

@(private)
pipe_query :: proc(
	u: ^Upstream,
	c: ^Pipe_Conn,
	query: []u8,
	deadline: time.Tick,
	allocator: mem.Allocator,
) -> (
	response: []u8,
	err: Error,
) {
	if len(query) > dns.MAX_MESSAGE {
		return nil, .Too_Large
	}
	if len(query) < dns.HEADER_SIZE {
		return nil, .Bad_Response
	}

	// Scratch, on this caller's own arena: the bytes only have to outlive the
	// exchange, and the reader reaches them through the waiter.
	asked, asked_built := dns.alloc_slice([]u8, len(query), context.temp_allocator)
	if !asked_built {
		return nil, .Out_Of_Memory
	}
	copy(asked, query)
	w := Pipe_Waiter {
		query    = asked,
		deadline = deadline,
	}

	// `c.waiters` and the backlog's probe hold it only while this waits: `pipe_wait`
	// or the reader takes it out of `c.waiters`, and the probe is never followed,
	// only compared against what `c.waiters` holds. Through `rawptr` so the escape
	// analysis takes that.
	wp := (^Pipe_Waiter)(rawptr(&w))
	id, gauge_id, gauge := pipe_enlist(c, wp, deadline) or_return
	if werr := pipe_send(c, asked, id, deadline, gauge, gauge_id); werr != .None {
		return nil, werr
	}
	if werr := pipe_wait(c, &w, id); werr != .None {
		return nil, werr
	}

	reply := w.reply
	defer delete(reply, c.allocator)
	// `response_matches` was applied by whoever read this off the wire, which
	// is what made it this caller's; the cookie needs the upstream's state and
	// is checked here, where `u.mu` is safe to take.
	if !response_accepted(u, asked, reply) {
		return nil, .Bad_Response
	}
	return pipe_reply_copy(reply, query, allocator)
}

/*
Enter `w` on `c` under an ID of its own, written into its query, and take a
gauge to send behind it where the backlog asks for one. The connection's error
when it is dead, `IO_Error` when no ID is free, and `Backlogged` when the backlog
turns the query away.
*/
@(private)
pipe_enlist :: proc(c: ^Pipe_Conn, w: ^Pipe_Waiter, deadline: time.Tick) -> (id, gauge_id: u16, gauge: bool, err: Error) {
	sync.mutex_lock(&c.mu)
	defer sync.mutex_unlock(&c.mu)
	if c.dead {
		return 0, 0, false, c.err
	}
	taken, admitted: bool
	if id, taken = pipe_take_id(c); !taken {
		return 0, 0, false, .IO_Error
	}
	w.asked = loop.tick_now()
	if admitted, gauge = pipe_admit(c, w, id, time.tick_diff(w.asked, deadline)); !admitted {
		return 0, 0, false, .Backlogged
	}
	dns.set_id_in_place(w.query, id)
	w.seen = c.replies
	c.waiters[id] = w
	if gauge {
		gauge_id, gauge = pipe_gauge_take(c)
	}
	return id, gauge_id, gauge, .None
}

/*
Write the query `pipe_enlist` entered as `id`, with the gauge behind it if one
was taken. A failed write takes both back. One that put bytes on the wire, or
found the socket broken, has already killed the connection: a half-written query
leaves the stream out of frame, and `pipe_write` kills it before it lets the
next writer take its turn. One that timed out having sent nothing leaves it
standing.
*/
@(private)
pipe_send :: proc(c: ^Pipe_Conn, asked: []u8, id: u16, deadline: time.Tick, gauge: bool, gauge_id: u16) -> Error {
	gauge_msg := PIPE_GAUGE
	behind: []u8
	if gauge {
		dns.set_id_in_place(gauge_msg[:], gauge_id)
		behind = gauge_msg[:]
	}
	werr := pipe_write(c, asked, deadline, behind = behind)
	if werr != .None {
		sync.mutex_lock(&c.mu)
		delete_key(&c.waiters, id)
		pipe_gauge_lost(c, gauge, gauge_id)
		sync.mutex_unlock(&c.mu)
	}
	return werr
}

/*
The reply in the caller's allocator, under the caller's ID. An empty copy would
leave as an answer with no error beside it, so a copy that cannot be had is
`Out_Of_Memory`.
*/
@(private)
pipe_reply_copy :: proc(reply, query: []u8, allocator: mem.Allocator) -> (response: []u8, err: Error) {
	built: bool
	if response, built = dns.alloc_slice([]u8, len(reply), allocator); !built {
		return nil, .Out_Of_Memory
	}
	copy(response, reply)
	// `pipe_query` turned away a query shorter than a header.
	id, _ := dns.peek_id(query)
	dns.set_id_in_place(response, id)
	return response, .None
}

// An ID for a `PIPE_GAUGE`, counted as out from now. Called with `c.mu`.
@(private)
pipe_gauge_take :: proc(c: ^Pipe_Conn) -> (id: u16, ok: bool) {
	id = pipe_take_id(c) or_return
	b := &c.backlog
	b.gauge_out, b.gauge_id, b.gauge_sent = true, id, loop.tick_now()
	return id, true
}

/*
The gauge `taken` out as `id` is not on the connection after all, and holds
the next one back no longer. Called with `c.mu`.
*/
@(private)
pipe_gauge_lost :: proc(c: ^Pipe_Conn, taken: bool, id: u16) {
	if b := &c.backlog; taken && b.gauge_out && b.gauge_id == id {
		b.gauge_out, b.gauge_sent = false, {}
	}
}

/*
Stop waiting for the gauge out, so the next one may go. It is no verdict: its
reply, if it comes, is dropped unsampled (`pipe_deliver`). Called with `c.mu`.
*/
@(private)
pipe_gauge_give_up :: proc(c: ^Pipe_Conn) {
	c.backlog.gauge_out = false
}

// An ID nothing else on this connection is waiting on, nor the gauge. Called with `c.mu`.
@(private)
pipe_take_id :: proc(c: ^Pipe_Conn) -> (id: u16, ok: bool) {
	// Counting rather than drawing each one: what matters on a connection is
	// that two queries in flight differ, and counting also puts the longest
	// possible distance between an ID being retired and being used again - so
	// a reply that arrives after its caller gave up cannot be taken for a
	// later query's. The question check would refuse it anyway.
	for _ in 0 ..< 1 << 16 {
		id = c.next_id
		c.next_id += 1
		if id not_in c.waiters && !(c.backlog.gauge_out && id == c.backlog.gauge_id) {
			return id, true
		}
	}
	// Unreachable while `Upstream.max_outstanding` is at most half the number
	// of IDs, which the caller holds it to by setting it from
	// `pipeline_outstanding`; see `PIPELINE_OUTSTANDING_CEILING`.
	return 0, false
}

/*
A caller whose deadline passed leaves: its ID is taken back, and the connection
counts the timeout when it looks like the connection rather than the answer.
Called with `c.mu`.

Nobody is left on this connection and nothing came back on it for
anybody while this caller waited. Evidence the connection has
stopped rather than that one answer is late - and nothing else here
would ever notice. A peer that goes away without a FIN or an RST (a
firewall dropping an idle mapping, an upstream rebooting, a route
moving) leaves the writes succeeding into the send buffer and every
read timing out, and a read timeout deliberately does not kill the
connection. The idle reaper cannot help either: a connection under
steady traffic is never idle. Left alone, the upstream would sit
wedged on one useless socket until the kernel gave up on the
unacked data, which on Linux is about fifteen minutes.

Evidence rather than proof, which is why it is counted rather than
acted on. A forwarder with one query in flight at a time meets both
conditions on every lone timeout it ever has, so acting on the
first would dial a new connection for each slow name - a new
connection being the one thing the upstream this was all written
for rate-limits. Two in a row with nothing at all in between is a
connection that has stopped; one is a slow answer.

"In a row" is all it means, though, and the count is cleared by a
reply arriving rather than by time passing: on a quiet forwarder
two unrelated slow names, however far apart, are two in a row and
cost one spurious handshake. Cheap enough to leave, and a timestamp
of the last reply rather than a bare count is what would fix it.

Killing it means `exchange_pipelined` finds the connection dead and the
next query dials a fresh one.

Both conditions are load-bearing. A reply having arrived for
somebody says the connection is delivering, so a slow answer to
this one query is this query's problem. And a caller still waiting
says the same about the future: an impatient caller must not take
down a connection whose answer to a patient one is still on its
way.

ponytail: the second condition is also this check's ceiling, and it
bites hardest where pipelining is doing most - with queries in
flight at all times a new one almost always overlaps the one timing
out, so the count never advances and a wedged connection is not
caught here at all. It is still caught, a tier up and a few seconds
later: three failures park the upstream for the cooldown, the pause
drains the waiters, and the queries after it find the connection
with nobody on it. Widening this to notice silence across
overlapping callers - a timestamp of the last reply rather than a
count of lone timeouts - is what to do if that window ever shows up
as an outage rather than as a dip.
*/
@(private)
pipe_time_out :: proc(c: ^Pipe_Conn, w: ^Pipe_Waiter, id: u16) {
	delete_key(&c.waiters, id)
	pipe_note_gave_up(c, w)
	c.last = loop.moment_now()
	if c.replies == w.seen && len(c.waiters) == 0 {
		c.silent += 1
		if c.silent >= PIPE_SILENT_TIMEOUTS {
			pipe_kill(c, .Timeout)
		}
	}
}

/*
Wait for this caller's reply, reading the socket for everyone if nobody is.

The caller that finds `reading` clear takes it, reads one message off the wire,
hands it to whichever waiter it belongs to and goes round again - so the fiber
doing the reading is always one that is waiting anyway, and a connection with
nothing outstanding has nobody on it. Every other waiter parks on `cond` until
its own reply lands, the reading is handed to it, the connection dies, or its own
deadline passes, whichever comes first - each on a cond of its own (see
`Pipe_Waiter.cond`).
*/
@(private)
pipe_wait :: proc(c: ^Pipe_Conn, w: ^Pipe_Waiter, id: u16) -> Error {
	sync.mutex_lock(&c.mu)
	defer sync.mutex_unlock(&c.mu)
	/*
	Whatever this caller leaves with - its reply, its deadline, a cancel - the
	reading must not leave with it: a caller handed the reading that goes instead
	would leave the rest parked until their own deadlines, with their replies
	sitting unread on the socket. Under the lock, which the defer above releases
	after this.
	*/
	defer if !c.reading && !c.dead {
		pipe_hand_on(c, w)
	}
	// The last caller off leaves nobody to read a gauge still out.
	defer if len(c.waiters) == 0 && c.backlog.gauge_out {
		pipe_gauge_give_up(c)
	}
	for {
		// Ahead of `dead`: a reply that landed before the connection went is
		// still this caller's answer.
		if w.done {
			c.last = loop.moment_now()
			return w.err
		}
		if c.dead {
			delete_key(&c.waiters, id)
			return c.err
		}
		remaining := time.tick_diff(loop.tick_now(), w.deadline)
		if remaining <= 0 {
			pipe_time_out(c, w, id)
			return .Timeout
		}
		if c.reading {
			w.parked = true
			loop.cond_wait_with_timeout(&w.cond, &c.mu, remaining)
			w.parked = false
			continue
		}
		/*
		A cancelled fiber - the server stopping - has every read end at once as a
		timeout, which consumes nothing, so taking the reading would go round here
		without ever parking until the deadline, holding its loop the whole time.
		It gives up instead, as a caller out of time does.
		*/
		if loop.cancelled() {
			delete_key(&c.waiters, id)
			pipe_note_gave_up(c, w)
			return .Timeout
		}

		c.reading = true
		sync.mutex_unlock(&c.mu)
		// Replies for the others arriving back to back never let this caller
		// park; the reads yield between them (`loop.take_turn`), still marked as
		// the reader, so nobody takes the reading over meanwhile.
		rerr := pipe_read_one(c, remaining)
		sync.mutex_lock(&c.mu)
		c.reading = false
		// A read that only ran out of time consumed nothing, so the connection
		// is still in frame and this is one caller's timeout rather than
		// everybody's failure. Anything else lost the framing with it.
		if rerr != .None && rerr != .Timeout {
			pipe_kill(c, rerr)
		}
		// Round again: this caller takes the reading back unless it leaves, and
		// the defer above hands it on when it does.
	}
}

/*
When a message that has been committed to has to be finished by.

`mine` is the deadline of whoever is doing the work. The larger of what it has
left and `PIPE_FRAMING_GRACE`, capped by the connection's own budget: enough
time to spare and the work finishes inside its own deadline, out of time and it
overruns by the grace rather than by a whole timeout. Shared by the read and
the write, because a message half written leaves the stream out of frame for
everyone exactly as a message half read does.
*/
@(private)
pipe_framing_deadline :: proc(c: ^Pipe_Conn, mine: time.Tick) -> time.Tick {
	now := loop.tick_now()
	return time.tick_add(now, min(max(time.tick_diff(now, mine), PIPE_FRAMING_GRACE), c.timeout))
}

/*
Read one reply off the wire and hand it to its waiter.

`.Timeout` means nothing arrived and nothing was consumed, so the connection is
untouched. Every other error means the stream can no longer be read as a
sequence of messages and the connection is finished.

The reads are bounded differently on purpose, and `PIPE_FRAMING_GRACE` says why:
until a byte of the message has been taken, this caller is free to give up and
hand the reading to somebody else; from the first byte on, the message has to
be finished or the connection is no longer readable at all.
*/
@(private)
pipe_read_one :: proc(c: ^Pipe_Conn, budget: time.Duration) -> Error {
	length_buf: [2]u8
	/*
	One byte on this caller's budget, because until a byte is taken the caller
	owes the connection nothing and may hand the reading on.

	A byte rather than the whole prefix: the bound starts where the framing is
	committed, and that is the *first* byte consumed. A length prefix split by
	a segment boundary is a message half read exactly as a header without its
	records is, and a reader that gave up holding one byte of a length would
	leave the stream unreadable for everyone on it.
	*/
	mine := time.tick_add(loop.tick_now(), budget)
	if _, rerr := pipe_read_full(c, length_buf[:1], mine); rerr != .None {
		return .Timeout if rerr == .Timeout else rerr
	}
	/*
	One clock from here, shared by everything left of this message.

	One rather than one per read, because what it bounds is a message and not a
	read: started afresh each time, a peer that dribbles holds the reader for
	as many budgets as it cares to split the message into - the compounding
	`exchange_pipelined` hands every stage one deadline to prevent, a level
	further down.

	Whichever of this reader's own remaining time and `PIPE_FRAMING_GRACE` is
	longer, capped by the connection's budget. A reader with time to spare
	finishes the message inside its own deadline and overruns by nothing; one
	that took the socket on at the last moment overruns by the grace. See
	`PIPE_FRAMING_GRACE` for why the two quantities are not the same.
	*/
	framing := pipe_framing_deadline(c, mine)
	/*
	Everything from here is `IO_Error`, whatever killed the read.

	A reply cut in half is not a hang-up, which is the distinction
	`reader_fill` draws on the HTTP side: a close before a byte of the message
	arrived is the peer recycling a connection it had finished with, and one
	partway through the message is a reply that cannot be used, from a server
	answering badly. Only the first byte above can be the former. Folded
	together, a server truncating every reply would be retried each time and
	held to the slower of the two ways to be parked, and `note_idle_death`
	would learn an idle ceiling from it - for an error that says nothing about
	connection reuse.
	*/
	if _, rerr := pipe_read_full(c, length_buf[1:], framing); rerr != .None {
		return .IO_Error
	}
	length := int(length_buf[0]) << 8 | int(length_buf[1])
	if length < dns.HEADER_SIZE {
		return .Bad_Response
	}

	// The connection's allocator rather than any caller's: this is read before
	// it is known whose it is, and the waiter it goes to may be on another loop,
	// with scratch this one has no business allocating from.
	// One that cannot be had cannot be read past either, so the connection
	// goes, and its waiters are told it was this server's memory.
	msg, built := dns.alloc_slice([]u8, length, c.allocator)
	if !built {
		return .Out_Of_Memory
	}
	if _, merr := pipe_read_full(c, msg, framing); merr != .None {
		delete(msg, c.allocator)
		return .IO_Error
	}
	pipe_deliver(c, msg)
	return .None
}

// Whether `msg` answers a `PIPE_GAUGE` sent as `id`.
@(private)
pipe_answers_gauge :: proc(id: u16, msg: []u8) -> bool {
	gauge := PIPE_GAUGE
	dns.set_id_in_place(gauge[:], id)
	return response_matches(gauge[:], msg)
}

@(private)
pipe_deliver :: proc(c: ^Pipe_Conn, msg: []u8) {
	// `pipe_read_one` turned away a reply shorter than a header.
	id, _ := dns.peek_id(msg)
	sync.mutex_lock(&c.mu)
	defer sync.mutex_unlock(&c.mu)

	// Counted before it is known whose this is, and counted even when it is
	// nobody's: what a waiter reads off this is whether the connection is
	// still delivering, not whether it was delivered anything itself.
	c.replies += 1
	c.silent = 0

	if b := &c.backlog; b.gauge_out && id == b.gauge_id {
		// Answering is all a gauge has to do: what the server said to `.` is
		// nobody's answer.
		if pipe_answers_gauge(id, msg) {
			b.gauge_out = false
			waited := loop.tick_since(b.gauge_sent)
			// Sampled, but no floor: `.` is answered from the server's cache,
			// quicker than the clients' names the floor is the quickest of.
			pipe_note_wait(c, waited, b.gauge_sent, false)
			b.gauge_waited, b.gauge_went = waited, b.gauge_sent
			delete(msg, c.allocator)
			return
		}
		// A response with no question is the gauge's own error from a server
		// that echoes none: no verdict and no sample, as for one given up.
		if qd, qd_ok := dns.peek_qdcount(msg); dns.peek_is_response(msg) && qd_ok && qd == 0 {
			b.gauge_out = false
			delete(msg, c.allocator)
			return
		}
		// Anything else - the late answer to a query that had the ID before,
		// or no response at all - is nobody's message below, and the gauge
		// stays out for its own.
	}

	w, waiting := c.waiters[id]
	if !waiting {
		// Nobody is on this ID: an answer to a query that has already given
		// up, or one nobody asked. Dropped rather than treated as a failure -
		// the connection is still in frame and everyone else's replies are
		// still coming. It waited longer than its caller had, and the
		// connection's whole timeout stands for that, for a query asked no
		// later than the latest given up on; a gauge's given up on
		// (`pipe_gauge_give_up`) was nobody's query, and is no sample.
		if !pipe_answers_gauge(id, msg) {
			pipe_note_wait(c, c.timeout, c.backlog.given_up_asked, false)
		}
		delete(msg, c.allocator)
		return
	}
	matches := response_matches(w.query, msg)
	// One that does not answer its query is sampled but sets no floor: a
	// server answering the wrong question quickly says nothing about how fast
	// it answers the right one.
	pipe_note_wait(c, loop.tick_since(w.asked), w.asked, matches)
	delete_key(&c.waiters, id)
	if !matches {
		// The refusal of a reply that did not answer the query it was sent: on a
		// stream there is no off-path packet to pass over, so this is the server
		// contradicting itself.
		delete(msg, c.allocator)
		w.err = .Bad_Response
		w.done = true
		loop.cond_signal(&w.cond)
		return
	}
	w.reply = msg
	w.done = true
	loop.cond_signal(&w.cond)
}

/*
Fill `buf`, or give up at `deadline`.

The deadline is applied per turn of the loop rather than once at the top,
because the timeout underneath is a socket option and bounds one `recv` rather
than the sequence of them. Left at one setting, a peer dribbling a byte at a
time just under it would keep this loop running past whatever deadline the
caller computed - while holding the reading, so no other waiter could take the
socket on either. Nor is it set once at dial: what is left of a deadline is
whatever the caller doing the reading has left, and that caller is whichever one
happened to find nobody else at it.
*/
@(private)
pipe_read_full :: proc(c: ^Pipe_Conn, buf: []u8, deadline: time.Tick) -> (n: int, err: Error) {
	for n < len(buf) {
		remaining := time.tick_diff(loop.tick_now(), deadline)
		if remaining <= 0 {
			return n, .Timeout
		}
		stream_set_read_timeout(&c.stream, remaining)
		got := stream_read(&c.stream, buf[n:]) or_return
		// Nothing read and no error is the peer having closed, reported as
		// `roundtrip_failure` reports a TLS close so it is not read as an outage.
		if got <= 0 {
			return n, .Peer_Closed
		}
		n += got
	}
	return n, .None
}

/*
Put `query` on the connection, and `behind` right after it in the same write
when there is one: a `PIPE_GAUGE` taking no turn of its own, so it can neither
hold its caller up nor half go out on its own.
*/
@(private)
pipe_write :: proc(c: ^Pipe_Conn, query: []u8, deadline: time.Tick, behind: []u8 = nil) -> Error {
	// Before the connection is touched: a query that cannot be framed was never
	// a turn on it, so the connection stays as it was.
	size := 2 + len(query)
	if behind != nil {
		size += 2 + len(behind)
	}
	framed, framed_built := dns.alloc_slice([]u8, size, context.temp_allocator)
	if !framed_built {
		return .Out_Of_Memory
	}
	at := 0
	for msg in ([2][]u8{query, behind}) {
		if msg == nil {
			continue
		}
		framed[at], framed[at + 1] = u8(len(msg) >> 8), u8(len(msg))
		at += 2 + copy(framed[at + 2:], msg)
	}

	loop.lock(&c.wmu)
	defer loop.unlock(&c.wmu)
	/*
	Whoever was ahead of this in the queue may have found the connection gone
	while this one waited, and a write to a connection that is finished is a
	write that can only fail.

	It matters more than it looks. One message goes on the wire at a time, so
	writers queue here, and the case that makes the queue long is a peer that
	has stopped reading: the send buffer fills, each writer blocks until the
	socket's send timeout, and they take their turns one after another. The
	first of them kills the connection; this is what stops the rest from each
	spending a timeout of their own discovering the same thing.

	ponytail: the writers still serialize while the first one blocks, which is
	the price of one connection carrying every query. Per-caller send deadlines
	would bound the wait for a turn if a peer that stops reading ever turns out
	to be common enough to matter; what is bounded here is the turn itself, and
	pipe_write_test.odin measures the queue against a peer that blocks writers.
	*/
	if werr, dead := pipe_dead(c); dead {
		return werr
	}
	sent, err := pipe_write_framed(c, framed, deadline)
	if err != .None && (sent > 0 || err != .Timeout) {
		/*
		A timeout only when something went out, which is the read path's rule
		too: a transfer that moved nothing left the
		stream in frame, so what happened is one caller's timeout and not
		everybody's failure. Any other failure is the socket's - a reset or a
		broken pipe fails every write after it the same way - and
		`exchange_pipelined` retries a query only on a connection it finds dead.

		It bites hardest here. The caller that reaches this with no budget left
		is one that came out of the dial queue on a sliver - `get_pipe` lets it
		through on a nanosecond - and the connection it would take down is the
		one just dialled for the burst behind it. Killing on a write that never
		started would turn the queue into exactly the churn pipelining exists
		to avoid.

		Killed here rather than by the caller, because `wmu` is still held.
		`pipe_query` doing it would let one more writer take its turn in the
		window between this returning and the kill landing, and spend a budget
		of its own discovering the same thing.
		*/
		sync.mutex_lock(&c.mu)
		pipe_kill(c, err)
		sync.mutex_unlock(&c.mu)
	}
	return err
}

@(private)
pipe_write_framed :: proc(c: ^Pipe_Conn, framed: []u8, deadline: time.Tick) -> (sent: int, err: Error) {
	if c.stream.tls != nil {
		// `tlsx.write` takes its deadline once per call rather than per
		// syscall, so one call is already bounded; what it is bounded *by* is
		// the connection's budget, so it is told this caller's instead.
		tlsx.set_write_timeout(c.stream.tls, time.tick_diff(loop.tick_now(), pipe_framing_deadline(c, deadline)))
		/*
		A failed `SSL_write` is reported as having sent something whatever it
		wrote, and deliberately. OpenSSL may have put part of a record on the
		wire before asking to be retried, and the session has to be handed the
		same buffer again to finish it - so a write that failed partway leaves
		the session in a state only a fresh one recovers from, whether or not
		any plaintext was accepted. The plain socket below can tell the two
		apart and does.
		*/
		n, werr := tlsx.write(c.stream.tls, framed)
		if werr != .None {
			return max(n, 1), roundtrip_failure(werr)
		}
		return n, .None
	}
	/*
	Bounded as a whole rather than per `send`, and by this caller's deadline
	until the first bytes are away.

	`SO_SNDTIMEO` bounds one call, so a peer accepting a few bytes at a time
	restarts it on every turn of the loop and the write has no end - what
	`pipe_read_full` takes a deadline to avoid, on the way out. And the budget
	is the caller's until something is on the wire, because until then it owes
	the connection nothing; after that it is `pipe_framing_deadline`, the same
	rule the reader follows and for the same reason.

	`loop.send_tcp` writes everything or fails, and counts in `n` what it wrote
	before failing. That count is what moves the bound, and it goes into `sent`
	whatever the error, because `pipe_write` judges from `sent` whether the
	stream is still in frame. The common way to block is partway - the window
	shuts with part of the message through - so a send that timed out having
	moved the bound goes round again on the new one.

	Only one that wrote something, though. A send that moved nothing either ran
	out the bound it was set to or was never let wait: a cancelled fiber's every
	wait ends at once (`loop.cancel`), and so does one the loop failed to
	register. Round again on either and the loop spins until the bound instead
	of parking - a whole framing budget of a loop thread, for a fiber that
	shutdown has cancelled.
	*/
	bound := deadline
	for sent < len(framed) {
		// Per send, because the loop's bound is nobody's until the socket is
		// told it: `SO_SNDTIMEO` left at the connection's figure would let one
		// blocked send outlast the whole write, which is the overshoot this
		// loop exists to close.
		remaining := time.tick_diff(loop.tick_now(), bound)
		if remaining <= 0 {
			return sent, .Timeout
		}
		stream_set_write_timeout(&c.stream, remaining)
		n, werr := loop.send_tcp(c.stream.socket, framed[sent:])
		sent += n
		if werr == nil {
			// `send_tcp` without an error wrote all of it.
			break
		}
		// A send timeout is the peer not reading, which is a different thing
		// from the peer closing and is counted as such.
		if !netx.timed_out(werr) {
			return sent, .IO_Error
		}
		if n <= 0 {
			return sent, .Timeout
		}
		// The first bytes are away: the rest is owed on the framing budget.
		// Once, so a send that moved nothing never moves the bound.
		if sent == n {
			bound = pipe_framing_deadline(c, deadline)
		}
	}
	return sent, .None
}

/*
Drop the shared connection if it has gone idle, or whatever the state if `all`.

The stream transports' half of `close_idle`: with one connection per upstream
there is no pool to reap, but there is still a connection a server would rather
not be holding open for a forwarder that has stopped asking.
*/
@(private)
close_pipe :: proc(u: ^Upstream, all: bool) -> (closed: int) {
	// Called with `u.mu` held.
	if u.pipe == nil {
		return 0
	}
	if !all && pipe_state(u.pipe, pipe_idle_ceiling_locked(u), sync.atomic_load(&u.max_outstanding)) != .Gone {
		return 0
	}
	c := u.pipe
	u.pipe = nil
	// What the caller counts is sockets closed, and a caller still in flight
	// on this connection holds a reference that keeps it open a little longer.
	// Reporting the drop as a close would have `close_idle` overstate by one.
	return 1 if pipe_unref(c) else 0
}
