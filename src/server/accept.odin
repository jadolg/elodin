package server

import "core:fmt"
import "core:net"
import "core:sync"
import "core:time"
import "elodin:config"
import "elodin:logx"
import "elodin:loop"

/*
Whether an accept error is a failure at all.

`net.accept_tcp` returns for three unrelated reasons and only one of them is
trouble:

  - **The poll tick.** The listening sockets carry a `Receive_Timeout` of
    `LISTENER_POLL` so the loop wakes to see `stop` (`start_stream_listener`), and every
    tick of it returns `Would_Block` - `Timeout` on a platform that reports it
    that way. It is the ordinary idle path, once a second per listener.
  - **A connection that went away.** `Aborted` is a peer that closed between the
    SYN and the accept, `Interrupted` a signal. The queue has moved on and the
    next accept is a fresh one.
  - **Everything else**, which is a failure and which the loop counts.

Deliberately not the whole decision. What to *do* about a failure cannot be read
off this enum, because Linux hands two very different things through it. From
`accept(2)`:

> Linux accept() passes already-pending network errors on the new socket as an
> error code from accept(). [...] These errors should be treated like EAGAIN by
> retrying.

That set - `EPROTO`, `ENETDOWN`, `ENOPROTOOPT`, `EHOSTDOWN`, `ENONET`,
`EHOSTUNREACH`, `ENETUNREACH`, and `EPERM` from a firewall reject - is per
connection and clears as soon as the queue moves past it. `core:net` maps all of
them to `Unknown` (`EOPNOTSUPP` to `Unsupported_Socket`), which is where a
descriptor shortage would also land if the mapping this file believes were ever
wrong. One asks to be retried at once; the other asks to be waited out, and they
arrive as the same value.

So the loop does not decide on the value. It counts *consecutive* failures and
retries the first `ACCEPT_FAST_RETRIES` immediately, which is what `accept(2)`
asks for and costs a pending network error nothing at all - no wait, no line, no
counter. A failure that survives that many attempts in a row is one that is not
clearing, and only then is it waited out. That is the reading that does not
depend on telling the two apart, which is the reading available.
*/
accept_failed :: proc(err: net.Accept_Error) -> bool {
	#partial switch err {
	case .None, .Would_Block, .Timeout, .Aborted, .Interrupted:
		return false
	}
	return true
}

/*
How many times a failing accept is retried at once before the loop waits at all.

Small, because what it buys is that a per-connection error clears without a wait,
and the queue moves past one of those in one attempt. Not one, so that a handful
arriving together - a network event does not produce exactly one - still costs
nothing.
*/
ACCEPT_FAST_RETRIES :: 3
#assert(ACCEPT_FAST_RETRIES > 1)

/*
The first wait, and the longest one.

Waits escalate rather than starting at the ceiling, which is the difference
between waiting out the two conditions that arrive as the same error. A run of
pending network errors - four queued connections behind an nftables `reject`, a
flapping route - is over in a millisecond or two of waiting and then the queue
moves; a descriptor shortage is not over at all. Starting at the ceiling would
cost the first of those a full second of deafness per failure for as long as bad
entries kept arriving, which is worse than the busy-accept this file exists to
remove: a spinning listener at least keeps accepting.

Doubling from a millisecond reaches the ceiling in about a second of total
waiting, so a shortage is at one attempt per second almost immediately, while a
burst that clears costs single-digit milliseconds.

`LISTENER_POLL` is the ceiling because the loop already has that constant with
that meaning: the longest it ever goes without looking at `stop`.

It does cost shutdown something, which is worth stating rather than waving at:
under a descriptor shortage `accept` returns at once, so a loop with no wait
would see `stop` within microseconds of it being set, where this one may be most
of a second into a wait. `conn_manager_shutdown` joins without a deadline, so an
elodin stopped while out of descriptors takes up to a second longer per listener
to go. Against a shutdown that may wait on a client connection for up to
`server.client_timeout`, that is not the slow part.
*/
ACCEPT_FIRST_WAIT :: time.Millisecond
ACCEPT_BACKOFF :: LISTENER_POLL

/*
How many times the wait may double before it is the ceiling anyway.

Ten, because a millisecond doubled ten times is 1.024 seconds and the ceiling is
one - so there is no eleventh useful step, and every failure past it wants the
ceiling by definition rather than by arithmetic.

Bounding it is not tidiness. `ACCEPT_FIRST_WAIT << steps` is an `i64` of
nanoseconds, and a base of a million overflows one at 44 steps: `1 << 62`
nanoseconds is centuries for a base of *one* and not for this one. Past 44 the
shift wraps, several values come out zero or negative, `act.wait > 0` is false
for them, and the loop spends those iterations neither waiting nor counting - a
burst of exactly the busy-accept this file exists to remove, about thirty-five
seconds into a descriptor shortage and invisible in the counter.

Two assertions, because the two ends fail differently. The first says the
escalation actually reaches the ceiling, so lowering the step count cannot leave
a wait that never gets there. The second says the shift stays inside an `i64`,
and it is written as a comparison against the largest base that survives it
rather than as the shift itself: Odin folds a `#assert` in arbitrary precision,
so `ACCEPT_FIRST_WAIT << 44 >= ACCEPT_BACKOFF` is true at compile time and
`-237377h` at runtime - which is to say the obvious spelling of this assertion
asserts nothing about the overflow it is here to prevent. Checked both ways: at
44 steps the second fails to compile, at 10 it does not.
*/
ACCEPT_ESCALATION_STEPS :: 10
#assert(ACCEPT_FIRST_WAIT << uint(ACCEPT_ESCALATION_STEPS) >= ACCEPT_BACKOFF)
#assert(i64(ACCEPT_FIRST_WAIT) <= max(i64) >> uint(ACCEPT_ESCALATION_STEPS))

/*
The ceiling for a failure that is not a shortage, which is a different question.

What a wait costs depends on what the failed accept did to the queue, and the two
conditions that reach here differ in exactly that:

  - A descriptor shortage consumes nothing. The peer stays queued, no accept can
    succeed until the shortage clears, and a second between attempts costs the
    queue nothing at all - it is not moving either way.
  - A per-connection error - `EPROTO`, `EHOSTUNREACH`, `EPERM` from a firewall
    reject - is *delivered by* the accept that fails, so the entry is gone and
    the queue has moved. Waiting a second there does cost: it holds the next
    connection behind an error that has already been dealt with.

A burst of those clears inside the escalation and never reaches a ceiling. A
sustained stream of them does, and against a full second it would leave a
listener taking one connection a second with good ones queued behind the bad -
which is the starvation this file already argues against, arrived at from the
other side. Fifty milliseconds still ends any spin, at twenty attempts a second,
and each of those attempts takes an entry off the queue.

The classification only picks the ceiling here. It does not decide whether to
wait, so a shortage that arrived as something other than `Insufficient_Resources`
would still be waited out - at twenty attempts a second rather than one, which is
a pace rather than a spin.
*/
ACCEPT_QUEUE_CEILING :: 50 * time.Millisecond

@(private)
accept_ceiling :: proc(err: net.Accept_Error) -> time.Duration {
	/*
	The short ceiling is justified by the failed accept taking an entry off the
	queue, so it belongs to the errors that do.

	`Unknown` is where `accept(2)`'s pending-network-error set lands, and
	`Unsupported_Socket` is `EOPNOTSUPP`, which is in that set too - it also
	means "this socket cannot accept", and the ambiguity is settled by which way
	round is worse: a per-connection error held to a second starves the queue
	behind it, while a permanent one held to fifty milliseconds costs twenty
	wasted syscalls a second. The second is the cheaper mistake.

	`Invalid_Argument` (EBADF, ENOTSOCK), `Not_Listening` (EINVAL) and
	`Network_Unreachable` are a socket that has stopped working with no such
	ambiguity: they consume nothing, so twenty attempts a second buy exactly what
	one buys.
	*/
	#partial switch err {
	case .Unknown, .Unsupported_Socket:
		return ACCEPT_QUEUE_CEILING
	}
	return ACCEPT_BACKOFF
}

/*
How long a listener has to have been failing before it says so.

One rule for both ceilings, in the terms an operator would use: the `warn` is
said once this listener has spent about a second not accepting. Not "once the
wait reaches its ceiling", which reads very differently on either side of it - a
shortage reaches its ceiling after a second, and a queue error reaches its own
after sixty-three milliseconds, so a route flap queueing ten bad entries would
burn the one warning a listener gets on a condition that had lasted a sixteenth
of a second.

Stated as a duration rather than as a count of failures because the two ceilings
make the same count mean different things, and what matters is neither: it is how
long this listener has not been taking connections.
*/
ACCEPT_REPORT_AFTER :: time.Second

/*
A run of consecutive failures, carried by the loop between iterations.

`waited` alongside `failures` because the report is decided on the time and the
wait on the count, and neither can be got from the other once the two ceilings
are in play.
*/
Accept_Run :: struct {
	failures: int,
	waited:   time.Duration,
	/*
	A descriptor shortage was met during this run.

	Carried because the report describes the run and not the one attempt that
	happened to cross the threshold. `accept(2)` interleaves pending network
	errors freely with a shortage - a firewall reject arriving while the process
	is out of descriptors is two unrelated facts about the same second - and all
	of those reach `core:net` as `Unknown`. Choosing the wording from whichever
	of them landed on the crossing attempt would give the operator "this listening
	socket may no longer be usable" for a descriptor shortage, and the fifty
	millisecond cadence with it, both wrong.

	Sticky for the run, because the shortage is the one worth naming: it is the
	failure whose remedy is not in elodin's configuration at all, and a run that
	has seen one is a run about that.
	*/
	shortage: bool,
	/*
	This run reached the reporting threshold.

	What makes a recovery worth acting on. A listener that never said anything
	has nothing to hand back, and clearing the shared flag from one would be an
	unbounded line rate: with `waited` held at the threshold, the listener that
	*is* in trouble reports on every failure, so a neighbour recovering every
	second - four failures and one idle tick will do it - would make it say both
	lines again, for the length of the outage.
	*/
	reported: bool,
}

/*
What the loop does about one accept error, as data.

The whole of the loop's decision, so that it can be tested as a sequence rather
than as a shape: nothing else in `accept_loop` and `metrics_accept_loop` decides
anything, and `is this the fourth failure in a row or the first after a
success` is exactly the sort of thing that is wrong in a way no unit test of a
classifier would show.

`report` is deliberately not "we waited". A wait short enough to be part of the
escalation is a condition that may yet clear, and the one `warn` this design
allots per listener must not be spent on one that does - see
`ACCEPT_REPORT_AFTER`.
*/
Accept_Action :: struct {
	// Carried into the next iteration.
	run:       Accept_Run,
	// Zero where the loop should retry at once.
	wait:      time.Duration,
	report:    bool,
	/*
	This listener has gone back to accepting normally, so a later trouble may
	say so again.

	The flags are one line per listener for the life of the process otherwise: a
	shortage met and survived on the first day would leave an unrelated one on
	the thirtieth logged at `debug` and nowhere else. Set when the decay
	`accept_action` describes reaches zero rather than on any success, which is the same distinction that
	rule is about.
	*/
	recovered: bool,
}

/*
The loop's next step after an accept that returned `err`, given the run so far.

What one accepted connection pays back, and why it is not everything:

The obvious reading of "a second of not accepting" is a second since the last
success, and it is the wrong one, because the likeliest descriptor shortage is
not a solid one. `max_connections` above `RLIMIT_NOFILE` gives the oscillating
shape: the table accepts until descriptors run out, then a client disconnects,
one descriptor frees, one accept succeeds, and `EMFILE` resumes. A rule that
zeroed the run on any success never accumulates its second there - so the one
line that names `RLIMIT_NOFILE`, on the one failure whose remedy is not in
elodin's configuration at all, would never be said, for an outage of any length.

So a success pays back a fixed `ACCEPT_FIRST_WAIT` rather than the lot. A burst
that really has cleared is worth about a hundred of those and is gone within a
hundred accepts, which a working listener does immediately; a shortage letting
one connection through per ten failures adds far more per cycle than it takes
back, climbs to the second, and says so. Halving would decay too fast to notice
that second shape at all.

Between them is a band - roughly one success in five - where the accumulation and
the repayment balance below the threshold and no `warn` is said. That is
deliberate rather than missed: the listener there is still accepting several
connections a second, and `accept_backoff=` is climbing the whole time, which is
the signal that is always on. The `warn` is the one that adds *which limit*, and
it is spent on the listener that has genuinely stopped.
*/
accept_action :: proc(err: net.Accept_Error, run: Accept_Run) -> Accept_Action {
	if !accept_failed(err) {
		healed := max(0, run.waited - ACCEPT_FIRST_WAIT)
		cleared := run.waited > 0 && healed == 0
		return Accept_Action {
			run = Accept_Run{waited = healed, shortage = run.shortage && !cleared, reported = run.reported && !cleared},
			// Only a run that said something has something to take back.
			recovered = cleared && run.reported,
		}
	}
	shortage := run.shortage || err == .Insufficient_Resources
	n := run.failures + 1
	if n <= ACCEPT_FAST_RETRIES {
		return Accept_Action {
			run = Accept_Run {
				failures = n,
				waited = run.waited,
				shortage = shortage,
				reported = run.reported,
			},
		}
	}
	// The ceiling for anything past the useful doublings, so the shift can never
	// be one that overflows - see `ACCEPT_ESCALATION_STEPS`.
	ceiling := accept_ceiling(err)
	wait := ceiling
	if steps := n - ACCEPT_FAST_RETRIES - 1; steps < ACCEPT_ESCALATION_STEPS {
		wait = min(ceiling, ACCEPT_FIRST_WAIT << uint(steps))
	}
	/*
	Held at the threshold rather than allowed to run away.

	Past `ACCEPT_REPORT_AFTER` this figure carries no more information - it has
	already said everything it decides - and what it costs to keep counting is
	the recovery: a minute-long outage would leave a minute of waiting to be
	repaid a millisecond at a time, which is sixty thousand accepts, and an hour
	would be three and a half million. The flags would then never be re-armed
	after any real outage, which is the thing they exist for.

	Capped, the worst case is a thousand accepts or idle ticks to clear - instant
	on a listener doing any work at all.
	*/
	waited := min(run.waited + wait, ACCEPT_REPORT_AFTER)
	report := waited >= ACCEPT_REPORT_AFTER
	return Accept_Action {
		run = Accept_Run {
			failures = n,
			waited = waited,
			shortage = shortage,
			reported = run.reported || report,
		},
		wait = wait,
		report = report,
	}
}

/*
Everything an accept loop does with one outcome, and whether it was a failure,
which the caller answers by going round again.

Every field of the action is consumed, on every path: a re-arm read only after a
successful accept is one a quiet listener - whose run is taken to zero by the
poll tick far more often than by a connection - would never perform. A failure
waits as `accept_action` says, counted as `accept_backoff=` and reported once
the run has lasted long enough to be worth a line.

`loop.sleep` waits on the loop where there is one, and is `time.sleep` on the
metrics endpoint's own thread, which has none.
*/
@(private)
accept_settle :: proc(
	s: ^Server,
	run: ^Accept_Run,
	err: net.Accept_Error,
	listener: string,
	listener_flag: ^bool,
) -> (
	failed: bool,
) {
	act := accept_action(err, run^)
	run^ = act.run
	if act.recovered {
		rearm_accept_reports(listener_flag)
	}
	if err == nil {
		return false
	}
	if act.wait > 0 {
		sync.atomic_add(&s.stats.accept_backoff, 1)
		if act.report {
			report_accept_failure(listener, act.run, err, listener_flag)
		}
		_ = loop.sleep(act.wait)
	}
	return true
}

/*
Say why an accept loop is waiting, once, and then quietly.

`report_spawn_failure`'s reasoning, met one step earlier: this is the same loop,
and what decides the line rate here is a condition that lasts rather than a peer
that repeats, so a line per attempt would be a line per second for as long as it
holds. `accept_backoff=` in the stats line is what makes the demotion safe.

Reached only once this listener has spent `ACCEPT_REPORT_AFTER` not accepting -
see `accept_action` - so the flag below is not spent on a burst that clears.

Two shapes, because the two ask for different things. A descriptor shortage is an
environment that has to be raised, and the limit to raise is not in elodin's
configuration at all - which is the whole reason it needs saying, since every
other refusal in this file names a key an operator can find in their own file.
Anything else reaching here is a listening socket that has stopped working, where
there is nothing to raise and the useful thing is the error itself.

The shortage keeps one flag for the process and the other shape keeps one per
listener, which is what each of them is: descriptors are exhausted for the
process, so the second listener to notice is repeating the first, while a socket
that has gone bad is one socket and says nothing about its neighbour. Sharing
that second flag would let whichever listener failed first silence the one an
operator actually needed to hear about.
*/
@(private)
accept_shortage_reported: bool

/*
Let a listener that has recovered say so again.

Both flags, because both are stale for the same reason once the trouble has
passed: the process-wide one so that a second shortage is announced rather than
left at `debug`, and this listener's own so that a socket going bad later is not
silenced by a transient run that burned it. Clearing the shared one from
whichever listener recovers first is deliberate - the next listener still in
trouble will set it again on its next report, which is the outcome worth having.
*/
@(private)
rearm_accept_reports :: proc(listener_flag: ^bool) {
	sync.atomic_store(&accept_shortage_reported, false)
	sync.atomic_store(listener_flag, false)
}

// What a once-then-quietly report says, and the flag that makes it once; see
// `report_failure_words`.
@(private)
Failure_Words :: struct {
	reported: ^bool,
	// The `debug` line, for every occurrence after the first.
	brief:    string,
	// The `warn`, said once, and the line under it saying what to do.
	line:     string,
	hint:     string,
}

/*
Say `words` once at `warn`, with the hint under it, and at `debug` after that;
`args` fill both `brief` and `line`.

The hint goes through `%s` rather than as the format itself: it is long prose
that an operator-facing edit will touch, and the day one gains a percent sign it
would print `%!s(MISSING)` in the one line this design allots.

The scratch is released after: the accept loops, which both callers run on, are
the one place that never resets their own temp arena, and a line too long for
`logx`'s stack buffer is rendered out of it.
*/
@(private)
report_failure_words :: proc(words: Failure_Words, args: ..any) {
	say, first := report_once(words.reported, logx.enabled(.Debug))
	if !say {
		return
	}
	defer free_all(context.temp_allocator)
	if !first {
		logx.debugf(words.brief, ..args)
		return
	}
	logx.warnf(words.line, ..args)
	logx.warnf("%s", words.hint)
}

@(private)
accept_failure_words :: proc(shortage: bool, listener_flag: ^bool) -> Failure_Words {
	if shortage {
		return Failure_Words {
			reported = &accept_shortage_reported,
			brief = "%s: still out of descriptors, waiting %v before accepting again (%v)",
			line = "%s: cannot accept, the process is out of file descriptors - waiting %v between attempts until that clears (%v)",
			hint = "raise the descriptor limit (RLIMIT_NOFILE, LimitNOFILE= in the systemd unit) so it covers server.max_connections with room over; until it does, no connection can be accepted on any listener, and each wait is counted as accept_backoff= in the stats line",
		}
	}
	return Failure_Words {
		reported = listener_flag,
		brief = "%s: accept is still failing, waiting %v before trying again (%v)",
		line = "%s: accept keeps failing and this listening socket may no longer be usable - waiting %v between attempts (%v)",
		hint = "nothing in the configuration bounds this one; the error beside it is what the kernel said, and each wait is counted as accept_backoff= in the stats line",
	}
}

/*
The cadence named is the ceiling this attempt is held to, not the wait it
happens to be taking on the way up to it.

They differ, and the ceiling is the one worth saying. The report fires when the
listener has spent `ACCEPT_REPORT_AFTER` not accepting, which for a shortage is
the thirteenth failure - still one doubling short of the ceiling, so the attempt
itself waits 512ms while every attempt after it waits a second. Said once per
listener, a line naming 512ms would be the operator's only line and would report
a cadence that never happens again, disagreeing with the `accept_backoff` rate
the documentation tells them to expect.

Which ceiling, though, and not `ACCEPT_BACKOFF`: a queue error settles at a
twentieth of that, and naming the shortage's figure for it would overstate its
cadence twentyfold.
*/
@(private)
report_accept_failure :: proc(listener: string, run: Accept_Run, err: net.Accept_Error, listener_flag: ^bool) {
	/*
	The diagnosis from the run, the cadence from this attempt, and the two are
	not the same question.

	*What is wrong* is the run's: a shortage met at any point in it is what the
	operator has to act on, whatever error happened to land on the failure that
	crossed the threshold. *How often this listener is trying* is this attempt's,
	because that is what the loop is about to do - a run that met a shortage and
	is now taking queue errors waits fifty milliseconds, and a line saying a
	second would describe neither the past nor the present.
	*/
	report_failure_words(accept_failure_words(run.shortage, listener_flag), listener, accept_ceiling(err), err)
}

/*
Descriptors this configuration can hold open at once, against the one limit that
is not in it.

Every term is a set of descriptors that can be held *at the same time*, and the
sets are disjoint, so the total is their sum:

  - the connection table, which is a promise to hold that many client sockets;
  - the idle upstream pools, `upstream.max_idle` per configured server, routes
    included;
  - the queries in flight, `server.max_pending`, since a query doing an upstream
    exchange holds a socket for the round trip and a socket checked out of a
    pool is not in it;
  - the race legs, `server.max_pending` per member of the widest racing group,
    a socket each while their query waits and after it has gone (see
    `upstream.Racer_Budget`);
  - the UDP readers, one socket each, which is up to `MAX_UDP_READERS` (64) when
    an operator sets the figure rather than the eight a derivation will pick;
  - the event loops, an epoll descriptor and an eventfd each.

`DESCRIPTOR_RESERVE` covers what is left - four listening sockets, the metrics
socket, the log, and the list files while they load - and is a cushion rather
than a count, which is why it is larger than that adds up to.

A ceiling on what the configuration permits, not a reading of what is held.
`process_open_fds` is the other question and the metrics endpoint answers it.
*/
DESCRIPTOR_RESERVE :: 32

Descriptor_Demand :: struct {
	max_connections: int,
	pooled_upstream: int,
	// `server.max_pending`: each query in flight may hold an upstream socket.
	in_flight:       int,
	// Race legs, a socket each, while their query waits and after; see
	// `upstream.Racer_Budget`.
	racers:          int,
	udp_readers:     int,
	// One epoll descriptor and one eventfd per loop.
	loops:           int,
}

/*
The most race legs one query can start: the servers of the widest group that
races, default or route, or zero when none does. A query racing that group holds
a socket per leg while it waits, and its losers go on holding theirs after it has
its answer; see `upstream.Racer_Budget`.
*/
race_width :: proc(cfg: config.Upstream_Config) -> int {
	width := 0
	if cfg.strategy == .Race {
		width = len(cfg.servers)
	}
	for zone in cfg.zones {
		if zone.upstream.strategy == .Race {
			width = max(width, len(zone.upstream.servers))
		}
	}
	return width
}

/*
Memory mappings one fiber costs while it holds a query whose scratch fits one
block, which an ordinary one's does: its stack and the guard under it,
which `mprotect` splits in two, and that block. A query taking more scratch maps
one more per further block (`loop.SCRATCH_FIRST_BLOCK`, 16 KiB), so this is the figure for a
server under ordinary load, not a ceiling.
*/
MAPPINGS_PER_FIBER :: 3

// Mappings left for everything else: the binary, its libraries, the heap.
MAPPING_RESERVE :: 2048

/*
Said at startup when `vm.max_map_count` cannot hold every fiber this
configuration may run at once - each query in flight, each race leg, each
connection and the `STREAM_MAX_IN_FLIGHT` answers it may have waiting on its
client, each reader - which the derived figures can pass on a large machine
racing a wide group. Past it no stack can be mapped: a query is dropped or shed,
a connection refused as `conn_failed=`. Quiet otherwise, and when the limit
cannot be read.

A ceiling, as `descriptors_wanted` is: one table holds every stream transport,
so each connection is counted as one that pipelines, whatever the listeners are.
*/
map_count_line :: proc(limit: int, d: Descriptor_Demand) -> (line: string, short: bool) {
	fibers := d.max_connections * (1 + STREAM_MAX_IN_FLIGHT) + d.in_flight + d.racers + d.udp_readers + d.loops
	wanted := fibers * MAPPINGS_PER_FIBER + MAPPING_RESERVE
	if limit <= 0 || limit >= wanted {
		return "", false
	}
	return fmt.tprintf(
		"memory mappings: vm.max_map_count is %d, short of the %d this configuration can want (%d fibers - queries in flight, race legs, connections and the answers waiting on them, and readers - at %d each, and %d over). Past it a fiber cannot be started, so a query is dropped or shed and a connection refused as conn_failed=; raise vm.max_map_count (sysctl), or lower server.max_connections or server.max_pending",
		limit,
		wanted,
		fibers,
		MAPPINGS_PER_FIBER,
		MAPPING_RESERVE,
	), true
}

descriptors_wanted :: proc(d: Descriptor_Demand) -> int {
	return(
		d.max_connections +
		d.pooled_upstream +
		d.in_flight +
		d.racers +
		d.udp_readers +
		2 * d.loops +
		DESCRIPTOR_RESERVE \
	)
}

/*
Said at startup only, and only when the limit cannot cover the table.

Quiet otherwise, which is the departure from `connection_limits_line` beside it:
that line reports a figure an operator cannot read anywhere else, and this one
reports an environment they can - `ulimit -n` - and which is almost always fine.
A line every start saying so would be noise in the steady state, and the steady
state is where this server's log has to stay readable.

Startup only, and *not* `--check`, which is the other departure and the sharper
one. Every other figure `--check` prints is read from the file it was handed, and
this one would be read from whichever process happens to be running the check - a
shell with the distribution's 1024 rather than the service with the unit's
`LimitNOFILE`. That check would warn about a service that is fine and stay silent
about one that is not, which is worse than not being printed: the operator would
be reading it as a statement about the server. At startup the process is the
server, so the figure is the right one.

A warning rather than a refusal to start. The configuration is not wrong - the
machine is short - and a server that will hold fewer clients than asked is worth
more to the operator than one that will not start at all. What it must not do is
meet the shortage silently.
*/
descriptor_limit_line :: proc(soft_limit: int, d: Descriptor_Demand) -> (line: string, short: bool) {
	wanted := descriptors_wanted(d)
	if soft_limit <= 0 || soft_limit >= wanted {
		return "", false
	}
	// Named for what it is where there is no connection table. Printing
	// `server.max_connections 0` at an operator whose file says 512 reads as
	// this server misunderstanding their configuration, when what it means is
	// that no stream listener is enabled to fill one.
	table := fmt.tprintf("server.max_connections %d", d.max_connections)
	if d.max_connections == 0 {
		table = "no connection table, every stream listener being off"
	}
	return fmt.tprintf(
		"descriptors: the limit is %d, short of the %d this configuration can want (%s, %d pooled upstream connections, %d queries in flight that may hold one each for a round trip, %d race legs, %d UDP readers, %d for the event loops, and %d over). Past it, accepts fail and the listeners wait between attempts, counted as accept_backoff=; raise RLIMIT_NOFILE (LimitNOFILE= in the systemd unit)",
		soft_limit,
		wanted,
		table,
		d.pooled_upstream,
		d.in_flight,
		d.racers,
		d.udp_readers,
		2 * d.loops,
		DESCRIPTOR_RESERVE,
	), true
}
