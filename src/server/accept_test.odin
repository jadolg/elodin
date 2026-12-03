package server

import "core:net"
import "core:strings"
import "core:testing"
import "core:time"
import "elodin:config"
import "elodin:metrics"

/*
Every `net.Accept_Error`, against a table written out by hand.

Written as an enumerated array rather than as a switch mirroring the
implementation: a `#partial switch` copied from `accept_failed` would agree with
it by construction, including where both are wrong.

Odin refuses an incomplete
enumerated array literal - "Unhandled enumerated array case" - so a member added
to `net.Accept_Error` upstream is a compile error here until somebody decides
which side of the line it falls on, which is exactly the decision that must not
be made by a default.
*/
@(test)
test_only_the_idle_and_transient_accept_errors_are_not_failures :: proc(t: ^testing.T) {
	failure := [net.Accept_Error]bool {
		// The idle path: the poll tick the loops are built on.
		.None                   = false,
		.Would_Block            = false,
		.Timeout                = false,
		// A connection that went away; the queue has moved on.
		.Aborted                = false,
		.Interrupted            = false,
		// Failures. `Unknown` carries both a pending network error and, were the
		// mapping ever to change, a descriptor shortage - which is why what to
		// do about a failure is decided by whether it clears and not here.
		.Network_Unreachable    = true,
		.Insufficient_Resources = true,
		.Invalid_Argument       = true,
		.Unsupported_Socket     = true,
		.Not_Listening          = true,
		.Unknown                = true,
	}
	for err in net.Accept_Error {
		testing.expectf(
			t,
			accept_failed(err) == failure[err],
			"%v: accept_failed should be %v, got %v",
			err,
			failure[err],
			accept_failed(err),
		)
	}
}

/*
The two failures the back-off is for, both rows of the table above: a descriptor
shortage has to be waited out or the loop spins, and a pending network error -
`EPROTO`, `EHOSTUNREACH` and the rest of the set `accept(2)` says to treat like
`EAGAIN` - reaches `core:net` as `Unknown`, and must not cost a listener a second
of deafness on its own. `ACCEPT_FAST_RETRIES` separates them, and one immediate
retry is not enough for a network event that queues more than one.
*/
#assert(ACCEPT_FAST_RETRIES > 1)

/*
The two shapes, held side by side.

`spawn_failure_words`' test reasoning: the printing cannot be wrong in a way that
matters and the choosing can, so what is asserted is that a descriptor shortage
sends an operator to the descriptor limit and that the other shape does not - a
line telling somebody to raise `RLIMIT_NOFILE` at a socket that has gone invalid
is the mistake this arrangement exists to prevent.
*/
@(test)
test_the_accept_failure_words_send_a_shortage_to_the_descriptor_limit :: proc(t: ^testing.T) {
	mine, theirs: bool

	short := accept_failure_words(true, &mine)
	testing.expect(
		t,
		strings.contains(short.hint, "RLIMIT_NOFILE") && strings.contains(short.hint, "LimitNOFILE"),
		"a descriptor shortage has to name the limit to raise, in both the forms an operator meets it",
	)
	testing.expect(
		t,
		short.reported != &mine,
		"a shortage is the process's, so it is reported once for the process and not once per listener",
	)

	other := accept_failure_words(false, &mine)
	testing.expect(
		t,
		!strings.contains(other.hint, "RLIMIT_NOFILE"),
		"an error that is not a shortage must not send an operator to the descriptor limit",
	)
	testing.expect(
		t,
		other.reported == &mine && accept_failure_words(false, &theirs).reported == &theirs,
		"a socket that has gone bad is one socket, so each listener keeps its own flag",
	)
	testing.expect(
		t,
		strings.contains(short.hint, "accept_backoff=") && strings.contains(other.hint, "accept_backoff="),
		"both name the counter that goes on after the one warn has scrolled away",
	)
}

@(test)
test_descriptors_wanted_counts_everything_that_holds_one :: proc(t: ^testing.T) {
	d := Descriptor_Demand {
		max_connections = 512,
		pooled_upstream = 16,
		in_flight       = 1024,
		racers          = 1024,
		udp_readers     = 4,
		loops           = 4,
	}
	testing.expect_value(t, descriptors_wanted(d), 512 + 16 + 1024 + 1024 + 4 + 2 * 4 + DESCRIPTOR_RESERVE)

	// The readers are a term of their own because an operator may set up to
	// `MAX_UDP_READERS` of them, more than `DESCRIPTOR_RESERVE` could absorb.
	many := d
	many.udp_readers = config.MAX_UDP_READERS
	testing.expect_value(t, descriptors_wanted(many) - descriptors_wanted(d), config.MAX_UDP_READERS - d.udp_readers)
}

@(test)
test_the_descriptor_line_is_silent_unless_the_limit_is_short :: proc(t: ^testing.T) {
	d := Descriptor_Demand {
		max_connections = 512,
		pooled_upstream = 16,
		in_flight       = 1024,
	}
	wanted := descriptors_wanted(d)

	_, exact := descriptor_limit_line(wanted, d)
	testing.expect(t, !exact, "a limit that exactly covers the demand is not short")

	_, plenty := descriptor_limit_line(wanted * 4, d)
	testing.expect(t, !plenty, "a limit well over it is not short")

	// Unreadable, which is not the same as small: nothing is claimed about a
	// limit that could not be read.
	_, unknown := descriptor_limit_line(0, d)
	testing.expect(t, !unknown, "a limit that could not be read says nothing")

	line, short := descriptor_limit_line(1024, Descriptor_Demand{max_connections = 4096})
	testing.expect(t, short, "a limit below the table has to be said")
	testing.expect(
		t,
		strings.contains(line, "1024") && strings.contains(line, "4096"),
		"the line has to carry both figures, or it cannot be acted on",
	)
	testing.expect(
		t,
		strings.contains(line, "accept_backoff="),
		"the counter has to be named, since the warn is said once and the counter goes on",
	)

	// Every term of the total is itemised, the race legs among them, so the
	// figures the line lists add up to the one it says is wanted.
	racing, _ := descriptor_limit_line(1, Descriptor_Demand{racers = 7777})
	testing.expect(t, strings.contains(racing, "7777 race legs"), "the race legs have to be named")
}

/*
The premise the line rests on, read from the platform rather than assumed.

`metrics.descriptor_limit` is the only reason any of the above is ever printed,
and a `sysconf` that reported something other than the live soft limit would
leave it silent on exactly the machine that needs it. Asserted loosely here - the figure
is the machine's - because the tight check cannot be made without lowering a
process-wide limit under a test runner that runs its tests in parallel: a
process whose `RLIMIT_NOFILE` is lowered under it sees the lowered figure here,
and its next `accept` returns `Insufficient_Resources`, which takes a process of
its own to show.
*/
@(test)
test_the_descriptor_limit_is_readable :: proc(t: ^testing.T) {
	testing.expect(
		t,
		metrics.descriptor_limit() > 0,
		"RLIMIT_NOFILE has to be readable, or the shortage warning can never be printed",
	)
}

// `run` after `n` consecutive failures with `err`, each fed to `accept_action`.
@(private = "file")
fail_run :: proc(run: Accept_Run, err: net.Accept_Error, n: int) -> Accept_Run {
	run := run
	for _ in 0 ..< n {
		run = accept_action(err, run).run
	}
	return run
}

/*
The loop's own behaviour, as a sequence, without a socket.

The classifier tests above say which errors are failures; none of them says what
the loop does with a *run* of them, which is the part where "the fourth in a
row" and "the first after a success" are easy to get wrong. `accept_action` is
the whole decision, so driving it with a sequence is driving the loop.
*/
@(test)
test_a_burst_that_clears_costs_almost_nothing :: proc(t: ^testing.T) {
	/*
	Four connections behind an nftables reject, or a flapping route, arriving
	together. `accept(2)` says to retry these at once, and a flat back-off would
	cost the whole listener a second of deafness for each one - worse than a spin,
	since a spin at least keeps accepting.
	*/
	run: Accept_Run
	total: time.Duration
	reports := 0
	for _ in 0 ..< 4 {
		act := accept_action(.Unknown, run)
		run = act.run
		total += act.wait
		reports += 1 if act.report else 0
	}
	testing.expect(
		t,
		total < 10 * time.Millisecond,
		"a burst of pending network errors must not cost the listener a perceptible wait",
	)
	testing.expect_value(t, reports, 0)

	// And the queue moves on: an accepted connection ends the run and pays back
	// part of what it waited - see `ACCEPT_REPORT_AFTER`.
	after := accept_action(.None, run)
	testing.expect_value(t, after.run.failures, 0)
	testing.expect_value(t, after.wait, 0)
	testing.expect(t, after.run.waited < run.waited, "an accepted connection pays some of it back")
}

/*
What both accept loops do with an outcome, which `accept_settle` is: a failure
that waits is counted as `accept_backoff=` and, once the run has lasted, reported
on the listener's own flag; a failure retried at once is neither; and the run's
recovery re-arms the flag, however many successes that takes. `.Unknown` keeps
the report off the process-wide shortage flag, which other tests could see.
*/
@(test)
test_an_accept_outcome_is_counted_reported_and_rearmed :: proc(t: ^testing.T) {
	s: Server
	flag := false

	fresh: Accept_Run
	testing.expect(t, accept_settle(&s, &fresh, .Unknown, "test", &flag), "a failure was not retried")
	testing.expect_value(t, s.stats.accept_backoff, 0)

	// One wait short of the report, so this failure crosses it.
	run := Accept_Run {
		failures = ACCEPT_FAST_RETRIES,
		waited   = ACCEPT_REPORT_AFTER - ACCEPT_FIRST_WAIT,
	}
	testing.expect(t, accept_settle(&s, &run, .Unknown, "test", &flag), "a failure was not retried")
	testing.expect_value(t, s.stats.accept_backoff, 1)
	testing.expect(t, flag, "the report did not spend the listener's flag")

	for _ in 0 ..< 2 * int(ACCEPT_REPORT_AFTER / ACCEPT_FIRST_WAIT) {
		testing.expect(t, !accept_settle(&s, &run, .None, "test", &flag), "an accept counted as a failure")
		if !flag {
			break
		}
	}
	testing.expect(t, !flag, "a run that cleared did not re-arm the listener's flag")
	testing.expect_value(t, s.stats.accept_backoff, 1)
}

@(test)
test_the_first_failures_are_retried_at_once :: proc(t: ^testing.T) {
	run: Accept_Run
	for i in 1 ..= ACCEPT_FAST_RETRIES {
		act := accept_action(.Insufficient_Resources, run)
		run = act.run
		testing.expectf(t, act.wait == 0, "failure %d should be retried at once", i)
		testing.expect_value(t, act.run.failures, i)
	}
	// The next one waits, because it has not cleared.
	act := accept_action(.Insufficient_Resources, run)
	testing.expect(t, act.wait > 0, "a failure that survives the free retries has to be waited out")
}

@(test)
test_a_shortage_reaches_one_attempt_a_second_and_stays :: proc(t: ^testing.T) {
	run: Accept_Run
	total: time.Duration
	first_report := -1
	// Long enough to be well past the escalation, short enough to be a test.
	for i in 0 ..< 40 {
		act := accept_action(.Insufficient_Resources, run)
		run = act.run
		total += act.wait
		if act.report && first_report < 0 {
			first_report = i
		}
	}
	testing.expect(
		t,
		accept_action(.Insufficient_Resources, run).wait == ACCEPT_BACKOFF,
		"a shortage that does not clear settles at the ceiling",
	)
	testing.expect(
		t,
		first_report >= 0 && total <= 40 * ACCEPT_BACKOFF,
		"the escalation has to reach the ceiling, and cannot exceed it",
	)
	/*
	The spin the issue is about, bounded. Three free retries and the escalation
	come to about a second between them, and every attempt after that waits the
	ceiling - so forty attempts at a condition that never clears is some
	twenty-eight seconds of waiting rather than forty iterations at whatever
	speed the CPU manages.
	*/
	testing.expect(
		t,
		total > 25 * time.Second,
		"a shortage that does not clear has to cost about a second per attempt, not nothing",
	)
	/*
	And the escalation is quick: the report is what an operator sees, and it
	should not be minutes away.
	*/
	testing.expect(
		t,
		first_report < 15,
		"the ceiling, and so the warning, has to be reached in the first seconds",
	)
}

/*
Waiting is not reporting.

The one `warn` a listener gets has to be spent on a condition that lasted. A
burst that clears inside the escalation is not one, and the flag it would have
burned belongs to the socket that genuinely goes bad later.
*/
@(test)
test_a_short_wait_does_not_spend_the_one_warning :: proc(t: ^testing.T) {
	act := accept_action(.Unknown, Accept_Run{failures = ACCEPT_FAST_RETRIES})
	testing.expect(t, act.wait > 0 && act.wait < ACCEPT_BACKOFF, "the first wait is a short one")
	testing.expect(t, !act.report, "a wait that may yet clear must not spend the warning")
}

/*
Every wait, for far longer than a shortage would ever be left running.

The bound this asserts is not an edge case: an unbounded shift wraps `i64` past
44 escalation steps, at the 48th consecutive failure - some thirty-five seconds
into a descriptor shortage - and gives waits of zero and below. `act.wait > 0` is
what the loops test, so those iterations would neither sleep nor count. Two
hundred iterations, so the run goes well past the first value that would wrap.
*/
@(test)
test_no_wait_is_ever_zero_or_negative :: proc(t: ^testing.T) {
	run: Accept_Run
	for i in 0 ..< 200 {
		act := accept_action(.Insufficient_Resources, run)
		run = act.run
		if act.run.failures <= ACCEPT_FAST_RETRIES {
			// The free retries, which are a wait of nothing on purpose.
			testing.expect_value(t, act.wait, 0)
			continue
		}
		testing.expectf(
			t,
			act.wait > 0,
			"iteration %d (failure %d): wait is %v, so the loop would neither sleep nor count",
			i,
			act.run.failures,
			act.wait,
		)
		testing.expectf(
			t,
			act.wait <= ACCEPT_BACKOFF,
			"iteration %d: wait is %v, past the ceiling of %v",
			i,
			act.wait,
			ACCEPT_BACKOFF,
		)
	}
	// And it is the ceiling by then, not something merely positive.
	testing.expect_value(t, accept_action(.Insufficient_Resources, run).wait, ACCEPT_BACKOFF)
}

/*
A stream of per-connection errors is not held to the shortage's ceiling.

The burst test above covers four of them. This is a firewall rejecting a steady
stream, or a flapping route, where every accept fails and nothing resets the
count. Those failures are *delivered by* the accept, so the entry leaves the
queue - a second between attempts would leave a listener taking one connection a
second with good ones queued behind bad ones, which is the starvation this design
argues against met from the other side.
*/
@(test)
test_a_stream_of_queue_errors_settles_far_below_the_shortage_ceiling :: proc(t: ^testing.T) {
	run: Accept_Run
	settled: time.Duration
	for _ in 0 ..< 40 {
		act := accept_action(.Unknown, run)
		run = act.run
		settled = act.wait
	}
	testing.expect_value(t, settled, ACCEPT_QUEUE_CEILING)
	testing.expect(
		t,
		ACCEPT_QUEUE_CEILING * 10 <= ACCEPT_BACKOFF,
		"the queue ceiling has to be far enough below the shortage's to keep the queue moving",
	)

	// The shortage still gets the long one: nothing is drained by waiting there.
	shortage := fail_run({}, .Insufficient_Resources, 40)
	testing.expect_value(t, accept_action(.Insufficient_Resources, shortage).wait, ACCEPT_BACKOFF)
}

/*
The one warning is spent on time not accepting, not on reaching a ceiling.

A shortage reaches its ceiling after a second and a queue error reaches its own
after sixty-three milliseconds, so deciding on the ceiling would spend the one
`warn` a listener gets on ten bad entries from a route flap - this file's own
example of a burst that clears.

The rule is a duration, and the assertion is what an operator would say: ten
consecutive queue errors are about 113 ms of waiting, below `ACCEPT_REPORT_AFTER`,
and say nothing; a run that really does go on says so, whichever ceiling it is
held to.
*/
@(test)
test_the_warning_waits_for_a_second_of_not_accepting :: proc(t: ^testing.T) {
	run: Accept_Run
	for _ in 0 ..< 10 {
		act := accept_action(.Unknown, run)
		run = act.run
		testing.expectf(
			t,
			!act.report,
			"a burst of ten queue errors is %v of waiting and must not spend the warning",
			run.waited,
		)
	}
	testing.expect(t, run.waited < ACCEPT_REPORT_AFTER, "ten of them are not a second")

	// Kept up, the same condition does earn it.
	run = fail_run(run, .Unknown, 60)
	testing.expect(t, accept_action(.Unknown, run).report, "a run that lasts a second has to be said")

	// And the shortage earns it on the same rule, which is what makes it one
	// rule: about a second of waiting, reached by a different road.
	shortage: Accept_Run
	said := -1
	for i in 0 ..< 40 {
		act := accept_action(.Insufficient_Resources, shortage)
		shortage = act.run
		if act.report && said < 0 {
			said = i
		}
	}
	testing.expect(t, said >= 0, "a shortage has to be said too")
	testing.expectf(
		t,
		shortage.waited >= ACCEPT_REPORT_AFTER,
		"and only once it has cost a second: %v",
		shortage.waited,
	)
}

/*
The shortage that lets one connection through between failures is still one.

`max_connections` above `RLIMIT_NOFILE` does not produce a solid outage: the
table accepts until descriptors run out, a client disconnects, one descriptor
frees, one accept succeeds, and `EMFILE` resumes. A rule that zeroed the run on
any success never accumulated its second there, so the single line naming
`RLIMIT_NOFILE` - the one failure whose remedy is not in elodin's configuration
at all - was never said, for an outage of any length.

Modelled at one success per ten failures, which is what a table larger than the
descriptor limit produces under load.
*/
@(test)
test_an_oscillating_shortage_is_still_reported :: proc(t: ^testing.T) {
	run: Accept_Run
	said := false
	for _ in 0 ..< 60 {
		for _ in 0 ..< 10 {
			act := accept_action(.Insufficient_Resources, run)
			run = act.run
			said ||= act.report
		}
		// One connection gets through, which is the shape being tested.
		run = accept_action(.None, run).run
	}
	testing.expect(
		t,
		said,
		"a shortage interrupted by the odd successful accept still has to name RLIMIT_NOFILE",
	)
}

/*
And a listener that really has recovered says so, so a later trouble is not
silenced by an earlier one.
*/
@(test)
test_a_burst_that_clears_hands_the_warning_back :: proc(t: ^testing.T) {
	// Long enough to have reported: only a run that said something has anything
	// to give back - see `test_a_listener_that_never_reported_does_not_rearm`.
	run := fail_run({}, .Unknown, 40)
	testing.expect(t, run.reported, "the run said something")
	testing.expect(t, run.waited > 0, "and waited something")

	/*
	A thousand-odd accepts, which is the worst case by construction: `waited` is
	capped at `ACCEPT_REPORT_AFTER` and repaid `ACCEPT_FIRST_WAIT` at a time, so
	no outage however long can cost more than this to recover from - which is the
	whole reason for the cap.
	*/
	recovered := false
	for _ in 0 ..< 1200 {
		act := accept_action(.None, run)
		run = act.run
		recovered ||= act.recovered
	}
	testing.expect(t, recovered, "a listener accepting normally again has to re-arm its warning")
	testing.expect_value(t, run.waited, 0)

	// Once, not on every accept after it: the flags are only worth clearing at
	// the moment the run reaches zero.
	testing.expect(t, !accept_action(.None, run).recovered, "a healthy listener does not re-arm forever")
}

/*
The idle tick is what usually hands the warning back, so a caller reading
`recovered` on the accept path alone reads it on the path that rarely produces
it.

A listener that took a burst, warned, and then went quiet reaches zero on a poll
tick, and that is the one `recovered` it will produce - after it `run.waited` is
zero, so no later accept can produce another. The loops therefore read
`recovered` on the idle path too; this is the fact about `accept_action` they
have to respect.
*/
@(test)
test_the_idle_tick_can_be_what_recovers_a_listener :: proc(t: ^testing.T) {
	run := fail_run({}, .Unknown, 40)
	testing.expect(t, run.reported && run.waited > 0, "the burst reported and waited")

	// Nothing but poll ticks from here - no connection arrives at all.
	recovered := false
	for _ in 0 ..< 2000 {
		act := accept_action(.Would_Block, run)
		run = act.run
		recovered ||= act.recovered
	}
	testing.expect(
		t,
		recovered,
		"a listener that goes quiet after a burst has to hand its warning back on the idle path",
	)
}

/*
An outage cannot cost more to recover from than it took to notice.

`waited` is capped at the threshold, because past it the figure decides nothing
more and the only thing it still does is lengthen the repayment. Uncapped, an
hour-long shortage would leave three and a half million milliseconds to repay before a
later trouble could be reported again.
*/
@(test)
test_a_long_outage_does_not_become_unrecoverable :: proc(t: ^testing.T) {
	// An hour of solid shortage, at the ceiling for all but the first few.
	run := fail_run({}, .Insufficient_Resources, 3600)
	testing.expect_value(t, run.waited, ACCEPT_REPORT_AFTER)

	recovered := false
	for _ in 0 ..< 2000 {
		act := accept_action(.None, run)
		run = act.run
		recovered ||= act.recovered
	}
	testing.expect(t, recovered, "an hour-long outage still has to hand the warning back once it clears")
}

/*
A listener that never said anything cannot hand back a warning it never took.

`waited` is held at the threshold, so the listener that *is* in trouble reports
on every failure, and `report_once` is the only thing keeping that to one line.
Only a run that reported re-arms: clearing the shared flag from any recovery would
let a neighbour that took four failures and then went quiet for a second - which
no listener has to be in trouble to do - hand the warning back, and the one still
out of descriptors would say both lines again, for the length of the outage.
*/
@(test)
test_a_listener_that_never_reported_does_not_rearm :: proc(t: ^testing.T) {
	quiet := fail_run({}, .Unknown, ACCEPT_FAST_RETRIES + 1)
	testing.expect(t, quiet.waited > 0, "it waited a little")
	testing.expect(t, !quiet.reported, "but it never reached the threshold")

	recovered := false
	for _ in 0 ..< 50 {
		act := accept_action(.Would_Block, quiet)
		quiet = act.run
		recovered ||= act.recovered
	}
	testing.expect_value(t, quiet.waited, 0)
	testing.expect(t, !recovered, "a run that never reported has no warning to give back")
}

/*
And the run's own diagnosis survives an unrelated error landing on the crossing
attempt.

A firewall reject arriving while the process is out of descriptors is two facts
about the same second, and both reach `core:net` as `Unknown`. Reading the
wording off that one attempt would tell the operator their socket may be unusable, at a
fifty-millisecond cadence, during a descriptor shortage.
*/
@(test)
test_the_report_describes_the_run_not_the_last_attempt :: proc(t: ^testing.T) {
	run := fail_run({}, .Insufficient_Resources, 20)
	testing.expect(t, run.shortage, "the run has met a shortage")

	// A pending network error lands next, and must not change the diagnosis.
	act := accept_action(.Unknown, run)
	testing.expect(t, act.run.shortage, "one interleaved queue error does not un-see a shortage")

	flag: bool
	words := accept_failure_words(act.run.shortage, &flag)
	testing.expect(
		t,
		strings.contains(words.hint, "RLIMIT_NOFILE"),
		"the operator has to be sent to the descriptor limit, whatever the last attempt returned",
	)
}

/*
Only the error class that drains the queue gets the short ceiling.

The fifty milliseconds is justified by the failed accept taking an entry off the
queue, which is true of the pending-network-error set - all of which arrive as
`Unknown` - and false of a socket that has stopped working. Those consume
nothing, so twenty attempts a second buys what one buys, at twenty times the
syscalls.
*/
@(test)
test_a_dead_socket_waits_as_long_as_a_shortage :: proc(t: ^testing.T) {
	// `EOPNOTSUPP` is in `accept(2)`'s pending set as well as meaning a socket
	// that cannot accept, and the tie is broken towards draining: holding a
	// per-connection error to a second starves the queue behind it, while
	// holding a permanent one to fifty milliseconds wastes syscalls.
	testing.expect_value(t, accept_ceiling(.Unknown), ACCEPT_QUEUE_CEILING)
	testing.expect_value(t, accept_ceiling(.Unsupported_Socket), ACCEPT_QUEUE_CEILING)
	for err in ([]net.Accept_Error {
			.Insufficient_Resources,
			.Invalid_Argument,
			.Not_Listening,
			.Network_Unreachable,
		}) {
		testing.expectf(
			t,
			accept_ceiling(err) == ACCEPT_BACKOFF,
			"%v drains nothing, so there is nothing to be gained by retrying it sooner",
			err,
		)
	}
}

/*
The widest group that races, default or route: what one query can hold a socket
per server for, and so what the racer budget and the descriptor estimate are
sized by. A group that does not race adds nothing however wide it is.
*/
@(test)
test_race_width_is_the_widest_racing_group :: proc(t: ^testing.T) {
	servers :: proc(n: int) -> []config.Upstream_Spec {
		return make([]config.Upstream_Spec, n, context.temp_allocator)
	}
	cfg: config.Upstream_Config
	cfg.servers = servers(6)
	testing.expect_value(t, race_width(cfg), 0)
	cfg.strategy = .Race
	cfg.servers = servers(3)
	testing.expect_value(t, race_width(cfg), 3)
	zones := make([]config.Zone_Route, 2, context.temp_allocator)
	zones[0].upstream = config.Upstream_Config{strategy = .Race, servers = servers(5)}
	zones[1].upstream = config.Upstream_Config{strategy = .Failover, servers = servers(9)}
	cfg.zones = zones
	testing.expect_value(t, race_width(cfg), 5)
	free_all(context.temp_allocator)
}

/*
The mapping count is said only when it cannot hold every fiber the
configuration may run - three mappings each - and is read off this machine, where
procfs has it.
*/
@(test)
test_the_map_count_line_is_silent_unless_the_limit_is_short :: proc(t: ^testing.T) {
	d := Descriptor_Demand {
		max_connections = 512,
		in_flight       = 4096,
		racers          = 4096 * 12,
		udp_readers     = 8,
		loops           = 8,
	}
	// Each connection and the answers it may have waiting on its client.
	fibers := 512 * (1 + STREAM_MAX_IN_FLIGHT) + 4096 + 4096 * 12 + 8 + 8 // lint:allow 512 is d's connection count, not a message size
	wanted := fibers * MAPPINGS_PER_FIBER + MAPPING_RESERVE
	line, short := map_count_line(65530, d)
	testing.expect(t, short, "the default limit has to be short of a dozen-wide race at the largest derived figures")
	testing.expect(t, strings.contains(line, "vm.max_map_count"), "the line has to name the setting")
	// Each connection counts for 1 + `STREAM_MAX_IN_FLIGHT` fibers, so it is the figure most worth lowering.
	testing.expect(t, strings.contains(line, "server.max_connections"), "the line does not name server.max_connections")
	_, enough := map_count_line(wanted, d)
	testing.expect(t, !enough, "a limit that exactly covers the fibers is enough")
	_, one_short := map_count_line(wanted - 1, d)
	testing.expect(t, one_short, "a limit one mapping short of the fibers, the answers waiting on clients among them, was not called short")
	_, unread := map_count_line(0, d)
	testing.expect(t, !unread, "an unreadable limit is not called short")
}

// The figure `map_count_line` is handed, read off this machine.
@(test)
test_the_map_count_limit_is_readable :: proc(t: ^testing.T) {
	testing.expect(
		t,
		metrics.map_count_limit() > 0,
		"vm.max_map_count has to be readable, or the mapping warning can never be printed",
	)
}
