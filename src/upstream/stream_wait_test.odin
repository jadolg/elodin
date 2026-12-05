package upstream

import "base:runtime"
import "core:testing"
import "core:time"

// One thread's stream waits, copied off it for a test that reads them on another.
@(private)
Stream_Waits :: struct {
	kept:  [len(stream_waits)]Noted_Wait,
	count: int,
}

@(private)
stream_waits_reset :: proc() {
	stream_wait_count = 0
}

@(private)
stream_waits_taken :: proc() -> Stream_Waits {
	return {stream_waits, stream_wait_count}
}

/*
What the stream waits on this thread since `stream_waits_reset` ran were handed
(see `note_stream_wait`), rather than how long they took (issue #556). At least
`at_least` waits ran, and no more than were kept. With `by`, each ran to no later
than `by`; with `idle`, to no more than `idle` after it began. A wait handed
`MIN_SOCKET_WAIT` - the floor, for one that found less left - meets either.
*/
@(private)
expect_stream_waits :: proc(t: ^testing.T, at_least: int, by := time.Tick{}, idle := time.Duration(0), loc := #caller_location) {
	w := stream_waits_taken()
	expect_waits_by(t, &w, at_least, by, idle, loc)
}

// `expect_stream_waits` over waits taken off another thread.
@(private)
expect_waits_by :: proc(t: ^testing.T, w: ^Stream_Waits, at_least: int, by: time.Tick, idle: time.Duration, loc: runtime.Source_Code_Location) {
	n := w.count
	if !testing.expectf(t, at_least <= n && n <= len(w.kept), "%d stream waits, where %d to %d were expected", n, at_least, len(w.kept), loc = loc) {
		return
	}
	for v, i in w.kept[:n] {
		handed := time.tick_diff(v.at, v.deadline)
		if handed == MIN_SOCKET_WAIT {
			continue
		}
		if by != {} {
			testing.expectf(t, time.tick_diff(v.deadline, by) >= 0, "wait %d of %d ran %v past its deadline", i + 1, n, time.tick_diff(by, v.deadline), loc = loc)
		}
		if idle > 0 {
			testing.expectf(t, handed <= idle, "wait %d of %d was handed %v, past the idle bound of %v", i + 1, n, handed, idle, loc = loc)
		}
	}
}

// `expect_udp_waits_share` for the stream waits.
@(private)
expect_stream_waits_share :: proc(t: ^testing.T, started: time.Tick, timeout: time.Duration, at_least: int, loc := #caller_location) {
	expect_waits_share(t, stream_waits[:], stream_wait_count, "stream", started, timeout, at_least, loc)
}

/*
Whether a pipelined message's waits kept to its two budgets: the caller's
deadline - one the exchange begun at `started` can have set with `timeout`, as
`expect_udp_waits_share` judges it - until the framing was committed, and from
the first wait past it one framing deadline, no more than `grace` after that wait
began, rather than a clock restarted at each read or send. A wait handed
`MIN_SOCKET_WAIT` is let through, as `expect_stream_waits` lets it. `committed`
is whether any wait ran to a framing deadline.
*/
@(private)
expect_waits_framed :: proc(
	t: ^testing.T,
	w: ^Stream_Waits,
	at_least: int,
	started: time.Tick,
	timeout, grace: time.Duration,
	loc := #caller_location,
) -> (committed: bool) {
	n := w.count
	if !testing.expectf(t, at_least <= n && n <= len(w.kept), "%d stream waits, where %d to %d were expected", n, at_least, len(w.kept), loc = loc) {
		return
	}
	mine := w.kept[0].deadline
	testing.expectf(
		t,
		time.tick_diff(time.tick_add(started, timeout), mine) >= 0 && time.tick_diff(mine, time.tick_add(w.kept[0].at, timeout)) >= 0,
		"the first wait ran to %v after the exchange began, where its deadline is %v after it",
		time.tick_diff(started, mine),
		timeout,
		loc = loc,
	)
	framing: time.Tick
	for v, i in w.kept[:n] {
		if v.deadline == mine || time.tick_diff(v.at, v.deadline) == MIN_SOCKET_WAIT {
			continue
		}
		if framing == {} {
			framing = v.deadline
			testing.expectf(t, time.tick_diff(v.at, framing) <= grace, "wait %d of %d took a framing budget of %v, past %v", i + 1, n, time.tick_diff(v.at, framing), grace, loc = loc)
			continue
		}
		testing.expectf(t, v.deadline == framing, "wait %d of %d ran %v past the framing deadline", i + 1, n, time.tick_diff(framing, v.deadline), loc = loc)
	}
	return framing != {}
}
