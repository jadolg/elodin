package upstream

import "base:runtime"
import "core:testing"
import "core:time"

/*
Whether a stage shares its exchange's deadline, read off the deadlines this
thread's UDP waits were handed (see `note_udp_wait`) rather than judged by how
long the exchange took (issue #556).

Call `udp_waits_reset` first, then this once the exchange has returned. Every
wait since must have run to one deadline, and to one the exchange can have set:
no earlier than `started + timeout`, and no later than the first wait's start
plus `timeout`, since the exchange takes its deadline before that wait begins.
A stage that starts a timeout of its own - the cookie retry, a bootstrap query,
a read after a stray - hands its waits a later deadline than the waits before
it had, by however long those took.
*/
@(private)
expect_udp_waits_share :: proc(t: ^testing.T, started: time.Tick, timeout: time.Duration, at_least: int, loc := #caller_location) {
	expect_waits_share(t, udp_waits[:], udp_wait_count, "UDP", started, timeout, at_least, 0, loc)
}

/*
`expect_udp_waits_share` over `kept`, which holds the first of `n` waits. A wait
handed exactly `floor`, when it is set, is let through: one that found less
than that left and was handed the floor instead.
*/
@(private)
expect_waits_share :: proc(
	t: ^testing.T,
	kept: []Noted_Wait,
	n: int,
	kind: string,
	started: time.Tick,
	timeout: time.Duration,
	at_least: int,
	floor: time.Duration,
	loc: runtime.Source_Code_Location,
) {
	if !expect_wait_count(t, n, len(kept), at_least, kind, loc) {
		return
	}
	head := -1
	for w, i in kept[:n] {
		if floor > 0 && time.tick_diff(w.at, w.deadline) == floor {
			continue
		}
		if head < 0 {
			head = i
			continue
		}
		testing.expectf(t, w.deadline == kept[head].deadline, "wait %d of %d ran %v past the first's deadline", i + 1, n, time.tick_diff(kept[head].deadline, w.deadline), loc = loc)
	}
	if head >= 0 {
		expect_first_deadline(t, kept[head], started, timeout, loc)
	}
}

// Whether `n` waits is at least `at_least` and no more than the `kept` the table
// holds; the test is failed where it is not.
@(private)
expect_wait_count :: proc(t: ^testing.T, n, kept, at_least: int, kind: string, loc: runtime.Source_Code_Location) -> bool {
	return testing.expectf(t, at_least <= n && n <= kept, "%d %s waits, where %d to %d were expected", n, kind, at_least, kept, loc = loc)
}

// That `w`, the first wait of an exchange begun at `started` with `timeout`, ran
// to a deadline that exchange can have set: no earlier than `timeout` past its
// start, and no later than `timeout` past the wait's own.
@(private)
expect_first_deadline :: proc(t: ^testing.T, w: Noted_Wait, started: time.Tick, timeout: time.Duration, loc: runtime.Source_Code_Location) {
	testing.expectf(
		t,
		time.tick_diff(time.tick_add(started, timeout), w.deadline) >= 0 && time.tick_diff(w.deadline, time.tick_add(w.at, timeout)) >= 0,
		"the first wait ran to %v after the exchange began, where its deadline is %v after it",
		time.tick_diff(started, w.deadline),
		timeout,
		loc = loc,
	)
}

@(private)
udp_waits_reset :: proc() {
	udp_wait_count = 0
}

/*
How many exchanges the UDP waits on this thread since `udp_waits_reset` ran
for, an exchange's waits sharing one deadline. Every wait handed a deadline more
than `timeout` after it began fails `t`: no exchange runs past one timeout,
however quickly the run went. -1, failing `t`, when more waits ran than were
recorded.
*/
@(private)
udp_exchanges_within :: proc(t: ^testing.T, timeout: time.Duration, loc := #caller_location) -> (exchanges: int) {
	n := udp_wait_count
	if !testing.expectf(t, n <= len(udp_waits), "%d UDP waits, more than the %d recorded", n, len(udp_waits), loc = loc) {
		return -1
	}
	for w, i in udp_waits[:n] {
		testing.expectf(t, time.tick_diff(w.at, w.deadline) <= timeout, "wait %d of %d was handed %v, past the timeout of %v", i + 1, n, time.tick_diff(w.at, w.deadline), timeout, loc = loc)
		if i == 0 || w.deadline != udp_waits[i - 1].deadline {
			exchanges += 1
		}
	}
	return
}
