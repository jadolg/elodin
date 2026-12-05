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
	expect_waits_share(t, udp_waits[:], udp_wait_count, "UDP", started, timeout, at_least, loc)
}

// `expect_udp_waits_share` over `kept`, which holds the first of `n` waits.
@(private)
expect_waits_share :: proc(
	t: ^testing.T,
	kept: []Noted_Wait,
	n: int,
	kind: string,
	started: time.Tick,
	timeout: time.Duration,
	at_least: int,
	loc: runtime.Source_Code_Location,
) {
	if !testing.expectf(t, at_least <= n && n <= len(kept), "%d %s waits, where %d to %d were expected", n, kind, at_least, len(kept), loc = loc) {
		return
	}
	first := kept[0].deadline
	for w, i in kept[:n] {
		testing.expectf(t, w.deadline == first, "wait %d of %d ran %v past the first's deadline", i + 1, n, time.tick_diff(first, w.deadline), loc = loc)
	}
	earliest := time.tick_add(started, timeout)
	latest := time.tick_add(kept[0].at, timeout)
	testing.expectf(
		t,
		time.tick_diff(earliest, first) >= 0 && time.tick_diff(first, latest) >= 0,
		"the waits ran to %v after the exchange began, where its deadline is %v after it",
		time.tick_diff(started, first),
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
