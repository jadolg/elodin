package upstream

import "base:runtime"
import "core:net"
import "core:sys/linux"
import "core:testing"
import "core:time"
import "elodin:loop"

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
	expect_waits_share(t, stream_waits[:], stream_wait_count, "stream", started, timeout, at_least, MIN_SOCKET_WAIT, loc)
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

/*
A wait that found less than `MIN_SOCKET_WAIT` left and was handed the floor
meets every check: a read begun a hair before its exchange's deadline is the
code under test working, not running past it.
*/
@(test)
test_a_floored_stream_wait_meets_every_check :: proc(t: ^testing.T) {
	TIMEOUT :: 500 * time.Millisecond
	started := time.tick_now()
	deadline := time.tick_add(started, TIMEOUT)
	sliver := time.tick_add(deadline, -MIN_SOCKET_WAIT / 2)
	floored := Noted_Wait{sliver, time.tick_add(sliver, MIN_SOCKET_WAIT)}

	// Shared: a wait on the deadline, then one on the floor.
	shared := Stream_Waits {
		count = 2,
	}
	shared.kept[0] = {started, deadline}
	shared.kept[1] = floored
	expect_waits_share(t, shared.kept[:], shared.count, "stream", started, TIMEOUT, 2, MIN_SOCKET_WAIT, #location())

	// Framed: the first wait on the floor, then the framing budget.
	framed := Stream_Waits {
		count = 2,
	}
	framed.kept[0] = floored
	framed.kept[1] = {floored.deadline, time.tick_add(floored.deadline, PIPE_FRAMING_GRACE)}
	committed := expect_waits_framed(t, &framed, 2, started, TIMEOUT, PIPE_FRAMING_GRACE)
	testing.expect(t, committed, "a framing deadline after a floored wait was not counted as one")
}

/*
An idle bound shorter than the time the thread takes to reach the read still
reads what has already arrived. It bounds a wait for the peer, so a thread held
up on its own way to the read - here an idle bound of a nanosecond, shorter
than the gap between two clock reads - has not waited at all, and a reply
sitting in the socket buffer is the peer having kept to it. The read is handed
`MIN_SOCKET_WAIT`, not refused.
*/
@(test)
test_an_idle_bound_spent_before_the_read_still_reads :: proc(t: ^testing.T) {
	listener, lerr := net.listen_tcp(net.Endpoint{address = net.IP4_Loopback, port = 0})
	if !testing.expectf(t, lerr == nil, "cannot listen: %v", lerr) {
		return
	}
	defer net.close(listener)
	bound := endpoint_or_fail(t, listener)
	socket, derr := dial_tcp_timeout(bound, time.Second)
	if !testing.expectf(t, derr == .None, "cannot dial: %v", derr) {
		return
	}
	stream := Stream {
		socket = socket,
	}
	defer stream_close(&stream)
	peer, _, aerr := net.accept_tcp(listener)
	if !testing.expectf(t, aerr == nil, "cannot accept: %v", aerr) {
		return
	}
	defer net.close(peer)
	REPLY :: "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
	sent, serr := net.send_tcp(peer, transmute([]u8)string(REPLY))
	if !testing.expectf(t, serr == nil && sent == len(REPLY), "sent %d of %d bytes of the reply: %v", sent, len(REPLY), serr) {
		return
	}
	// The premise: all of the reply is in the client's buffer before the read.
	// Loopback may hand delivery to softirq, so a send returning does not say it.
	waiting := time.tick_add(time.tick_now(), 5 * time.Second)
	peeked: [len(REPLY)]u8
	for {
		n, perr := linux.recv(linux.Fd(socket), peeked[:], {.PEEK})
		if perr == .NONE && n == len(REPLY) {
			break
		}
		pending := (perr == .NONE || perr == .EAGAIN) && time.tick_diff(time.tick_now(), waiting) > 0
		if !testing.expectf(t, pending, "%d of %d bytes of the reply reached the client's buffer (%v)", max(n, 0), len(REPLY), perr) {
			return
		}
		if !testing.expect(t, loop.wait_fd(linux.Fd(socket), {.In}, waiting) != .Failed, "cannot wait on the client's socket") {
			return
		}
	}

	resp, err := http_exchange(&stream, Http_Request{method = "GET", path = "/", host = "mock.invalid"}, context.temp_allocator, idle = 1)
	testing.expectf(t, err == .None && resp.status == 200 && string(resp.body) == "ok", "a reply already in the buffer was %v, status %d, body %q", err, resp.status, resp.body)
	free_all(context.temp_allocator)
}
