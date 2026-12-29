package loop

import "core:sys/linux"
import "core:time"

Events :: bit_set[Event]

Event :: enum u8 {
	In,
	Out,
}

Wait_Result :: enum u8 {
	// The descriptor may be ready, or has failed or been hung up on: either way
	// the next read or write says which, and the caller makes it.
	Ready,
	Timeout,
	Cancelled,
	// `interrupt` ended a wait to read the descriptor.
	Interrupted,
	// The descriptor cannot be waited on at all - not open, not a kind epoll
	// takes, or there is no memory to keep its waiters.
	Failed,
}

/*
The fibers of one loop that are waiting on one descriptor.

Several at once is the ordinary case for a shared upstream connection - one fiber
reading replies while others wait to write - so this is a list rather than a slot,
and the interest `watch_update` arms is the union of what they want.
*/
@(private)
Fd_Watch :: struct {
	waiters: [dynamic]Fd_Waiter,
}

@(private)
Fd_Waiter :: struct {
	fiber:         ^Fiber,
	token:         u64,
	events:        Events,
	interruptible: bool,
}

/*
Wait until `fd` may be read or written, as `events` asks, or until `deadline`,
or `.Timeout` at once when the loop has no memory to arm the deadline's timer
(see `park`). The zero deadline is none.

On a fiber this parks it on the loop's epoll; anywhere else - a plain thread, a
test - it is `poll(2)` on the one descriptor, so code that waits through here
behaves the same on both and the tests that drive it from a thread of their own
still mean what they did.

Readiness is reported for errors and hang-ups too, whatever `events` asked for,
since those are what the caller's next read or write is waiting to hear.

Not `interruptible`, `interrupt` neither ends the wait nor spends one kept for
the fiber: for a wait on `.In` that is not a read, such as a TLS write waiting
for a record to come in first.
*/
wait_fd :: proc(fd: linux.Fd, events: Events, deadline: Tick, interruptible := true) -> Wait_Result {
	l := tl_loop
	if l == nil || l.current == nil {
		return poll_fd(fd, events, deadline)
	}
	f := l.current
	if f.cancelled {
		return .Cancelled
	}
	if interruptible && f.interrupted && f.interrupt_fd == fd && .In in events {
		f.interrupted = false
		return .Interrupted
	}
	// Kept in `fds` once made, waited on or not, so a wait on a descriptor waited
	// on before allocates nothing unless more wait on it at once than ever have;
	// `destroy` frees them.
	w := watch_of(l, fd)
	if w == nil {
		return .Failed
	}
	if _, err := append(&w.waiters, Fd_Waiter{f, f.token, events, interruptible}); err != nil {
		return .Failed
	}
	if !watch_update(l, fd, w) {
		// Those already parked here are on a registration that may be gone with
		// the descriptor; woken as `dispatch_event` wakes them for the same failure.
		watch_leave(l, fd, f)
		watch_wake_all(w)
		return .Failed
	}
	reason := park(deadline)
	watch_leave(l, fd, f)
	switch reason {
	case .Ready:
		return .Ready
	case .Cancelled:
		return .Cancelled
	case .Interrupted:
		return .Interrupted
	case .Timeout, .None:
	}
	return .Timeout
}

// `fd`'s watch, made if it has none; nil when there is no memory to make it.
@(private)
watch_of :: proc(l: ^Loop, fd: linux.Fd) -> ^Fd_Watch {
	if w := l.fds[fd]; w != nil {
		return w
	}
	w := new(Fd_Watch, l.allocator)
	if w == nil {
		return nil
	}
	waiters, err := make([dynamic]Fd_Waiter, 0, 2, l.allocator)
	if err == nil {
		w.waiters = waiters
		if _, err = map_insert(&l.fds, fd, w); err == nil {
			return w
		}
	}
	delete(waiters)
	free(w, l.allocator)
	return nil
}

/*
Arm the one-shot registration for what `fd`'s waiters want: one `epoll_ctl` per
wait that parks.

Armed on every wait, never trusted from the last one. The descriptor may have
been closed and its number handed out again since, and the close took the old
registration away with it; nothing else would tell the new one's waiters it was
missing. So the call is MOD, which fails with ENOENT for a descriptor epoll does
not hold - the first wait on a number, or a new descriptor under an old one - and
becomes an ADD.
*/
@(private)
watch_update :: proc(l: ^Loop, fd: linux.Fd, w: ^Fd_Watch) -> bool {
	want := linux.EPoll_Event_Set{.ONESHOT}
	for waiter in w.waiters {
		if .In in waiter.events {
			want += {.IN, .RDHUP}
		}
		if .Out in waiter.events {
			want += {.OUT}
		}
	}
	ev := linux.EPoll_Event {
		events = want,
		data = {fd = fd},
	}
	err := linux.epoll_ctl(l.epfd, .MOD, fd, &ev)
	if err == .ENOENT {
		err = linux.epoll_ctl(l.epfd, .ADD, fd, &ev)
	}
	return err == .NONE
}

/*
Take `f` off `fd`'s waiters. Epoll is left as it is: a registration armed for
`f` alone that fires later finds nobody to wake, and firing disarms it.
*/
@(private)
watch_leave :: proc(l: ^Loop, fd: linux.Fd, f: ^Fiber) {
	w := l.fds[fd]
	if w == nil {
		return
	}
	for i := len(w.waiters) - 1; i >= 0; i -= 1 {
		if w.waiters[i].fiber == f {
			// Ordered, so the waiters left keep the order `dispatch_event` wakes in.
			ordered_remove(&w.waiters, i)
		}
	}
}

@(private)
dispatch_event :: proc(l: ^Loop, ev: linux.EPoll_Event) {
	fd := ev.data.fd
	if fd == l.wakefd {
		// Drained with the posts, which the loop takes next.
		return
	}
	w := l.fds[fd]
	if w == nil {
		return
	}
	broken := ev.events & {.ERR, .HUP} != {}
	readable := broken || ev.events & {.IN, .RDHUP} != {}
	writable := broken || .OUT in ev.events
	// Woken in the order they parked, and those left keep theirs, so the
	// longest waiter on a shared socket is not the last to run every time.
	kept := 0
	for waiter in w.waiters {
		if (readable && .In in waiter.events) || (writable && .Out in waiter.events) {
			wake_local(waiter.fiber, waiter.token, .Ready)
		} else {
			w.waiters[kept] = waiter
			kept += 1
		}
	}
	resize(&w.waiters, kept)
	/*
	Those it did not wake - a writer on a connection whose reply just came in -
	are still parked on a registration that is not armed any more. When it
	cannot be armed again they are woken rather than left to their deadlines,
	which a wait with none never reaches: `.Ready` has every wait re-check, and
	the wait that follows reports the failure as `.Failed`.
	*/
	if len(w.waiters) > 0 && !watch_update(l, fd, w) {
		watch_wake_all(w)
	}
}

// Wake every waiter on `w` to re-check its descriptor, and forget them.
@(private)
watch_wake_all :: proc(w: ^Fd_Watch) {
	for waiter in w.waiters {
		wake_local(waiter.fiber, waiter.token, .Ready)
	}
	clear(&w.waiters)
}

// A raw system call's return: the kernel reports an error as -1 to -4095.
@(private)
syscall_result :: proc "contextless" (ret: uintptr) -> (int, linux.Errno) {
	if int(ret) < 0 && int(ret) > -4096 {
		return 0, linux.Errno(-int(ret))
	}
	return int(ret), .NONE
}

/*
Milliseconds to wait for `d`, rounded up so a wait due in 0.4 ms is not polled
for in a loop of zero-length waits, and held to `most`: a deadline weeks away
would otherwise wrap to a negative figure, which is no timeout at all.
*/
@(private)
ms_ceil :: proc(d: time.Duration, most: i32) -> i32 {
	return i32(clamp((d + time.Millisecond - 1) / time.Millisecond, 0, time.Duration(most)))
}

/*
`wait_fd` for a thread that is not running a loop.

Retried across EINTR with what is left of the deadline, which is how a blocking
socket read with SO_RCVTIMEO behaves - the wait it replaces.
*/
@(private)
poll_fd :: proc(fd: linux.Fd, events: Events, deadline: Tick) -> Wait_Result {
	want: linux.Fd_Poll_Events
	if .In in events {
		want += {.IN, .RDHUP}
	}
	if .Out in events {
		want += {.OUT}
	}
	for {
		ms := i32(-1) // no deadline: wait until ready
		if deadline != (Tick{}) {
			left := time.tick_diff(tick_now(), deadline)
			if left <= 0 {
				return .Timeout
			}
			ms = ms_ceil(left, max(i32))
		}
		fds := [1]linux.Poll_Fd{{fd = fd, events = want}}
		n, err := linux.poll(fds[:], ms)
		if err == .EINTR {
			continue
		}
		if err != .NONE {
			return .Failed
		}
		if n == 0 {
			// A poll that slept its whole timeout is judged against the deadline
			// rather than trusted, so a timeout rounded down cannot end the wait
			// early.
			continue
		}
		if .NVAL in fds[0].revents {
			return .Failed
		}
		return .Ready
	}
}
