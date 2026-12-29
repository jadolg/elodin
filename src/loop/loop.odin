package loop

import "base:runtime"
import "core:sync"
import "core:sys/linux"
import "core:time"
import "elodin:brlock"

/*
An event loop: one thread, one epoll instance, and the fibers that take turns on
it.

The scheduler runs on the thread's own stack and does four things in a round:
runs every fiber that is ready, takes what other threads have posted, waits in
`epoll_wait` for as long as the nearest timer allows (not at all if a fiber is
ready), and wakes the fibers whose descriptors or timers came due. Nothing else
on a loop thread ever blocks: a fiber that waits parks, and a fiber that would
block the thread instead - a plain mutex held across a park, a blocking socket -
is a bug that stalls every fiber on the loop with it, which is why the waits in
this package are the only ones code on a loop may use.

Level-triggered epoll, one-shot, armed afresh by every wait that parks. A
registration fires once and is then disarmed, so a descriptor nobody waits on
any more costs at most one wake-up that finds nobody, rather than a loop that
spins on it; arming on every wait, rather than trusting the last one, is what
keeps a descriptor that was closed and its number handed out again from
inheriting a registration it does not have (see `watch_update`); and a readiness
that arrives with nobody waiting is reported again to whoever waits next, rather
than lost the way an edge-triggered one would be. It costs one `epoll_ctl` per
wait that actually parks; a read that finds data waiting does not park at all.

Linux only, as the rest of the server is.
*/
Loop :: struct {
	epfd:                linux.Fd,
	// Written by `post` from another thread to cut `epoll_wait` short.
	wakefd:              linux.Fd,
	// The scheduler's stack pointer while a fiber runs.
	sched_sp:            rawptr,
	current:             ^Fiber,
	ready:               [dynamic]^Fiber,
	// What `ready` is swapped into while a round runs it, so a fiber woken during
	// the round waits for the next one.
	running:             [dynamic]^Fiber,
	/*
	The ready fibers `ready` had no room for, in order, linked through
	`Fiber.ready_next`: a list through the fibers never needs memory, and a
	wake that failed for want of it would leave its fiber parked for good. Run
	after `ready`'s. Loop thread only.
	*/
	spill_head:          ^Fiber,
	spill_tail:          ^Fiber,
	timers:              [dynamic]^Fiber,
	fds:                 map[linux.Fd]^Fd_Watch,
	// Live fibers, for `cancel_all`.
	live:                ^Fiber,
	alive:               int,
	// Guards the free lists and their warm-stack counts, `posted`, `signalled`,
	// `alive` and `stopping`, which other threads reach through `spawn`, `post`
	// and `stop`.
	mu:                  sync.Mutex,
	// Free fibers that still hold a stack, and free fibers that do not.
	free_warm:           ^Fiber,
	free_cold:           ^Fiber,
	warm:                int,
	// The fewest `free_warm` held at once since `trim_from`; see `trim_window`.
	warm_low:            int,
	posted:              [dynamic]Post,
	draining:            [dynamic]Post,
	/*
	The posts `posted` had no room for, kept on the fibers they are for (see
	`owe_locked`) and on the loop, for `drain_posts`. Under `mu`.
	*/
	owed:                ^Fiber,
	owed_cancel_all:     bool,
	// Whether the eventfd has been written since the scheduler last drained it.
	signalled:           bool,
	stopping:            bool,
	ctx:                 runtime.Context,
	/*
	The allocator the loop was made with, which everything it allocates comes
	from and `destroy` frees through. Apart from `ctx`, which `run` replaces on
	the loop thread, because `spawn` reads it from any thread.
	*/
	allocator:           runtime.Allocator,
	local_addresses:     [len(locals)]rawptr,
	thread_stack_bottom: rawptr,
	thread_stack_size:   uint,
	/*
	The clock timers are judged against. `tick_now` everywhere but in the
	package's own tests, which move it by hand so that "the timer fired" and "the
	timer did not fire" are decided by the test rather than by how fast the
	machine was that day.
	*/
	clock:               proc "contextless" () -> Tick,
	/*
	Whether `cancel_all` has reached this loop. Loop thread only. A fiber that
	starts after it starts cancelled: `stop` and `cancel_all` take the lock apart
	from a `spawn` on another thread, so one that passed its `stopping` check
	before the stop can post its start after the cancel has been drained.
	*/
	cancelled_all:       bool,
	// When the window `warm_low` covers began, and how many warm stacks the
	// last window found unused and `trim_some` has yet to unmap. Loop thread only.
	trim_from:           Tick,
	trim_owed:           int,
}

Tick :: time.Tick

@(private)
Post_Kind :: enum u8 {
	// A fiber spawned from another thread, to put on the ready list.
	Start,
	Wake,
	Cancel,
	Cancel_All,
	Interrupt,
}

@(private)
Post :: struct {
	kind:  Post_Kind,
	// The descriptor for `.Interrupt`.
	fd:    linux.Fd,
	fiber: ^Fiber,
	// The park token for `.Wake`, the incarnation for `.Cancel` and `.Interrupt`.
	value: u64,
}

// Loops started and not yet destroyed, so `register_local` can tell it is late.
@(private)
loops_started: int

// The loop this thread runs, if it runs one.
@(private, thread_local)
tl_loop: ^Loop

make_loop :: proc(allocator := context.allocator) -> (l: ^Loop, ok: bool) {
	epfd, err := linux.epoll_create1({.FDCLOEXEC})
	if err != .NONE {
		return nil, false
	}
	wakefd, werr := linux.eventfd(0, {.CLOEXEC, .NONBLOCK})
	if werr != .NONE {
		linux.close(epfd)
		return nil, false
	}
	l = new(Loop, allocator)
	if l == nil {
		linux.close(wakefd)
		linux.close(epfd)
		return nil, false
	}
	l.epfd = epfd
	l.wakefd = wakefd
	l.clock = tick_now
	l.ctx = context
	// Everything the loop allocates, and every fiber's own allocations, come from
	// the allocator it was made with; `destroy` frees through it. The lists too,
	// which would otherwise take whatever allocator the first append ran under.
	l.allocator = allocator
	l.ctx.allocator = allocator
	l.fds = make(map[linux.Fd]^Fd_Watch, allocator)
	l.ready = make([dynamic]^Fiber, allocator)
	l.running = make([dynamic]^Fiber, allocator)
	l.timers = make([dynamic]^Fiber, allocator)
	l.posted = make([dynamic]Post, allocator)
	l.draining = make([dynamic]Post, allocator)
	ev := linux.EPoll_Event {
		events = {.IN},
		data = {fd = wakefd},
	}
	if linux.epoll_ctl(epfd, .ADD, wakefd, &ev) != .NONE {
		linux.close(wakefd)
		linux.close(epfd)
		delete(l.fds)
		free(l, allocator)
		return nil, false
	}
	sync.atomic_add(&loops_started, 1)
	return l, true
}

/*
Release a loop that has stopped running, and every fiber and stack it kept.

Only once its thread has returned from `run`: nothing may post to it after this,
which is the caller's to arrange - every fiber has finished by then, and the
threads that could post to one are the threads that hold one.
*/
destroy :: proc(l: ^Loop) {
	if l == nil {
		return
	}
	context.allocator = l.allocator
	for list in ([]^Fiber{l.free_warm, l.free_cold}) {
		for f := list; f != nil; {
			next := f.next
			fiber_release(l, f)
			free(f)
			f = next
		}
	}
	for _, w in l.fds {
		delete(w.waiters)
		free(w)
	}
	delete(l.fds)
	delete(l.ready)
	delete(l.running)
	delete(l.timers)
	delete(l.posted)
	delete(l.draining)
	linux.close(l.wakefd)
	linux.close(l.epfd)
	sync.atomic_sub(&loops_started, 1)
	free(l)
}

/*
Run the loop on the calling thread until `stop` has been asked for and every
fiber on it has finished.

The context the fibers get is the one `run` is called with, with the scratch
replaced per fiber; the loop's thread-local addresses are read here because only
here is the thread known.
*/
run :: proc(l: ^Loop) {
	// Before any query takes one at first use, so each loop has a stripe of its own.
	brlock.stripe()
	tl_loop = l
	defer tl_loop = nil
	l.ctx = context
	l.ctx.allocator = l.allocator
	for i in 0 ..< locals_count {
		l.local_addresses[i] = locals[i].address()
	}
	events: [128]linux.EPoll_Event
	l.trim_from = l.clock()
	for {
		run_ready(l)
		drain_posts(l)
		/*
		Fibers still ready - one that yielded, or one woken this round - run next
		round, but epoll is asked first, without waiting: a fiber that yields for
		ever, as a UDP reader under a flood does, would otherwise keep every
		descriptor and timer on this loop from being looked at.
		*/
		busy := len(l.ready) > 0 || l.spill_head != nil
		if !busy && stop_reached(l) {
			return
		}
		timeout := i32(-1)
		if busy {
			timeout = 0
		} else if len(l.timers) > 0 {
			left := time.tick_diff(l.clock(), timer_due(l.timers[0]))
			timeout = ms_ceil(left, max(i32))
		}
		// Wake to trim, if there is anything to trim; see `trim_window`. The lock
		// `trim_pending` takes is asked for only when the answer could matter: a
		// busy round polls without waiting, and a busy round is every round under load.
		// To the end of the window, not a whole `TRIM_AFTER` from now: a quiet loop
		// last woken late in a window would otherwise stretch it to nearly two.
		if timeout != 0 {
			left := time.tick_diff(l.clock(), time.tick_add(l.trim_from, TRIM_AFTER))
			window := ms_ceil(left, i32(TRIM_AFTER / time.Millisecond))
			if (timeout < 0 || timeout > window) && trim_pending(l) {
				timeout = window
			}
		}
		// Stacks still owed are unmapped a batch a round, so a round with nothing
		// else to do comes straight back for the next batch.
		if l.trim_owed > 0 {
			timeout = 0
		}
		n, err := linux.epoll_wait(l.epfd, raw_data(events[:]), i32(len(events)), timeout)
		if err != .NONE && err != .EINTR {
			// Nothing the loop can do about a broken epoll descriptor but say so;
			// spinning on it would be worse.
			panic("epoll_wait failed")
		}
		for i in 0 ..< max(n, 0) {
			dispatch_event(l, events[i])
		}
		now := l.clock()
		expire_timers(l, now)
		if time.tick_diff(l.trim_from, now) >= TRIM_AFTER {
			trim_window(l)
			l.trim_from = now
		}
		if l.trim_owed > 0 {
			trim_some(l)
		}
	}
}

@(private)
stop_reached :: proc(l: ^Loop) -> bool {
	sync.mutex_lock(&l.mu)
	defer sync.mutex_unlock(&l.mu)
	return l.stopping && l.alive == 0
}

/*
Ask the loop to return from `run` once its last fiber has finished. From any
thread.

It does not end any fiber: what to cancel and in what order is the server's to
decide (connections are told before queries, so an answer in flight still goes
out). `cancel_all` is the blunt form.
*/
stop :: proc(l: ^Loop) {
	sync.mutex_lock(&l.mu)
	l.stopping = true
	signal_locked(l)
	sync.mutex_unlock(&l.mu)
}

// Cancel every fiber the loop is running now. From any thread.
cancel_all :: proc(l: ^Loop) {
	post(l, Post{kind = .Cancel_All})
}

// The loop the calling thread runs, or nil off a loop.
current_loop :: proc "contextless" () -> ^Loop {
	return tl_loop
}

// The fiber that is running, or nil off a fiber (a plain thread, or a test).
current :: proc "contextless" () -> ^Fiber {
	l := tl_loop
	if l == nil {
		return nil
	}
	return l.current
}

// Whether the running fiber has been cancelled. Always false off a fiber.
cancelled :: proc "contextless" () -> bool {
	f := current()
	return f != nil && f.cancelled
}

// Fibers running on this loop now, for the metrics endpoint.
fibers_alive :: proc(l: ^Loop) -> int {
	sync.mutex_lock(&l.mu)
	defer sync.mutex_unlock(&l.mu)
	return l.alive
}

/*
Start `fn(data)` on a fiber of `l`. From any thread, including `l`'s own fibers.

Fails only when the loop is stopping, or a stack cannot be mapped or its fiber
allocated; `data` is then still the caller's. On success it belongs to `fn`,
which runs on `l` - at the loop's next round when called from one of its own
fibers, as soon as the loop notices the post otherwise.
*/
spawn :: proc(l: ^Loop, fn: proc(data: rawptr), data: rawptr) -> (h: Handle, ok: bool) {
	f: ^Fiber
	{
		sync.mutex_lock(&l.mu)
		defer sync.mutex_unlock(&l.mu)
		if l.stopping {
			return {}, false
		}
		switch {
		case l.free_warm != nil:
			f = l.free_warm
			l.free_warm = f.next
			l.warm -= 1
			l.warm_low = min(l.warm_low, l.warm)
		case l.free_cold != nil:
			f = l.free_cold
			l.free_cold = f.next
		case:
			f = new(Fiber, l.allocator)
			if f == nil {
				return {}, false
			}
			f.loop = l
			f.heap_index = -1
		}
		l.alive += 1
	}
	if f.stack.base == nil {
		stack, mapped := stack_map()
		if !mapped {
			sync.mutex_lock(&l.mu)
			push_cold_locked(l, f)
			l.alive -= 1
			// The count this took kept a stopping loop from returning; as in
			// `fiber_recycle`, the one that takes it to zero says so.
			if l.alive == 0 && l.stopping {
				signal_locked(l)
			}
			sync.mutex_unlock(&l.mu)
			return {}, false
		}
		f.stack = stack
		fiber_prepare(f)
	}
	f.fn = fn
	f.data = data
	f.cancelled = false
	f.interrupted = false
	f.no_interrupt = false
	f.wake_reason = .None
	f.idle = false
	// A job starts from the zero values a fresh thread would, whatever the last
	// job on this fiber left in its registered thread-locals.
	f.locals = {}
	/*
	Published in this order, the state last: from another thread this struct is
	being reused while the loop may be acting on a `cancel` posted for its last
	use, and `cancel_local` reads the state first. Seeing `.New`, it is sure to
	see the new incarnation too, and leaves the new fiber alone.
	*/
	incarnation := f.incarnation + 1
	sync.atomic_store(&f.incarnation, incarnation)
	sync.atomic_store(&f.state, Fiber_State.New)
	h = Handle{f, incarnation}
	if tl_loop == l {
		live_insert(l, f)
		f.cancelled = l.cancelled_all
		ready_push(l, f)
	} else {
		post(l, Post{kind = .Start, fiber = f})
	}
	return h, true
}

/*
Cancel the fiber `h` names, if it is still that fiber. From any thread.

The fiber's current wait, and every wait it makes after this, returns
`.Cancelled` - except a mutex being acquired, which is not given up halfway, and
a cond wait, which its caller would only make again (see `Cond`). What
cancellation means beyond that is the fiber's: it sees its reads fail and its
waits end, and unwinds the way it would for a timeout.
*/
cancel :: proc(h: Handle) {
	if h.fiber == nil {
		return
	}
	l := h.fiber.loop
	if tl_loop == l {
		cancel_local(l, h.fiber, h.incarnation)
		return
	}
	post(l, Post{kind = .Cancel, fiber = h.fiber, value = h.incarnation})
}

@(private)
cancel_local :: proc(l: ^Loop, f: ^Fiber, incarnation: u64) {
	// The state before the incarnation; `spawn` says why.
	state := sync.atomic_load(&f.state)
	if state == .Free || state == .Done || sync.atomic_load(&f.incarnation) != incarnation {
		return
	}
	f.cancelled = true
	if f.state == .Parked {
		wake_local(f, f.token, .Cancelled)
	}
}

/*
End one wait of the fiber `h` names to read `fd`, if it is still that fiber: the
one it is making now, or else its next. That wait returns `.Interrupted`, and
the read fails as one that timed out does. From any thread.

Nothing else: unlike `cancel` it ends no other wait - a write, a lock, a read of
another descriptor - and the read after the one it ends is an ordinary one.
Kept rather than dropped when the fiber is not reading `fd` as it lands, so a
fiber not yet started, woken and not yet run, or busy elsewhere is not missed.
None reaches a fiber that has called `interrupts_off`.
*/
interrupt :: proc(h: Handle, fd: linux.Fd) {
	if h.fiber == nil {
		return
	}
	l := h.fiber.loop
	if tl_loop == l {
		interrupt_local(l, h.fiber, h.incarnation, fd)
		return
	}
	post(l, Post{kind = .Interrupt, fiber = h.fiber, value = h.incarnation, fd = fd})
}

/*
End the current fiber's interrupts: one kept for it is dropped, and `interrupt`
ends none of its waits from here on. For a fiber that has acted on the stop an
interrupt brings and reads on. Nothing off a fiber.
*/
interrupts_off :: proc() {
	l := tl_loop
	if l == nil || l.current == nil {
		return
	}
	l.current.no_interrupt = true
	l.current.interrupted = false
}

@(private)
interrupt_local :: proc(l: ^Loop, f: ^Fiber, incarnation: u64, fd: linux.Fd) {
	// The state before the incarnation, as in `cancel_local`.
	state := sync.atomic_load(&f.state)
	if state == .Free || state == .Done || sync.atomic_load(&f.incarnation) != incarnation || f.no_interrupt {
		return
	}
	if state == .Parked {
		if w := l.fds[fd]; w != nil {
			for waiter in w.waiters {
				if waiter.fiber == f && waiter.token == f.token && waiter.interruptible && .In in waiter.events {
					wake_local(f, f.token, .Interrupted)
					return
				}
			}
		}
	}
	f.interrupted = true
	f.interrupt_fd = fd
}

@(private)
post :: proc(l: ^Loop, p: Post) {
	sync.mutex_lock(&l.mu)
	if _, err := append(&l.posted, p); err != nil {
		owe_locked(l, p)
	}
	signal_locked(l)
	sync.mutex_unlock(&l.mu)
}

/*
Keep a post `posted` had no room for on the fiber it is for, or on the loop for
`.Cancel_All`, so no post is lost for want of memory: a lost start, wake or
cancel would leave its fiber unstarted or parked for good. Under `l.mu`.

One of each kind per fiber. Its token and incarnation only move on, and
`wake_local` and `cancel_local` act only on the current ones, so of two wakes or
two cancels the later one is the one that can still act. Of two interrupts the
later is kept: the same for one descriptor, which is how the server interrupts a
connection's fiber (on its socket), while one for another descriptor would leave
a read of the first waiting for its deadline, as a fiber keeps only one kept
interrupt (`Fiber.interrupt_fd`) in any case.
*/
@(private)
owe_locked :: proc(l: ^Loop, p: Post) {
	if p.kind == .Cancel_All {
		l.owed_cancel_all = true
		return
	}
	f := p.fiber
	if f.owed == {} {
		f.owed_next = l.owed
		l.owed = f
	}
	newer := p.kind not_in f.owed
	switch p.kind {
	case .Start, .Cancel_All:
	case .Wake:
		f.owed_wake = p.value if newer else max(f.owed_wake, p.value)
	case .Cancel:
		f.owed_cancel = p.value if newer else max(f.owed_cancel, p.value)
	case .Interrupt:
		if newer || p.value >= f.owed_interrupt {
			f.owed_interrupt = p.value
			f.owed_interrupt_fd = p.fd
		}
	}
	f.owed += {p.kind}
}

// Under `l.mu`. One eventfd write per batch of posts, not per post.
@(private)
signal_locked :: proc(l: ^Loop) {
	if l.signalled {
		return
	}
	l.signalled = true
	one := u64(1)
	_, _ = linux.write(l.wakefd, ([^]u8)(&one)[:8])
}

@(private)
drain_posts :: proc(l: ^Loop) {
	sync.mutex_lock(&l.mu)
	l.posted, l.draining = l.draining, l.posted
	owed := l.owed != nil || l.owed_cancel_all
	if l.signalled {
		l.signalled = false
		v: u64
		_, _ = linux.read(l.wakefd, ([^]u8)(&v)[:8])
	}
	sync.mutex_unlock(&l.mu)
	for p in l.draining {
		run_post(l, p)
	}
	clear(&l.draining)
	/*
	After the queued ones, which were posted first. Under the lock, which nothing
	`run_post` does takes, and only when there were some, so a round costs one
	lock as it did; one owed after the look is drained next round, which its
	post's signal brings.
	*/
	if !owed {
		return
	}
	sync.mutex_lock(&l.mu)
	defer sync.mutex_unlock(&l.mu)
	for f := l.owed; f != nil; {
		next := f.owed_next
		kinds := f.owed
		f.owed, f.owed_next = {}, nil
		if .Start in kinds {
			run_post(l, Post{kind = .Start, fiber = f})
		}
		if .Wake in kinds {
			run_post(l, Post{kind = .Wake, fiber = f, value = f.owed_wake})
		}
		if .Cancel in kinds {
			run_post(l, Post{kind = .Cancel, fiber = f, value = f.owed_cancel})
		}
		if .Interrupt in kinds {
			interrupt := Post{kind = .Interrupt, fiber = f, value = f.owed_interrupt, fd = f.owed_interrupt_fd}
			run_post(l, interrupt)
		}
		f = next
	}
	l.owed = nil
	if l.owed_cancel_all {
		l.owed_cancel_all = false
		run_post(l, Post{kind = .Cancel_All})
	}
}

@(private)
run_post :: proc(l: ^Loop, p: Post) {
	switch p.kind {
	case .Start:
		live_insert(l, p.fiber)
		// Or'd rather than set: a `cancel` made on this loop reaches the fiber
		// at once, which may be before its start is drained here.
		p.fiber.cancelled = p.fiber.cancelled || l.cancelled_all
		ready_push(l, p.fiber)
	case .Wake:
		wake_local(p.fiber, p.value, .Ready)
	case .Cancel:
		cancel_local(l, p.fiber, p.value)
	case .Interrupt:
		interrupt_local(l, p.fiber, p.value, p.fd)
	case .Cancel_All:
		l.cancelled_all = true
		for f := l.live; f != nil; f = f.next {
			cancel_local(l, f, f.incarnation)
		}
	}
}

/*
Run the fibers that were ready when the round began, `ready`'s and then the
spilled ones. One made ready during the round waits for the next: it goes on the
other array or a fresh spill list, and nothing puts a fiber still waiting its turn
in this round on either again, since only a parked fiber is woken.
*/
@(private)
run_ready :: proc(l: ^Loop) {
	l.ready, l.running = l.running, l.ready
	spilled := l.spill_head
	l.spill_head, l.spill_tail = nil, nil
	for f in l.running {
		run_one(l, f)
	}
	clear(&l.running)
	for f := spilled; f != nil; {
		next := f.ready_next
		run_one(l, f)
		f = next
	}
}

@(private)
run_one :: proc(l: ^Loop, f: ^Fiber) {
	switch_to_fiber(l, f)
	if f.state == .Done {
		fiber_recycle(l, f)
	}
}

// Put `f` last on the ready list, or on the spill list when `ready` cannot grow.
// Loop thread only.
@(private)
ready_push :: proc(l: ^Loop, f: ^Fiber) {
	if _, err := append(&l.ready, f); err == nil {
		return
	}
	f.ready_next = nil
	if l.spill_tail != nil {
		l.spill_tail.ready_next = f
	} else {
		l.spill_head = f
	}
	l.spill_tail = f
}

@(private)
live_insert :: proc(l: ^Loop, f: ^Fiber) {
	f.prev = nil
	f.next = l.live
	if l.live != nil {
		l.live.prev = f
	}
	l.live = f
}

@(private)
live_remove :: proc(l: ^Loop, f: ^Fiber) {
	if f.prev != nil {
		f.prev.next = f.next
	} else {
		l.live = f.next
	}
	if f.next != nil {
		f.next.prev = f.prev
	}
	f.next, f.prev = nil, nil
}

/*
Put a finished fiber back on the free list, keeping its stack for the next one;
`trim_window` gives back the ones the loop stops needing.

A stack whose scratch grew past what a recycled fiber keeps is unmapped at once:
the next query to get this struct starts on a fresh stack and arena instead of
inheriting a large one's high-water mark.
*/
@(private)
fiber_recycle :: proc(l: ^Loop, f: ^Fiber) {
	live_remove(l, f)
	f.state = .Free
	f.fn, f.data = nil, nil
	f.token += 1
	oversized := scratch_oversized(&f.scratch)
	sync.mutex_lock(&l.mu)
	// A stack kept warm goes straight back on the list, in the one lock a
	// finished query costs; only one being unmapped is let go of first, since
	// `spawn` may hand out whatever is on a list the moment it is there.
	keep := !oversized
	if keep {
		l.warm += 1
		f.next = l.free_warm
		l.free_warm = f
	}
	l.alive -= 1
	if l.alive == 0 && l.stopping {
		signal_locked(l)
	}
	sync.mutex_unlock(&l.mu)
	if keep {
		return
	}
	fiber_release(l, f)
	sync.mutex_lock(&l.mu)
	push_cold_locked(l, f)
	sync.mutex_unlock(&l.mu)
}

// Put a fiber whose stack is gone on the cold list. Caller holds `l.mu`.
@(private)
push_cold_locked :: proc(l: ^Loop, f: ^Fiber) {
	f.next = l.free_cold
	l.free_cold = f
}

/*
How often a loop gives back the warm stacks it did not need, and how many it
keeps through a quiet spell.

Every finished fiber's stack is kept for the next one, so a loaded loop maps none:
a loop with a few hundred queries in flight, as a 20 ms upstream and tens of
thousands of misses a second make, swings by hundreds, and a query given a fresh
stack pays a `mmap`, its faults and a `munmap` (#612). What bounds the cache is
use: each `TRIM_AFTER` the loop unmaps as many as lay on the list unused for the
whole of it - the fewest it held at any moment - `TRIM_BATCH` a round, so a loop
holds what its own traffic reaches for, and a burst's stacks go within two
windows of its end, busy or not.
The kept stacks are ones the burst had in use at once, so the cache never holds
more than the loop's own peak did. A quiet loop is trimmed to `WARM_IDLE_KEEP`,
enough for its next few queries.
*/
@(private)
TRIM_AFTER :: time.Second
@(private)
WARM_IDLE_KEEP :: 8

@(private)
trim_pending :: proc(l: ^Loop) -> bool {
	sync.mutex_lock(&l.mu)
	defer sync.mutex_unlock(&l.mu)
	return l.warm > WARM_IDLE_KEEP
}

/*
Close a window: as many warm stacks as lay on the list for the whole of it -
the fewest it held at once - are owed to the kernel, and `trim_some` unmaps them
`TRIM_BATCH` a round, so a loop that falls from thousands in flight to hundreds
does not stall its live queries behind a thousand `munmap` calls at once.
Which stacks go is the list's order, not their age: what is bounded is how many
the loop keeps, never more than a window's use.
*/
@(private)
trim_window :: proc(l: ^Loop) {
	sync.mutex_lock(&l.mu)
	defer sync.mutex_unlock(&l.mu)
	l.trim_owed = l.warm_low
	l.warm_low = l.warm
}

// How many stacks a loop round unmaps at most.
@(private)
TRIM_BATCH :: 32

// Unmap up to `TRIM_BATCH` of the stacks owed, keeping `WARM_IDLE_KEEP`; their fibers stay, cold.
@(private)
trim_some :: proc(l: ^Loop) {
	for _ in 0 ..< min(l.trim_owed, TRIM_BATCH) {
		sync.mutex_lock(&l.mu)
		if l.warm <= WARM_IDLE_KEEP || l.free_warm == nil {
			sync.mutex_unlock(&l.mu)
			l.trim_owed = 0
			return
		}
		f := l.free_warm
		l.free_warm = f.next
		l.warm -= 1
		// What the list held at its fewest includes what a trim took off it.
		l.warm_low = min(l.warm_low, l.warm)
		sync.mutex_unlock(&l.mu)
		fiber_release(l, f)
		sync.mutex_lock(&l.mu)
		push_cold_locked(l, f)
		sync.mutex_unlock(&l.mu)
		l.trim_owed -= 1
	}
}

/*
Unmap a free fiber's stack and destroy its scratch.

The fiber is switched into one last time with no job, so that it leaves its stack
the way it entered it - through `fiber_entry` - and AddressSanitizer is told the
stack is gone.
*/
@(private)
fiber_release :: proc(l: ^Loop, f: ^Fiber) {
	if f.stack.base == nil {
		return
	}
	f.fn = nil
	when ASAN {
		if f.sp != nil && tl_loop == l {
			switch_to_fiber(l, f)
		}
	}
	scratch_destroy(&f.scratch)
	stack_unmap(f.stack)
	f.stack = {}
	f.sp = nil
}

// --- Parking and waking -------------------------------------------------------

/*
Park the running fiber until something wakes it or `deadline` passes. The zero
deadline is none.

`cancellable` is whether `cancel` ends this park: true for every wait on the
outside world, false for acquiring a `Mutex`, which is never abandoned halfway,
and for a `Cond`, whose callers would only wait again.
A fiber already cancelled does not park at all, and one whose deadline cannot be
put in the timer heap for want of memory yields and returns `.Timeout`.

A wake is a hint and never a promise: every caller re-checks what it was waiting
for and parks again if it is not so. That is what lets a stale wake - a timer
that lost its race, a readiness reported for a descriptor somebody else drained
first - be harmless rather than a bug to hunt.
*/
park :: proc(deadline: Tick, cancellable := true) -> Wake_Reason {
	l := tl_loop
	f := l.current
	assert(f != nil, "park off a fiber")
	if cancellable && f.cancelled {
		f.token += 1
		return .Cancelled
	}
	f.wake_reason = .None
	f.deadline = deadline
	f.trim_at = {}
	if f.idle {
		f.trim_at = time.tick_add(l.clock(), IDLE_TRIM_AFTER)
	}
	if (deadline != (Tick{}) || f.trim_at != (Tick{})) && !timer_push(l, f) {
		// No timer for want of memory: an idle park keeps its stack, and one with
		// a deadline ends now, since nothing would end it when the deadline
		// passed. After a yield, so a caller that parks again, as `sleep` does,
		// lets the loop's other fibers run meanwhile rather than spinning.
		f.trim_at = {}
		if deadline != (Tick{}) {
			yield()
			return .Timeout
		}
	}
	f.state = .Parked
	f.cancellable = cancellable
	switch_to_scheduler(f)
	// Running again. Whatever woke us, nothing else that signed up for this park
	// may: the token moves on, and the timer, if it did not fire, comes out.
	f.token += 1
	if f.heap_index >= 0 {
		timer_remove(l, f)
	}
	if cancellable && f.cancelled && f.wake_reason != .Timeout {
		return .Cancelled
	}
	return f.wake_reason
}

/*
Wake `f` from the park `token` was taken for, from any thread.

On `f`'s own loop the fiber is made ready at once; from anywhere else the wake is
posted and the loop makes it ready when it drains its posts, which it does only
between fibers - so a fiber that has signed up as a waiter and released the lock
it signed up under, but has not yet switched out, cannot miss a wake from another
thread.
*/
wake :: proc(f: ^Fiber, token: u64) {
	l := f.loop
	if tl_loop == l {
		wake_local(f, token, .Ready)
		return
	}
	post(l, Post{kind = .Wake, fiber = f, value = token})
}

@(private)
wake_local :: proc(f: ^Fiber, token: u64, reason: Wake_Reason) {
	if f.state != .Parked || f.token != token {
		return
	}
	if reason == .Cancelled && !f.cancellable {
		return
	}
	f.state = .Ready
	f.wake_reason = reason
	ready_push(f.loop, f)
}

/*
Give the other ready fibers a turn, then carry on. For a fiber with a long run
of work and no waits in it, so the loop's other fibers are not held up behind it.
*/
yield :: proc() {
	l := tl_loop
	if l == nil || l.current == nil {
		return
	}
	f := l.current
	// Not `.Parked`: nothing may wake a fiber that is already on the ready list,
	// or it would be on it twice.
	f.state = .Yielded
	ready_push(l, f)
	switch_to_scheduler(f)
	f.token += 1
}

/*
How many socket calls a fiber may complete in a row without waiting before it
yields.

A fiber whose socket always has the next message - a UDP reader under a flood,
an accept loop under a connection storm, a client pipelining queries the cache
answers, an upstream streaming replies - never parks, so without a yield it
would hold its loop for as long as the peer keeps sending: every other fiber on
the loop, the queries it started or is reading for included, would wait behind
it. Threads had the kernel's scheduler for this.
*/
TURN_BATCH :: 64

/*
Count one call that completed without giving up the loop, and `yield` at every
`TURN_BATCH`th in a row (`Fiber.turns`; a park or a yield starts the count
again). Every socket wrapper in this package calls it on success, and `tlsx`
does once its lock is released, so no read loop has to remember to: a loop that
forgot is how one connection starves the rest. A reader over something other
than a socket - h2's frame loops, which tests drive from memory - calls it
itself. Called holding no plain lock, as any wrapper call that may park already
must be. Off a fiber it does nothing.
*/
take_turn :: proc() {
	l := tl_loop
	if l == nil || l.current == nil {
		return
	}
	f := l.current
	f.turns += 1
	if f.turns >= TURN_BATCH {
		yield()
	}
}

/*
Sleep for `d`, or until cancelled; true when the whole of it passed.

Off a fiber, an ordinary sleep.
*/
sleep :: proc(d: time.Duration) -> bool {
	l := tl_loop
	if l == nil || l.current == nil {
		time.sleep(d)
		return true
	}
	deadline := time.tick_add(l.clock(), d)
	for {
		if park(deadline) == .Cancelled {
			return false
		}
		if time.tick_diff(l.clock(), deadline) <= 0 {
			return true
		}
	}
}

// --- Timers -------------------------------------------------------------------

/*
A binary heap of parked fibers by `timer_due`: the deadline, or an idle park's
trim when that comes first.

A fiber is in it at most once - one park, one entry - and leaves it when the
park ends however it ends, so the heap holds exactly the parks that could still
time out or hand their stack back, and never a backlog of stale entries for
waits long since answered.
*/
@(private)
timer_less :: proc(a, b: ^Fiber) -> bool {
	return time.tick_diff(timer_due(b), timer_due(a)) < 0
}

// Whether an idle park's stack is handed back before its deadline comes.
@(private)
timer_trims :: proc(f: ^Fiber) -> bool {
	return f.trim_at != (Tick{}) && (f.deadline == (Tick{}) || time.tick_diff(f.deadline, f.trim_at) < 0)
}

// When the timer of a parked fiber fires: its trim or its deadline.
@(private)
timer_due :: proc(f: ^Fiber) -> Tick {
	return f.trim_at if timer_trims(f) else f.deadline
}

@(private)
timer_swap :: proc(h: []^Fiber, i, j: int) {
	h[i], h[j] = h[j], h[i]
	h[i].heap_index = i
	h[j].heap_index = j
}

@(private)
timer_up :: proc(h: []^Fiber, i: int) {
	i := i
	for i > 0 {
		parent := (i - 1) / 2
		if !timer_less(h[i], h[parent]) {
			break
		}
		timer_swap(h, i, parent)
		i = parent
	}
}

@(private)
timer_down :: proc(h: []^Fiber, i: int) {
	i := i
	for {
		smallest := i
		left, right := 2 * i + 1, 2 * i + 2
		if left < len(h) && timer_less(h[left], h[smallest]) {
			smallest = left
		}
		if right < len(h) && timer_less(h[right], h[smallest]) {
			smallest = right
		}
		if smallest == i {
			return
		}
		timer_swap(h, i, smallest)
		i = smallest
	}
}

// False when the heap has no room for `f` and cannot grow.
@(private)
timer_push :: proc(l: ^Loop, f: ^Fiber) -> bool {
	if _, err := append(&l.timers, f); err != nil {
		return false
	}
	f.heap_index = len(l.timers) - 1
	timer_up(l.timers[:], f.heap_index)
	return true
}

@(private)
timer_remove :: proc(l: ^Loop, f: ^Fiber) {
	i := f.heap_index
	last := len(l.timers) - 1
	if i != last {
		timer_swap(l.timers[:], i, last)
	}
	pop(&l.timers)
	f.heap_index = -1
	if i < len(l.timers) {
		timer_down(l.timers[:], i)
		timer_up(l.timers[:], i)
	}
}

/*
Wake every fiber whose deadline is at or before `now`, and hand back the stacks
and empty scratches of the idle parks that have lasted `IDLE_TRIM_AFTER` -
without waking them: such a fiber goes back in the heap on its own deadline, if
it has one.
*/
@(private)
expire_timers :: proc(l: ^Loop, now: Tick) {
	for len(l.timers) > 0 {
		f := l.timers[0]
		if time.tick_diff(now, timer_due(f)) > 0 {
			return
		}
		timer_remove(l, f)
		if timer_trims(f) {
			f.trim_at = {}
			// One already woken runs next round, and would fault the pages straight back.
			if f.state == .Parked {
				stack_release(f)
				scratch_release(&f.scratch)
			}
			if f.deadline != (Tick{}) {
				// Cannot fail: `timer_remove` above freed the slot it takes.
				pushed := timer_push(l, f)
				assert(pushed, "a timer re-armed into the slot it was taken from was refused")
			}
			continue
		}
		wake_local(f, f.token, .Timeout)
	}
}

/*
Run `fn(data)` alongside the caller, which does not wait for it.

On a loop it is a fiber of the caller's own loop, so detached work - a racer, a
refresh, an upstream connection's reader - shares the caller's thread and costs
a stack rather than a thread. Off a loop - the tests, which drive the resolver
from a thread of their own - it is a thread that cleans up after itself, with
the signals `main` acts on blocked as every thread of this process has them.

False when nothing was started, and `data` is then still the caller's.
*/
go :: proc(fn: proc(data: rawptr), data: rawptr) -> bool {
	if l := tl_loop; l != nil {
		_, ok := spawn(l, fn, data)
		return ok
	}
	/*
	The job runs with the caller's context, but the thread's own bookkeeping is
	the heap's: a thread that cleans up after itself frees its `Thread` after
	`fn` has returned, which is after anything waiting on `fn` has been told it
	is done - so on the caller's allocator that free could land after the caller
	itself had finished with it, which under the test runner's tracking
	allocator is a leak reported against a test that leaked nothing.
	*/
	caller := context
	context.allocator = runtime.heap_allocator()
	return spawn_thread(data, fn, caller, self_cleanup = true) != nil
}
