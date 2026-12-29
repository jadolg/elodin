package loop

import "base:runtime"
import "core:sync"
import "core:sys/linux"
import "core:testing"
import "core:time"

/*
The loop when its allocator refuses: what it was asked for fails and says so, or
waits for memory rather than losing anything. Never a crash, and never a fiber
left unstarted or parked for good because a list could not grow.
*/

/*
An allocator that refuses every allocation while `refusing` is set, but for the
first `allow` of them, and hands the rest to the heap. With `once`, only the one
refusal: a check missing at one allocation is otherwise covered by whichever
check comes next.
*/
@(private = "file")
Refuser :: struct {
	refusing: bool,
	allow:    int,
	once:     bool,
}

@(private = "file")
refuser :: proc(r: ^Refuser) -> runtime.Allocator {
	return {procedure = refuser_proc, data = r}
}

@(private = "file")
refuser_proc :: proc(
	data: rawptr,
	mode: runtime.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	loc := #caller_location,
) -> (
	[]byte,
	runtime.Allocator_Error,
) {
	r := (^Refuser)(data)
	#partial switch mode {
	case .Alloc, .Alloc_Non_Zeroed, .Resize, .Resize_Non_Zeroed:
		if sync.atomic_load(&r.refusing) && sync.atomic_sub(&r.allow, 1) <= 0 {
			if r.once {
				sync.atomic_store(&r.refusing, false)
			}
			return nil, .Out_Of_Memory
		}
	}
	heap := runtime.heap_allocator()
	return heap.procedure(heap.data, mode, size, alignment, old_memory, old_size, loc)
}

@(test)
test_a_loop_refused_its_struct_is_not_made :: proc(t: ^testing.T) {
	r := Refuser {
		refusing = true,
	}
	l, made := make_loop(refuser(&r))
	testing.expect(t, !made && l == nil, "a loop was made with nothing to hold it")
}

@(test)
test_a_spawn_refused_its_fiber_fails_and_a_later_one_runs :: proc(t: ^testing.T) {
	r: Refuser
	run, started := start(t, allocator = refuser(&r))
	if !started {
		return
	}
	defer finish(run)
	p: Probe
	sync.atomic_store(&r.refusing, true)
	_, refused := spawn(run.l, proc(data: rawptr) {}, &p)
	sync.atomic_store(&r.refusing, false)
	testing.expect(t, !refused, "a spawn with no fiber to run on succeeded")
	testing.expect_value(t, fibers_alive(run.l), 0)

	_, ok := spawn(run.l, proc(data: rawptr) {
			p := (^Probe)(data)
			p.ran += 1
			sync.sema_post(&p.done)
		}, &p)
	if !testing.expect(t, ok, "a spawn after the refusal failed") {
		return
	}
	testing.expect(t, sync.sema_wait_with_timeout(&p.done, WAIT), "the fiber spawned after a refusal never ran")
	testing.expect_value(t, p.ran, 1)
}

/*
Every kind of post that finds the queue unable to grow is kept and acted on at
the next drain, as a queued one would be: a start runs, a wake wakes, a cancel and
an interrupt land, and a cancel-all reaches the fiber started in the same drain.
Of two wakes for one fiber, the later token is the one kept, which is the one its
park has.
*/
@(test)
test_posts_the_queue_cannot_take_are_kept_and_drained :: proc(t: ^testing.T) {
	r: Refuser
	l, made := make_loop(refuser(&r))
	if !testing.expect(t, made, "no loop") {
		return
	}
	defer destroy(l)
	starting := Fiber {
		loop        = l,
		heap_index  = -1,
		state       = .New,
		incarnation = 1,
	}
	parked := Fiber {
		loop        = l,
		heap_index  = -1,
		state       = .Parked,
		token       = 5,
		incarnation = 1,
	}
	cancelled := Fiber {
		loop        = l,
		heap_index  = -1,
		state       = .Ready,
		incarnation = 3,
	}
	interrupted := Fiber {
		loop        = l,
		heap_index  = -1,
		state       = .Ready,
		incarnation = 2,
	}
	INTERRUPTED_FD :: linux.Fd(7)

	sync.atomic_store(&r.refusing, true)
	post(l, Post{kind = .Start, fiber = &starting})
	post(l, Post{kind = .Wake, fiber = &parked, value = 4})
	post(l, Post{kind = .Wake, fiber = &parked, value = 5})
	post(l, Post{kind = .Cancel, fiber = &cancelled, value = 3})
	post(l, Post{kind = .Interrupt, fiber = &interrupted, value = 2, fd = INTERRUPTED_FD})
	post(l, Post{kind = .Cancel_All})
	sync.atomic_store(&r.refusing, false)
	if !testing.expect_value(t, len(l.posted), 0) {
		return
	}

	tl_loop = l
	defer tl_loop = nil
	drain_posts(l)

	ready := ready_list(l)
	testing.expect_value(t, len(ready), 2)
	testing.expect(
		t,
		len(ready) == 2 && (ready[0] == &starting || ready[1] == &starting) && (ready[0] == &parked || ready[1] == &parked),
		"the owed start and wake were not both made ready",
	)
	testing.expect(t, l.live == &starting, "the owed start was not put among the live fibers")
	testing.expect_value(t, parked.state, Fiber_State.Ready)
	testing.expect_value(t, parked.wake_reason, Wake_Reason.Ready)
	testing.expect(t, cancelled.cancelled, "the owed cancel did not land")
	testing.expect(t, interrupted.interrupted && interrupted.interrupt_fd == INTERRUPTED_FD, "the owed interrupt did not land")
	testing.expect(t, l.cancelled_all && starting.cancelled, "the owed cancel-all did not reach the fiber started with it")
	testing.expect(t, l.owed == nil && starting.owed == {} && parked.owed == {}, "the owed posts were not cleared")
}

// A cancel-all owed on its own, with no fiber owed anything, is drained.
@(test)
test_a_lone_owed_cancel_all_is_drained :: proc(t: ^testing.T) {
	r: Refuser
	l, made := make_loop(refuser(&r))
	if !testing.expect(t, made, "no loop") {
		return
	}
	defer destroy(l)
	live := Fiber {
		loop        = l,
		heap_index  = -1,
		state       = .Ready,
		incarnation = 1,
	}
	l.live = &live

	sync.atomic_store(&r.refusing, true)
	post(l, Post{kind = .Cancel_All})
	sync.atomic_store(&r.refusing, false)
	if !testing.expect_value(t, len(l.posted), 0) {
		return
	}

	tl_loop = l
	defer tl_loop = nil
	drain_posts(l)
	testing.expect(t, l.cancelled_all && live.cancelled, "a lone owed cancel-all was not drained")
}

/*
Of two owed cancels and two owed interrupts, the newer incarnation's is the one
that lands. Posted older first: kept in the other order, the first would be the
newer one anyway.
*/
@(test)
test_owed_cancels_and_interrupts_keep_the_newer_incarnation :: proc(t: ^testing.T) {
	r: Refuser
	l, made := make_loop(refuser(&r))
	if !testing.expect(t, made, "no loop") {
		return
	}
	defer destroy(l)
	f := Fiber {
		loop        = l,
		heap_index  = -1,
		state       = .Ready,
		incarnation = 4,
	}
	OLD_FD :: linux.Fd(5)
	NEW_FD :: linux.Fd(6)

	sync.atomic_store(&r.refusing, true)
	post(l, Post{kind = .Cancel, fiber = &f, value = 3})
	post(l, Post{kind = .Cancel, fiber = &f, value = 4})
	post(l, Post{kind = .Interrupt, fiber = &f, value = 3, fd = OLD_FD})
	post(l, Post{kind = .Interrupt, fiber = &f, value = 4, fd = NEW_FD})
	sync.atomic_store(&r.refusing, false)
	if !testing.expect_value(t, len(l.posted), 0) {
		return
	}

	tl_loop = l
	defer tl_loop = nil
	drain_posts(l)
	testing.expect(t, f.cancelled, "the newer owed cancel did not land")
	testing.expect(t, f.interrupted && f.interrupt_fd == NEW_FD, "the newer owed interrupt did not land")
}

@(private = "file")
Timer_Probe :: struct {
	using probe: Probe,
	refuser:     ^Refuser,
	other_ran:   bool,
	// Whether the other fiber had run when the park ended.
	other_first: bool,
}

/*
A park whose timer cannot be armed ends at once as a timeout, rather than
parking with nothing to end it at its deadline - here an hour off - and lets the
loop's other fibers run first, so a caller that parks again does not spin alone.
*/
@(test)
test_a_park_whose_timer_is_refused_times_out_after_a_yield :: proc(t: ^testing.T) {
	r: Refuser
	run, started := start(t, allocator = refuser(&r))
	if !started {
		return
	}
	defer finish(run)
	p := Timer_Probe {
		refuser = &r,
	}
	h, ok := spawn(run.l, proc(data: rawptr) {
			p := (^Timer_Probe)(data)
			defer sync.sema_post(&p.done)
			_, other := spawn(current_loop(), proc(data: rawptr) {
					(^Timer_Probe)(data).other_ran = true
				}, p)
			if !other {
				return
			}
			sync.atomic_store(&p.refuser.refusing, true)
			p.reason = park(time.tick_add(tick_now(), time.Hour))
			sync.atomic_store(&p.refuser.refusing, false)
			p.other_first = p.other_ran
			p.ran += 1
		}, &p)
	if !testing.expect(t, ok, "no fiber") {
		return
	}
	// Bounds only a park that did not end: one left parked for its hour.
	ended := sync.sema_wait_with_timeout(&p.done, WAIT)
	if !ended {
		cancel(h)
		sync.sema_wait(&p.done)
	}
	testing.expect(t, ended, "a park whose timer could not be armed stayed parked")
	testing.expect_value(t, p.ran, 1)
	testing.expect_value(t, p.reason, Wake_Reason.Timeout)
	testing.expect(t, p.other_first, "the park ended without letting the loop's other fiber run")
}

// A first wait makes the watch, its waiter list and its place in `fds`.
@(private = "file")
WATCH_ALLOCATIONS :: 3

@(private = "file")
Watch_Probe :: struct {
	using probe: Probe,
	refuser:     ^Refuser,
	fd:          linux.Fd,
	// The first wait with each of its allocations refused, and whether it left a
	// watch behind.
	first:       [WATCH_ALLOCATIONS]Wait_Result,
	left:        [WATCH_ALLOCATIONS]bool,
}

/*
A wait on a descriptor fails as `.Failed`, which its callers already take as a
descriptor that cannot be waited on, when the loop has no memory to keep its
waiter: first for a descriptor with no watch yet, refused each of the three
allocations that make one alone, then for one whose waiter list is full and cannot
grow. Never parked unregistered, where nothing would wake it.
*/
@(test)
test_a_wait_refused_its_watch_or_waiter_fails :: proc(t: ^testing.T) {
	r: Refuser
	run, started := start(t, allocator = refuser(&r))
	if !started {
		return
	}
	defer finish(run)
	efd, err := linux.eventfd(0, {.CLOEXEC, .NONBLOCK})
	if !testing.expect_value(t, err, linux.Errno.NONE) {
		return
	}
	defer linux.close(efd)
	p := Watch_Probe {
		refuser = &r,
		fd      = efd,
	}
	h, ok := spawn(run.l, proc(data: rawptr) {
			p := (^Watch_Probe)(data)
			defer sync.sema_post(&p.done)
			l := current_loop()
			p.refuser.once = true
			for allowed in 0 ..< WATCH_ALLOCATIONS {
				sync.atomic_store(&p.refuser.allow, allowed)
				sync.atomic_store(&p.refuser.refusing, true)
				p.first[allowed] = wait_fd(p.fd, {.In}, {})
				sync.atomic_store(&p.refuser.refusing, false)
				p.left[allowed] = l.fds[p.fd] != nil
				if p.left[allowed] {
					return
				}
			}
			p.refuser.once = false
			w := watch_of(l, p.fd)
			if w == nil {
				return
			}
			// Full, as a shared socket's list is with its readers and writers parked.
			for len(w.waiters) < cap(w.waiters) {
				if _, err := append(&w.waiters, Fd_Waiter{}); err != nil {
					return
				}
			}
			sync.atomic_store(&p.refuser.refusing, true)
			p.result = wait_fd(p.fd, {.In}, {})
			sync.atomic_store(&p.refuser.refusing, false)
			clear(&w.waiters)
			p.ran += 1
		}, &p)
	if !testing.expect(t, ok, "no fiber") {
		return
	}
	// Bounds only a wait that parked unregistered.
	ended := sync.sema_wait_with_timeout(&p.done, WAIT)
	if !ended {
		cancel(h)
		sync.sema_wait(&p.done)
	}
	testing.expect(t, ended, "a wait with no memory for its waiter parked")
	for allowed in 0 ..< WATCH_ALLOCATIONS {
		testing.expectf(t, p.first[allowed] == .Failed, "with %d allocations allowed the first wait got %v", allowed, p.first[allowed])
		testing.expectf(t, !p.left[allowed], "with %d allocations allowed the first wait left a watch", allowed)
	}
	testing.expect_value(t, p.ran, 1)
	testing.expect_value(t, p.result, Wait_Result.Failed)
}

@(private = "file")
Spill_Probe :: struct {
	using probe: Probe,
	refuser:     ^Refuser,
	woken:       ^Fiber,
	token:       u64,
	parked:      sync.Sema,
	spilled:     bool,
	resumed:     Wake_Reason,
}

/*
A fiber woken when the ready list cannot grow goes on the spill list and runs
next round, rather than being dropped while marked ready, where nothing would
ever run it.
*/
@(test)
test_a_wake_the_ready_list_cannot_take_runs_from_the_spill_list :: proc(t: ^testing.T) {
	r: Refuser
	run, started := start(t, allocator = refuser(&r))
	if !started {
		return
	}
	p := Spill_Probe {
		refuser = &r,
	}
	h, ok := spawn(run.l, proc(data: rawptr) {
			p := (^Spill_Probe)(data)
			defer sync.sema_post(&p.done)
			p.woken = current()
			p.token = p.woken.token
			sync.sema_post(&p.parked)
			p.resumed = park({})
		}, &p)
	if !testing.expect(t, ok, "no fiber to wake") {
		finish(run)
		return
	}
	if !testing.expect(t, sync.sema_wait_with_timeout(&p.parked, WAIT), "the fiber to wake never ran") {
		cancel(h)
		finish(run)
		return
	}
	_, waker := spawn(run.l, proc(data: rawptr) {
			p := (^Spill_Probe)(data)
			l := current_loop()
			// Nothing kept to grow into, so the wake must allocate.
			if _, err := shrink(&l.ready, 0); err != nil || cap(l.ready) != 0 {
				return
			}
			sync.atomic_store(&p.refuser.refusing, true)
			wake(p.woken, p.token)
			sync.atomic_store(&p.refuser.refusing, false)
			p.spilled = l.spill_head == p.woken
		}, &p)
	if !testing.expect(t, waker, "no waking fiber") {
		cancel(h)
		finish(run)
		return
	}
	// Bounds only a wake that was lost. A fiber lost while marked ready cannot
	// be cancelled out of it, so its loop is left running rather than joined.
	if !testing.expect(t, sync.sema_wait_with_timeout(&p.done, WAIT), "the woken fiber never ran") {
		testing.expect(t, p.spilled, "the wake was not put on the spill list")
		return
	}
	testing.expect(t, p.spilled, "the wake was not put on the spill list")
	testing.expect_value(t, p.resumed, Wake_Reason.Ready)
	finish(run)
}
