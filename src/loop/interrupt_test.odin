package loop

import "core:sync"
import "core:sys/linux"
import "core:testing"
import "core:time"

/*
Whether every post made to `l` before this has been drained: a fiber spawned
now runs behind them, and is waited for. `marker` is the caller's, alive until
its `finish` joins the loop: a marker that outlasts WAIT still posts into it.
*/
@(private = "file")
posts_drained :: proc(t: ^testing.T, l: ^Loop, marker: ^Probe, loc := #caller_location) -> bool {
	_, marked := spawn(l, proc(data: rawptr) {
		sync.sema_post(&(^Probe)(data).done)
	}, marker)
	if !testing.expect(t, marked, "no marker fiber", loc = loc) {
		return false
	}
	return testing.expect(t, sync.sema_wait_with_timeout(&marker.done, WAIT), "the marker never ran", loc = loc)
}

@(private = "file")
Interrupted_Read :: struct {
	fd:     linux.Fd,
	parked: Sema,
	go_on:  Sema,
	first:  Wait_Result,
	second: Wait_Result,
	done:   sync.Sema,
}

/*
An interrupt ends the read wait it names, once: the fiber's next wait on the
same descriptor ends on readiness, as any other does.
*/
@(test)
test_interrupt_ends_a_read_wait_once :: proc(t: ^testing.T) {
	a, b, r, started := start_with_pair(t)
	if !started {
		return
	}
	defer finish_with_pair(a, b, r)
	s := Interrupted_Read {
		fd = a,
	}
	h, spawned := spawn(r.l, proc(data: rawptr) {
		s := (^Interrupted_Read)(data)
		// Posted and parked in one turn, so the interrupt, drained only between
		// turns, finds the fiber in the wait.
		sema_post(&s.parked)
		s.first = wait_fd(s.fd, {.In}, time.tick_add(time.tick_now(), WAIT))
		sema_post(&s.parked)
		s.second = wait_fd(s.fd, {.In}, time.tick_add(time.tick_now(), WAIT))
		sync.sema_post(&s.done)
	}, &s)
	if !testing.expect(t, spawned, "no fiber") {
		return
	}
	testing.expect(t, sema_wait_with_timeout(&s.parked, WAIT), "the reader never started")
	interrupt(h, a)
	testing.expect(t, sema_wait_with_timeout(&s.parked, WAIT), "the first wait never ended")
	_, werr := linux.write(b, transmute([]u8)string("ping"))
	testing.expect_value(t, werr, linux.Errno.NONE)
	testing.expect(t, sync.sema_wait_with_timeout(&s.done, WAIT), "the reader never finished")
	testing.expect_value(t, s.first, Wait_Result.Interrupted)
	testing.expect_value(t, s.second, Wait_Result.Ready)
}

/*
An interrupt that lands while the fiber is not reading its descriptor - waiting
on something else here, or not yet started, or woken and not yet run - is kept
for the fiber's next read of it, which it ends; the read after is an ordinary
one.
*/
@(test)
test_interrupt_lands_on_the_next_read_of_its_descriptor :: proc(t: ^testing.T) {
	a, b, r, started := start_with_pair(t)
	if !started {
		return
	}
	defer finish_with_pair(a, b, r)
	s := Interrupted_Read {
		fd = a,
	}
	h, spawned := spawn(r.l, proc(data: rawptr) {
		s := (^Interrupted_Read)(data)
		sema_post(&s.parked)
		// On a semaphore when the interrupt lands.
		if !sema_wait_with_timeout(&s.go_on, WAIT) {
			s.first = .Failed
			sync.sema_post(&s.done)
			return
		}
		s.first = wait_fd(s.fd, {.In}, time.tick_add(time.tick_now(), WAIT))
		sema_post(&s.parked)
		s.second = wait_fd(s.fd, {.In}, time.tick_add(time.tick_now(), WAIT))
		sync.sema_post(&s.done)
	}, &s)
	if !testing.expect(t, spawned, "no fiber") {
		return
	}
	testing.expect(t, sema_wait_with_timeout(&s.parked, WAIT), "the reader never started")
	interrupt(h, a)
	// Drained after the interrupt, posts being drained in order.
	marker: Probe
	if !posts_drained(t, r.l, &marker) {
		return
	}
	sema_post(&s.go_on)
	testing.expect(t, sema_wait_with_timeout(&s.parked, WAIT), "the first read never ended")
	_, werr := linux.write(b, transmute([]u8)string("ping"))
	testing.expect_value(t, werr, linux.Errno.NONE)
	testing.expect(t, sync.sema_wait_with_timeout(&s.done, WAIT), "the reader never finished")
	testing.expect_value(t, s.first, Wait_Result.Interrupted)
	testing.expect_value(t, s.second, Wait_Result.Ready)
}

// An interrupt for a descriptor other than the one being read ends nothing.
@(test)
test_interrupt_spares_a_read_of_another_descriptor :: proc(t: ^testing.T) {
	a, b, r, started := start_with_pair(t)
	if !started {
		return
	}
	defer finish_with_pair(a, b, r)
	s := Interrupted_Read {
		fd = a,
	}
	h, spawned := spawn(r.l, proc(data: rawptr) {
		s := (^Interrupted_Read)(data)
		// Posted and parked in one turn, so the interrupt finds it reading `fd`.
		sema_post(&s.parked)
		s.first = wait_fd(s.fd, {.In}, time.tick_add(time.tick_now(), WAIT))
		sync.sema_post(&s.done)
	}, &s)
	if !testing.expect(t, spawned, "no fiber") {
		return
	}
	testing.expect(t, sema_wait_with_timeout(&s.parked, WAIT), "the reader never started")
	interrupt(h, b)
	marker: Probe
	if !posts_drained(t, r.l, &marker) {
		return
	}
	_, werr := linux.write(b, transmute([]u8)string("ping"))
	testing.expect_value(t, werr, linux.Errno.NONE)
	testing.expect(t, sync.sema_wait_with_timeout(&s.done, WAIT), "the reader never finished")
	testing.expect_value(t, s.first, Wait_Result.Ready)
}

/*
An interrupt that lands on a wait that is not a read (`interruptible` false)
leaves it to end on readiness, and is kept for the fiber's next read.
*/
@(test)
test_interrupt_spares_a_wait_that_is_not_a_read :: proc(t: ^testing.T) {
	a, b, r, started := start_with_pair(t)
	if !started {
		return
	}
	defer finish_with_pair(a, b, r)
	s := Interrupted_Read {
		fd = a,
	}
	h, spawned := spawn(r.l, proc(data: rawptr) {
		s := (^Interrupted_Read)(data)
		// Posted and parked in one turn, so the interrupt finds it in the wait.
		sema_post(&s.parked)
		s.first = wait_fd(s.fd, {.In}, time.tick_add(time.tick_now(), WAIT), interruptible = false)
		s.second = wait_fd(s.fd, {.In}, time.tick_add(time.tick_now(), WAIT))
		sync.sema_post(&s.done)
	}, &s)
	if !testing.expect(t, spawned, "no fiber") {
		return
	}
	testing.expect(t, sema_wait_with_timeout(&s.parked, WAIT), "the waiter never started")
	interrupt(h, a)
	marker: Probe
	if !posts_drained(t, r.l, &marker) {
		return
	}
	_, werr := linux.write(b, transmute([]u8)string("ping"))
	testing.expect_value(t, werr, linux.Errno.NONE)
	testing.expect(t, sync.sema_wait_with_timeout(&s.done, WAIT), "the waiter never finished")
	testing.expect_value(t, s.first, Wait_Result.Ready)
	testing.expect_value(t, s.second, Wait_Result.Interrupted)
}

/*
`interrupts_off` drops an interrupt kept for the fiber and leaves the next one to
land, while it waits in a read, ending nothing: the read ends on readiness.
*/
@(test)
test_interrupts_off_ends_no_read :: proc(t: ^testing.T) {
	a, b, r, started := start_with_pair(t)
	if !started {
		return
	}
	defer finish_with_pair(a, b, r)
	s := Interrupted_Read {
		fd = a,
	}
	h, spawned := spawn(r.l, proc(data: rawptr) {
		s := (^Interrupted_Read)(data)
		sema_post(&s.parked)
		// On a semaphore when the first interrupt lands, so it is kept.
		if !sema_wait_with_timeout(&s.go_on, WAIT) {
			s.first = .Failed
			sync.sema_post(&s.done)
			return
		}
		interrupts_off()
		// Posted and parked in one turn, so the second interrupt finds it reading.
		sema_post(&s.parked)
		s.first = wait_fd(s.fd, {.In}, time.tick_add(time.tick_now(), WAIT))
		sync.sema_post(&s.done)
	}, &s)
	if !testing.expect(t, spawned, "no fiber") {
		return
	}
	testing.expect(t, sema_wait_with_timeout(&s.parked, WAIT), "the reader never started")
	marker: Probe
	for step in 0 ..< 2 {
		interrupt(h, a)
		// Drained after the interrupt, posts being drained in order.
		if !posts_drained(t, r.l, &marker) {
			return
		}
		if step == 0 {
			sema_post(&s.go_on)
			testing.expect(t, sema_wait_with_timeout(&s.parked, WAIT), "the reader never read")
		}
	}
	_, werr := linux.write(b, transmute([]u8)string("ping"))
	testing.expect_value(t, werr, linux.Errno.NONE)
	testing.expect(t, sync.sema_wait_with_timeout(&s.done, WAIT), "the reader never finished")
	testing.expect_value(t, s.first, Wait_Result.Ready)
}
