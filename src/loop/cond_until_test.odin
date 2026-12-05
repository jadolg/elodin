package loop

import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"

@(private = "file")
Until_Shared :: struct {
	c:  Cond,
	sm: sync.Mutex,
	lm: Mutex,
}

@(private = "file")
until_wait :: proc(s: ^Until_Shared, loop_mutex: bool, deadline: Tick) -> bool {
	if loop_mutex {
		return cond_wait_until(&s.c, &s.lm, deadline)
	}
	return cond_wait_until(&s.c, &s.sm, deadline)
}

@(private = "file")
until_lock :: proc(s: ^Until_Shared, loop_mutex: bool) {
	if loop_mutex {
		lock(&s.lm)
	} else {
		sync.mutex_lock(&s.sm)
	}
}

@(private = "file")
until_unlock :: proc(s: ^Until_Shared, loop_mutex: bool) {
	if loop_mutex {
		unlock(&s.lm)
	} else {
		sync.mutex_unlock(&s.sm)
	}
}

/*
`cond_wait_until` waits to the deadline it is handed, under either kind of
mutex: one already gone is false at once, a signal before it is true, and with
none it is false no sooner than the deadline. The signaller takes the lock only
once the waiter has let it go, which `cond_wait_until` does after signing up, so
its signal reaches the waiter.
*/
@(test)
test_a_cond_waits_until_its_deadline :: proc(t: ^testing.T) {
	for loop_mutex in ([]bool{false, true}) {
		s: Until_Shared
		until_lock(&s, loop_mutex)

		gone := time.tick_add(tick_now(), -time.Second)
		testing.expectf(t, !until_wait(&s, loop_mutex, gone), "loop mutex %v: a deadline already gone was signalled", loop_mutex)

		signaller := thread.create_and_start_with_poly_data2(&s, loop_mutex, proc(s: ^Until_Shared, loop_mutex: bool) {
			until_lock(s, loop_mutex)
			cond_signal(&s.c)
			until_unlock(s, loop_mutex)
		})
		if !testing.expectf(t, signaller != nil, "loop mutex %v: cannot start the signaller", loop_mutex) {
			until_unlock(&s, loop_mutex)
			return
		}
		woken := until_wait(&s, loop_mutex, time.tick_add(tick_now(), WAIT))
		until_unlock(&s, loop_mutex)
		thread.join(signaller)
		thread.destroy(signaller)
		testing.expectf(t, woken, "loop mutex %v: a signal before the deadline was missed", loop_mutex)

		until_lock(&s, loop_mutex)
		deadline := time.tick_add(tick_now(), 20 * time.Millisecond)
		signalled := until_wait(&s, loop_mutex, deadline)
		returned := tick_now()
		until_unlock(&s, loop_mutex)
		testing.expectf(t, !signalled, "loop mutex %v: a wait nobody signalled was woken", loop_mutex)
		testing.expectf(t, time.tick_diff(deadline, returned) >= 0, "loop mutex %v: the wait gave up %v before its deadline", loop_mutex, time.tick_diff(returned, deadline))
	}
}
