package tlsx

import "core:net"
import "core:sync"
import "core:sys/linux"
import "core:testing"
import "core:thread"
import "core:time"
import "elodin:loop"

@(private = "file")
Interrupted_Wait :: struct {
	fd:      linux.Fd,
	go_on:   loop.Sema,
	stage:   sync.Sema,
	// What `wait_ready` gave a read, then a write, each with an interrupt kept.
	read:    bool,
	write:   bool,
	stalled: bool,
}

@(private = "file")
WAIT :: 5 * time.Second

/*
A shutdown's interrupt (`loop.interrupt`) ends a wait for the socket to be
readable when the wait is for a read, and not when it is a write's - SSL_write
asking for WANT_READ - which goes on to write: the interrupt is for the request
the connection would read next, and the write is the answer to one it has read.
*/
@(test)
test_an_interrupt_ends_a_read_wait_and_not_a_write_wait :: proc(t: ^testing.T) {
	fds: [2]linux.Fd
	if !testing.expect(t, linux.socketpair(.UNIX, .STREAM, .HOPOPT, &fds) == .NONE, "no socket pair") {
		return
	}
	defer linux.close(fds[0])
	defer linux.close(fds[1])
	// Readable throughout, so a wait that ends otherwise than ready ends on the interrupt.
	_, werr := linux.write(fds[1], transmute([]u8)string("ping"))
	if !testing.expect_value(t, werr, linux.Errno.NONE) {
		return
	}
	l, made := loop.make_loop()
	if !testing.expect(t, made, "no loop") {
		return
	}
	th := loop.spawn_thread(l, loop.run, context)
	if !testing.expect(t, th != nil, "no loop thread") {
		loop.destroy(l)
		return
	}
	defer {
		loop.stop(l)
		thread.join(th)
		thread.destroy(th)
		loop.destroy(l)
	}

	s := Interrupted_Wait {
		fd = fds[0],
	}
	h, spawned := loop.spawn(l, proc(data: rawptr) {
		s := (^Interrupted_Wait)(data)
		conn := Conn {
			socket = net.TCP_Socket(s.fd),
		}
		for op in Op {
			// On a semaphore when the interrupt lands, so it is kept for the wait.
			if !loop.sema_wait_with_timeout(&s.go_on, WAIT) {
				s.stalled = true
				sync.sema_post(&s.stage)
				return
			}
			ready := wait_ready(&conn, {.In}, op, WAIT, time.tick_add(loop.tick_now(), WAIT))
			switch op {
			case .Read:
				s.read = ready
			case .Write:
				s.write = ready
			}
			sync.sema_post(&s.stage)
		}
	}, &s)
	if !testing.expect(t, spawned, "no fiber") {
		return
	}
	for op in Op {
		loop.interrupt(h, fds[0])
		marker: sync.Sema
		// Run after the interrupt is acted on, posts being taken in order.
		_, marked := loop.spawn(l, proc(data: rawptr) {
			sync.sema_post((^sync.Sema)(data))
		}, &marker)
		if !testing.expect(t, marked, "no marker fiber") || !testing.expect(t, sync.sema_wait_with_timeout(&marker, WAIT), "the marker never ran") {
			return
		}
		loop.sema_post(&s.go_on)
		if !testing.expectf(t, sync.sema_wait_with_timeout(&s.stage, WAIT), "the %v wait never ended", op) {
			return
		}
	}
	testing.expect(t, !s.stalled, "the waiter was never let go on")
	testing.expect(t, !s.read, "a kept interrupt did not end a read's wait")
	testing.expect(t, s.write, "a kept interrupt ended a write's wait")
}
