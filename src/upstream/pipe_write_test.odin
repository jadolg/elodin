package upstream

import "core:net"
import "core:sync"
import "core:sys/linux"
import "core:testing"
import "core:thread"
import "core:time"
import "elodin:config"
import "elodin:loop"
import "elodin:testkit"

/*
The bounds on the pipelined write, held against a peer that really does stop a
writer.

A writer only waits when the peer's receive window is shut and the sender's own
buffer is full, and on loopback the kernel's defaults absorb megabytes before
either happens. Two settings make it small enough to fill: `SO_RCVBUF` on the
listener before `listen`, which the accepted socket inherits and which fixes the
window it advertises in the handshake, and `SO_SNDBUF` on the pipe's socket.
Set any later and the window is already negotiated; leave the peer reading and
it never shuts.
*/

// What the peer does with what arrives.
@(private = "file")
Stall_Mode :: enum {
	// Reads nothing, ever.
	Mute,
	// Reads nothing until `Stall_Peer.drain_at`, then everything.
	Late,
	// Reads `STALL_DRIBBLE` bytes every `STALL_DRIBBLE_EVERY` from the start,
	// for `STALL_DRIBBLE_FOR`, and nothing after: a write that never gave up
	// on it fails the test rather than hanging it.
	Dribble,
}

@(private = "file")
STALL_DRIBBLE :: 256

@(private = "file")
STALL_DRIBBLE_EVERY :: 10 * time.Millisecond

@(private = "file")
STALL_DRIBBLE_FOR :: 3 * time.Second

@(private = "file")
Stall_Peer :: struct {
	listener:  net.TCP_Socket,
	mode:      Stall_Mode,
	drain_at:  time.Duration,
	stop:      bool,
	// What the peer found waiting at `drain_at`, before it read anything.
	// Stored once, by the peer thread, and read after the join.
	standing:  int,
	// When the peer began reading, on the writer's clock rather than one
	// started at `accept`, which ran before the test's.
	drained:   time.Tick,
	received:  int,
}

@(private = "file")
stall_peer_loop :: proc(p: ^Stall_Peer) {
	client, accepted := accept_until_stop(p.listener, &p.stop)
	if !accepted {
		return
	}
	defer net.close(client)
	_ = net.set_blocking(client, false)
	start := time.tick_now()
	buf: [65536]u8
	first := true
	for !sync.atomic_load(&p.stop) {
		switch p.mode {
		case .Mute:
			time.sleep(STALL_DRIBBLE_EVERY)
			continue
		case .Late:
			if time.tick_since(start) < p.drain_at {
				time.sleep(time.Millisecond)
				continue
			}
			if first {
				p.drained = time.tick_now()
			}
			n, _ := net.recv_tcp(client, buf[:])
			if first {
				p.standing = max(n, 0)
				first = false
			}
			if n > 0 {
				// Atomic: the test watches it to know the message is in.
				sync.atomic_add(&p.received, n)
			} else {
				time.sleep(time.Millisecond)
			}
		case .Dribble:
			if time.tick_since(start) >= STALL_DRIBBLE_FOR {
				time.sleep(STALL_DRIBBLE_EVERY)
				continue
			}
			n, _ := net.recv_tcp(client, buf[:STALL_DRIBBLE])
			if n > 0 {
				p.received += n
			}
			time.sleep(STALL_DRIBBLE_EVERY)
		}
	}
}

@(private = "file")
Stall_Rig :: struct {
	peer:      Stall_Peer,
	listening: bool,
	th:        ^thread.Thread,
	u:         ^Upstream,
	c:         ^Pipe_Conn,
}

/*
A pipe to a peer that will hold a writer up. `timeout` is the connection's: the
socket's own send timeout, and the cap on `pipe_framing_deadline`.
*/
@(private = "file")
stall_rig :: proc(t: ^testing.T, r: ^Stall_Rig, mode: Stall_Mode, drain_at, timeout: time.Duration) -> bool {
	// Short, so the peer's `accept` comes back to look at `stop`.
	listener, bound, ok := testkit.stall_listener(50 * time.Millisecond)
	port := bound.port
	if !ok {
		testing.expectf(t, false, "cannot listen on loopback")
		return false
	}
	r.peer = Stall_Peer {
		listener = listener,
		mode     = mode,
		drain_at = drain_at,
	}
	r.listening = true
	r.th = must_start(t, thread.create_and_start_with_poly_data(&r.peer, stall_peer_loop))
	u, uerr := make_upstream(
		config.Upstream_Spec{name = "stalled", kind = .TCP, address = "127.0.0.1", port = port},
		8,
		timeout,
	)
	if uerr != .None {
		testing.expectf(t, false, "cannot make the upstream: %v", uerr)
		return false
	}
	r.u = u
	c, derr := dial_pipe(u, timeout, time.tick_add(time.tick_now(), timeout))
	if derr != .None {
		testing.expectf(t, false, "cannot dial: %v", derr)
		return false
	}
	r.c = c
	if !testkit.shrink_buffer(c.stream.socket, .SNDBUF) {
		testing.expectf(t, false, "cannot shrink the pipe's send buffer")
		return false
	}
	return true
}

@(private = "file")
stall_rig_destroy :: proc(r: ^Stall_Rig) {
	if r.c != nil {
		_ = pipe_unref(r.c)
	}
	if r.th != nil {
		sync.atomic_store(&r.peer.stop, true)
		thread.join(r.th)
		thread.destroy(r.th)
	}
	// Only a rig that got as far as its listener has one: a zero handle closed
	// here would be fd 0, another test's socket under `odin test`.
	if r.listening {
		net.close(r.peer.listener)
	}
	if r.u != nil {
		destroy(r.u)
	}
}

/*
Fill the pipe until nothing more goes in, behind the pipe's back: the peer
reads none of it, so the framing it breaks is never looked at. Returns whether
the pipe ended up full - the premise of every test that calls it.

Full means full for a write of any size, so it ends a byte at a time: the tail
of the send queue takes a small write while it has room, which a pass in 4 KB
pieces leaves behind. And full means staying full, so it is only believed
after several quiet passes some way apart - segments in flight when a pass
stopped are acknowledged a delayed ACK later and free room behind them.
*/
@(private = "file")
stall_fill :: proc(c: ^Pipe_Conn) -> bool {
	junk: [4096]u8
	quiet := 0
	for _ in 0 ..< 200 {
		total := 0
		for size in ([]int{len(junk), 1}) {
			for {
				n, err := net.send_tcp(c.stream.socket, junk[:size])
				total += n
				// Only a full buffer is quiet; a broken socket is not full.
				if err == .Would_Block {
					break
				}
				if err != nil {
					return false
				}
			}
		}
		quiet = quiet + 1 if total == 0 else 0
		if quiet == 4 {
			return true
		}
		time.sleep(50 * time.Millisecond)
	}
	return false
}

// A message the length prefix can just about count, so a few KB of window
// takes some of it and not all.
@(private = "file")
STALL_QUERY_SIZE :: 60000

// The rig's connection timeout, far past every budget the tests give a write.
@(private = "file")
STALL_TIMEOUT :: 5 * time.Second

/*
A write that cannot start is bounded by the caller's deadline, not the
connection's.

The socket's `SO_SNDTIMEO` is the connection's figure from the dial, and one
blocked `send` honours exactly that. So the loop has to tell the socket what
this caller has left before every send, or a caller with a fraction of a second
to go waits out the connection's whole timeout. And because nothing went out,
the connection is still in frame and stays up.
*/
@(test)
test_a_write_that_cannot_start_ends_on_the_callers_deadline :: proc(t: ^testing.T) {
	BUDGET :: 200 * time.Millisecond
	r: Stall_Rig
	defer stall_rig_destroy(&r)
	if !stall_rig(t, &r, .Mute, 0, STALL_TIMEOUT) {
		return
	}
	if !testing.expectf(t, stall_fill(r.c), "the peer's window never shut, so nothing here can block") {
		return
	}

	query: [64]u8
	stream_waits_reset()
	start := time.tick_now()
	deadline := time.tick_add(start, BUDGET)
	werr := pipe_write(r.c, query[:], deadline)
	took := time.tick_since(start)
	_, dead := pipe_dead(r.c)

	testing.expectf(t, werr == .Timeout, "a write into a shut window reported %v", werr)
	testing.expectf(t, took >= BUDGET - 20 * time.Millisecond, "the write gave up after %v, before its budget of %v", took, BUDGET)
	expect_stream_waits(t, 1, by = deadline)
	testing.expectf(t, !dead, "a write that put nothing on the wire took the connection down")
}

/*
Once bytes are on the wire, the write is finished on the framing budget rather
than the caller's.

Half a message on the stream leaves it unreadable for everybody, so a caller
that has started a message owes the connection the rest of it - the same rule
`pipe_read_one` follows. Here the caller's deadline passes with part of the
message away and the peer catching up only later; the write must see it
through, and leave the connection standing.
*/
@(test)
test_a_started_write_is_finished_past_the_callers_deadline :: proc(t: ^testing.T) {
	BUDGET :: 100 * time.Millisecond
	DRAIN_AT :: 400 * time.Millisecond
	r: Stall_Rig
	defer stall_rig_destroy(&r)
	if !stall_rig(t, &r, .Late, DRAIN_AT, STALL_TIMEOUT) {
		return
	}

	query := make([]u8, STALL_QUERY_SIZE)
	defer delete(query)
	start := time.tick_now()
	werr := pipe_write(r.c, query, time.tick_add(start, BUDGET))
	end := time.tick_now()
	_, dead := pipe_dead(r.c)
	// Until the peer has the whole message, or long past the drain whatever
	// the write did, so the peer has looked. Not a fixed sleep: a write that
	// ends late on a busy box, which the framing budget allows, would have
	// the peer stopped with the tail still in flight.
	peer_has_all :: proc(p: ^Stall_Peer) -> bool {return sync.atomic_load(&p.received) >= 2 + STALL_QUERY_SIZE}
	_ = testkit.wait_until(&r.peer, peer_has_all, DRAIN_AT + 3 * time.Second - time.tick_since(start)) // lint:allow the assertions below judge what the peer got
	sync.atomic_store(&r.peer.stop, true)
	thread.join(r.th)
	thread.destroy(r.th)
	r.th = nil

	// The premise: part of the message was out before the peer read anything.
	// That the rest was not is the buffers: a window and a send buffer of a few
	// KB, both read back, against a message of sixty.
	testing.expectf(t, r.peer.standing > 0, "the peer found nothing waiting, so no write had started")
	testing.expectf(t, werr == .None, "a write that had started gave up with %v", werr)
	testing.expectf(
		t,
		r.peer.drained != {} && time.tick_diff(r.peer.drained, end) >= 0,
		"the write finished after %v, before the peer read anything",
		time.tick_diff(start, end),
	)
	testing.expectf(t, !dead, "a write that went through took the connection down")
	testing.expectf(t, r.peer.received == 2 + STALL_QUERY_SIZE, "the peer received %v of %v bytes", r.peer.received, 2 + STALL_QUERY_SIZE)
}

/*
A peer that takes a few bytes at a time cannot keep the write going.

Each of its reads opens the window a little and lets one more `send` through,
so a bound that restarted on progress would never fire. The framing budget
starts when the send that put the first bytes out returns - here at the
caller's deadline, a moment after them - and covers the rest of the message;
when it is gone the message is half written, and the connection with it.
*/
@(test)
test_a_dribbling_peer_cannot_hold_a_write_past_the_framing_budget :: proc(t: ^testing.T) {
	// The connection's timeout caps the framing budget; above the grace, so
	// the grace is what applies.
	BUDGET :: 100 * time.Millisecond
	r: Stall_Rig
	defer stall_rig_destroy(&r)
	if !stall_rig(t, &r, .Dribble, 0, STALL_TIMEOUT) {
		return
	}

	query := make([]u8, STALL_QUERY_SIZE)
	defer delete(query)
	stream_waits_reset()
	start := time.tick_now()
	werr := pipe_write(r.c, query, time.tick_add(start, BUDGET))
	took := time.tick_since(start)
	waits := stream_waits_taken()
	werr_dead, dead := pipe_dead(r.c)
	sync.atomic_store(&r.peer.stop, true)
	thread.join(r.th)
	thread.destroy(r.th)
	r.th = nil

	// The premise: the peer kept taking bytes for longer than the budget, so a
	// bound that restarted on progress would have had no end inside it.
	testing.expectf(
		t,
		r.peer.received > 0 && r.peer.received < 2 + STALL_QUERY_SIZE,
		"the peer took %v of %v bytes, so it was not dribbling",
		r.peer.received,
		2 + STALL_QUERY_SIZE,
	)
	testing.expectf(t, werr == .Timeout, "a write to a dribbling peer reported %v", werr)
	testing.expectf(t, took >= PIPE_FRAMING_GRACE - 20 * time.Millisecond, "a started write gave up after %v, inside the grace", took)
	committed := expect_waits_framed(t, &waits, 2, start, BUDGET, PIPE_FRAMING_GRACE)
	testing.expect(t, committed, "the write never went on to the framing budget")
	testing.expectf(t, dead && werr_dead == .Timeout, "a message left half written did not take the connection down (%v)", werr_dead)
}

/*
Writers queued behind a blocked one are each back on their own deadline.

`wmu` lets one message onto the wire at a time, so while the first writer waits
on a shut window every other waits for it. What keeps that bounded is that the
first gives up on its own deadline with nothing sent, and each after it finds
its own budget gone or nearly so. Judged from the record: the writers share one
deadline, each socket wait any of them makes is held to it, and a writer queued
on `wmu` waits only while one ahead of it is in such a wait, so the queue ends
by that deadline too.
*/
@(test)
test_writers_queued_behind_a_blocked_one_keep_their_deadlines :: proc(t: ^testing.T) {
	BUDGET :: 200 * time.Millisecond
	WRITERS :: 4
	r: Stall_Rig
	defer stall_rig_destroy(&r)
	if !stall_rig(t, &r, .Mute, 0, STALL_TIMEOUT) {
		return
	}
	if !testing.expectf(t, stall_fill(r.c), "the peer's window never shut, so nothing here can block") {
		return
	}

	Writer :: struct {
		c:        ^Pipe_Conn,
		deadline: time.Tick,
		err:      Error,
		waits:    Stream_Waits,
	}
	start := time.tick_now()
	writers: [WRITERS]Writer
	threads: [WRITERS]^thread.Thread
	for &w, i in writers {
		w = {c = r.c, deadline = time.tick_add(start, BUDGET)}
		threads[i] = must_start(t, thread.create_and_start_with_poly_data(&w, proc(w: ^Writer) {
			query: [64]u8
			w.err = pipe_write(w.c, query[:], w.deadline)
			w.waits = stream_waits_taken()
		}))
	}
	for th in threads {
		thread.join(th)
		thread.destroy(th)
	}
	_, dead := pipe_dead(r.c)

	waited := 0
	for &w, i in writers {
		testing.expectf(t, w.err == .Timeout, "writer %v reported %v", i, w.err)
		// A writer queued until its budget was gone never waits on the socket.
		expect_waits_by(t, &w.waits, 0, w.deadline, 0, #location())
		waited += w.waits.count
	}
	testing.expect(t, waited > 0, "no writer waited on the shut window")
	testing.expectf(t, !dead, "writes that put nothing on the wire took the connection down")
}

/*
A cancelled writer partway through a message gives up, rather than spinning.

At shutdown the loops cancel what is left on them, a race's losers among them,
and a cancelled fiber's every wait ends at once. A write that goes round again
after a send that timed out would, cancelled, never park: each send would come
straight back and the loop would spin until the framing budget ran out - ten
seconds here - with nothing able to stop it. And the message is half written,
so the connection goes with it.
*/
@(test)
test_a_cancelled_writer_does_not_spin_on_its_loop :: proc(t: ^testing.T) {
	TIMEOUT :: 10 * time.Second
	r: Stall_Rig
	defer stall_rig_destroy(&r)
	if !stall_rig(t, &r, .Mute, 0, TIMEOUT) {
		return
	}

	l, made := loop.make_loop()
	if !testing.expect(t, made, "no loop") {
		return
	}
	th := loop.spawn_thread(l, loop.run, context)
	Write :: struct {
		c:     ^Pipe_Conn,
		query: []u8,
		err:   Error,
	}
	w := Write {
		c     = r.c,
		query = make([]u8, STALL_QUERY_SIZE),
	}
	defer delete(w.query)
	_, spawned := loop.spawn(l, proc(data: rawptr) {
		w := (^Write)(data)
		w.err = pipe_write(w.c, w.query, time.tick_add(time.tick_now(), TIMEOUT))
	}, &w)
	if !testing.expect(t, spawned, "cannot spawn the writer") {
		loop.stop(l)
		thread.join(th)
		thread.destroy(th)
		loop.destroy(l)
		return
	}

	// The premise: part of the message is queued on the socket and the rest
	// is not, so the writer is parked partway through it.
	some_queued :: proc(c: ^Pipe_Conn) -> bool {return testkit.unacked_bytes(linux.Fd(c.stream.socket)) != 0}
	_ = testkit.wait_until(r.c, some_queued, 5 * time.Second) // lint:allow the count is judged below
	queued := testkit.unacked_bytes(linux.Fd(r.c.stream.socket))
	testing.expect(t, queued >= 0, "the kernel would not report the socket's send queue (SIOCOUTQ)")
	testing.expectf(t, queued > 0 && queued < 2 + STALL_QUERY_SIZE, "%v bytes queued: the writer is not partway through", queued)

	// Well short of the ten seconds, and well past what a loop with nothing to
	// spin on takes to stop.
	testing.expect(t, stop_loop_within(t, l, th, 3 * time.Second), "the loop did not stop: the cancelled writer is still sending")
	werr, dead := pipe_dead(r.c)
	testing.expectf(t, w.err == .Timeout, "the cancelled writer ended as %v, expected a timeout", w.err)
	testing.expectf(t, dead && werr == .Timeout, "a message left half written did not take the connection down (%v)", werr)
}

/*
A write the peer has already reset takes the connection down, though nothing went
out. The stream is not out of frame, but it is not a stream any more either: every
later write fails the same way, and `exchange_pipelined` retries a query only on a
connection it finds dead.
*/
@(test)
test_a_write_to_a_reset_connection_takes_it_down :: proc(t: ^testing.T) {
	listener, lerr := net.listen_tcp(net.Endpoint{address = net.IP4_Loopback, port = 0})
	if !testing.expectf(t, lerr == nil, "cannot listen: %v", lerr) {
		return
	}
	defer net.close(listener)
	bound, berr := net.bound_endpoint(listener)
	if !testing.expectf(t, berr == nil, "cannot read the listener's port: %v", berr) {
		return
	}
	u, uerr := make_upstream(
		config.Upstream_Spec{name = "reset", kind = .TCP, address = "127.0.0.1", port = bound.port},
		8,
		5 * time.Second,
	)
	if !testing.expectf(t, uerr == .None, "cannot make the upstream: %v", uerr) {
		return
	}
	defer destroy(u)
	c, derr := dial_pipe(u, 5 * time.Second, time.tick_add(time.tick_now(), 5 * time.Second))
	if !testing.expectf(t, derr == .None, "cannot dial: %v", derr) {
		return
	}
	defer _ = pipe_unref(c)

	// SO_LINGER at zero makes the close a RST.
	peer, _, aerr := net.accept_tcp(listener)
	if !testing.expectf(t, aerr == nil, "cannot accept: %v", aerr) {
		return
	}
	if !testing.expect(t, reset_close(peer), "cannot set SO_LINGER, so the close would not be a reset") {
		return
	}
	// The premise: the reset has landed, which a read of the pipe's socket reports.
	Reset_Probe :: struct {
		socket: net.TCP_Socket,
		// Kept once seen: the read after a reset reports end of stream.
		reset:  bool,
	}
	probe := Reset_Probe {
		socket = c.stream.socket,
	}
	reset_seen :: proc(p: ^Reset_Probe) -> bool {
		if !p.reset {
			buf: [1]u8
			_, rerr := net.recv_tcp(p.socket, buf[:])
			p.reset = rerr != nil && rerr != .Would_Block
		}
		return p.reset
	}
	if !testing.expect(t, testkit.wait_until(&probe, reset_seen, 5 * time.Second), "the peer's reset never reached the pipe") {
		return
	}

	query: [64]u8
	werr := pipe_write(c, query[:], time.tick_add(time.tick_now(), time.Second))
	_, dead := pipe_dead(c)
	testing.expectf(t, werr == .IO_Error, "a write to a reset connection reported %v", werr)
	testing.expect(t, dead, "a write to a reset connection left it standing")
}
