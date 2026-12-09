package upstream

import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import "elodin:config"
import "elodin:dns"
import "elodin:loop"

/*
A connection, not dialled, whose quickest reply took `floor` and whose last
`PIPE_BACKLOG_SAMPLES` replies took `waited` each, the newest just now, as did
the gauge that has just come back. With a probe already on it, so the gate
decides alone. Its socket is no descriptor at
all, so a write that should have been refused fails rather than landing on
another test's: a zero handle under `odin test` is somebody else's socket.

Its timeout is an hour, which only says how long the samples stay fresh: no
stall of a loaded runner between building it and judging it ages them out.
The figures the gate is judged on are the samples and `left`, never this.
*/
@(private = "file")
Backlogged :: struct {
	c:     ^Pipe_Conn,
	probe: Pipe_Waiter,
}

@(private = "file")
make_backlogged :: proc(b: ^Backlogged, waited: time.Duration, floor := 10 * time.Millisecond) {
	c := new(Pipe_Conn)
	c.stream.socket = net.TCP_Socket(-1)
	c.timeout = time.Hour
	c.last = loop.moment_now()
	c.refs = 1
	c.waiters = make(map[u16]^Pipe_Waiter)
	note_wait(c, floor)
	for _ in 0 ..< PIPE_BACKLOG_SAMPLES {
		note_wait(c, waited)
	}
	c.waiters[1] = &b.probe
	c.backlog.probe, c.backlog.probe_id = &b.probe, 1
	c.backlog.gauge_sent = time.tick_add(loop.tick_now(), -waited)
	c.backlog.gauge_waited, c.backlog.gauge_went, c.backlog.gauge_back = waited, c.backlog.gauge_sent, true
	b.c = c
}

// Samples an answered reply that waited `waited` for a query asked that long ago.
@(private = "file")
note_wait :: proc(c: ^Pipe_Conn, waited: time.Duration) {
	pipe_note_wait(c, waited, time.tick_add(loop.tick_now(), -waited), answered = true)
}

// When the latest query in `c`'s window was asked.
@(private = "file")
latest_asked :: proc(c: ^Pipe_Conn) -> (latest: time.Tick) {
	// From the first sample, not the zero tick: on a clock that booted less
	// than a fixture's history ago, every one of them is below zero.
	latest = c.backlog.asked[0]
	for asked in c.backlog.asked {
		if time.tick_diff(latest, asked) > 0 {
			latest = asked
		}
	}
	return
}

// Whether `pipe_admit` would find the gate shut.
@(private = "file")
backlogged :: proc(c: ^Pipe_Conn, left: time.Duration) -> bool {
	return pipe_window_slow(c, left) && !pipe_gauge_quick(c, left)
}

@(private = "file")
free_conn :: proc(c: ^Pipe_Conn) {
	delete(c.waiters)
	free(c)
}

/*
The gate (issue #551): shut only when every one of the last
`PIPE_BACKLOG_SAMPLES` replies waited at least half of what the query has left
beyond the connection's floor, and the newest of them is fresh, and no gauge
came back quicker.
*/
@(test)
test_a_backlog_is_judged_on_every_recent_reply :: proc(t: ^testing.T) {
	left := time.Second
	floor := 10 * time.Millisecond

	b: Backlogged
	make_backlogged(&b, floor + left / 2, floor)
	defer free_conn(b.c)
	testing.expect(t, backlogged(b.c, left), "every reply queued half of what was left, and the gate stayed open")
	// Half of what is left, not a fixed figure: a caller with more time to
	// spend can wait behind the same queue.
	testing.expect(t, !backlogged(b.c, 2 * left + time.Millisecond), "a caller with time to wait behind the queue was turned away")
	// Out of time altogether: it goes on, and fails as the timeout it is
	// rather than as a refusal nothing charges.
	testing.expect(t, !backlogged(b.c, 0), "a query with no time left was refused rather than timed out")
	testing.expect(t, !backlogged(b.c, -time.Millisecond), "a query past its deadline was refused rather than timed out")

	// One quick reply among them is a slow name answered out of order rather
	// than a queue every message waits behind (RFC 7766 section 7).
	note_wait(b.c, floor)
	testing.expect(t, !backlogged(b.c, left), "one slow name shut the gate")

	// Replies older than the connection's timeout describe a queue long gone.
	s: Backlogged
	make_backlogged(&s, left, floor)
	defer free_conn(s.c)
	s.c.backlog.at = time.tick_add(loop.tick_now(), -s.c.timeout)
	testing.expect(t, !backlogged(s.c, left), "a stale backlog shut the gate")
	// Nor do they once one fresh slow reply lands among them: a slow name
	// after a quiet spell is one name, not a queue.
	note_wait(s.c, left)
	testing.expect(t, !backlogged(s.c, left), "one fresh slow reply among stale ones shut the gate")

	// Fewer slow replies than the window are not a queue, above a floor they
	// are well clear of, even with the gauge as slow.
	f: Backlogged
	make_backlogged(&f, left, floor)
	defer free_conn(f.c)
	f.c.backlog.waited[f.c.backlog.next] = 0
	testing.expect(t, !backlogged(f.c, left), "a short run of slow replies was taken for a queue")
}

/*
Replies to slow names fill the window as a queue would, and the gauge tells the
two apart (issue #799): back quickly, it clears the replies to queries asked
before it went, unless a gauge is out past half of what is left beyond the
floor. A reply to a query asked after it went, which a queue formed since may
have held up, a gauge back slowly, or none back, leaves it to the window, as
for #551.
*/
@(test)
test_the_gauge_decides_whether_slow_replies_are_a_queue :: proc(t: ^testing.T) {
	// Long enough that no stall of the runner's makes a gauge just sent slow.
	left := time.Minute
	floor := 10 * time.Millisecond
	b: Backlogged
	make_backlogged(&b, left, floor)
	defer free_conn(b.c)
	g := &b.c.backlog
	testing.expect(t, backlogged(b.c, left), "a window and a gauge both slow did not shut the gate")

	g.gauge_waited = floor + left / 2 - time.Millisecond
	testing.expect(t, !backlogged(b.c, left), "slow names shut the gate with the gauge back quickly")
	// The window is as slow as it was: the gauge is what opened the gate.
	testing.expect(t, pipe_window_slow(b.c, left), "the window of slow replies was not seen as one")

	// A gauge still out decides on what it has waited so far, ahead of the
	// last one back.
	g.gauge_out, g.gauge_id = true, 9
	g.gauge_sent = time.tick_add(loop.tick_now(), -(floor + left / 2))
	testing.expect(t, backlogged(b.c, left), "a gauge out past half of what was left did not shut the gate")
	g.gauge_sent = loop.tick_now()
	testing.expect(t, !backlogged(b.c, left), "a gauge just sent shut the gate on top of a quick one")
	g.gauge_out = false

	// It speaks for the queries asked up to when it went, and no later.
	asked := latest_asked(b.c)
	g.gauge_went = asked
	testing.expect(t, !backlogged(b.c, left), "a quick gauge did not clear a reply to a query asked as it went")
	g.gauge_went = time.tick_add(asked, -time.Millisecond)
	testing.expect(t, backlogged(b.c, left), "a quick gauge cleared a reply to a query asked after it went")
	g.gauge_went = asked

	// For every reply in the window, not the newest alone: a slow name asked
	// before it went, answered out of order behind replies to queries asked
	// since, clears none of them.
	window := g.asked
	for &a in g.asked {
		a = time.tick_add(asked, time.Millisecond)
	}
	g.asked[(g.next + PIPE_BACKLOG_SAMPLES - 1) % PIPE_BACKLOG_SAMPLES] = asked
	testing.expect(t, backlogged(b.c, left), "a quick gauge cleared replies to queries asked after it went on the strength of the newest")
	g.asked = window

	g.gauge_waited = left
	testing.expect(t, backlogged(b.c, left), "a slow gauge did not shut the gate")

	// None ever back is no verdict, whatever moment `gauge_went` holds.
	g.gauge_waited = 0
	testing.expect(t, pipe_gauge_quick(b.c, left), "a quick gauge back was no verdict")
	g.gauge_back = false
	testing.expect(t, !pipe_gauge_quick(b.c, left), "a gauge never back counted as a quick one")
}

/*
What `pipe_admit` asks of the query it lets on: a gauge when the newest reply
waited as a queue would make it and none is out or went within
`pipe_gauge_every`; none otherwise, nor on a reply from before a quiet spell.
A gauge that could not be written holds the next one back no longer.
*/
@(test)
test_a_slow_window_sends_one_gauge_at_a_time :: proc(t: ^testing.T) {
	left := time.Second
	b: Backlogged
	make_backlogged(&b, left)
	defer free_conn(b.c)
	c := b.c
	g := &c.backlog
	// Quick and long ago: open, and due for another.
	g.gauge_waited = 0
	g.gauge_sent = time.tick_add(loop.tick_now(), -pipe_gauge_every(c))
	w: Pipe_Waiter
	admitted, gauge := pipe_admit(c, &w, 7, left)
	testing.expect(t, admitted, "a slow window with a quick gauge turned a query away")
	testing.expect(t, gauge, "a slow window was not gauged")

	// Dated ahead, so no stall of the runner's makes the next one due.
	g.gauge_sent = time.tick_add(loop.tick_now(), time.Hour)
	admitted, gauge = pipe_admit(c, &w, 7, left)
	testing.expect(t, admitted && !gauge, "a gauge went out within pipe_gauge_every of the last")

	// A gauge out that long shuts the gate, and the probe let through takes no
	// second one with it. Another query is on the connection, reading for it.
	g.gauge_sent = time.tick_add(loop.tick_now(), -pipe_gauge_every(c))
	g.gauge_out = true
	other: Pipe_Waiter
	c.waiters[2] = &other
	delete_key(&c.waiters, 1)
	admitted, gauge = pipe_admit(c, &w, 7, left)
	testing.expect(t, admitted && !gauge, "a second gauge went out with one already on the connection")

	// The newest reply quick: nothing to gauge.
	g.gauge_out = false
	note_wait(c, 10 * time.Millisecond)
	admitted, gauge = pipe_admit(c, &w, 7, left)
	testing.expect(t, admitted && !gauge, "a connection answering quickly was gauged")

	// The newest reply slow is enough, before the whole window shows it.
	note_wait(c, left)
	testing.expect(t, !pipe_window_slow(c, left), "one slow reply after a quick one filled the window")
	admitted, gauge = pipe_admit(c, &w, 7, left)
	testing.expect(t, admitted && gauge, "a slow newest reply was not gauged")
	// Nor with no time left, when nothing would be refused on what it shows.
	admitted, gauge = pipe_admit(c, &w, 7, 0)
	testing.expect(t, admitted && !gauge, "a query with no time left took a gauge")

	gauge_id, taken := pipe_gauge_take(c)
	testing.expect(t, taken, "no ID could be had for a gauge")
	pipe_gauge_lost(c, taken, gauge_id)
	admitted, gauge = pipe_admit(c, &w, 7, left)
	testing.expect(t, !g.gauge_out, "a gauge that could not be written was taken as out")
	testing.expect(t, admitted && gauge, "a gauge that could not be written held the next one back")

	g.at = time.tick_add(loop.tick_now(), -c.timeout)
	admitted, gauge = pipe_admit(c, &w, 7, left)
	testing.expect(t, admitted, "a query after a quiet spell was turned away")
	testing.expect(t, !gauge, "a slow reply from before a quiet spell was gauged")
}

/*
A gauge's ID is no query's while it is out, and its reply is the gauge's: it
reaches no waiter, and is noted as what the gauge waited and in the window, but
not as the floor, which is the clients' quickest.
*/
@(test)
test_a_gauge_reply_is_the_gauges :: proc(t: ^testing.T) {
	c := new(Pipe_Conn)
	defer free_conn(c)
	c.timeout = time.Hour
	c.allocator = context.allocator
	c.waiters = make(map[u16]^Pipe_Waiter)
	c.backlog.gauge_out, c.backlog.gauge_id = true, 5
	c.backlog.gauge_sent = time.tick_add(loop.tick_now(), -200 * time.Millisecond)
	c.next_id = 5
	id, ok := pipe_take_id(c)
	testing.expect(t, ok, "no ID could be had")
	testing.expect_value(t, id, u16(6))

	// Answered quickly under the gauge's ID would be wrong for this query.
	asked := make([]u8, dns.HEADER_SIZE)
	defer delete(asked)
	asked[1] = 5
	w := Pipe_Waiter {
		query = asked,
		asked = loop.tick_now(),
	}
	c.waiters[5] = &w
	reply, made := gauge_reply(5)
	if !testing.expect(t, made, "no reply could be made") {
		return
	}
	pipe_deliver(c, reply)
	testing.expect(t, !w.done, "the gauge's reply was handed to a query")
	testing.expect(t, !c.backlog.gauge_out, "the gauge's reply did not bring it back")
	got := c.backlog.gauge_waited
	testing.expectf(t, got >= 200 * time.Millisecond && got < time.Hour, "the gauge was noted as waiting %v", got)
	newest := c.backlog.waited[(c.backlog.next + PIPE_BACKLOG_SAMPLES - 1) % PIPE_BACKLOG_SAMPLES]
	testing.expect_value(t, newest, got)
	testing.expect_value(t, c.backlog.floor, time.Duration(0))
	testing.expect(t, c.backlog.gauge_went == c.backlog.gauge_sent, "the gauge's verdict was not dated when it went")

	/*
	Anything else under its ID is not the gauge's: the late answer to a query
	that had the ID before, or no response at all. The gauge stays out for its
	own, and the message is nobody's, sampled as the whole timeout.
	*/
	went := c.backlog.gauge_went
	c.backlog.gauge_out, c.backlog.gauge_id = true, 6
	c.backlog.gauge_sent = time.tick_add(loop.tick_now(), -time.Minute)
	stale, stale_made := gauge_reply(6)
	if !testing.expect(t, stale_made, "no reply could be made") {
		return
	}
	// The question's type, after the header and the root's one byte.
	stale[dns.HEADER_SIZE + 2] = u8(dns.Type.A)
	query := make([]u8, dns.HEADER_SIZE)
	query[1] = 6
	for msg, i in ([][]u8{stale, query}) {
		pipe_deliver(c, msg)
		testing.expectf(t, c.backlog.gauge_out, "message %d under the gauge's ID took it off the connection", i)
		testing.expectf(t, c.backlog.gauge_went == went && c.backlog.gauge_waited == got, "message %d under the gauge's ID was a verdict on it", i)
		newest = c.backlog.waited[(c.backlog.next + PIPE_BACKLOG_SAMPLES - 1) % PIPE_BACKLOG_SAMPLES]
		testing.expectf(t, newest == c.timeout, "message %d under the gauge's ID was sampled as %v", i, newest)
	}

	// A response with no question is the gauge's own error from a server that
	// echoes none: it takes the gauge off, no verdict and no sample.
	next := c.backlog.next
	refused := make([]u8, dns.HEADER_SIZE)
	refused[1], refused[2], refused[3] = 6, 0x80, u8(dns.Rcode.Refused)
	pipe_deliver(c, refused)
	testing.expect(t, !c.backlog.gauge_out, "the gauge's question-less error left it out")
	testing.expect(t, c.backlog.gauge_went == went && c.backlog.gauge_waited == got, "the gauge's question-less error was a verdict on it")
	testing.expect_value(t, c.backlog.next, next)
}

/*
A path that is far away, or a server that is slow, waits as long with nobody
queued: the floor is that wait, and only what is above it is a queue.
*/
@(test)
test_a_long_round_trip_is_not_a_queue :: proc(t: ^testing.T) {
	b: Backlogged
	make_backlogged(&b, 600 * time.Millisecond, 600 * time.Millisecond)
	defer free_conn(b.c)
	testing.expect(t, !backlogged(b.c, time.Second), "a steady 600 ms round trip was taken for a queue")
}

/*
A shut gate lets one query through at a time, so a quick reply can open it
again: without one, a run of slow names would shut every quick query out for
as long as any of them was on the connection.
*/
@(test)
test_a_shut_gate_lets_one_probe_through :: proc(t: ^testing.T) {
	left := time.Second
	// Replies, and the last gauge, a gauge interval old: the next gauge is due.
	b: Backlogged
	make_backlogged(&b, PIPE_GAUGE_EVERY)
	defer free_conn(b.c)
	c := b.c

	// The probe from `make_backlogged` is still on it.
	w1, w2: Pipe_Waiter
	admitted, gauge := pipe_admit(c, &w1, 7, left)
	testing.expect(t, !admitted && !gauge, "a second query got past a shut gate with a probe on it")

	// The probe has gone, answered or not: the next query is the probe. Some
	// other query is still on the connection, reading for it.
	c.waiters[2] = &w2
	delete_key(&c.waiters, 1)
	// The gauge from `make_backlogged` went `PIPE_GAUGE_EVERY` ago, so the
	// probe takes the next one with it.
	admitted, gauge = pipe_admit(c, &w1, 7, left)
	testing.expect(t, admitted, "nothing was let through a shut gate with no probe on it")
	testing.expect(t, gauge, "the probe took no gauge with it")
	c.waiters[7] = &w1
	w3: Pipe_Waiter
	admitted, gauge = pipe_admit(c, &w3, 8, left)
	testing.expect(t, !admitted && !gauge, "two probes were let through at once")

	// Its answer came back quickly: the gate opens for everyone.
	delete_key(&c.waiters, 7)
	note_wait(c, 20 * time.Millisecond)
	admitted, gauge = pipe_admit(c, &w3, 8, left)
	testing.expect(t, admitted && !gauge, "a quick probe did not open the gate")
	c.waiters[8] = &w3
	w4: Pipe_Waiter
	admitted, gauge = pipe_admit(c, &w4, 9, left)
	testing.expect(t, admitted && !gauge, "an open gate held a query back behind a probe")
}

/*
A probe waits in its caller's frame, so once it has gone a later query can wait
at the same address, and with the counted IDs come round, under the same ID.
That query went on while the gate was open and is no probe: taking it for one
would hold the gate shut behind a query nobody let through to open it.
*/
@(test)
test_a_query_in_a_gone_probe_s_place_is_no_probe :: proc(t: ^testing.T) {
	left := time.Second
	// Replies, and the last gauge, a gauge interval old: the next gauge is due.
	b: Backlogged
	make_backlogged(&b, PIPE_GAUGE_EVERY)
	defer free_conn(b.c)
	c := b.c

	// The probe from `make_backlogged` has gone, and a later query waits in its
	// frame under its ID, 1.
	b.probe.asked = loop.tick_now()
	w: Pipe_Waiter
	admitted, gauge := pipe_admit(c, &w, 7, left)
	testing.expect(t, admitted, "a query in a gone probe's place, under its ID, was taken for the probe")
	// The probe takes the next gauge, as `test_a_shut_gate_lets_one_probe_through` has it.
	testing.expect(t, gauge, "the probe took no gauge with it")
}

/*
What a reply is sampled as. One for a caller still waiting has waited since it
was asked, and may lower the floor; one for a caller that gave up waited
longer than that caller had, which the connection's timeout stands for, and
says nothing about the floor.
*/
@(test)
test_a_reply_nobody_waits_for_counts_as_the_whole_timeout :: proc(t: ^testing.T) {
	c := new(Pipe_Conn)
	defer free_conn(c)
	c.timeout = 3 * time.Second
	c.allocator = context.allocator
	c.waiters = make(map[u16]^Pipe_Waiter)

	orphan := make([]u8, dns.HEADER_SIZE)
	orphan[0], orphan[1] = 0x12, 0x34
	pipe_deliver(c, orphan)
	newest := (c.backlog.next + PIPE_BACKLOG_SAMPLES - 1) % PIPE_BACKLOG_SAMPLES
	testing.expect_value(t, c.backlog.waited[newest], c.timeout)
	testing.expect_value(t, c.backlog.floor, time.Duration(0))

	// A reply that answers some other question, however quickly, sets no
	// floor: it is sampled, and the caller gets `Bad_Response`.
	asked := make([]u8, dns.HEADER_SIZE)
	defer delete(asked)
	asked[0], asked[1] = 0x00, 0x66
	wrong := Pipe_Waiter {
		query = asked,
		asked = loop.tick_now(),
	}
	c.waiters[0x66] = &wrong
	unanswered := make([]u8, dns.HEADER_SIZE)
	// No QR bit: not a response at all.
	unanswered[0], unanswered[1] = 0x00, 0x66
	pipe_deliver(c, unanswered)
	testing.expect_value(t, wrong.err, Error.Bad_Response)
	testing.expect_value(t, c.backlog.floor, time.Duration(0))

	asked[0], asked[1] = 0x00, 0x55
	w := Pipe_Waiter {
		query = asked,
		asked = time.tick_add(loop.tick_now(), -200 * time.Millisecond),
	}
	c.waiters[0x55] = &w
	mine := make([]u8, dns.HEADER_SIZE)
	mine[0], mine[1], mine[2] = 0x00, 0x55, 0x80
	pipe_deliver(c, mine)
	newest = (c.backlog.next + PIPE_BACKLOG_SAMPLES - 1) % PIPE_BACKLOG_SAMPLES
	got := c.backlog.waited[newest]
	testing.expectf(t, got >= 200 * time.Millisecond && got < c.timeout, "a waiter's reply was sampled as %v", got)
	testing.expect_value(t, c.backlog.floor, got)
	if w.reply != nil {
		delete(w.reply)
	}
}

/*
Turned away through the whole exchange without a byte written, and
without moving the upstream towards its cooldown: a congested path is not a
server that is down, and a `udp` member's datagram answers still arrive.
*/
@(test)
test_a_backlogged_connection_refuses_fast_and_does_not_park_the_upstream :: proc(t: ^testing.T) {
	u, uerr := make_upstream(
		config.Upstream_Spec{name = "backlogged", kind = .TCP, address = "127.0.0.1", port = 5353},
		0,
		30 * time.Second,
	)
	if !testing.expectf(t, uerr == .None, "cannot make the upstream: %v", uerr) {
		return
	}
	b: Backlogged
	make_backlogged(&b, time.Second)
	u.pipe = b.c
	defer {
		u.pipe = nil
		destroy(u)
		free_conn(b.c)
	}

	query := dns.Message {
		id       = 0x4242,
		question = []dns.Question{{name = "example.com.", type = .A, class = .IN}},
	}
	wire, _, enc := dns.encode_message(query, context.temp_allocator)
	if !testing.expectf(t, enc == .None, "cannot encode: %v", enc) {
		return
	}

	// `Backlogged` is itself the proof nothing was waited on: a query let on
	// would have written to a socket that is no descriptor and failed as an
	// I/O error, and one that waited would have timed out.
	for _ in 0 ..< 2 * FAILURE_THRESHOLD {
		_, err := exchange(u, wire, time.Second, context.temp_allocator)
		testing.expect_value(t, err, Error.Backlogged)
	}
	testing.expect(t, healthy(u), "refusals parked the upstream")
	testing.expect_value(t, stats_of(u).failure_kinds[.Backlogged], u64(2 * FAILURE_THRESHOLD))
	testing.expect_value(t, len(b.c.waiters), 1)
	free_all(context.temp_allocator)
}

/*
A gauge out a whole timeout on a connection someone is reading never came: the
queue it is in is longer than any query waits, or the server dropped it. It is
given up, says nothing either way, and the next one goes under another ID. Its
reply, if it comes, is no sample and no verdict.
*/
@(test)
test_a_gauge_out_a_whole_timeout_is_given_up :: proc(t: ^testing.T) {
	left := time.Second
	b: Backlogged
	make_backlogged(&b, left)
	defer free_conn(b.c)
	c := b.c
	c.allocator = context.allocator
	g := &c.backlog
	// Someone besides the probe is on it, so the gauge is not given up as unread.
	other: Pipe_Waiter
	c.waiters[2] = &other
	// The one back before it was quick, but went before the newest reply's
	// query was asked.
	g.gauge_waited = 0
	g.gauge_went = time.tick_add(latest_asked(c), -time.Millisecond)
	g.gauge_out, g.gauge_id = true, 40
	g.gauge_sent = time.tick_add(loop.tick_now(), -c.timeout)

	// The probe still out: the window decides, and shuts the gate.
	w: Pipe_Waiter
	admitted, gauge := pipe_admit(c, &w, 7, left)
	testing.expect(t, !admitted, "a gauge given up after a timeout opened the gate: the probe on it was passed over")
	testing.expect(t, !gauge, "a gauge went out with a query that did not")
	testing.expect(t, !g.gauge_out, "a gauge out a whole timeout was still taken as out")

	// The probe answered: the next query probes, and a gauge goes with it.
	delete_key(&c.waiters, 1)
	admitted, gauge = pipe_admit(c, &w, 7, left)
	testing.expect(t, admitted, "the next probe was refused")
	testing.expect(t, gauge, "a gauge given up kept the next one from going")

	gauge_id, taken := pipe_gauge_take(c)
	testing.expect(t, taken, "no ID could be had for the next gauge")
	testing.expect(t, gauge_id != 40, "the next gauge took the given-up one's ID")

	// The given-up gauge's reply is no sample and no verdict, whatever gauge
	// is out by then.
	next := g.next
	late, built := gauge_reply(40)
	if !testing.expect(t, built, "the late reply could not be built") {
		return
	}
	pipe_deliver(c, late)
	testing.expect_value(t, g.next, next)
	testing.expect_value(t, g.gauge_waited, 0)
	testing.expect(t, g.gauge_out, "the given-up gauge's reply was taken for the next one's")

	// Anything else under an ID nobody is on is sampled as the timeout.
	stray := make([]u8, dns.HEADER_SIZE)
	stray[1], stray[2] = 40, 0x80
	pipe_deliver(c, stray)
	testing.expect_value(t, g.next, (next + 1) % PIPE_BACKLOG_SAMPLES)
}

// The reply to a `PIPE_GAUGE` sent under `id`, in the allocator `pipe_deliver` frees it from.
@(private = "file")
gauge_reply :: proc(id: u16) -> (reply: []u8, ok: bool) {
	made, err := make([]u8, len(PIPE_GAUGE))
	if err != nil {
		return nil, false
	}
	gauge := PIPE_GAUGE
	copy(made, gauge[:])
	dns.set_id_in_place(made, id)
	made[2] |= 0x80
	return made, true
}

/*
The last caller off a connection leaves nobody to read the gauge out: it is
given up, so the next one may go, and says nothing either way. A shut gate
whose probe carried the gauge stays shut when the probe leaves on its own
reply, and a quick gauge back before it still speaks for the queries asked
before that one went, and only for them.
*/
@(test)
test_a_gauge_nobody_is_left_to_read_says_nothing :: proc(t: ^testing.T) {
	// Long enough that no stall of the runner's makes a gauge just sent slow.
	left := time.Minute
	b: Backlogged
	make_backlogged(&b, left)
	defer free_conn(b.c)
	c := b.c
	g := &c.backlog
	g.gauge_waited = 0
	g.gauge_went = time.tick_add(latest_asked(c), -time.Millisecond)
	g.gauge_out, g.gauge_id = true, 40
	g.gauge_sent = time.tick_add(loop.tick_now(), -left)

	// The probe's own reply read: it leaves, and nobody is on the connection.
	delete_key(&c.waiters, 1)
	b.probe.done = true
	testing.expect_value(t, pipe_wait(c, &b.probe, 1), Error.None)
	testing.expect(t, !g.gauge_out, "a gauge nobody is left to read was still taken as out")

	w: Pipe_Waiter
	admitted, gauge := pipe_admit(c, &w, 7, left)
	testing.expect(t, admitted, "the next probe was refused")
	testing.expect(t, gauge, "the next probe took no gauge")
	testing.expect(t, backlogged(c, left), "the gate opened when the probe that carried the gauge left")

	// A quick gauge that went once the newest reply's query was asked
	// outlasts one given up unread since.
	c.waiters[7] = &w
	g.gauge_went = latest_asked(c)
	g.gauge_out, g.gauge_id = true, 41
	g.gauge_sent = loop.tick_now()
	delete_key(&c.waiters, 7)
	w.done = true
	testing.expect_value(t, pipe_wait(c, &w, 7), Error.None)
	testing.expect(t, !g.gauge_out, "the second gauge nobody is left to read was still taken as out")
	testing.expect(t, !backlogged(c, left), "a gauge given up unread overturned a quick one")

	// But not a reply to a query asked after it went: the gauge given up might
	// have been held up by the same queue.
	g.asked[(g.next + PIPE_BACKLOG_SAMPLES - 1) % PIPE_BACKLOG_SAMPLES] = time.tick_add(latest_asked(c), time.Millisecond)
	testing.expect(t, backlogged(c, left), "a quick gauge cleared a reply to a query asked after it went")
}

/*
A reply that comes after its caller gave up is dated by the latest query given
up on, not by the whole timeout: a caller with less than that left asked later
than the timeout says, and a quick gauge that went before then speaks for it no
more than for any other query asked after it went.
*/
@(test)
test_a_reply_nobody_waits_for_is_dated_by_the_query_given_up :: proc(t: ^testing.T) {
	left := time.Minute
	b: Backlogged
	make_backlogged(&b, left)
	defer free_conn(b.c)
	c := b.c
	c.allocator = context.allocator
	g := &c.backlog
	g.gauge_waited = 0
	g.gauge_went = time.tick_add(loop.tick_now(), -left)

	// A caller asked after the gauge went, with a sliver of its deadline left.
	w: Pipe_Waiter
	w.asked = time.tick_add(g.gauge_went, time.Millisecond)
	w.deadline = loop.tick_now()
	c.waiters[50] = &w
	testing.expect_value(t, pipe_wait(c, &w, 50), Error.Timeout)
	testing.expect(t, g.given_up_asked == w.asked, "the query given up on was not dated")

	// Its reply comes for nobody: a sample, dated after the gauge went.
	next := g.next
	late := make([]u8, dns.HEADER_SIZE)
	late[1], late[2] = 50, 0x80
	pipe_deliver(c, late)
	testing.expect_value(t, g.next, (next + 1) % PIPE_BACKLOG_SAMPLES)
	testing.expect(t, backlogged(c, left), "a quick gauge cleared a reply to a query asked after it went")

	// A gauge that went once that query was asked speaks for it.
	g.gauge_went = w.asked
	testing.expect(t, !backlogged(c, left), "a quick gauge did not clear a reply to a query asked before it went")

	// A caller cancelled at shutdown gives up on its query too.
	l, made := loop.make_loop()
	if !testing.expect(t, made, "no loop") {
		return
	}
	th := loop.spawn_thread(l, loop.run, context)
	defer {
		loop.stop(l)
		thread.join(th)
		thread.destroy(th)
		loop.destroy(l)
	}
	Cancelled :: struct {
		c:    ^Pipe_Conn,
		w:    Pipe_Waiter,
		err:  Error,
		done: sync.Sema,
	}
	k := Cancelled {
		c = c,
	}
	k.w.asked = time.tick_add(w.asked, time.Millisecond)
	k.w.deadline = time.tick_add(loop.tick_now(), time.Hour)
	c.waiters[51] = &k.w
	loop.cancel_all(l)
	_, spawned := loop.spawn(l, proc(data: rawptr) {
		k := (^Cancelled)(data)
		k.err = pipe_wait(k.c, &k.w, 51)
		sync.sema_post(&k.done)
	}, &k)
	if !testing.expect(t, spawned, "cannot spawn the caller") {
		return
	}
	if !testing.expect(t, sync.sema_wait_with_timeout(&k.done, 5 * time.Second), "the cancelled caller did not leave") {
		return
	}
	testing.expect_value(t, k.err, Error.Timeout)
	testing.expect(t, g.given_up_asked == k.w.asked, "the query a cancelled caller gave up on was not dated")

	// One asked earlier given up since leaves the latest in place.
	e: Pipe_Waiter
	e.asked, e.deadline = w.asked, loop.tick_now()
	c.waiters[52] = &e
	testing.expect_value(t, pipe_wait(c, &e, 52), Error.Timeout)
	testing.expect(t, g.given_up_asked == k.w.asked, "a query asked earlier, given up later, dated the replies nobody waits for earlier")
}

/*
A gauge goes out in its query's write, framed right behind it (RFC 7766 section
8): it takes no write turn of its own, so it holds up neither its caller nor
the writers queued behind it.
*/
@(test)
test_a_gauge_goes_out_in_its_querys_write :: proc(t: ^testing.T) {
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
		config.Upstream_Spec{name = "gauged", kind = .TCP, address = "127.0.0.1", port = bound.port},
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
	peer, _, aerr := net.accept_tcp(listener)
	if !testing.expectf(t, aerr == nil, "cannot accept: %v", aerr) {
		return
	}
	defer net.close(peer)
	if serr := net.set_option(peer, .Receive_Timeout, 5 * time.Second); !testing.expectf(t, serr == nil, "cannot bound the peer's reads: %v", serr) {
		return
	}

	query: [dns.HEADER_SIZE]u8
	query[1] = 7
	gauge := PIPE_GAUGE
	dns.set_id_in_place(gauge[:], 8)
	werr := pipe_write(c, query[:], time.tick_add(loop.tick_now(), 5 * time.Second), behind = gauge[:])
	if !testing.expectf(t, werr == .None, "the write failed: %v", werr) {
		return
	}

	want: [2 + dns.HEADER_SIZE + 2 + len(PIPE_GAUGE)]u8
	copy(want[:], frame_tcp(query[:]))
	copy(want[2 + dns.HEADER_SIZE:], frame_tcp(gauge[:]))
	got: [len(want)]u8
	n := 0
	for n < len(got) {
		read, rerr := net.recv_tcp(peer, got[n:])
		if !testing.expectf(t, rerr == nil && read > 0, "the peer read %d bytes, then %v", n, rerr) {
			return
		}
		n += read
	}
	testing.expect_value(t, got, want)
}

/*
A gauge speaks only for the queries asked before it went, so under a timeout
short enough that a slow name is back within `PIPE_GAUGE_EVERY`, gauges go
every quarter of the timeout instead: the next is back before a slow name
asked after the last one is.
*/
@(test)
test_a_short_timeout_is_gauged_more_often :: proc(t: ^testing.T) {
	left := time.Second
	b: Backlogged
	make_backlogged(&b, left)
	defer free_conn(b.c)
	c := b.c
	c.timeout = time.Second
	g := &c.backlog
	// Dated ahead, so no stall of the runner's ages the window out.
	g.at = time.tick_add(loop.tick_now(), time.Hour)
	g.gauge_sent = time.tick_add(loop.tick_now(), -c.timeout / 4)
	// The probe from `make_backlogged` answered, so this query probes.
	delete_key(&c.waiters, 1)
	w: Pipe_Waiter
	admitted, gauge := pipe_admit(c, &w, 7, left)
	testing.expect(t, admitted, "the probe was refused")
	testing.expect(t, gauge, "no gauge went a quarter of a one-second timeout after the last")

	c.timeout = time.Hour
	testing.expect_value(t, pipe_gauge_every(c), PIPE_GAUGE_EVERY)
}

/*
A history older than the monotonic clock, which starts at boot: on a machine up
for less than a fixture backdates its samples, every tick in it is below zero.
The CI runners booted for a job are such machines. Nothing here may read the
zero tick as "none": a query given up on before it is the latest given up on,
and a gauge back from before it, or from it, is a verdict.
*/
@(test)
test_a_history_older_than_the_clock_is_read_as_any_other :: proc(t: ^testing.T) {
	left := time.Minute
	b: Backlogged
	make_backlogged(&b, left)
	defer free_conn(b.c)
	c := b.c
	g := &c.backlog
	before := time.Tick{_nsec = -i64(time.Second)}

	w: Pipe_Waiter
	w.asked = before
	pipe_note_gave_up(c, &w)
	testing.expect(t, g.given_up && g.given_up_asked == before, "a query given up on before the clock began was not dated")
	earlier := Pipe_Waiter{asked = time.tick_add(before, -time.Second)}
	pipe_note_gave_up(c, &earlier)
	testing.expect(t, g.given_up_asked == before, "a query asked earlier dated the given-up queries earlier")

	// A quick gauge that went before the clock began, and every sample's query
	// asked no later: it clears them.
	testing.expect(t, pipe_window_slow(c, left), "the window was not slow, so no gauge was asked for a verdict")
	for &asked in g.asked {
		asked = time.tick_add(before, -time.Millisecond)
	}
	g.gauge_out, g.gauge_waited, g.gauge_went = false, 0, before
	testing.expect(t, pipe_window_slow(c, left), "the window was not slow, so no gauge was asked for a verdict")
	testing.expect(t, !backlogged(c, left), "a quick gauge back from before the clock began was no verdict")
	// One that went the moment it began is as much a verdict.
	for &asked in g.asked {
		asked = time.Tick{_nsec = -i64(time.Millisecond)}
	}
	g.gauge_went = {}
	testing.expect(t, !backlogged(c, left), "a quick gauge back from the moment the clock began was no verdict")
}
