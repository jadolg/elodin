package server

import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import "elodin:loop"
import "elodin:testkit"

/*
The connection limit is `len(entries) - permanent`, so `permanent` has to keep
meaning what it says for as long as the manager runs.

Then how that limit is shared out. `max_connections` is one budget for the whole
server and nothing else counts connections per client - the rate limiter charges
queries, so connections opened and left idle are free - so without a per-prefix
share one client may hold every slot there is.
*/

@(private = "file")
returns_immediately :: proc(data: rawptr) {}

// Every connection spawned on one `Held` runs until `release` wakes them all.
@(private = "file")
Held :: struct {
	go: sync.One_Shot_Event,
}

@(private = "file")
holds_until_released :: proc(data: rawptr) {
	sync.one_shot_event_wait(&(^Held)(data).go)
}

@(private = "file")
release :: proc(h: ^Held) {
	sync.one_shot_event_signal(&h.go)
}

// The active count once it reaches `want`, or as it stands after two seconds.
@(private = "file")
wait_for_active :: proc(cm: ^Conn_Manager, want: int) -> int {
	Active :: struct {
		cm:   ^Conn_Manager,
		want: int,
	}
	a := Active{cm, want}
	_ = testkit.wait_until(&a, proc(a: ^Active) -> bool { // lint:allow the caller asserts the count returned
			return active_connections(a.cm) == a.want
		}, 2 * time.Second)
	return active_connections(cm)
}

/*
A listener loop that leaves takes itself off the permanent tally too.

The loops are excluded from the connection limit by being counted separately
and subtracted, so an entry that left the table without moving that count would
leave the subtraction against a number that no longer describes anything: the
total goes negative, and the limit stops holding for as many connections as there
were loops.
*/
@(test)
test_a_permanent_entry_leaving_keeps_the_count_honest :: proc(t: ^testing.T) {
	cm: Conn_Manager
	// No per-prefix share, which is this case's subject: the total limit alone.
	conn_manager_init(&cm, 1, 0)
	defer conn_manager_shutdown(&cm)

	// A listener loop, as `arm_udp` and `arm_stream_listener` register one,
	// that then finishes - which is what shutdown does to all of them.
	testing.expect_value(t, conn_spawn(&cm, nil, returns_immediately, counted = false), Spawn_Result.Started)
	testing.expect_value(t, wait_for_active(&cm, 0), 0)

	// With the tally corrected, the one slot the limit allows is still one slot.
	held := Held{}
	defer release(&held)
	testing.expect_value(t, conn_spawn(&cm, &held, holds_until_released), Spawn_Result.Started)
	testing.expect_value(t, active_connections(&cm), 1)
	/*
	And the refusal says which of the two it was.

	`Limit_Reached` and `Spawn_Failed` ask an operator for opposite things -
	raise the limit, or find out what stopped the OS mapping this process a
	fiber's stack - so the accept loop counts and reports them apart. A boolean could
	not tell them apart, and named `max_connections` for both.
	*/
	testing.expect_value(t, conn_spawn(&cm, &held, holds_until_released), Spawn_Result.Limit_Reached)
}

/*
One client must not be able to hold every slot in the table.

`max_connections` alone bounds how many connections exist and not whose they
are, so without a share one source address could hold all 512, and they would be
512 the rest of the network could not have. The limiter does not reach it
either - what it charges is opening a connection and the queries asked over it,
both of them rates a client can stay inside while never letting go - so a client
that opens connections slowly and sits there is, to every counter this server
keeps, several well-behaved clients.

Two slots each out of four, so the case can tell a share being full from the
table being full: the third connection from the flooded /24 is refused with half
the table still free, and the bystander in the next /24 along is served out of
it. A cap that had been checked against the total instead would let the third one
through, and one that had refused everybody past two would fail the last line.
*/
@(test)
test_one_prefix_cannot_hold_every_slot :: proc(t: ^testing.T) {
	cm: Conn_Manager
	conn_manager_init(&cm, 4, 2)
	defer conn_manager_shutdown(&cm)

	held := Held{}
	defer release(&held)

	// Two addresses in one /24 and one in the next, which is the granularity
	// `client_prefix` reads a client at - so the first two are the same client
	// here however different they look.
	flood := client_prefix(net.IP4_Address{192, 0, 2, 1})
	flood_again := client_prefix(net.IP4_Address{192, 0, 2, 200})
	bystander := client_prefix(net.IP4_Address{192, 0, 3, 1})

	testing.expect_value(t, conn_spawn(&cm, &held, holds_until_released, flood), Spawn_Result.Started)
	testing.expect_value(t, conn_spawn(&cm, &held, holds_until_released, flood_again), Spawn_Result.Started)
	testing.expect_value(
		t,
		conn_spawn(&cm, &held, holds_until_released, flood),
		Spawn_Result.Prefix_Limit_Reached,
	)
	testing.expect_value(t, conn_spawn(&cm, &held, holds_until_released, bystander), Spawn_Result.Started)
	// Three of four taken, so the refusal above was not the table running out.
	testing.expect_value(t, active_connections(&cm), 3)
}

/*
The same for IPv6, where the client is a /64.

Worth its own case rather than trusting the v4 one: the two arms of
`client_prefix` are separate code, and a /64 read as a /128 would make every
address in a client's own network a client of its own - which is the granularity
an attacker with a routed prefix picks addresses within, and so the granularity
at which a cap is not a cap.
*/
@(test)
test_the_prefix_share_holds_for_v6_too :: proc(t: ^testing.T) {
	cm: Conn_Manager
	conn_manager_init(&cm, 4, 1)
	defer conn_manager_shutdown(&cm)

	held := Held{}
	defer release(&held)

	// 2001:db8::1 and 2001:db8::dead:beef, which differ below the /64 and are
	// therefore one client; then 2001:db8:0:1::1, which is the next /64 along.
	client := client_prefix(net.IP6_Address{0x2001, 0x0db8, 0, 0, 0, 0, 0, 1})
	same_64 := client_prefix(net.IP6_Address{0x2001, 0x0db8, 0, 0, 0, 0, 0xdead, 0xbeef})
	next_64 := client_prefix(net.IP6_Address{0x2001, 0x0db8, 0, 1, 0, 0, 0, 1})

	testing.expect_value(t, conn_spawn(&cm, &held, holds_until_released, client), Spawn_Result.Started)
	testing.expect_value(
		t,
		conn_spawn(&cm, &held, holds_until_released, same_64),
		Spawn_Result.Prefix_Limit_Reached,
	)
	testing.expect_value(t, conn_spawn(&cm, &held, holds_until_released, next_64), Spawn_Result.Started)
}

/*
A connection that ends gives its client's share back.

The share is counted off the connection table (`prefix_conns_locked`) rather
than kept in a table beside it, which is what makes this true by construction:
the `conn_entry_remove_locked` that returns the slot returns the share, and
there is no second place for the two to disagree. A count that was incremented
on accept and decremented at the far end of a connection handler would be one
refusal away from leaking a share permanently - and a leaked share is a client
this server refuses for the rest of its uptime, on the strength of connections
that ended.
*/
@(test)
test_a_finished_connection_gives_its_share_back :: proc(t: ^testing.T) {
	cm: Conn_Manager
	conn_manager_init(&cm, 4, 1)
	defer conn_manager_shutdown(&cm)

	client := client_prefix(net.IP4_Address{192, 0, 2, 1})
	testing.expect_value(t, conn_spawn(&cm, nil, returns_immediately, client), Spawn_Result.Started)
	testing.expect_value(t, wait_for_active(&cm, 0), 0)

	held := Held{}
	defer release(&held)
	testing.expect_value(t, conn_spawn(&cm, &held, holds_until_released, client), Spawn_Result.Started)
}

/*
A full table is reported as a full table, whoever filled it.

Both refusals can be true of the same connection - the table is full, and this
prefix was not entitled to the slot it wanted anyway - and the two send an
operator to different settings. The total is the one to name there: it is a fact
about the server rather than about the client, and it is what would have to be
raised before the next connection from *anywhere* could be served. Reported the
other way round, an operator would raise the per-prefix share and watch nothing
change.
*/
@(test)
test_a_full_table_is_not_blamed_on_the_client :: proc(t: ^testing.T) {
	cm: Conn_Manager
	conn_manager_init(&cm, 2, 2)
	defer conn_manager_shutdown(&cm)

	held := Held{}
	defer release(&held)

	client := client_prefix(net.IP4_Address{192, 0, 2, 1})
	testing.expect_value(t, conn_spawn(&cm, &held, holds_until_released, client), Spawn_Result.Started)
	testing.expect_value(t, conn_spawn(&cm, &held, holds_until_released, client), Spawn_Result.Started)
	testing.expect_value(t, conn_spawn(&cm, &held, holds_until_released, client), Spawn_Result.Limit_Reached)
}

/*
No share configured lets one client take the whole table.

`max_connections_per_prefix` at or above `max_connections` is stored as no cap,
which an operator asks for by saying so - a resolver serving one large NAT, where
every client is one prefix, and where a share would be the outage rather than the
defence. It has to keep working: one client taking the whole table is a bad
default, not a state to make unreachable.
*/
@(test)
test_no_share_lets_one_client_have_the_table :: proc(t: ^testing.T) {
	cm: Conn_Manager
	conn_manager_init(&cm, 3, 0)
	defer conn_manager_shutdown(&cm)

	held := Held{}
	defer release(&held)

	client := client_prefix(net.IP4_Address{192, 0, 2, 1})
	for i in 0 ..< 3 {
		testing.expectf(
			t,
			conn_spawn(&cm, &held, holds_until_released, client) == .Started,
			"connection %d from one prefix was refused with no share configured",
			i + 1,
		)
	}
	testing.expect_value(t, conn_spawn(&cm, &held, holds_until_released, client), Spawn_Result.Limit_Reached)
}

/*
The server's own loops are nobody's client.

They are already outside the total - `permanent` is subtracted from it - and they
have to be outside the shares too. Counted as a client, the accept loops and the
UDP reader would spend the share of whichever prefix the zero value collides
with, which is every client whose address neither arm of `client_prefix`
recognises: a share of one would then be spent before the first connection
arrived.
*/
@(test)
test_the_listener_loops_spend_nobodys_share :: proc(t: ^testing.T) {
	cm: Conn_Manager
	conn_manager_init(&cm, 4, 1)
	defer conn_manager_shutdown(&cm)

	held := Held{}
	defer release(&held)

	testing.expect_value(
		t,
		conn_spawn(&cm, &held, holds_until_released, counted = false),
		Spawn_Result.Started,
	)
	client := client_prefix(net.IP4_Address{192, 0, 2, 1})
	testing.expect_value(t, conn_spawn(&cm, &held, holds_until_released, client), Spawn_Result.Started)
}

/*
Shutdown is final: a spawn after it starts nothing.

An accept loop reads `stop` before it blocks, not after the accept returns, so a
connection accepted as shutdown begins reaches `conn_spawn` once
`conn_manager_shutdown` has started. A thread started then would land in a table
nothing drains again and outlive the `Stream_Context` `destroy_listeners` frees
under it. The permanent tally goes with the loops it counts, or
`active_connections` reads negative.
*/
@(test)
test_spawn_after_shutdown_is_refused :: proc(t: ^testing.T) {
	cm: Conn_Manager
	conn_manager_init(&cm, 4, 0)

	// A listener loop, registered the way `arm_udp` and `arm_stream_listener` do.
	listener := Held{}
	testing.expect_value(t, conn_spawn(&cm, &listener, holds_until_released, counted = false), Spawn_Result.Started)

	release(&listener)
	conn_manager_shutdown(&cm)
	testing.expect_value(t, active_connections(&cm), 0)

	// An accept that returned just before the shutdown now asks for a thread.
	late := Held{}
	res := conn_spawn(&cm, &late, holds_until_released)
	testing.expectf(
		t,
		res == .Stopped,
		"conn_spawn returned %v after conn_manager_shutdown; nothing will ever join that thread",
		res,
	)
	testing.expect(t, len(cm.entries) == 0, "the late thread was tracked in a table nobody will drain")
	// So are the server's own loops: nothing joins them either.
	testing.expect_value(t, conn_spawn(&cm, &late, holds_until_released, counted = false), Spawn_Result.Stopped)
	testing.expect_value(t, active_connections(&cm), 0)
	// Released before the second shutdown rather than deferred past it, so a
	// late thread that did start fails the case instead of hanging the join.
	release(&late)
	conn_manager_shutdown(&cm)
}

// Shutdown started on a thread of its own, returned once it has marked the
// manager stopped, so the caller can look at the table while it waits.
// `stopped` is false if it had not within two seconds, and `shutdown` nil, with
// the test failed, where the thread could not be started.
@(private = "file")
start_shutdown :: proc(t: ^testing.T, cm: ^Conn_Manager) -> (shutdown: ^thread.Thread, stopped: bool) {
	shutdown = thread.create_and_start_with_poly_data(cm, conn_manager_shutdown)
	if !testing.expect(t, shutdown != nil, "cannot start the shutdown") {
		return nil, false
	}
	stopped = testkit.wait_until(cm, proc(cm: ^Conn_Manager) -> bool {
			sync.mutex_lock(&cm.mu)
			defer sync.mutex_unlock(&cm.mu)
			return cm.stopped
		}, 2 * time.Second)
	return
}

// Wait for the shutdown `start_shutdown` began, or run it here where its thread
// did not start, so every connection thread on `cm` is joined either way.
@(private = "file")
finish_shutdown :: proc(cm: ^Conn_Manager, shutdown: ^thread.Thread) {
	if shutdown == nil {
		conn_manager_shutdown(cm)
		return
	}
	thread.join(shutdown)
	thread.destroy(shutdown)
}

/*
The gauge counts the connections the shutdown is still waiting on.

`stop_metrics` keeps the endpoint open through `conn_manager_shutdown` so that an
operator can watch `elodin_connections_active` fall to zero. A connection being
joined is still open, so it is still counted, and a loop already gone is not.
*/
@(test)
test_a_connection_being_joined_is_still_counted :: proc(t: ^testing.T) {
	cm: Conn_Manager
	conn_manager_init(&cm, 4, 0)

	listener: Held
	release(&listener)
	testing.expect_value(t, conn_spawn(&cm, &listener, holds_until_released, counted = false), Spawn_Result.Started)
	client := Held{}
	testing.expect_value(t, conn_spawn(&cm, &client, holds_until_released), Spawn_Result.Started)

	shutdown, stopped := start_shutdown(t, &cm)
	testing.expect(t, stopped, "the shutdown never marked the manager stopped")
	testing.expect_value(t, active_connections(&cm), 1)

	release(&client)
	finish_shutdown(&cm, shutdown)
	testing.expect_value(t, active_connections(&cm), 0)
}

/*
A connection that closes during shutdown stops being counted then, not when the
ones before it have been joined.

Two clients held open, the older released first: a shutdown joining one thread at
a time, newest first, would sit on the newer one with the older finished behind it, and the
gauge would go on counting a connection that is gone for up to
`client_timeout`.
*/
@(test)
test_a_connection_closed_during_shutdown_is_not_counted :: proc(t: ^testing.T) {
	cm: Conn_Manager
	conn_manager_init(&cm, 4, 0)

	older := Held{}
	newer := Held{}
	testing.expect_value(t, conn_spawn(&cm, &older, holds_until_released), Spawn_Result.Started)
	testing.expect_value(t, conn_spawn(&cm, &newer, holds_until_released), Spawn_Result.Started)

	shutdown, stopped := start_shutdown(t, &cm)
	testing.expect(t, stopped, "the shutdown never marked the manager stopped")
	release(&older)
	testing.expect_value(t, wait_for_active(&cm, 1), 1)

	release(&newer)
	finish_shutdown(&cm, shutdown)
	testing.expect_value(t, active_connections(&cm), 0)
}

/*
Stopping the listener loops cancels them where they wait.

A read or accept loop on an event loop waits as long as its socket's timeout
allows, and its socket cannot be closed under it - a descriptor closed under a
waiting fiber is a number the next socket may be given while the fiber still
holds it. So the stop cancels the loop's fiber, which ends its wait at once, and
returns once the permanent entries are gone. The fiber here waits for an hour;
the bound on the wait below only ends a failing run.
*/
@(test)
test_stopping_the_listener_loops_cancels_them :: proc(t: ^testing.T) {
	tl: Test_Loop
	if !testing.expect(t, start_test_loop(&tl), "no loop") {
		return
	}
	cm: Conn_Manager
	conn_manager_init(&cm, 4, 0)
	Parked :: struct {
		parked:   loop.Sema,
		finished: bool,
	}
	p: Parked
	started := conn_spawn(&cm, &p, proc(data: rawptr) {
		p := (^Parked)(data)
		loop.sema_post(&p.parked)
		_ = loop.sleep(time.Hour)
		sync.atomic_store(&p.finished, true)
	}, counted = false, on = tl.loops[0])
	testing.expect_value(t, started, Spawn_Result.Started)
	testing.expect(t, loop.sema_wait_with_timeout(&p.parked, 5 * time.Second), "the loop fiber never ran")

	Stop :: struct {
		cm:   ^Conn_Manager,
		done: sync.Sema,
	}
	st := Stop {
		cm = &cm,
	}
	stopper := thread.create_and_start_with_poly_data(&st, proc(st: ^Stop) {
		conn_manager_stop_permanent(st.cm)
		sync.sema_post(&st.done)
	})
	if !testing.expect(t, stopper != nil, "cannot start the stopper") {
		// Done here instead, so the fiber, the manager and the loop end with
		// the case.
		conn_manager_stop_permanent(&cm)
		conn_manager_shutdown(&cm)
		stop_test_loop(&tl)
		return
	}
	// On a failure the loop is not stopped, the manager not shut down and the
	// stopper not joined: each waits for the parked fiber, which is what failed
	// to end, and the case would hang for its hour instead of failing.
	if !testing.expect(t, sync.sema_wait_with_timeout(&st.done, 5 * time.Second), "the listener loop was not cancelled") {
		return
	}
	thread.join(stopper)
	thread.destroy(stopper)
	testing.expect(t, sync.atomic_load(&p.finished), "the loop fiber never returned")
	conn_manager_shutdown(&cm)
	stop_test_loop(&tl)
}

/*
A spawn whose entry, or the table's room for it, cannot be had is refused as
`Spawn_Failed` with nothing listed, and the next spawn, with room, starts: a
table left holding an entry it could not list would count a connection that
does not exist, or trip on it when another leaves.
*/
@(test)
test_a_spawn_without_memory_is_refused_and_lists_nothing :: proc(t: ^testing.T) {
	cm: Conn_Manager
	conn_manager_init(&cm, 4, 0)
	defer conn_manager_shutdown(&cm)

	// The entry itself refused.
	entry := testkit.Fail_Nth{backing = context.allocator, fail_at = 1, fail_for = 1}
	refused: Spawn_Result
	{
		context.allocator = testkit.fail_nth(&entry)
		refused = conn_spawn(&cm, nil, returns_immediately)
	}
	testing.expect_value(t, refused, Spawn_Result.Spawn_Failed)
	testing.expect(t, entry.seen >= 1, "premise: the entry's allocation was refused")

	// The table's room refused: emptied of its reserve, so the spawn must grow it.
	room := testkit.Fail_Nth{backing = context.allocator, fail_at = 1, fail_for = 1}
	delete(cm.entries)
	cm.entries = make([dynamic]^Conn_Entry, 0, 0, testkit.fail_nth(&room))
	testing.expect_value(t, conn_spawn(&cm, nil, returns_immediately), Spawn_Result.Spawn_Failed)
	testing.expect(t, room.seen >= 1, "premise: the table's growth was refused")
	testing.expect_value(t, active_connections(&cm), 0)

	// With room, the same spawn starts and is listed until it leaves.
	testing.expect_value(t, conn_spawn(&cm, nil, returns_immediately), Spawn_Result.Started)
	testing.expect_value(t, wait_for_active(&cm, 0), 0)
}
