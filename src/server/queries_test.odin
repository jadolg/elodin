package server

import "base:runtime"
import "core:testing"
import "elodin:config"
import "elodin:loop"

// Several times the scratch's first block, so the arena has grown by the time
// the answer is moved off it, and two within `STREAM_MAX_ANSWER_BYTES`.
@(private = "file")
OFF_SCRATCH_PART :: 48 * 1024

@(private = "file")
Off_Scratch_Run :: struct {
	server:   ^Server,
	owned:    []u8,
	waiting:  int,
	moved:    Off_Scratch,
	// What the fiber's scratch still held once the answer was moved off it, and
	// whether the parts read back intact after it was used again.
	in_use:   int,
	intact:   bool,
}

// What the running fiber's scratch holds: bytes in the ordinary build, blocks
// under `SCRATCH_DEBUG`, where every allocation is a block.
@(private = "file")
scratch_in_use :: proc() -> int {
	scratch := cast(^loop.Scratch)context.temp_allocator.data
	when loop.SCRATCH_DEBUG {
		return len(scratch.blocks)
	} else {
		return int(scratch.arena.total_used)
	}
}

@(private = "file")
off_scratch_job :: proc(data: rawptr) {
	r := cast(^Off_Scratch_Run)data
	body := make([]u8, OFF_SCRATCH_PART, context.temp_allocator)
	header := make([]u8, OFF_SCRATCH_PART, context.temp_allocator)
	for i in 0 ..< OFF_SCRATCH_PART {
		body[i] = 'b'
		header[i] = 'h'
	}
	r.owned, r.moved = answer_off_scratch(r.server, &r.waiting, &body, &header)
	if r.moved != .Moved {
		return
	}
	r.in_use = scratch_in_use()
	// Whatever the scratch hands out next is where the parts were.
	clobber := make([]u8, 2 * OFF_SCRATCH_PART, context.temp_allocator)
	for &b in clobber {
		b = 'x'
	}
	r.intact = len(body) == OFF_SCRATCH_PART && len(header) == OFF_SCRATCH_PART
	for i in 0 ..< min(len(body), len(header)) {
		if body[i] != 'b' || header[i] != 'h' {
			r.intact = false
		}
	}
}

/*
An answer moved off its fiber's scratch leaves the scratch empty, and reads the
same after the scratch is used again (#792).

A built answer that waits on its client holds a fiber for as long as the client
likes, and a fiber's scratch is everything it took to work the answer out - up
to the decoded answers of a heavy request. Moved, the wait holds the answer
alone.
*/
@(test)
test_an_answer_off_scratch_leaves_the_scratch_empty :: proc(t: ^testing.T) {
	// Allocated on the fiber, freed here.
	context.allocator = runtime.heap_allocator()
	tl: Test_Loop
	if !testing.expect(t, start_test_loop(&tl), "no loop") {
		return
	}
	cfg := config.default_config()
	s := Server {
		cfg = &cfg,
	}
	r := Off_Scratch_Run {
		server = &s,
	}
	_, started := loop.spawn(tl.loops[0], off_scratch_job, &r)
	stop_test_loop(&tl)
	defer delete(r.owned)
	if !testing.expect(t, started, "the fiber did not start") || !testing.expectf(t, r.moved == .Moved, "the answer was not moved: %v", r.moved) {
		return
	}
	testing.expectf(t, r.in_use == 0, "the scratch still holds %d once the answer is off it", r.in_use)
	testing.expect(t, r.intact, "the answer changed when the scratch was used again")
	testing.expect_value(t, len(r.owned), 2 * OFF_SCRATCH_PART)
	// Charged to the connection until the caller takes it back off.
	testing.expect_value(t, r.waiting, 2 * OFF_SCRATCH_PART)
}

@(private = "file")
Budget_Run :: struct {
	server:  ^Server,
	waiting: int,
	// The answer to move.
	size:    int,
	moved:   Off_Scratch,
	owned:   []u8,
	// Whether the part still pointed at the scratch, and the scratch still held it.
	kept:    bool,
}

@(private = "file")
over_budget_job :: proc(data: rawptr) {
	r := cast(^Budget_Run)data
	part := make([]u8, r.size, context.temp_allocator)
	before := raw_data(part)
	r.owned, r.moved = answer_off_scratch(r.server, &r.waiting, &part)
	r.kept = raw_data(part) == before && scratch_in_use() > 0
}

/*
An answer that would take its connection past `STREAM_MAX_ANSWER_BYTES` waiting
on the client, on a server whose `answer_pool` is full, is not moved, charged or
freed; one that brings it exactly to the bound is, and so is the second of two
of the largest copies an answer comes to.
*/
@(test)
test_an_answer_past_the_connection_budget_is_not_moved :: proc(t: ^testing.T) {
	context.allocator = runtime.heap_allocator()
	cfg := config.default_config()
	cfg.server.max_pending = 1
	s := Server {
		cfg         = &cfg,
		answer_pool = MAX_ANSWER_COPY,
	}
	runs := [3]Budget_Run {
		{server = &s, waiting = STREAM_MAX_ANSWER_BYTES - 1, size = 2},
		{server = &s, waiting = STREAM_MAX_ANSWER_BYTES - 2, size = 2},
		// One of the largest copies already waiting, and a second.
		{server = &s, waiting = MAX_ANSWER_COPY, size = MAX_ANSWER_COPY},
	}
	tl: Test_Loop
	if !testing.expect(t, start_test_loop(&tl), "no loop") {
		return
	}
	started := 0
	for &run in runs {
		if _, ok := loop.spawn(tl.loops[0], over_budget_job, &run); ok {
			started += 1
		}
	}
	stop_test_loop(&tl)
	defer delete(runs[1].owned)
	if !testing.expect_value(t, started, len(runs)) {
		return
	}
	defer delete(runs[2].owned)
	over, fits, largest := runs[0], runs[1], runs[2]
	testing.expect_value(t, over.moved, Off_Scratch.Over_Budget)
	testing.expect_value(t, over.waiting, STREAM_MAX_ANSWER_BYTES - 1)
	testing.expect(t, over.kept, "an answer over the budget was moved anyway")
	testing.expect(t, over.owned == nil, "an answer over the budget was copied")
	testing.expect_value(t, fits.moved, Off_Scratch.Moved)
	testing.expect_value(t, fits.waiting, STREAM_MAX_ANSWER_BYTES)
	testing.expect_value(t, largest.moved, Off_Scratch.Moved)
}

@(private = "file")
Charge_Step :: struct {
	// Charged when true, given back when false.
	charge:  bool,
	n:       int,
	// What `answer_charge` should say, and the connection and the pool after.
	taken:   bool,
	waiting: int,
	pooled:  int,
}

/*
What a connection's answers take past its `STREAM_MAX_ANSWER_BYTES` is charged
to the server's `answer_pool`, up to `answer_pool_size`, and given back with
them (#816): an answer the pool has room for is taken, one it has not is
refused with nothing charged, and giving back returns the pool's share first.
*/
@(test)
test_answers_past_the_connection_budget_are_charged_to_the_pool :: proc(t: ^testing.T) {
	cfg := config.default_config()
	cfg.server.max_pending = 2
	s := Server {
		cfg = &cfg,
	}
	pool := answer_pool_size(&s)
	testing.expect_value(t, pool, 2 * MAX_ANSWER_COPY)
	share := STREAM_MAX_ANSWER_BYTES
	steps := [?]Charge_Step {
		{charge = true, n = share - 1, taken = true, waiting = share - 1, pooled = 0},
		// Straddles the share: one byte the connection's, one the pool's.
		{charge = true, n = 2, taken = true, waiting = share + 1, pooled = 1},
		// One byte past the pool.
		{charge = true, n = pool, taken = false, waiting = share + 1, pooled = 1},
		{charge = true, n = pool - 1, taken = true, waiting = share + pool, pooled = pool},
		{charge = true, n = 1, taken = false, waiting = share + pool, pooled = pool},
		// Given back: what lies past the share goes first.
		{charge = false, n = 2, waiting = share + pool - 2, pooled = pool - 2},
		{charge = false, n = pool, waiting = share - 2, pooled = 0},
		{charge = false, n = share - 2, waiting = 0, pooled = 0},
	}
	waiting := 0
	for step, i in steps {
		if step.charge {
			taken := answer_charge(&s, &waiting, step.n)
			testing.expectf(t, taken == step.taken, "step %d: charge of %d taken %v", i, step.n, taken)
		} else {
			answer_discharge(&s, &waiting, step.n)
		}
		testing.expectf(t, waiting == step.waiting, "step %d: connection holds %d, not %d", i, waiting, step.waiting)
		testing.expectf(t, s.answer_pool == step.pooled, "step %d: pool holds %d, not %d", i, s.answer_pool, step.pooled)
	}
}

/*
A server with no `max_pending` has no pool, rather than one without a bound;
one whose `max_pending` would make the pool's size wrap has the largest. A
reload that lowers `max_pending` under what the pool holds refuses what is past
it until enough is given back.
*/
@(test)
test_the_answer_pool_size_is_bounded :: proc(t: ^testing.T) {
	cfg := config.default_config()
	s := Server {
		cfg = &cfg,
	}
	cfg.server.max_pending = 0
	testing.expect_value(t, answer_pool_size(&s), 0)
	waiting := STREAM_MAX_ANSWER_BYTES
	testing.expect(t, !answer_charge(&s, &waiting, 1), "an answer past the share was taken with no pool")
	testing.expect_value(t, s.answer_pool, 0)
	cfg.server.max_pending = max(int) / MAX_ANSWER_COPY + 1
	testing.expect_value(t, answer_pool_size(&s), max(int))

	cfg.server.max_pending = 2
	waiting = STREAM_MAX_ANSWER_BYTES
	if !testing.expect(t, answer_charge(&s, &waiting, 2 * MAX_ANSWER_COPY), "the pool refused what it has room for") {
		return
	}
	cfg.server.max_pending = 1
	testing.expect(t, !answer_charge(&s, &waiting, 1), "a pool past its lowered size took more")
	answer_discharge(&s, &waiting, MAX_ANSWER_COPY + 1)
	testing.expect(t, answer_charge(&s, &waiting, 1), "a pool back under its size refused")
	testing.expect_value(t, s.answer_pool, MAX_ANSWER_COPY)
}
