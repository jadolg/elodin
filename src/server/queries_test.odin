package server

import "base:runtime"
import "core:testing"
import "elodin:loop"

// Several times the scratch's first block, so the arena has grown by the time
// the answer is moved off it, and two within `STREAM_MAX_ANSWER_BYTES`.
@(private = "file")
OFF_SCRATCH_PART :: 48 * 1024

@(private = "file")
Off_Scratch_Run :: struct {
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
	r.owned, r.moved = answer_off_scratch(&r.waiting, &body, &header)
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
	r: Off_Scratch_Run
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
	r.owned, r.moved = answer_off_scratch(&r.waiting, &part)
	r.kept = raw_data(part) == before && scratch_in_use() > 0
}

/*
An answer that would take its connection past `STREAM_MAX_ANSWER_BYTES` waiting
on the client is not moved, charged or freed; one that brings it exactly to the
bound is, and so is the second of two of the largest copies an answer comes to.
*/
@(test)
test_an_answer_past_the_connection_budget_is_not_moved :: proc(t: ^testing.T) {
	context.allocator = runtime.heap_allocator()
	runs := [3]Budget_Run {
		{waiting = STREAM_MAX_ANSWER_BYTES - 1, size = 2},
		{waiting = STREAM_MAX_ANSWER_BYTES - 2, size = 2},
		// One of the largest copies already waiting, and a second.
		{waiting = MAX_ANSWER_COPY, size = MAX_ANSWER_COPY},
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
