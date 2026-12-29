package server

import "core:os"
import "core:testing"
import "elodin:testkit"

/*
The parts a configuration is built from, built with one allocation refused, at
each allocation in turn until one is reached that the build does not make. A
refusal fails the build, with nothing held and nothing installed; the run where
nothing is refused builds the part, which is the sweep's proof it reached every
allocation.
*/

// What every part is rebuilt from on a reload of `BUILT_BASE`: new upstreams, a
// new cookie secret, new rate-limit figures with an override, and a cache.
@(private = "file")
BUILT_CHANGED :: `log: { level: info }
upstream: { servers: ["127.0.0.1:2"], timeout: 1s }
dnssec: { enabled: false }
blocking: { enabled: false }
cache: { enabled: true }
cookies: { enabled: true, secret: "000102030405060708090a0b0c0d0e0f" }
server:
  rate_limit:
    enabled: true
    responses_per_second: 200
    overrides: [{ prefix: 10.0.0.0/8, responses_per_second: 1000 }]
`

// `BASE` without the cache, so a reload to `BUILT_CHANGED` makes one.
@(private = "file")
BUILT_BASE :: `log: { level: info }
upstream: { servers: ["127.0.0.1:1"], timeout: 1s }
dnssec: { enabled: false }
blocking: { enabled: false }
cache: { enabled: false }
cookies: { enabled: true }
server:
  rate_limit: { enabled: true, responses_per_second: 100 }
`

// Refused allocations past this many in one build would be a sweep that never
// ends; no part makes this many.
@(private = "file")
SWEEP_LIMIT :: 10_000

@(test)
test_cookies_started_without_memory_are_refused :: proc(t: ^testing.T) {
	cfg, ok := load(t, BUILT_CHANGED)
	if !ok {
		return
	}
	for at in 1 ..= SWEEP_LIMIT {
		l := Live{cfg = &cfg}
		f := testkit.Fail_Nth{backing = context.allocator, fail_at = at, fail_for = 1}
		started: bool
		{
			context.allocator = testkit.fail_nth(&f)
			started = start_cookies(&l)
		}
		if f.seen < at {
			if testing.expectf(t, started, "nothing refused, and the cookies did not start (%d allocations)", f.seen) {
				stop_cookie_secrets(&l)
				stop_cookies(&l)
			}
			testing.expectf(t, at > 2, "the cookies made %d allocations, not the keeper and its secrets", at - 1)
			return
		}
		testing.expectf(t, !started, "allocation %d refused, and the cookies started", at)
		testing.expectf(t, l.cookies == nil, "allocation %d refused, and a keeper was installed", at)
	}
	testing.fail_now(t, "the cookies never started")
}

@(test)
test_a_rate_limiter_without_memory_is_not_started :: proc(t: ^testing.T) {
	cfg, ok := load(t, BUILT_CHANGED)
	if !ok {
		return
	}
	for at in 1 ..= SWEEP_LIMIT {
		l := Live{cfg = &cfg}
		f := testkit.Fail_Nth{backing = context.allocator, fail_at = at, fail_for = 1}
		started: bool
		{
			context.allocator = testkit.fail_nth(&f)
			started = start_rate_limiter(&l)
		}
		if f.seen < at {
			if testing.expectf(t, started, "nothing refused, and the limiter did not start (%d allocations)", f.seen) {
				testing.expectf(t, len(l.limiter.buckets) == RRL_BUCKETS, "the limiter has %d buckets of %d", len(l.limiter.buckets), RRL_BUCKETS)
				stop_rate_limiter(&l)
			}
			// The limiter, its buckets, its tiers and its prefixes.
			testing.expectf(t, at > 4, "the limiter made %d allocations, not its four", at - 1)
			return
		}
		testing.expectf(t, !started, "allocation %d refused, and the limiter started", at)
		testing.expectf(t, l.limiter == nil, "allocation %d refused, and a limiter was installed", at)
	}
	testing.fail_now(t, "the limiter never started")
}

@(test)
test_a_cache_without_memory_fails_the_build :: proc(t: ^testing.T) {
	cfg, ok := load(t, BUILT_CHANGED)
	if !ok {
		return
	}
	for at in 1 ..= SWEEP_LIMIT {
		l := Live{cfg = &cfg}
		built, carried: Parts
		f := testkit.Fail_Nth{backing = context.allocator, fail_at = at, fail_for = 1}
		made: bool
		{
			context.allocator = testkit.fail_nth(&f)
			made = build_cache(&l, nil, &built, &carried)
		}
		if f.seen < at {
			testing.expectf(t, made && l.answers != nil, "nothing refused, and no cache was made (%d allocations)", f.seen)
			testing.expect(t, built == {.Answers}, "a cache made is not the build's to release")
			release_parts(&l, built)
			return
		}
		testing.expectf(t, !made, "allocation %d refused, and the cache was made", at)
		testing.expectf(t, l.answers == nil && built == {}, "allocation %d refused, and a cache was installed (%v)", at, built)
	}
	testing.fail_now(t, "the cache was never made")
}

@(test)
test_a_boot_without_memory_is_refused :: proc(t: ^testing.T) {
	cfg, ok := load(t, BUILT_CHANGED)
	if !ok {
		return
	}
	for at in 1 ..= SWEEP_LIMIT {
		s: Server
		f := testkit.Fail_Nth{backing = context.allocator, fail_at = at, fail_for = 1}
		booted: bool
		{
			context.allocator = testkit.fail_nth(&f)
			booted = boot_generation(&s, &cfg)
		}
		if f.seen < at {
			if testing.expectf(t, booted, "nothing refused, and the generation did not boot (%d allocations)", f.seen) {
				destroy_generations(&s)
			}
			return
		}
		testing.expectf(t, !booted, "allocation %d refused, and the generation booted", at)
		testing.expectf(t, s.gens.current == nil, "allocation %d refused, and a generation was installed", at)
		if booted {
			destroy_generations(&s)
		}
	}
	testing.fail_now(t, "the generation never booted")
}

@(test)
test_a_reload_without_memory_keeps_the_configuration :: proc(t: ^testing.T) {
	for at in 1 ..= SWEEP_LIMIT {
		f, ok := boot_fixture(t, "reload-oom", BUILT_BASE)
		if !ok {
			return
		}
		defer close_fixture(f)
		if !testing.expect(t, os.write_entire_file(f.path, BUILT_CHANGED) == nil, "cannot write the reloaded configuration") {
			return
		}
		before := f.s.gens.current
		fail := testkit.Fail_Nth{backing = context.allocator, fail_at = at, fail_for = 1}
		out: Reload_Outcome
		{
			context.allocator = testkit.fail_nth(&fail)
			out = reload_config(&f.s, f.path)
		}
		if fail.seen < at {
			testing.expectf(t, out.applied, "nothing refused, and the reload was not applied (%d allocations)", fail.seen)
			l := &f.s.gens.current.live
			testing.expect(t, l.answers != nil && l.limiter != nil && l.cookies != nil, "the reload did not build every part")
			return
		}
		testing.expectf(t, !out.applied, "allocation %d refused, and the reload was applied", at)
		testing.expectf(t, f.s.gens.current == before, "allocation %d refused, and the running generation was replaced", at)
	}
	testing.fail_now(t, "the reload was never applied")
}
