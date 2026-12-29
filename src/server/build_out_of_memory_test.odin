package server

import "core:os"
import "core:testing"
import "elodin:config"
import "elodin:dnssec"
import "elodin:testkit"

/*
The parts a configuration is built from, built with one allocation refused, at
each allocation in turn until one is reached that the build does not make. A
refusal fails a part, with nothing held and nothing installed. A whole boot or
reload may instead recover from one - a list made without room is grown by its
first append - and is then held to having built every part in full. The run
where nothing is refused builds everything, which is the sweep's proof it
reached every allocation.
*/

// What every part is rebuilt from on a reload of `BUILT_BASE`: new upstreams with
// a DoH member and a route, a validator with anchors of its own, a new cookie
// secret, new rate-limit figures with an override, and a cache.
@(private = "file")
BUILT_CHANGED :: `log: { level: info }
upstream:
  servers: ["127.0.0.1:2", "https://127.0.0.1:4/q"]
  timeout: 1s
  zones: [{ domains: [corp.example], servers: ["127.0.0.1:3"] }]
dnssec:
  enabled: true
  trust_anchors:
    - ". 172800 IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"
    - "corp.example. 3600 IN DS 12345 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"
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

/*
Every refusal fails the start, a list's room included: a list with no room
reserved would be grown by an append whose refusal leaves a configured anchor's
zone unvalidated.
*/
@(test)
test_a_validator_started_without_memory_is_refused :: proc(t: ^testing.T) {
	cfg, ok := load(t, BUILT_CHANGED)
	if !ok {
		return
	}
	s: Server
	for at in 1 ..= SWEEP_LIMIT {
		l := Live{cfg = &cfg}
		f := testkit.Fail_Nth{backing = context.allocator, fail_at = at, fail_for = 1}
		started: bool
		{
			context.allocator = testkit.fail_nth(&f)
			started = start_validator(&s, &l)
		}
		if f.seen < at {
			if testing.expectf(t, started, "nothing refused, and the validator did not start (%d allocations)", f.seen) {
				testing.expect(t, len(l.anchors) == 2 && len(l.anchor_zones) == 1, "the validator did not hold both anchors")
				stop_validator(&l)
			}
			return
		}
		testing.expectf(t, !started, "allocation %d refused, and the validator started", at)
		testing.expectf(t, l.validator == nil && l.anchors == nil, "allocation %d refused, and a validator or its anchors were left", at)
		if started {
			stop_validator(&l)
		}
	}
	testing.fail_now(t, "the validator never started")
}

/*
An anchor refused memory while it is parsed is told apart from one that cannot
be read, at every allocation the parse makes on either allocator: the first is
logged as no memory, and only the second sends the operator to the file.
*/
@(test)
test_an_anchor_parsed_without_memory_is_not_called_unreadable :: proc(t: ^testing.T) {
	LINE :: "corp.example. 3600 IN DS 12345 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"
	_, bad_ok, bad_dry := parse_anchor_watched("corp.example. IN DS 12345 8 2 nothex")
	testing.expect(t, !bad_ok && !bad_dry, "a malformed anchor was not called unreadable")
	for scratch in ([]bool{false, true}) {
		for at in 1 ..= SWEEP_LIMIT {
			f := testkit.Fail_Nth {
				backing  = context.temp_allocator if scratch else context.allocator,
				fail_at  = at,
				fail_for = 1,
			}
			anchor: dnssec.Trust_Anchor
			ok, dry: bool
			{
				// Set here rather than in an `if`, whose block would take the
				// change back with it.
				context.temp_allocator = testkit.fail_nth(&f) if scratch else context.temp_allocator
				context.allocator = context.allocator if scratch else testkit.fail_nth(&f)
				anchor, ok, dry = parse_anchor_watched(LINE)
			}
			if ok {
				dnssec.destroy_trust_anchor(anchor)
			}
			if f.seen < at {
				testing.expectf(t, ok && !dry && at > 1, "nothing refused (scratch %v), and the anchor did not parse cleanly", scratch)
				break
			}
			testing.expectf(t, ok || dry, "allocation %d refused (scratch %v), and the anchor was called unreadable", at, scratch)
		}
	}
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

/*
Booted with runs of one and of two refusals: a list made without room is grown
by its first append, so only a second refusal reaches that append.
*/
@(test)
test_a_boot_without_memory_is_refused :: proc(t: ^testing.T) {
	cfg, ok := load(t, BUILT_CHANGED)
	if !ok {
		return
	}
	for run in 1 ..= 2 {
		if !boot_sweep(t, &cfg, run) {
			return
		}
	}
}

// One boot sweep with runs of `run` refusals; false, and said, when it never booted.
@(private = "file")
boot_sweep :: proc(t: ^testing.T, cfg: ^config.Config, run: int) -> bool {
	for at in 1 ..= SWEEP_LIMIT {
		s: Server
		f := testkit.Fail_Nth{backing = context.allocator, fail_at = at, fail_for = run}
		booted: bool
		{
			context.allocator = testkit.fail_nth(&f)
			booted = boot_generation(&s, cfg)
		}
		if f.seen < at {
			if testing.expectf(t, booted, "nothing refused, and the generation did not boot (%d allocations)", f.seen) {
				testing.expect(t, whole(&s.gens.current.live), "nothing refused, and the generation is missing a part")
				destroy_generations(&s)
			}
			return true
		}
		// A refusal the build recovers from, as a list grown by its first append
		// is, must leave it whole.
		if booted {
			testing.expectf(t, whole(&s.gens.current.live), "allocations %d to %d refused, and a generation missing a part was installed", at, at + run - 1)
			destroy_generations(&s)
		} else {
			testing.expectf(t, s.gens.current == nil, "allocations %d to %d refused, and a generation was installed", at, at + run - 1)
		}
	}
	testing.expectf(t, false, "the generation never booted with runs of %d refusals", run)
	return false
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
			testing.expect(t, whole(&f.s.gens.current.live), "the reload did not build every part")
			return
		}
		if out.applied {
			testing.expectf(t, whole(&f.s.gens.current.live), "allocation %d refused, and a generation missing a part was applied", at)
		} else {
			testing.expectf(t, f.s.gens.current == before, "allocation %d refused, and the running generation was replaced", at)
		}
	}
	testing.fail_now(t, "the reload was never applied")
}

// Whether `l` holds every part `BUILT_CHANGED` asks for, each in full.
@(private = "file")
whole :: proc(l: ^Live) -> bool {
	return (
		l.group != nil &&
		len(l.routes) == 1 &&
		l.validator != nil &&
		len(l.validator.non_cuts) == dnssec.MAX_CACHED_NON_CUTS &&
		len(l.anchors) == 2 &&
		len(l.anchor_zones) == 1 &&
		l.cookies != nil &&
		l.cookies.secrets != nil &&
		l.limiter != nil &&
		len(l.limiter.buckets) == RRL_BUCKETS &&
		len(l.limiter.prefixes) == 1 &&
		l.answers != nil \
	)
}
