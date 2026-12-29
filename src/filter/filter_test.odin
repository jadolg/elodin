package filter

import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import "elodin:dns"
import "elodin:testkit"

// Parses `text` into a fresh pair of sets.
@(private)
build :: proc(text: string, format: Format) -> (^Set, ^Set) {
	block, allow := set_make(), set_make()
	parse_list(block, allow, text, format)
	return block, allow
}

// An engine holding the rules `text` parses to; `engine_destroy` frees both.
@(private)
engine_of :: proc(text: string, format := Format.Adblock) -> ^Engine {
	e := engine_make()
	engine_swap(e, build(text, format))
	return e
}

@(test)
test_hosts_format_is_exact :: proc(t: ^testing.T) {
	src := `
# Title: test
127.0.0.1 localhost
::1 ip6-localhost
0.0.0.0 ads.example.com
0.0.0.0 tracker.example.com metrics.example.com
`
	e := engine_of(src, .Hosts)
	defer engine_destroy(e)

	testing.expect_value(t, engine_match(e, "ads.example.com.", .A), Decision.Blocked)
	testing.expect_value(t, engine_match(e, "metrics.example.com", .A), Decision.Blocked)
	// Hosts entries are exact: a subdomain is not implied.
	testing.expect_value(t, engine_match(e, "deep.ads.example.com.", .A), Decision.None)
	testing.expect_value(t, engine_match(e, "example.com.", .A), Decision.None)
	// The file's own localhost bookkeeping must not become a rule.
	testing.expect_value(t, engine_match(e, "localhost.", .A), Decision.None)
}

@(test)
test_domains_format_covers_subdomains :: proc(t: ^testing.T) {
	src := "doubleclick.net\n*.tracking.example\n# comment\n\n"
	e := engine_of(src, .Domains)
	defer engine_destroy(e)

	testing.expect_value(t, engine_match(e, "doubleclick.net.", .A), Decision.Blocked)
	testing.expect_value(t, engine_match(e, "ad.g.doubleclick.net.", .A), Decision.Blocked)
	testing.expect_value(t, engine_match(e, "notdoubleclick.net.", .A), Decision.None)

	// "*.tracking.example" covers subdomains only, not the apex.
	testing.expect_value(t, engine_match(e, "a.tracking.example.", .A), Decision.Blocked)
	testing.expect_value(t, engine_match(e, "tracking.example.", .A), Decision.None)
}

@(test)
test_adblock_syntax :: proc(t: ^testing.T) {
	src := `
[Adblock Plus 2.0]
! a comment
||ads.example^
||analytics.example^$important
@@||allowed.ads.example^
|http://exactly.example^
address=/dnsmasq.example/0.0.0.0
/regex-rule.*/
||has/path.example^
`
	e := engine_of(src)
	defer engine_destroy(e)

	testing.expect_value(t, engine_match(e, "ads.example.", .A), Decision.Blocked)
	testing.expect_value(t, engine_match(e, "sub.ads.example.", .A), Decision.Blocked)
	// Modifiers are stripped, the rule still applies.
	testing.expect_value(t, engine_match(e, "analytics.example.", .A), Decision.Blocked)
	// An allow rule wins over the broader block rule above it.
	testing.expect_value(t, engine_match(e, "allowed.ads.example.", .A), Decision.Allowed)
	testing.expect_value(t, engine_match(e, "exactly.example.", .A), Decision.Blocked)
	testing.expect_value(t, engine_match(e, "sub.exactly.example.", .A), Decision.None)
	testing.expect_value(t, engine_match(e, "dnsmasq.example.", .A), Decision.Blocked)
	testing.expect_value(t, engine_match(e, "deep.dnsmasq.example.", .A), Decision.Blocked)
	// A regex rule is matched against the name, as AdGuard Home does (#405).
	testing.expect_value(t, engine_match(e, "regex-rule.example.", .A), Decision.Blocked)
	// A path rule still needs more than a name, and is skipped, not fatal.
	testing.expect_value(t, engine_match(e, "has.", .A), Decision.None)
}

@(test)
test_format_detection :: proc(t: ^testing.T) {
	testing.expect_value(t, detect_format("[Adblock Plus 2.0]\n||a.example^\n"), Format.Adblock)
	testing.expect_value(t, detect_format("! title\nfoo.example\n"), Format.Adblock)
	testing.expect_value(t, detect_format("# header\n0.0.0.0 a.example\n0.0.0.0 b.example\n"), Format.Hosts)
	testing.expect_value(t, detect_format("a.example\nb.example\n"), Format.Domains)
	testing.expect_value(t, detect_format("::1 a.example\n::1 b.example\n"), Format.Hosts)
}

@(test)
test_case_and_trailing_dot_insensitive :: proc(t: ^testing.T) {
	e := engine_of("Ads.Example.COM\n", .Domains)
	defer engine_destroy(e)

	testing.expect_value(t, engine_match(e, "ADS.example.com.", .A), Decision.Blocked)
	testing.expect_value(t, engine_match(e, "ads.example.com", .A), Decision.Blocked)
}

@(test)
test_allow_beats_block :: proc(t: ^testing.T) {
	block, allow := set_make(), set_make()
	parse_list(block, allow, "||example.com^\n", .Adblock)
	parse_list(block, allow, "@@||safe.example.com^\n", .Adblock)

	e := engine_make()
	defer engine_destroy(e)
	engine_swap(e, block, allow)

	testing.expect_value(t, engine_match(e, "example.com.", .A), Decision.Blocked)
	testing.expect_value(t, engine_match(e, "safe.example.com.", .A), Decision.Allowed)
	testing.expect_value(t, engine_match(e, "deep.safe.example.com.", .A), Decision.Allowed)
}

@(test)
test_swap_returns_old_sets :: proc(t: ^testing.T) {
	e := engine_make()
	defer engine_destroy(e)

	b1, a1 := build("first.example\n", .Domains)
	old_b, old_a := engine_swap(e, b1, a1)
	set_destroy(old_b)
	set_destroy(old_a)
	testing.expect_value(t, engine_match(e, "first.example.", .A), Decision.Blocked)

	b2, a2 := build("second.example\n", .Domains)
	old_b2, old_a2 := engine_swap(e, b2, a2)
	set_destroy(old_b2)
	set_destroy(old_a2)
	testing.expect_value(t, engine_match(e, "first.example.", .A), Decision.None)
	testing.expect_value(t, engine_match(e, "second.example.", .A), Decision.Blocked)

	s := engine_stats(e)
	testing.expect_value(t, s.block_rules, 1)
}

/*
Matches on several threads while the sets are swapped and the old ones freed at
once, as `server.reload_filters_from` does: every match still answers from a
whole set, and neither side starves the other. That the swap waits for a match
in flight is `brlock`'s test; a freed set reads back unchanged here, so it
cannot be told.
*/
@(test)
test_matches_on_other_threads_answer_from_a_whole_set_across_swaps :: proc(t: ^testing.T) {
	Shared :: struct {
		e:       ^Engine,
		stop:    bool,
		started: int,
		matched: int,
		wrong:   int,
	}
	sh := new(Shared)
	defer free(sh)
	sh.e = engine_make()
	defer engine_destroy(sh.e)
	b, a := build("blocked.example\n", .Domains)
	engine_swap(sh.e, b, a)

	// Bounds each wait on the readers, which only a thread that never runs reaches.
	WAIT :: 10 * time.Second
	READERS :: 3
	readers: [READERS]^thread.Thread
	for &r, i in readers {
		r = thread.create_and_start_with_data(sh, proc(data: rawptr) {
			sh := (^Shared)(data)
			sync.atomic_add(&sh.started, 1)
			for !sync.atomic_load(&sh.stop) {
				if engine_match(sh.e, "www.blocked.example.", .A) != .Blocked {
					sync.atomic_add(&sh.wrong, 1)
				}
				sync.atomic_add(&sh.matched, 1)
			}
		})
		testing.expectf(t, r != nil, "reader %d did not start", i)
	}
	started := testkit.wait_until(sh, proc(sh: ^Shared) -> bool {return sync.atomic_load(&sh.started) == READERS}, WAIT)
	// Until the readers have matched against the swaps, however the threads
	// are scheduled, rather than for a number of swaps they might all sleep through.
	before := sync.atomic_load(&sh.matched)
	since := time.tick_now()
	swaps := 0
	for ; started && (swaps < 2000 || sync.atomic_load(&sh.matched) - before < 1000); swaps += 1 {
		if time.tick_since(since) > WAIT {
			break
		}
		nb, na := build("blocked.example\n", .Domains)
		ob, oa := engine_swap(sh.e, nb, na)
		set_destroy(ob)
		set_destroy(oa)
	}
	sync.atomic_store(&sh.stop, true)
	for r in readers {
		if r != nil {
			thread.join(r)
			thread.destroy(r)
		}
	}
	if !testing.expect(t, started, "the readers never all started") {
		return
	}
	matched := sync.atomic_load(&sh.matched) - before
	testing.expectf(t, swaps >= 2000, "the deadline cut the swaps short at %d of 2000", swaps)
	testing.expectf(t, matched >= 1000, "the readers matched %d times against the swaps, not 1000", matched)
	testing.expect_value(t, sync.atomic_load(&sh.wrong), 0)
}

// An engine with `lists` as the lists' rules and `own` as the operator's.
@(private = "file")
tiered_engine :: proc(lists, own: string) -> ^Engine {
	block, allow := build(lists, .Adblock)
	block.own, allow.own = build(own, .Adblock)
	e := engine_make()
	engine_swap(e, block, allow)
	return e
}

@(test)
test_the_operators_rules_are_a_tier_no_list_allow_rule_lifts :: proc(t: ^testing.T) {
	e := tiered_engine("||listed.test^\n@@||own.test^\n@@||listed.test^\n@@/typed/\n", "||own.test^\n||typed.test^$dnstype=A\n@@||lifted.test^\n||lifted.test^\n")
	defer engine_destroy(e)
	Case :: struct {
		name:     string,
		qtype:    dns.Type,
		own_only: bool,
		want:     Decision,
	}
	cases := []Case {
		// A list's allow lifts a list's block, not the operator's.
		{"listed.test.", .A, false, .Allowed},
		{"own.test.", .A, false, .Blocked},
		{"www.own.test.", .A, false, .Blocked},
		{"typed.test.", .A, false, .Blocked},
		// Past the operator's `$dnstype`, the lists' allow regex answers.
		{"typed.test.", .AAAA, false, .Allowed},
		// The operator's allow lifts the operator's block.
		{"lifted.test.", .A, false, .Allowed},
		// `own_only` asks the operator's rules alone.
		{"listed.test.", .A, true, .None},
		{"own.test.", .A, true, .Blocked},
		{"lifted.test.", .A, true, .Allowed},
	}
	for c in cases {
		got := engine_match(e, c.name, c.qtype, own_only = c.own_only)
		testing.expectf(t, got == c.want, "%s %v (own only %v): %v, want %v", c.name, c.qtype, c.own_only, got, c.want)
	}
	typed_only: bool
	testing.expect_value(t, engine_match(e, "typed.test.", .A, &typed_only), Decision.Blocked)
	testing.expect(t, typed_only, "the operator's $dnstype block left the name no types")
	testing.expect_value(t, engine_stats(e), Stats{block_rules = 4, allow_rules = 4})
}

@(test)
test_an_operators_dnstype_allow_leaves_a_name_a_list_blocks_its_other_types :: proc(t: ^testing.T) {
	// RFC 8020 section 2: NXDOMAIN says no type exists, and `A` does here.
	e := tiered_engine("||x.test^\n", "@@||x.test^$dnstype=A\n")
	defer engine_destroy(e)
	typed_only: bool
	testing.expect_value(t, engine_match(e, "x.test.", .AAAA, &typed_only), Decision.Blocked)
	testing.expect(t, typed_only, "the operator's $dnstype allow was not counted")
	testing.expect_value(t, engine_match(e, "x.test.", .A), Decision.Allowed)
}

@(test)
test_an_operators_dnstype_block_on_a_name_a_list_blocks_whole_keeps_it_no_type :: proc(t: ^testing.T) {
	Case :: struct {
		lists, own:  string,
		typed_only: bool,
	}
	cases := []Case {
		// The lists block every other type: the name keeps none.
		{"||x.test^\n", "||x.test^$dnstype=A\n", false},
		// The premise: alone, the operator's block leaves the other types.
		{"", "||x.test^$dnstype=A\n", true},
		// A list's own `$dnstype` block leaves the rest.
		{"||x.test^$dnstype=AAAA\n", "||x.test^$dnstype=A\n", true},
		// The operator's `$dnstype` allow exempts a type from the lists.
		{"||x.test^\n", "||x.test^$dnstype=A\n@@||x.test^$dnstype=TXT\n", true},
	}
	for c in cases {
		e := tiered_engine(c.lists, c.own)
		typed_only: bool
		got := engine_match(e, "x.test.", .A, &typed_only)
		testing.expectf(t, got == .Blocked && typed_only == c.typed_only, "lists %q, own %q: %v, typed only %v", c.lists, c.own, got, typed_only)
		engine_destroy(e)
	}
}

@(test)
test_engine_walk_exempts_an_answer_from_the_rules_the_questions_allow_lifts :: proc(t: ^testing.T) {
	Case :: struct {
		lists, own, name: string,
		want:             Walk,
	}
	cases := []Case {
		{"@@||q.test^\n", "||t.test^\n", "q.test.", .Own},
		{"@@||q.test^\n", "@@||other.test^\n", "q.test.", .Nothing},
		{"@@||q.test^\n", "", "q.test.", .Nothing},
		{"", "@@||q.test^\n||t.test^\n", "q.test.", .Nothing},
		{"||t.test^\n", "||t.test^\n", "q.test.", .All},
	}
	for c in cases {
		e := tiered_engine(c.lists, c.own)
		got := engine_walk(e, c.name, .A)
		testing.expectf(t, got == c.want, "lists %q, own %q: %v, want %v", c.lists, c.own, got, c.want)
		engine_destroy(e)
	}
}

@(test)
test_a_rule_covering_a_whole_top_level_domain_or_every_name_is_counted_broad :: proc(t: ^testing.T) {
	Case :: struct {
		rule:  string,
		broad: bool,
	}
	cases := []Case {
		{"||com^", true},
		{"*.com", true},
		{"||*.com^", true},
		{"/./", true},
		{"/^[a-z0-9.]+$/", true},
		{"|com", false},
		{"||ok.example^", false},
		{"/ads/", false},
		{"/\\.test$/", false},
		{"/^x/", false},
		// What a `$badfilter` took back first is not counted.
		{"@@*.com$badfilter\n@@||com^", false},
	}
	for c in cases {
		block, allow := set_make(), set_make()
		added := parse_list(block, allow, c.rule, .Adblock)
		// Allow rules land in `allow`; the rest in `block`.
		set := allow if allow.taken > 0 else block
		testing.expectf(t, added == 1 && set.taken == 1, "%q: taken %d, parsed %d", c.rule, set.taken, added)
		testing.expectf(t, (set.broad == 1) == c.broad, "%q: broad %d, want %v", c.rule, set.broad, c.broad)
		// A pattern held already is counted again, as `parse_list` counts it.
		again := parse_list(block, allow, c.rule, .Adblock)
		testing.expectf(t, again == 1 && set.taken == 2 && set.broad == 2 * int(c.broad), "%q again: taken %d, broad %d, parsed %d", c.rule, set.taken, set.broad, again)
		set_destroy(block)
		set_destroy(allow)
	}
}
