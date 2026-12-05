package server

import "core:testing"
import "elodin:config"
import "elodin:dns"

/*
The reverse name for fd00::1 and for fe80::1, written out rather than built by a
helper.

A helper that assembles a nibble name shares whatever the parser believes about
nibble order, so the two would agree with each other over a reversed address as
happily as over a correct one. These are literal, and a miscounted label cannot
pass: the parser demands exactly thirty-two of them, so a typo fails the test
rather than hiding in it. The second is upper case because DNS names compare
without regard to it (RFC 4343) and a client is free to ask that way.
*/
@(private = "file")
FD00_1_REVERSE ::
	"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa."
@(private = "file")
FE80_1_REVERSE ::
	"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.E.F.IP6.ARPA."

@(test)
test_reverse_v4_name_parses_to_its_address :: proc(t: ^testing.T) {
	addr, ok := parse_reverse_v4("50.1.168.192.in-addr.arpa.")
	testing.expect(t, ok, "the reverse name of 192.168.1.50 should parse")
	testing.expect_value(t, addr, [4]u8{192, 168, 1, 50})

	upper, upper_ok := parse_reverse_v4("50.1.168.192.IN-ADDR.ARPA.")
	testing.expect(t, upper_ok, "the suffix comparison must fold case")
	testing.expect_value(t, upper, [4]u8{192, 168, 1, 50})
}

/*
The names that are not a host's address, each of which would otherwise become a
PTR for an address that was never written down.

`1.168.192.in-addr.arpa.` is a zone cut, five labels is a name below a host,
`050` is a spelling the reverse tree does not use - taking it would give one
address two names to be found by - and `256` is not an octet at all.
*/
@(test)
test_reverse_v4_rejects_names_that_are_not_a_host :: proc(t: ^testing.T) {
	bad := [?]string {
		"1.168.192.in-addr.arpa.",
		"192.in-addr.arpa.",
		"in-addr.arpa.",
		"1.50.1.168.192.in-addr.arpa.",
		"050.1.168.192.in-addr.arpa.",
		"256.1.168.192.in-addr.arpa.",
		"1234.1.168.192.in-addr.arpa.",
		"x.1.168.192.in-addr.arpa.",
		".1.168.192.in-addr.arpa.",
		"50.1.168.192.in-addr.arpa",
		"50.1.168.192.example.com.",
		"50.1.168.192.notin-addr.arpa.",
	}
	for name in bad {
		_, ok := parse_reverse_v4(name)
		testing.expectf(t, !ok, "%s must not parse as a host's reverse name", name)
	}
}

@(test)
test_reverse_v6_name_parses_to_its_address :: proc(t: ^testing.T) {
	ula, ula_ok := parse_reverse_v6(FD00_1_REVERSE)
	testing.expect(t, ula_ok, "the reverse name of fd00::1 should parse")
	want_ula := [16]u8{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	testing.expect_value(t, ula, want_ula)

	ll, ll_ok := parse_reverse_v6(FE80_1_REVERSE)
	testing.expect(t, ll_ok, "an upper-case nibble name should parse")
	want_ll := [16]u8{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	testing.expect_value(t, ll, want_ll)
}

// The nibble order is the whole of the v6 parse, so it is pinned on an address
// whose bytes are all different: a reversal or a swapped half shows up here and
// nowhere else.
@(test)
test_reverse_v6_nibble_order :: proc(t: ^testing.T) {
	// fd12:3400:: - the first four bytes are fd 12 34 00 and the rest zero, so
	// the name runs 0.0.…0.0.4.3.2.1.d.f.
	name :: "0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.4.3.2.1.d.f.ip6.arpa."
	addr, ok := parse_reverse_v6(name)
	testing.expect(t, ok, "the reverse name of fd12:3400:: should parse")
	testing.expect_value(t, addr, [16]u8{0xfd, 0x12, 0x34, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
}

@(test)
test_reverse_v6_rejects_names_that_are_not_a_host :: proc(t: ^testing.T) {
	bad := [?]string {
		"d.f.ip6.arpa.",
		"ip6.arpa.",
		// Thirty-one nibbles, and thirty-three.
		"0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa.",
		"0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa.",
		// A two-character label, which makes the length right and the shape wrong.
		"10.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa.",
		// A label that is not a hex digit.
		"g.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa.",
	}
	for name in bad {
		_, ok := parse_reverse_v6(name)
		testing.expectf(t, !ok, "%s must not parse as a host's reverse name", name)
	}
}

// The rules the itest and the example config are written against: a host in
// both families, a wildcard, a second name on the host's address, a name in
// public space, and `sink.example.org.` on 0.0.0.0 and loopback.
@(private = "file")
sample_rules :: proc() -> []config.Rewrite {
	rules := make([]config.Rewrite, 5, context.temp_allocator)
	rules[0] = config.Rewrite {
		domain  = "nas.home.",
		answers = answers_of(
			{kind = .A, v4 = {192, 168, 1, 50}},
			{kind = .AAAA, v6 = {0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}},
		),
		ttl     = 111,
		ptr     = true,
	}
	rules[1] = config.Rewrite {
		domain   = "lan.",
		wildcard = true,
		answers  = answers_of({kind = .A, v4 = {10, 0, 0, 1}}),
		ttl      = 300,
		ptr      = true,
	}
	rules[2] = config.Rewrite {
		domain  = "media.home.",
		answers = answers_of({kind = .A, v4 = {192, 168, 1, 50}}),
		ttl     = 300,
		ptr     = true,
	}
	rules[3] = config.Rewrite {
		domain  = "www.example.org.",
		answers = answers_of({kind = .A, v4 = {203, 0, 113, 9}}),
		ttl     = 300,
		ptr     = true,
	}
	rules[4] = config.Rewrite {
		domain  = "sink.example.org.",
		answers = answers_of({kind = .A, v4 = {0, 0, 0, 0}}, {kind = .A, v4 = {127, 0, 0, 1}}),
		ttl     = 300,
		ptr     = true,
	}
	return rules
}

/*
The address an operator wrote down gets its name back, in both families, with
the rule's own TTL.
*/
@(test)
test_reverse_rewrite_answers_a_configured_address :: proc(t: ^testing.T) {
	rules := sample_rules()

	domain, ttl, found := reverse_rewrite_target(rules, "50.1.168.192.in-addr.arpa.")
	testing.expect(t, found, "192.168.1.50 is named by a rewrite and should have a reverse")
	testing.expect_value(t, domain, "nas.home.")
	testing.expect_value(t, ttl, u32(111))

	v6_domain, v6_ttl, v6_found := reverse_rewrite_target(rules, FD00_1_REVERSE)
	testing.expect(t, v6_found, "fd00::1 is named by a rewrite and should have a reverse")
	testing.expect_value(t, v6_domain, "nas.home.")
	testing.expect_value(t, v6_ttl, u32(111))

	free_all(context.temp_allocator)
}

/*
The reverse walks the rules as the forward answer does: a wildcard alias below
a rule holding records for the name cannot answer it, so the address rule after
the alias is what `A host.lan` gets, and the PTR for that address names it.
*/
@(test)
test_reverse_rewrite_walks_past_an_alias_as_the_forward_answer_does :: proc(t: ^testing.T) {
	rules := make([]config.Rewrite, 3, context.temp_allocator)
	rules[0] = config.Rewrite{domain = "host.lan.", answers = answers_of({kind = .MX, name = "mx.lan.", preference = 10}), ttl = 60}
	rules[1] = config.Rewrite{domain = "lan.", wildcard = true, answers = answers_of({kind = .CNAME, name = "elsewhere.example."}), ttl = 60}
	rules[2] = config.Rewrite{domain = "host.lan.", answers = answers_of({kind = .A, v4 = {192, 168, 1, 50}}), ttl = 60, ptr = true}

	i, found := rewrite_rule_for(rules, "host.lan.", .A)
	testing.expect(t, found && i == 2, "the forward answer is not the address rule")
	domain, _, ptr_found := reverse_rewrite_target(rules, "50.1.168.192.in-addr.arpa.")
	testing.expect(t, ptr_found, "the address the forward answer gives has no reverse")
	testing.expect_value(t, domain, "host.lan.")

	free_all(context.temp_allocator)
}

/*
Two names for one address is legal, so one of them has to be chosen, and the
choice is the one an operator can predict: the first rule in the file, which is
the precedence `find_rewrite_index` gives the forward direction.
*/
@(test)
test_reverse_rewrite_takes_the_first_rule :: proc(t: ^testing.T) {
	rules := sample_rules()
	domain, _, found := reverse_rewrite_target(rules, "50.1.168.192.in-addr.arpa.")
	testing.expect(t, found, "a duplicated address still has a reverse")
	testing.expect_value(t, domain, "nas.home.")

	// The same two rules the other way round, to show the order is what decided
	// it rather than anything about the names themselves.
	swapped := make([]config.Rewrite, 2, context.temp_allocator)
	swapped[0] = rules[2]
	swapped[1] = rules[0]
	swapped_domain, _, swapped_found := reverse_rewrite_target(swapped, "50.1.168.192.in-addr.arpa.")
	testing.expect(t, swapped_found, "a duplicated address still has a reverse")
	testing.expect_value(t, swapped_domain, "media.home.")

	free_all(context.temp_allocator)
}

/*
The three kinds of address that get no reverse, each for its own reason: a
wildcard rule has no one name to point back at, a public address belongs to
whoever really is delegated it, and a name pointed at `0.0.0.0` or loopback is
being blackholed rather than addressed.
*/
@(test)
test_reverse_rewrite_leaves_addresses_it_cannot_speak_for :: proc(t: ^testing.T) {
	rules := sample_rules()

	_, _, wildcard := reverse_rewrite_target(rules, "1.0.0.10.in-addr.arpa.")
	testing.expect(t, !wildcard, "a wildcard rule names no host, so it has no reverse")

	_, _, public := reverse_rewrite_target(rules, "9.113.0.203.in-addr.arpa.")
	testing.expect(t, !public, "a public address must keep its own delegation's PTR")

	_, _, unspecified := reverse_rewrite_target(rules, "0.0.0.0.in-addr.arpa.")
	testing.expect(t, !unspecified, "0.0.0.0 is a blackhole, not a host")

	_, _, loopback := reverse_rewrite_target(rules, "1.0.0.127.in-addr.arpa.")
	testing.expect(t, !loopback, "127.0.0.1 is a blackhole here, not a host")

	// And a private address nobody wrote down is still the upstream's business.
	_, _, unnamed := reverse_rewrite_target(rules, "51.1.168.192.in-addr.arpa.")
	testing.expect(t, !unnamed, "an address no rule mentions has no reverse here")

	free_all(context.temp_allocator)
}

/*
A rule that never answers its own name never supplies the PTR for its address
either, or this server would disagree with itself between two answers to one
question.

`rewrites` is first-wins, so `*.home` written above `nas.home` is what answers
`nas.home` - with a public address, in this rule set. Synthesising from the
shadowed rule would have `192.168.1.50` reverse to `nas.home.` while `nas.home`
resolves to `203.0.113.9`, which is the forward-confirmed reverse check every
mail server runs failing on this server's own pair of answers.
*/
@(test)
test_a_shadowed_rule_supplies_no_reverse :: proc(t: ^testing.T) {
	rules := make([]config.Rewrite, 2, context.temp_allocator)
	rules[0] = config.Rewrite {
		domain   = "home.",
		wildcard = true,
		answers  = answers_of({kind = .A, v4 = {203, 0, 113, 9}}),
		ttl      = 300,
		ptr      = true,
	}
	rules[1] = config.Rewrite {
		domain  = "nas.home.",
		answers = answers_of({kind = .A, v4 = {192, 168, 1, 50}}),
		ttl     = 300,
		ptr     = true,
	}

	_, _, found := reverse_rewrite_target(rules, "50.1.168.192.in-addr.arpa.")
	testing.expect(t, !found, "a rule the wildcard above it shadows must supply no PTR")

	// The same rule with nothing shadowing it does supply one, so it is the
	// shadowing that decided this rather than anything else about the rule.
	unshadowed := rules[1:]
	domain, _, unshadowed_found := reverse_rewrite_target(unshadowed, "50.1.168.192.in-addr.arpa.")
	testing.expect(t, unshadowed_found, "the same rule alone should supply its PTR")
	testing.expect_value(t, domain, "nas.home.")

	free_all(context.temp_allocator)
}

/*
Shadowed by a rule that hands out the same address is not shadowed for this
purpose, and the test has to be the answer rather than which rule won.

`*.lab -> 10.0.0.1` above `gateway.lab -> 10.0.0.1` means the wildcard is what
answers `gateway.lab`, but it answers with 10.0.0.1, so the name really does
resolve to the address being asked about and is a true reverse for it. Refusing
it would lose a PTR to a rule that agrees.
*/
@(test)
test_a_rule_shadowed_by_the_same_address_still_supplies_its_reverse :: proc(t: ^testing.T) {
	rules := make([]config.Rewrite, 2, context.temp_allocator)
	rules[0] = config.Rewrite {
		domain   = "lab.",
		wildcard = true,
		answers  = answers_of({kind = .A, v4 = {10, 0, 0, 1}}),
		ttl      = 30,
		ptr      = true,
	}
	rules[1] = config.Rewrite {
		domain  = "gateway.lab.",
		answers = answers_of({kind = .A, v4 = {10, 0, 0, 1}}),
		ttl     = 86400,
		ptr     = true,
	}

	domain, ttl, found := reverse_rewrite_target(rules, "1.0.0.10.in-addr.arpa.")
	testing.expect(t, found, "a name that does resolve to the address should be its reverse")
	testing.expect_value(t, domain, "gateway.lab.")
	// The TTL is the one a client gets in the forward direction, which is the
	// wildcard's here - the shadowed rule's own 86400 is a number nothing ever
	// answers with, and handing it out would have the two directions expire
	// days apart.
	testing.expect_value(t, ttl, u32(30))

	// And the wildcard alone still supplies nothing, so it is the exact rule
	// below it that is being allowed through rather than the wildcard itself.
	_, _, wildcard_only := reverse_rewrite_target(rules[:1], "1.0.0.10.in-addr.arpa.")
	testing.expect(t, !wildcard_only, "a wildcard names no host")

	free_all(context.temp_allocator)
}

/*
`ptr: false` keeps a rule's forward answer and stops it claiming the address.

The case it is for is a name sunk at a host that has a name of its own - a block
page served off the router - where the rule is as real a rewrite as any other
and the reverse it would imply is not the one anybody wants.
*/
@(test)
test_a_rule_that_opts_out_supplies_no_reverse :: proc(t: ^testing.T) {
	rules := make([]config.Rewrite, 2, context.temp_allocator)
	rules[0] = config.Rewrite {
		domain  = "ads.example.",
		answers = answers_of({kind = .A, v4 = {192, 168, 1, 10}}),
		ttl     = 300,
		ptr     = false,
	}
	rules[1] = config.Rewrite {
		domain  = "nas.home.",
		answers = answers_of({kind = .A, v4 = {192, 168, 1, 50}}),
		ttl     = 300,
		ptr     = true,
	}

	_, _, opted_out := reverse_rewrite_target(rules, "10.1.168.192.in-addr.arpa.")
	testing.expect(t, !opted_out, "a rule with ptr: false must not claim its address")

	// The key is per rule, so the one beside it is unaffected.
	domain, _, other := reverse_rewrite_target(rules, "50.1.168.192.in-addr.arpa.")
	testing.expect(t, other, "ptr: false on one rule must not silence another")
	testing.expect_value(t, domain, "nas.home.")

	free_all(context.temp_allocator)
}

/*
`ptr: false` on the rule that answers the name is what settles it, even when the
rule mentioning the address said nothing.

A duplicated `domain:` where only the first copy carries the opt-out is the
short way to write it: the second copy is never answered, so reading its silence
as consent would synthesise exactly the PTR the first copy was written to
prevent. A wildcard with `ptr: false` over a later rule for the same address is
the same shape.
*/
@(test)
test_the_opt_out_follows_the_rule_that_answers :: proc(t: ^testing.T) {
	rules := make([]config.Rewrite, 2, context.temp_allocator)
	rules[0] = config.Rewrite {
		domain  = "ads.example.",
		answers = answers_of({kind = .A, v4 = {192, 168, 1, 10}}),
		ttl     = 300,
		ptr     = false,
	}
	rules[1] = config.Rewrite {
		domain  = "ads.example.",
		answers = answers_of({kind = .A, v4 = {192, 168, 1, 10}}),
		ttl     = 300,
		ptr     = true,
	}

	_, _, duplicated := reverse_rewrite_target(rules, "10.1.168.192.in-addr.arpa.")
	testing.expect(t, !duplicated, "the shadowed copy must not undo the opt-out")

	wildcard := make([]config.Rewrite, 2, context.temp_allocator)
	wildcard[0] = config.Rewrite {
		domain   = "example.",
		wildcard = true,
		answers  = answers_of({kind = .A, v4 = {192, 168, 1, 10}}),
		ttl      = 300,
		ptr      = false,
	}
	wildcard[1] = config.Rewrite {
		domain  = "ads.example.",
		answers = answers_of({kind = .A, v4 = {192, 168, 1, 10}}),
		ttl     = 300,
		ptr     = true,
	}

	_, _, shadowed := reverse_rewrite_target(wildcard, "10.1.168.192.in-addr.arpa.")
	testing.expect(t, !shadowed, "the wildcard that answers the name carries the opt-out")

	free_all(context.temp_allocator)
}

// The same, for the other way a rule can be unreachable: a duplicated `domain:`
// is two rules with one name between them, and only the first is ever answered.
@(test)
test_a_duplicated_domain_supplies_one_reverse :: proc(t: ^testing.T) {
	rules := make([]config.Rewrite, 2, context.temp_allocator)
	rules[0] = config.Rewrite {
		domain  = "nas.home.",
		answers = answers_of({kind = .A, v4 = {192, 168, 1, 50}}),
		ttl     = 300,
		ptr     = true,
	}
	rules[1] = config.Rewrite {
		domain  = "nas.home.",
		answers = answers_of({kind = .A, v4 = {192, 168, 1, 51}}),
		ttl     = 300,
		ptr     = true,
	}

	domain, _, first := reverse_rewrite_target(rules, "50.1.168.192.in-addr.arpa.")
	testing.expect(t, first, "the rule that answers the name supplies its PTR")
	testing.expect_value(t, domain, "nas.home.")

	_, _, second := reverse_rewrite_target(rules, "51.1.168.192.in-addr.arpa.")
	testing.expect(t, !second, "the shadowed duplicate hands out no address, so it has no reverse")

	free_all(context.temp_allocator)
}

/*
A rule that sinks its name hands out no address at all, so there is nothing for
it to be the reverse of.

Both orders, because `apply_rewrite` sinks the name on any `.Block` answer
rather than on the first one: it walks the whole list and answers with the block
response afterwards, so an address written before the `block` is given out no
more than one written after it.
*/
@(test)
test_a_blocked_rule_supplies_no_reverse :: proc(t: ^testing.T) {
	rules := make([]config.Rewrite, 2, context.temp_allocator)
	rules[0] = config.Rewrite {
		domain  = "ads.example.",
		answers = answers_of({kind = .Block}, {kind = .A, v4 = {192, 168, 1, 77}}),
		ttl     = 300,
		ptr     = true,
	}
	rules[1] = config.Rewrite {
		domain  = "trackers.example.",
		answers = answers_of({kind = .A, v4 = {192, 168, 1, 78}}, {kind = .Block}),
		ttl     = 300,
		ptr     = true,
	}

	_, _, first := reverse_rewrite_target(rules, "77.1.168.192.in-addr.arpa.")
	testing.expect(t, !first, "a sunk rule gives out no address, so it has no reverse")

	_, _, second := reverse_rewrite_target(rules, "78.1.168.192.in-addr.arpa.")
	testing.expect(t, !second, "the address written first is sunk just the same")

	free_all(context.temp_allocator)
}

/*
An operator's own trust anchor over the reverse zone stops the synthesis, the
anchor being a request to validate exactly these names and an invented answer
being the one thing that can never be validated.

The same anchor scoping `localzones.odin` uses: `168.192.in-addr.arpa.` covers
the name under it and says nothing about `10.in-addr.arpa.`, which still gets
its PTR.
*/
@(test)
test_an_anchor_over_the_reverse_zone_stops_the_synthesis :: proc(t: ^testing.T) {
	rules := make([]config.Rewrite, 2, context.temp_allocator)
	rules[0] = config.Rewrite {
		domain  = "nas.home.",
		answers = answers_of({kind = .A, v4 = {192, 168, 1, 50}}),
		ttl     = 111,
		ptr     = true,
	}
	rules[1] = config.Rewrite {
		domain  = "pi.home.",
		answers = answers_of({kind = .A, v4 = {10, 0, 0, 5}}),
		ttl     = 111,
		ptr     = true,
	}
	anchors := make([]string, 1, context.temp_allocator)
	anchors[0] = "168.192.in-addr.arpa."

	_, anchored, anchored_ok := ask_rules(rules, "50.1.168.192.in-addr.arpa.", .PTR, anchor_zones = anchors)
	testing.expect(t, anchored_ok, "the anchored zone went unanswered")
	testing.expect_value(t, anchored, Outcome.Refused)

	resp, elsewhere, ok := ask_rules(rules, "5.0.0.10.in-addr.arpa.", .PTR, anchor_zones = anchors)
	if !testing.expect(t, ok, "an unanchored zone should still be synthesised") {
		return
	}
	testing.expect_value(t, elsewhere, Outcome.Rewritten)
	if !testing.expect(t, len(resp.answer) == 1, "the unanchored zone lost its PTR") {
		return
	}
	ptr, is_name := resp.answer[0].data.(dns.Rdata_Name)
	testing.expect(t, is_name, "the synthesised answer is not a name")
	testing.expect_value(t, ptr.name, "pi.home.")

	// And with no anchor configured at all, the first name is answered.
	_, unanchored, answered := ask_rules(rules, "50.1.168.192.in-addr.arpa.", .PTR)
	testing.expect(t, answered, "the unanchored name went unanswered")
	testing.expect_value(t, unanchored, Outcome.Rewritten)

	free_all(context.temp_allocator)
}

/*
The invariant the placement rests on: every name this can answer is inside a
locally-served zone.

`reverse.odin` claims a synthesised PTR can never be a name the validator is
holding to the public chain of trust, and that claim is what keeps it from
producing the exact shape `localzones.odin` exists to prevent - an unsigned
answer under a signed `in-addr.arpa`. The claim is about the address test rather
than about the placement, so it is asserted here against the address test: every
address a rule can be reversed into has a reverse name `is_locally_served`
claims.
*/
@(test)
test_every_synthesised_reverse_name_is_locally_served :: proc(t: ^testing.T) {
	// Every edge of every range the predicate admits, and in particular all four
	// of the zones `fe80::/10` spans - `8.e.f`, `9.e.f`, `a.e.f` and `b.e.f` -
	// since an address in the last three is as admissible as one in the first.
	names := [?]string {
		"50.1.168.192.in-addr.arpa.",
		"1.0.0.10.in-addr.arpa.",
		"255.255.255.10.in-addr.arpa.",
		"1.1.16.172.in-addr.arpa.",
		"254.255.31.172.in-addr.arpa.",
		"1.1.254.169.in-addr.arpa.",
		FD00_1_REVERSE,
		FE80_1_REVERSE,
		"f.f.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.f.f.d.f.ip6.arpa.",
		"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.9.e.f.ip6.arpa.",
		"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.a.e.f.ip6.arpa.",
		"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.b.e.f.ip6.arpa.",
		"0.0.0.10.in-addr.arpa.",
		"0.0.16.172.in-addr.arpa.",
		"255.255.31.172.in-addr.arpa.",
		"0.0.168.192.in-addr.arpa.",
		"255.255.168.192.in-addr.arpa.",
		"0.0.254.169.in-addr.arpa.",
		"255.255.254.169.in-addr.arpa.",
		"0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa.",
		"f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.d.f.ip6.arpa.",
		"0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa.",
		"f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.f.b.e.f.ip6.arpa.",
	}
	for name in names {
		v4, v4_ok := parse_reverse_v4(name)
		v6, v6_ok := parse_reverse_v6(name)
		local := (v4_ok && address_is_local_v4(v4)) || (v6_ok && address_is_local_v6(v6))
		testing.expectf(t, local, "%s should be an address a rewrite may be reversed into", name)
		testing.expectf(
			t,
			is_locally_served(name),
			"%s can be synthesised but is not inside a locally-served zone",
			name,
		)
	}
}

// The zone the SOA of an empty synthesised answer belongs to is the RFC 6303
// zone, not the queried name's parent.
@(test)
test_locally_served_zone_names_the_apex :: proc(t: ^testing.T) {
	zone, found := locally_served_zone("50.1.168.192.in-addr.arpa.")
	testing.expect(t, found, "a private reverse name is inside a locally-served zone")
	testing.expect_value(t, zone, "168.192.in-addr.arpa.")

	v6_zone, v6_found := locally_served_zone(FD00_1_REVERSE)
	testing.expect(t, v6_found, "a ULA reverse name is inside a locally-served zone")
	testing.expect_value(t, v6_zone, "d.f.ip6.arpa.")

	_, public := locally_served_zone("8.8.8.8.in-addr.arpa.")
	testing.expect(t, !public, "a public reverse name is in no locally-served zone")
}

// `name`'s `type` asked of a `local_server` answering from `rules`, with RD
// clear (see `ask_local`), under `anchor_zones`, and with
// `special_use.private_reverse` as given.
@(private)
ask_rules :: proc(
	rules: []config.Rewrite,
	name: string,
	type: dns.Type,
	anchor_zones: []string = nil,
	private_reverse := true,
) -> (
	dns.Message,
	Outcome,
	bool,
) {
	cfg: config.Config
	s := local_server(&cfg)
	cfg.rewrites = rules
	cfg.special_use.private_reverse = private_reverse
	s.anchor_zones = anchor_zones
	return ask_local(&s, name, type)
}

// The whole path, which is what says the synthesis is actually reachable rather
// than only that the helper agrees with itself.
@(test)
test_query_for_a_rewritten_address_is_answered_with_its_name :: proc(t: ^testing.T) {
	resp, outcome, ok := ask_rules(sample_rules(), "50.1.168.192.in-addr.arpa.", .PTR)
	if !testing.expect(t, ok, "the PTR for a rewritten address went unanswered") {
		return
	}
	testing.expect_value(t, outcome, Outcome.Rewritten)
	testing.expect_value(t, resp.flags.rcode, u8(dns.Rcode.No_Error))
	if !testing.expect(t, len(resp.answer) == 1, "the synthesis produced no answer record") {
		return
	}
	testing.expect_value(t, resp.answer[0].type, dns.Type.PTR)
	testing.expect_value(t, resp.answer[0].ttl, u32(111))
	ptr, is_name := resp.answer[0].data.(dns.Rdata_Name)
	testing.expect(t, is_name, "the synthesised answer is not a name")
	testing.expect_value(t, ptr.name, "nas.home.")

	free_all(context.temp_allocator)
}

/*
Another type for the same name is NODATA with an SOA, not NXDOMAIN and not a
forwarded query: the name exists, this server having just answered its PTR, and
the SOA is what lets a client remember that there is nothing else there.
*/
@(test)
test_a_synthesised_name_is_nodata_for_other_types :: proc(t: ^testing.T) {
	resp, outcome, ok := ask_rules(sample_rules(), "50.1.168.192.in-addr.arpa.", .A)
	if !testing.expect(t, ok, "an A query for a synthesised name went unanswered") {
		return
	}
	testing.expect_value(t, outcome, Outcome.Rewritten)
	testing.expect_value(t, resp.flags.rcode, u8(dns.Rcode.No_Error))
	testing.expect_value(t, len(resp.answer), 0)
	if !testing.expect(t, len(resp.authority) == 1, "NODATA carries no SOA to cache it against") {
		return
	}
	testing.expect_value(t, resp.authority[0].type, dns.Type.SOA)
	testing.expect_value(t, resp.authority[0].name, "168.192.in-addr.arpa.")

	free_all(context.temp_allocator)
}

/*
An address no rule names gets no made-up name. With `special_use.private_reverse`
off it is the upstream's to answer for, which with no upstream configured and
RD=0 is a refusal; with the key on - the default - it is the empty zone's
NXDOMAIN, still with nothing invented in it.
*/
@(test)
test_an_unnamed_private_address_is_not_answered_here :: proc(t: ^testing.T) {
	resp, outcome, ok := ask_rules(sample_rules(), "51.1.168.192.in-addr.arpa.", .PTR)
	if !testing.expect(t, ok, "the private reverse name went unanswered") {
		return
	}
	testing.expect_value(t, outcome, Outcome.Local)
	testing.expect_value(t, resp.flags.rcode, u8(dns.Rcode.NX_Domain))
	testing.expect_value(t, len(resp.answer), 0)

	_, outcome, ok = ask_rules(sample_rules(), "51.1.168.192.in-addr.arpa.", .PTR, private_reverse = false)
	testing.expect(t, ok, "with the zone not served, the name went unanswered")
	testing.expect_value(t, outcome, Outcome.Refused)

	free_all(context.temp_allocator)
}

/*
A rule written for the reverse name itself wins, the synthesis being what
happens when nothing more specific was said.
*/
@(test)
test_an_explicit_rule_for_a_reverse_name_outranks_the_synthesis :: proc(t: ^testing.T) {
	rules := make([]config.Rewrite, 2, context.temp_allocator)
	rules[0] = config.Rewrite {
		domain  = "50.1.168.192.in-addr.arpa.",
		answers = answers_of({kind = .CNAME, name = "elsewhere.example."}),
		ttl     = 60,
		ptr     = true,
	}
	rules[1] = config.Rewrite {
		domain  = "nas.home.",
		answers = answers_of({kind = .A, v4 = {192, 168, 1, 50}}),
		ttl     = 111,
		ptr     = true,
	}
	resp, outcome, ok := ask_rules(rules, "50.1.168.192.in-addr.arpa.", .PTR)
	if !testing.expect(t, ok, "the explicit rule went unanswered") {
		return
	}
	testing.expect_value(t, outcome, Outcome.Rewritten)
	if !testing.expect(t, len(resp.answer) == 1, "the explicit rule produced no answer") {
		return
	}
	testing.expect_value(t, resp.answer[0].type, dns.Type.CNAME)

	free_all(context.temp_allocator)
}

/*
A PTR this server synthesises from a rewrite sits in a private reverse zone it
serves itself, so it is answered with AA set (RFC 6303 section 3), and a type the
name has nothing of is NODATA under that zone's SOA, with RFC 6303's names.
*/
@(test)
test_a_reverse_rewrite_answers_authoritatively :: proc(t: ^testing.T) {
	cfg: config.Config
	s := local_server(&cfg)
	cfg.rewrites = sample_rules()

	Ask :: struct {
		type: dns.Type,
		ptr:  bool,
	}
	for a in ([]Ask{{type = .PTR, ptr = true}, {type = .TXT}}) {
		m, outcome, ok := ask_local(&s, "50.1.168.192.in-addr.arpa.", a.type, rd = true)
		if !testing.expectf(t, ok, "%v went unanswered, or its answer does not decode", a.type) {
			continue
		}
		testing.expectf(t, outcome != .Forwarded, "%v was forwarded", a.type)
		testing.expectf(t, m.flags.aa, "%v: AA clear on an answer from a zone served here", a.type)
		testing.expectf(t, (len(m.answer) == 1) == a.ptr, "%v: %d answers", a.type, len(m.answer))
		if !a.ptr && testing.expectf(t, len(m.authority) == 1, "%v: no SOA in authority", a.type) {
			expect_local_zone_soa(t, m.authority[0], "168.192.in-addr.arpa.")
		}
	}
	free_all(context.temp_allocator)
}

/*
With `special_use.private_reverse` off the zone is not served here, so the PTR
is a rewrite's answer in somebody else's zone: AA clear, and a NODATA under the
SOA every rewrite carries rather than RFC 6303's.
*/
@(test)
test_a_reverse_rewrite_outside_a_served_zone_is_not_authoritative :: proc(t: ^testing.T) {
	cfg: config.Config
	s := local_server(&cfg)
	cfg.rewrites = sample_rules()
	cfg.special_use.private_reverse = false

	for type in ([]dns.Type{.PTR, .TXT}) {
		m, _, ok := ask_local(&s, "50.1.168.192.in-addr.arpa.", type, rd = true)
		if !testing.expectf(t, ok, "%v went unanswered, or its answer does not decode", type) {
			continue
		}
		testing.expectf(t, !m.flags.aa, "%v: AA set on a zone not served here", type)
		if type == .PTR {
			testing.expectf(t, len(m.answer) == 1, "PTR: %d answers, so the rewrite did not answer", len(m.answer))
			continue
		}
		if testing.expectf(t, len(m.authority) == 1, "TXT: no SOA in authority") {
			soa, is_soa := m.authority[0].data.(dns.Rdata_SOA)
			testing.expectf(t, is_soa && soa.ns == SYNTH_SOA_NS, "TXT: SOA %v, want the rewrite's", m.authority[0].data)
		}
	}
	free_all(context.temp_allocator)
}
