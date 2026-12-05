package server

import "core:log"
import "core:net"
import "core:strings"
import "core:testing"
import "core:thread"
import "core:time"
import "elodin:config"
import "elodin:netx"

/*
What the limiter owes, stated as tests.

The subject is amplification: a spoofed query is a way to have this server send
somebody else's address far more traffic than the attacker spent. The limit is
kept per destination prefix, because that is the party being flooded and the
only one whose rate means anything - the sender's address is fiction.
*/

// Which of the limiter's checks `count_passed` makes.
@(private = "file")
Limiter_Check :: enum {
	Datagram,
	Stream,
	Conn,
}

/*
How many of `n` checks from `client`, at `ms`, pass: a datagram given `want`
(`rate_check`), a query on a connection answered (`stream_rate_check`), or a
connection let in (`conn_rate_check`).
*/
@(private = "file")
count_passed :: proc(r: ^Rate_Limiter, client: net.Endpoint, ms: i64, n: int, check := Limiter_Check.Datagram, want := Rate_Verdict.Allow) -> (count: int) {
	for _ in 0 ..< n {
		passed: bool
		switch check {
		case .Datagram:
			passed = rate_check(r, client, limiter_tick(ms)) == want
		case .Stream:
			passed = stream_rate_check(r, client, limiter_tick(ms))
		case .Conn:
			passed = conn_rate_check(r, client, limiter_tick(ms))
		}
		if passed {
			count += 1
		}
	}
	return
}

/*
A full bucket at `rate` admitted and then billed, every answer at 1232 bytes:
the order the server works in, and the only one that leaves the datagram pool
owing rather than at zero.
*/
@(private = "file")
overdraw :: proc(t: ^testing.T, r: ^Rate_Limiter, client: net.Endpoint, rate: int, loc := #caller_location) {
	for _ in 0 ..< rate * RRL_BURST_SECONDS {
		testing.expect_value(t, rate_check(r, client, limiter_tick(0)), Rate_Verdict.Allow, loc = loc)
	}
	for _ in 0 ..< rate * RRL_BURST_SECONDS {
		rate_charge_response(r, client, config.DEFAULT_MAX_UDP_RESPONSE, limiter_tick(0))
	}
}

// A source, whether `plausible_source` should take it for a client, and why.
@(private = "file")
Plausible_Case :: struct {
	client:    net.Endpoint,
	plausible: bool,
	what:      string,
}

@(private = "file")
check_plausible :: proc(t: ^testing.T, l: ^Listeners, cases: []Plausible_Case, loc := #caller_location) {
	for c in cases {
		got := plausible_source(l, c.client)
		testing.expectf(t, got == c.plausible, "bound to %v: %s: plausible_source said %v", l.udp_bound, c.what, got, loc = loc)
	}
}

@(private = "file")
v4 :: proc(a, b, c, d: u8, port: int = 30000) -> net.Endpoint {
	return net.Endpoint{address = net.IP4_Address{a, b, c, d}, port = port}
}

@(private = "file")
v6 :: proc(prefix: u16, host: u16, port: int = 30000) -> net.Endpoint {
	addr: net.IP6_Address
	addr[0] = 0x2001
	addr[1] = 0x0db8
	addr[2] = u16be(prefix)
	addr[3] = 0
	addr[7] = u16be(host)
	return net.Endpoint{address = addr, port = port}
}

/*
`::ffff:a.b.c.d`, the form an IPv4 client arrives in on a socket bound to `::`.

A supported, documented deployment: `config.source_allowed` undoes this mapping
before it compares a source against `server.allow_from`, so an operator who
wrote `192.168.0.0/16` covers the mapped client too. The limiter is asked to
answer the same question the same way.
*/
@(private = "file")
mapped :: proc(a, b, c, d: u8, port: int = 30000) -> net.Endpoint {
	addr: net.IP6_Address
	addr[5] = 0xffff
	addr[6] = u16be(u16(a) << 8 | u16(b))
	addr[7] = u16be(u16(c) << 8 | u16(d))
	return net.Endpoint{address = addr, port = port}
}

// An IPv6 address written as its eight groups, for the forms that only resemble
// the mapped one.
@(private = "file")
v6_of :: proc(groups: [8]u16) -> net.Address {
	addr: net.IP6_Address
	for g, i in groups {
		addr[i] = u16be(g)
	}
	return addr
}

/*
A prefix may spend its budget and no more, and it comes back with time.

The numbers: a burst of `rate * RRL_BURST_SECONDS` is what a bucket holds, so
that is what a quiet prefix may take at once, and a second of the limit refills
`1 / RRL_BURST_SECONDS` of it.
*/
@(test)
test_rate_limit_spends_and_refills :: proc(t: ^testing.T) {
	RATE :: 100
	r := make_rate_limiter(RATE, 0)
	defer destroy_rate_limiter(r)

	client := v4(203, 0, 113, 7)
	allowed := count_passed(r, client, 0, 1000, want = .Allow)
	testing.expectf(
		t,
		allowed == RATE * RRL_BURST_SECONDS,
		"a full bucket allowed %d at once, expected %d",
		allowed,
		RATE * RRL_BURST_SECONDS,
	)

	// Nothing left, and no time has passed.
	testing.expect_value(t, rate_check(r, client, limiter_tick(0)), Rate_Verdict.Drop)

	// A quarter of a second is a quarter of the rate, and not a token more.
	refilled := count_passed(r, client, 250, 1000, want = .Allow)
	testing.expectf(t, refilled == RATE / 4, "a quarter second refilled %d, expected %d", refilled, RATE / 4)

	// Long enough to have refilled many times over, capped at the burst.
	banked := count_passed(r, client, 60_000, 10000, want = .Allow)
	testing.expectf(
		t,
		banked == RATE * RRL_BURST_SECONDS,
		"a minute of idling banked %d, expected the %d cap",
		banked,
		RATE * RRL_BURST_SECONDS,
	)
}

/*
The budget is per prefix, not per address and not global.

An attacker aiming at one victim picks addresses freely inside the victim's
range, so /24 and /64 are the units that make the limit mean anything. Two
addresses in one /24 share; two /24s do not.
*/
@(test)
test_rate_limit_is_kept_per_prefix :: proc(t: ^testing.T) {
	RATE :: 10
	r := make_rate_limiter(RATE, 0)
	defer destroy_rate_limiter(r)

	// Spend one /24 dry, one address at a time.
	spent := 0
	for i in 0 ..< 1000 {
		if rate_check(r, v4(198, 51, 100, u8(i % 256)), limiter_tick(0)) == .Allow {
			spent += 1
		}
	}
	testing.expectf(
		t,
		spent == RATE * RRL_BURST_SECONDS,
		"a /24 spread over 256 addresses got %d responses, expected %d",
		spent,
		RATE * RRL_BURST_SECONDS,
	)

	// A different /24 is a different budget.
	testing.expect_value(t, rate_check(r, v4(198, 51, 101, 1), limiter_tick(0)), Rate_Verdict.Allow)
	// And the source port is not part of it: it is the address that receives.
	testing.expect_value(t, rate_check(r, v4(198, 51, 100, 1, 40000), limiter_tick(0)), Rate_Verdict.Drop)

	// The same, a /64 at a time.
	v6_spent := 0
	for i in 0 ..< 1000 {
		if rate_check(r, v6(0xaaaa, u16(i)), limiter_tick(0)) == .Allow {
			v6_spent += 1
		}
	}
	testing.expectf(
		t,
		v6_spent == RATE * RRL_BURST_SECONDS,
		"a /64 spread over 1000 addresses got %d responses, expected %d",
		v6_spent,
		RATE * RRL_BURST_SECONDS,
	)
	testing.expect_value(t, rate_check(r, v6(0xbbbb, 1), limiter_tick(0)), Rate_Verdict.Allow)
}

/*
An IPv4 client that arrived mapped is keyed on its own /24, not on `::/64`.

A socket bound to `::` serving IPv4 clients is a documented deployment - see
`mapped` above - and every `::ffff:a.b.c.d` address is zeroes in the four groups
an IPv6 source is keyed on. Keying such a source as IPv6 would put the whole
IPv4 side of a wildcard listener into one bucket: at the shipped defaults, 500
responses a second between all of them, half the excess dropped and half
truncated. Any one client inside `server.allow_from` - a busy stub, a NAT
gateway, or something deliberately trying - would then spend the budget of every
other, which is the limiter denying service to the clients it exists to protect.
*/
@(test)
test_mapped_v4_sources_keep_their_own_budget :: proc(t: ^testing.T) {
	RATE :: 10
	r := make_rate_limiter(RATE, 0)
	defer destroy_rate_limiter(r)

	// One /24, spread across every address in it: one budget between them, the
	// same as the unmapped form gets.
	spent := 0
	for i in 0 ..< 1000 {
		if rate_check(r, mapped(198, 51, 100, u8(i % 256)), limiter_tick(0)) == .Allow {
			spent += 1
		}
	}
	testing.expectf(
		t,
		spent == RATE * RRL_BURST_SECONDS,
		"a mapped /24 spread over 256 addresses got %d responses, expected %d",
		spent,
		RATE * RRL_BURST_SECONDS,
	)

	// The /24 next door, and a wholly unrelated IPv4 network: budgets of their own.
	testing.expectf(
		t,
		rate_check(r, mapped(198, 51, 101, 1), limiter_tick(0)) == .Allow,
		"the neighbouring mapped /24 was answered out of the spent one's budget",
	)
	testing.expectf(
		t,
		rate_check(r, mapped(203, 0, 113, 9), limiter_tick(0)) == .Allow,
		"an unrelated mapped IPv4 network was answered out of the spent one's budget",
	)
	// And the source port is not part of it: it is the address that receives.
	testing.expect_value(t, rate_check(r, mapped(198, 51, 100, 1, 40000), limiter_tick(0)), Rate_Verdict.Drop)
}

/*
Whichever way it arrives, one client is one prefix.

The two spellings are the same destination, so an answer sent to either is an
answer the other's budget has to have paid for. It is not only tidiness: a
server with both a `0.0.0.0` and a `::` listener sees the same IPv4 client
unmapped on one and mapped on the other, and a prefix that got a full budget per
spelling would get twice what the operator configured for the price of asking
both ways.

Both pools, because the mapping is not a UDP matter: a DoT or DoH connection to
a `::` listener arrives with a mapped peer address too.
*/
@(test)
test_a_mapped_source_and_its_v4_form_are_one_prefix :: proc(t: ^testing.T) {
	RATE :: 10
	r := make_rate_limiter(RATE, 0)
	defer destroy_rate_limiter(r)

	// Mapped first, then charged unmapped.
	testing.expect_value(t, count_passed(r, mapped(203, 0, 113, 7), 0, RATE * RRL_BURST_SECONDS), RATE * RRL_BURST_SECONDS)
	testing.expectf(
		t,
		rate_check(r, v4(203, 0, 113, 7), limiter_tick(0)) == .Drop,
		"the unmapped form of a spent prefix was given a budget of its own",
	)
	testing.expectf(
		t,
		rate_check(r, v4(203, 0, 113, 200), limiter_tick(0)) == .Drop,
		"another address in the spent /24 was given a budget of its own, unmapped",
	)

	// The other way about, on a prefix of its own.
	testing.expect_value(t, count_passed(r, v4(192, 0, 2, 5), 0, RATE * RRL_BURST_SECONDS), RATE * RRL_BURST_SECONDS)
	testing.expectf(
		t,
		rate_check(r, mapped(192, 0, 2, 5), limiter_tick(0)) == .Drop,
		"the mapped form of a spent prefix was given a budget of its own",
	)

	// The stream pool keys off the same address, so it answers the same way.
	testing.expect(t, count_passed(r, mapped(198, 51, 100, 1), 0, RATE * RRL_BURST_SECONDS, check = .Stream) == RATE * RRL_BURST_SECONDS, "the stream budget refused a query it had room for")
	testing.expectf(
		t,
		!stream_rate_check(r, v4(198, 51, 100, 2), limiter_tick(0)),
		"a connection from the unmapped form of a spent prefix was given a budget of its own",
	)
}

/*
The mapped clients of a wildcard listener are told apart over connections too.

The datagram pool is where amplification lives, so it is where a collapse would
be worth the most to an attacker, but the stream pool is keyed by the same procedure
and a `::` bind is how DoT and DoH are usually served. Collapsed, one pipelining
client would close every other IPv4 client's connections on a default
configuration.
*/
@(test)
test_mapped_v4_sources_keep_their_own_stream_budget :: proc(t: ^testing.T) {
	RATE :: 10
	r := make_rate_limiter(RATE, 0)
	defer destroy_rate_limiter(r)

	answered := 0
	for i in 0 ..< 1000 {
		if stream_rate_check(r, mapped(198, 51, 100, u8(i % 256)), limiter_tick(0)) {
			answered += 1
		}
	}
	testing.expectf(
		t,
		answered == RATE * RRL_BURST_SECONDS,
		"a mapped /24's connections got %d answers, expected %d",
		answered,
		RATE * RRL_BURST_SECONDS,
	)
	testing.expectf(
		t,
		stream_rate_check(r, mapped(203, 0, 113, 9), limiter_tick(0)),
		"an unrelated mapped IPv4 network's connection was refused out of the spent one's budget",
	)
}

/*
Exactly the mapped prefix is unmapped, and nothing that merely resembles it.

The rule is `config.address_bytes`'s rule, and keeping it one rule is the point:
ten zero bytes, then `ff ff`, then the four octets. `::ffff:0:a.b.c.d`,
`::a.b.c.d` and anything with a bit set higher up are IPv6 addresses that happen
to carry four familiar octets, and reading them as IPv4 would hand a v6 sender
the choice of which IPv4 prefix's budget to spend - the far side of the same
coin, and the direction the ACL is careful about.

Keys rather than verdicts here: two distinct prefixes land in the same bucket
about one time in `RRL_BUCKETS`, and `rate_check` cannot tell that from one
prefix, so an inequality asserted through it would pass or fail on where the
hash happens to put them, not on the rule. The key is what "same prefix" means.
*/
@(test)
test_only_the_v4_mapped_prefix_is_unmapped :: proc(t: ^testing.T) {
	r := make_rate_limiter(10, 0)
	defer destroy_rate_limiter(r)

	// 198.51.100.1 is c6:33:64:01, which is the tail the near-miss forms below
	// carry - they are the same four octets under a prefix that is not the mapping.
	V4 := net.Address(net.IP4_Address{198, 51, 100, 1})

	Keying :: struct {
		a, b: net.Address,
		same: bool,
		what: string,
	}

	CASES := []Keying {
		// The mapping, undone.
		{mapped(198, 51, 100, 1).address, V4, true, "a mapped source is the IPv4 address it names"},
		{mapped(198, 51, 100, 1).address, mapped(198, 51, 100, 254).address, true, "two mapped addresses in one /24"},
		{mapped(198, 51, 100, 1).address, v4(198, 51, 100, 99).address, true, "mapped and unmapped inside one /24"},
		{mapped(127, 0, 0, 1).address, v4(127, 0, 0, 1).address, true, "mapped loopback"},
		{mapped(255, 255, 255, 255).address, v4(255, 255, 255, 255).address, true, "the top of the IPv4 space"},
		{mapped(0, 0, 0, 1).address, mapped(0, 0, 0, 254).address, true, "the bottom of it, where every byte of the key is zero"},

		// Undone, and still a /24 at a time.
		{mapped(198, 51, 100, 1).address, mapped(198, 51, 101, 1).address, false, "the mapped /24 next door"},
		{mapped(198, 51, 100, 1).address, mapped(203, 0, 113, 1).address, false, "an unrelated mapped network"},
		// The collapse itself: mapped addresses are zeroes in the four groups an
		// IPv6 source is keyed on, so keyed as IPv6 this pair would share a key
		// and a bucket.
		{mapped(0, 0, 0, 1).address, v6_of({0, 0, 0, 0, 0, 0, 0, 1}), false, "`::ffff:0.0.0.1` is not `::1`"},

		// Forms that are not the mapping and must not be read as one.
		{v6_of({0, 0, 0, 0, 0xffff, 0, 0xc633, 0x6401}), V4, false, "`::ffff:0:198.51.100.1`, the IPv4-translated form"},
		{v6_of({0, 0, 0, 0, 0, 0xfffe, 0xc633, 0x6401}), V4, false, "one bit off the mapped prefix"},
		{v6_of({0, 0, 0, 0, 0, 0, 0xc633, 0x6401}), V4, false, "`::198.51.100.1`, the deprecated IPv4-compatible form"},
		{v6_of({0, 0, 0, 0, 1, 0xffff, 0xc633, 0x6401}), V4, false, "a bit set just above the mapped prefix"},
		{v6_of({0, 0, 0, 1, 0, 0xffff, 0xc633, 0x6401}), V4, false, "a bit set inside the four groups the /64 is taken from"},
		{v6_of({1, 0, 0, 0, 0, 0xffff, 0xc633, 0x6401}), V4, false, "a mapped tail under a prefix of its own"},
		{
			v6_of({0x2001, 0x0db8, 0, 0, 0, 0xffff, 0xc633, 0x6401}),
			V4,
			false,
			"`2001:db8::ffff:198.51.100.1`, a global address carrying the octets",
		},
		// And what being IPv6 means for them: `::/64`, the same as the ACL reads
		// them as. Sharing that bucket is the ordinary cost of sharing a /64.
		{
			v6_of({0, 0, 0, 0, 0, 0, 0xc633, 0x6401}),
			v6_of({0, 0, 0, 0, 0, 0xfffe, 0xc633, 0x6401}),
			true,
			"two addresses inside `::/64`, which is what they are",
		},

		// Neither family's own keying moved.
		{V4, v4(198, 51, 100, 200).address, true, "IPv4 keeps its /24"},
		{V4, v4(198, 51, 99, 1).address, false, "and the /24 next door is not it"},
		{v6(0xaaaa, 1).address, v6(0xaaaa, 2).address, true, "IPv6 keeps its /64"},
		{v6(0xaaaa, 1).address, v6(0xbbbb, 1).address, false, "and the /64 next door is not it"},
	}

	for c in CASES {
		ka, kb := prefix_key(r, c.a), prefix_key(r, c.b)
		testing.expectf(
			t,
			(ka == kb) == c.same,
			"%s: keys %s, expected %s",
			c.what,
			"agree" if ka == kb else "differ",
			"agreement" if c.same else "a difference",
		)
		// Zero is how an unused bucket is marked, so no address may hash to it.
		testing.expectf(t, ka != 0 && kb != 0, "%s: an address keyed to 0", c.what)
	}

	// An address of neither family is not a prefix; it gets the one key that is
	// not a hash of anything.
	testing.expect_value(t, prefix_key(r, nil), u64(1))
}

/*
The address a v4 client actually arrives as, from the kernel rather than a literal.

Every other test here builds `::ffff:a.b.c.d` by hand, which proves the judgement
and assumes the premise. This one binds `::`, sends a datagram to 127.0.0.1 from
an IPv4 socket, and asks both questions of whatever address `recv_udp` reports -
so the judgement rests on what a client really arrives as rather than on a
reading of `core:net`, and it stays honest if a platform or a future `core:net`
ever reports the unmapped form instead.

Skipped, out loud, where `::` cannot be bound: that is a property of the machine
(a container without IPv6) rather than of the code, and a hard failure there
would be a false alarm, and so is a host whose `net.ipv6.bindv6only` keeps IPv4
off a `::` socket (`netx.bindv6only`), which the listeners leave at the kernel's
default too. The line in the log is so that a runner where this never executes
is visible rather than quietly green. Anywhere else a send or a read that fails
fails the case: a skip there would hide a socket that is simply broken.
*/
@(test)
test_a_real_v4_client_on_a_wildcard_bind_is_judged_by_its_v4_address :: proc(t: ^testing.T) {
	if netx.bindv6only() {
		log.info("skipped: net.ipv6.bindv6only keeps IPv4 clients off a `::` socket here")
		return
	}
	server_socket, serr := netx.bound_udp_socket(net.IP6_Any, 0)
	if serr != nil {
		log.infof("skipped: this machine cannot bind `::` (%v)", serr)
		return
	}
	defer net.close(server_socket)
	if !set_wait(t, server_socket, .Receive_Timeout, 2 * time.Second) {
		return
	}

	bound, berr := net.bound_endpoint(server_socket)
	if berr != nil {
		testing.expectf(t, false, "cannot read the bound port: %v", berr)
		return
	}

	client_socket, cerr := net.make_unbound_udp_socket(.IP4)
	if cerr != nil {
		testing.expectf(t, false, "cannot open an IPv4 socket: %v", cerr)
		return
	}
	defer net.close(client_socket)

	payload := [1]u8{0}
	to := net.Endpoint {
		address = net.IP4_Loopback,
		port    = bound.port,
	}
	if _, err := net.send_udp(client_socket, payload[:], to); !testing.expectf(t, err == nil, "cannot send to the `::` socket over IPv4: %v", err) {
		return
	}
	buf: [4]u8
	_, from, rerr := net.recv_udp(server_socket, buf[:])
	if !testing.expectf(t, rerr == nil, "nothing arrived on the `::` socket from an IPv4 client: %v", rerr) {
		return
	}

	// Whatever form it is in, these are the two judgements that have to come out
	// the way they would for 127.0.0.1 itself.
	testing.expectf(t, is_loopback(from.address), "a real IPv4 client (%v) did not read as loopback", from.address)

	r := make_rate_limiter(10, 0)
	defer destroy_rate_limiter(r)
	testing.expectf(
		t,
		prefix_key(r, from.address) == prefix_key(r, net.IP4_Loopback),
		"a real IPv4 client (%v) was keyed as a different prefix from 127.0.0.1",
		from.address,
	)
	// And it must not be keyed as `::/64`, which is what every mapped address
	// would collapse to, putting the whole IPv4 side in one bucket.
	testing.expectf(
		t,
		prefix_key(r, from.address) != prefix_key(r, net.IP6_Any),
		"a real IPv4 client (%v) was keyed as `::/64`",
		from.address,
	)

	// The premise itself, on the record: mapped is what a dual-stack `::` bind
	// reports, and a platform that ever stops doing so should say so here.
	if _, is6 := from.address.(net.IP6_Address); !is6 {
		log.infof("note: this platform reports an IPv4 client on a `::` bind unmapped (%v)", from.address)
	}
}

/*
No single bit off the mapped prefix is read as IPv4.

`netx.unmap`'s guard is ten zero bytes and then `ff ff`, and a guard is worth
sweeping rather than sampling: a loop bound one short, a mask on the wrong byte,
a comparison against the wrong half of the pair. Every bit that can be set in
the ten zero bytes, and every bit that can be cleared in the pair, must leave the
address IPv6 - because reading one of them as IPv4 is what would let a v6 sender
choose which IPv4 prefix's budget to spend.
*/
@(test)
test_no_single_bit_off_the_mapped_prefix_is_read_as_ipv4 :: proc(t: ^testing.T) {
	r := make_rate_limiter(10, 0)
	defer destroy_rate_limiter(r)

	// `::ffff:198.51.100.1`, and the key it has to have.
	MAPPED :: [8]u16{0, 0, 0, 0, 0, 0xffff, 0xc633, 0x6401}
	v4_key := prefix_key(r, net.IP4_Address{198, 51, 100, 1})
	testing.expect_value(t, prefix_key(r, v6_of(MAPPED)), v4_key)

	// A bit set anywhere in the ten bytes that have to be zero.
	for group in 0 ..< 5 {
		for bit in 0 ..< 16 {
			groups := MAPPED
			groups[group] |= u16(1) << uint(bit)
			testing.expectf(
				t,
				prefix_key(r, v6_of(groups)) != v4_key,
				"bit %d of group %d set, and the address was still read as 198.51.100.0/24",
				bit,
				group,
			)
		}
	}
	// And a bit cleared anywhere in the `ff ff` pair.
	for bit in 0 ..< 16 {
		groups := MAPPED
		groups[5] &~= u16(1) << uint(bit)
		testing.expectf(
			t,
			prefix_key(r, v6_of(groups)) != v4_key,
			"bit %d of the `ff ff` pair cleared, and the address was still read as 198.51.100.0/24",
			bit,
		)
	}
}

/*
An unmapped source is keyed on its /24 exactly: all of it, and no more of it.

Swept over every value of every octet, because "keyed on the /24" is two claims
and a mistake in either is a real one. Too few bytes - a /16, say - and two
unrelated networks share a budget, which is the collapse of every mapped
address into `::/64` in miniature. Too many - the whole address - and the budget is per host, so an
attacker aiming at one victim spreads a flood across the 256 addresses of its
/24 and pays nothing for it, which is the reason the limit is kept per prefix at
all.
*/
@(test)
test_a_mapped_source_is_keyed_on_its_24_exactly :: proc(t: ^testing.T) {
	r := make_rate_limiter(10, 0)
	defer destroy_rate_limiter(r)

	ORIGIN := [4]u8{198, 51, 100, 1}
	v4_key := prefix_key(r, mapped(ORIGIN[0], ORIGIN[1], ORIGIN[2], ORIGIN[3]).address)

	for pos in 0 ..< 4 {
		for value in 0 ..< 256 {
			octets := ORIGIN
			octets[pos] = u8(value)
			// The host octet is below the prefix, so only it may differ freely.
			want := pos == 3 || u8(value) == ORIGIN[pos]
			got := prefix_key(r, mapped(octets[0], octets[1], octets[2], octets[3]).address) == v4_key
			testing.expectf(
				t,
				got == want,
				"octet %d set to %d: keys %s, expected %s",
				pos,
				value,
				"agree" if got else "differ",
				"agreement" if want else "a difference",
			)
		}
	}
}

/*
Every `slip`th query over the budget is answered truncated rather than dropped.

That is what keeps a real client behind a busy NAT resolving: a TC response is
too small to be worth reflecting and tells it to come back over TCP, where the
handshake proves the address. A spoofed source cannot follow that up, which is
the whole point of answering that way rather than at length.

Every `slip`th while there is a slip token to spend, that is: what the spacing
decides is which over-limit datagram may be truncated, and the pool decides how
many of those are - so this asserts the alternation over as many datagrams as the
pool can pay for, and `test_the_slip_budget_is_a_pool_of_its_own` takes it from
there. `RATE` is 80 so that an eighth of it is a whole number: 10 truncated
answers a second, `RRL_BURST_SECONDS` of them banked.
*/
@(test)
test_rate_limit_slips_a_truncated_answer :: proc(t: ^testing.T) {
	RATE :: 80
	SLIP :: 2
	SLIPS :: RATE / RRL_SLIP_SHARE * RRL_BURST_SECONDS
	r := make_rate_limiter(RATE, SLIP)
	defer destroy_rate_limiter(r)

	client := v4(192, 0, 2, 1)
	testing.expect_value(t, count_passed(r, client, 0, RATE * RRL_BURST_SECONDS), RATE * RRL_BURST_SECONDS)

	// Over the budget from here: one dropped, one truncated, alternating, for as
	// long as the slip pool holds out - which is `SLIP` of these per token in it.
	truncated, dropped := 0, 0
	for _ in 0 ..< SLIP * SLIPS {
		switch rate_check(r, client, limiter_tick(0)) {
		case .Allow:
			testing.expect(t, false, "an empty bucket allowed a response")
		case .Truncate:
			truncated += 1
		case .Drop:
			dropped += 1
		}
	}
	testing.expectf(
		t,
		truncated == SLIPS,
		"%d of the first %d over-limit queries were truncated, expected %d",
		truncated,
		SLIP * SLIPS,
		SLIPS,
	)
	testing.expectf(
		t,
		dropped == SLIPS,
		"%d of the first %d over-limit queries were dropped, expected %d",
		dropped,
		SLIP * SLIPS,
		SLIPS,
	)

	limited, slipped, _ := rate_limit_stats(r)
	testing.expect_value(t, limited, u64(SLIP * SLIPS))
	testing.expect_value(t, slipped, u64(SLIPS))

	// slip = 0 is "drop them all".
	strict := make_rate_limiter(RATE, 0)
	defer destroy_rate_limiter(strict)
	testing.expect_value(t, count_passed(strict, client, 0, RATE * RRL_BURST_SECONDS), RATE * RRL_BURST_SECONDS)
	for _ in 0 ..< 10 {
		testing.expect_value(t, rate_check(strict, client, limiter_tick(0)), Rate_Verdict.Drop)
	}
}

/*
Truncated answers are bounded by a budget of their own, not by how much arrives.

`slip` picks every Nth over-limit datagram, so charged to nothing the count of
truncated answers would be a fixed fraction of the flood: at two million
datagrams a second the shipped default would send half a million truncated
answers a second at whatever address the flood had named. Byte for byte that is a loss for the sender
- a 51-byte query draws a 40-byte reply - so it is not amplification. What it is
instead is this server made the source of traffic proportional to an attack, at
an address that never asked, on a figure the operator set to 500; and a write per
reply, competing with the single UDP read loop that would otherwise be picking up
other clients' queries.

So what is asserted is a ratio and not a count: the same limiter offered ten
times as much must truncate no more. The bound is `responses_per_second`, the
figure an operator configured, rather than the arrival rate, which is the
attacker's. `test_the_slip_budget_is_a_pool_of_its_own` says what the bound
actually is; this one says only that the flood does not set it.

`bench/results/2026-09-03-rate-limit-bystander.md` is where the unbounded figures
were measured.
*/
@(test)
test_slip_replies_are_bounded_by_a_budget_not_by_the_flood :: proc(t: ^testing.T) {
	RATE :: 500
	SLIP :: 2

	small := truncated_under_flood(RATE, SLIP, 20_000)
	large := truncated_under_flood(RATE, SLIP, 200_000)

	testing.expectf(
		t,
		small == large,
		"a flood ten times the size drew %d truncated answers against %d, so their number follows the attack and not a budget",
		large,
		small,
	)
	testing.expectf(
		t,
		large <= RATE * RRL_BURST_SECONDS,
		"%d truncated answers went out at one instant, past the %d a prefix's whole response budget holds",
		large,
		RATE * RRL_BURST_SECONDS,
	)
}

/*
Truncated answers a fresh limiter sends when `offered` over-limit datagrams
arrive at one instant, the prefix's datagram pool already emptied.

One instant throughout, so nothing refills and the count is the pool's and not
the clock's.
*/
@(private = "file")
truncated_under_flood :: proc(rate, slip, offered: int) -> int {
	r := make_rate_limiter(rate, slip)
	defer destroy_rate_limiter(r)

	client := v4(192, 0, 2, 77)
	for _ in 0 ..< rate * RRL_BURST_SECONDS {
		rate_check(r, client, limiter_tick(0))
	}

	truncated := count_passed(r, client, 0, offered, want = .Truncate)
	return truncated
}

/*
What the bound on truncated answers actually is: a pool, refilled like the others
and spent from neither of them.

An eighth of `responses_per_second` per prefix, banked `RRL_BURST_SECONDS` deep -
the arithmetic and the reason for the fraction are in `RRL_SLIP_SHARE`. Three
things are asserted about it, and the third is the one that matters most: a second
of quiet buys the prefix its whole `responses_per_second` in *full* answers,
undiminished by the truncated ones sent while the budget was empty. The slip is a
reply this server sends and is charged for, but it is not charged to the pool an
answer comes out of - a client whose prefix was flooded is not made to pay for the
invitations the flood drew.

The other two: the pool is exactly its capacity however much is offered against
it, and it comes back with the clock rather than staying dry - a client behind a
busy NAT keeps being told to go to TCP for as long as the flood lasts, just not
once per datagram the flood sends.

One instant per stage, so nothing refills except where the stage is the refill.
*/
@(test)
test_the_slip_budget_is_a_pool_of_its_own :: proc(t: ^testing.T) {
	// An eighth of 80 is a whole number, so the figures below are exact rather
	// than rounded: 10 truncated answers a second, 20 banked.
	RATE :: 80
	SLIP :: 2
	SLIPS :: RATE / RRL_SLIP_SHARE * RRL_BURST_SECONDS

	r := make_rate_limiter(RATE, SLIP)
	defer destroy_rate_limiter(r)

	client := v4(203, 0, 113, 5)
	testing.expect_value(t, count_passed(r, client, 0, RATE * RRL_BURST_SECONDS), RATE * RRL_BURST_SECONDS)

	// The pool, to the token, against a flood far larger than it.
	truncated := count_passed(r, client, 0, 10_000, want = .Truncate)
	testing.expectf(t, truncated == SLIPS, "%d truncated answers came out of a pool holding %d", truncated, SLIPS)

	// A second on, and the response budget is the whole of what an operator
	// configured: the slips were not taken out of it.
	allowed := count_passed(r, client, 1000, RATE, want = .Allow)
	testing.expectf(
		t,
		allowed == RATE,
		"a second of refill answered %d datagrams in full, not the %d responses/s configured",
		allowed,
		RATE,
	)

	// Nor was the stream pool, which is the one the truncated answers send a
	// client to.
	testing.expect(t, count_passed(r, client, 1000, RATE * RRL_BURST_SECONDS, check = .Stream) == RATE * RRL_BURST_SECONDS, "a connection was refused a query the stream pool had room for")
	testing.expect(t, !stream_rate_check(r, client, limiter_tick(1000)), "the stream pool answered past what it holds")

	// And the slip pool refills too: a second of it, and no more, for the flood
	// that is still arriving.
	refilled := count_passed(r, client, 1000, 10_000, want = .Truncate)
	testing.expectf(
		t,
		refilled == RATE / RRL_SLIP_SHARE,
		"a second of refill truncated %d answers, expected the %d a second the pool accrues",
		refilled,
		RATE / RRL_SLIP_SHARE,
	)
}

/*
What one prefix can be made to receive is bytes, not sendings.

The budget is a count, and a count is worth whatever the answers weigh: the same
`responses_per_second` buys a victim 50 KB/s of ~100-byte NODATAs or 616 KB/s of
full 1232-byte DNSSEC answers, and which of the two it is is the attacker's to
choose by choosing the question. That is the defect this asserts against - the
figure an operator sets is a quantity of traffic, and a quantity that moves
twelvefold with somebody else's query is not one they can set.

Charged by size it stops moving. Both floods below draw the same number of
tokens; what differs is how many answers those tokens buy, which is the right way
round.

The ceiling is `capacity * ESTIMATE` and not `RATE * ESTIMATE`, because a full
bucket is what a quiet prefix may spend at once - `RRL_BURST_SECONDS` of it, the
same burst the count has always allowed.
*/
@(test)
test_the_bytes_a_prefix_is_sent_do_not_depend_on_the_answer :: proc(t: ^testing.T) {
	RATE :: 100
	// Not a figure with anything in particular to recommend it: small enough
	// against a 1232-byte answer that the multiplier is visible, and above
	// `config.MIN_RESPONSE_SIZE_ESTIMATE`, which is the smallest an operator can
	// write.
	ESTIMATE :: 128
	LARGE :: config.DEFAULT_MAX_UDP_RESPONSE
	SMALL :: 100

	ceiling := RATE * RRL_BURST_SECONDS * ESTIMATE

	large_bytes := 0
	{
		r := make_rate_limiter(RATE, 0, response_size_estimate = ESTIMATE)
		defer destroy_rate_limiter(r)
		client := v4(203, 0, 113, 60)
		for _ in 0 ..< 1000 {
			if rate_check(r, client, limiter_tick(0)) != .Allow {
				continue
			}
			// What the read loop and the query's fiber do, in the order they do it:
			// admitted on one token, billed for the rest once the answer exists.
			rate_charge_response(r, client, LARGE, limiter_tick(0))
			large_bytes += LARGE
		}
	}

	small_bytes := 0
	{
		r := make_rate_limiter(RATE, 0, response_size_estimate = ESTIMATE)
		defer destroy_rate_limiter(r)
		client := v4(203, 0, 113, 61)
		for _ in 0 ..< 1000 {
			if rate_check(r, client, limiter_tick(0)) != .Allow {
				continue
			}
			rate_charge_response(r, client, SMALL, limiter_tick(0))
			small_bytes += SMALL
		}
	}

	testing.expectf(
		t,
		large_bytes <= ceiling,
		"a flood answered %d bytes at one prefix, past the %d its budget denominates",
		large_bytes,
		ceiling,
	)
	testing.expectf(
		t,
		small_bytes <= ceiling,
		"small answers drew %d bytes, past the %d the same budget denominates",
		small_bytes,
		ceiling,
	)
	/*
	And there is no spread: what the attacker chooses is how many answers their
	bytes are cut into, not how many bytes their answers come to. The large
	flood still draws more than half the ceiling, so the bound above is a bound
	on a flood that reached it, not on one the limiter stopped early.
	*/
	testing.expectf(
		t,
		large_bytes * 2 > ceiling,
		"the large flood drew %d bytes of the %d it is entitled to, so this is measuring something else",
		large_bytes,
		ceiling,
	)
}

/*
A prefix asking small questions is charged one token an answer.

The other half of the property above: an answer that fits inside the estimate
costs one token, so the count is still a count for every client whose answers are
ordinary - which at the shipped figures is every client, since the estimate is the
ceiling unless an operator writes one.
*/
@(test)
test_an_answer_inside_the_estimate_costs_one_token :: proc(t: ^testing.T) {
	RATE :: 100
	ESTIMATE :: 128
	r := make_rate_limiter(RATE, 0, response_size_estimate = ESTIMATE)
	defer destroy_rate_limiter(r)

	client := v4(203, 0, 113, 62)
	answered := 0
	for _ in 0 ..< 1000 {
		if rate_check(r, client, limiter_tick(0)) != .Allow {
			continue
		}
		// Exactly the estimate, which is the boundary: `ceil(128/128)` is one.
		rate_charge_response(r, client, ESTIMATE, limiter_tick(0))
		answered += 1
	}
	testing.expectf(
		t,
		answered == RATE * RRL_BURST_SECONDS,
		"a prefix whose answers fit the estimate was answered %d times, expected the %d its budget holds",
		answered,
		RATE * RRL_BURST_SECONDS,
	)
}

/*
No estimate charges one token per answer, whatever the answer.

Which is what every configuration that does not name one gets: the loader
resolves it to `server.max_udp_response`, so no datagram can exceed it, and the
limiter's own default of 0 is the same statement for the callers that build one
by hand. A change that cost an existing deployment answers it gets would be this
test failing.
*/
@(test)
test_without_an_estimate_the_budget_is_the_count_it_was :: proc(t: ^testing.T) {
	RATE :: 100
	r := make_rate_limiter(RATE, 0)
	defer destroy_rate_limiter(r)

	client := v4(203, 0, 113, 63)
	answered := 0
	for _ in 0 ..< 1000 {
		if rate_check(r, client, limiter_tick(0)) != .Allow {
			continue
		}
		rate_charge_response(r, client, 4096, limiter_tick(0))
		answered += 1
	}
	testing.expectf(
		t,
		answered == RATE * RRL_BURST_SECONDS,
		"%d answers with no estimate configured, expected the %d the count allows",
		answered,
		RATE * RRL_BURST_SECONDS,
	)

	// The same again for an estimate the answer cannot reach, which is what the
	// configured default amounts to.
	big := make_rate_limiter(RATE, 0, response_size_estimate = 4096)
	defer destroy_rate_limiter(big)
	answered = 0
	for _ in 0 ..< 1000 {
		if rate_check(big, client, limiter_tick(0)) != .Allow {
			continue
		}
		rate_charge_response(big, client, config.DEFAULT_MAX_UDP_RESPONSE, limiter_tick(0))
		answered += 1
	}
	testing.expectf(
		t,
		answered == RATE * RRL_BURST_SECONDS,
		"%d answers with the estimate above the ceiling, expected the %d the count allows",
		answered,
		RATE * RRL_BURST_SECONDS,
	)
}

/*
The overspend is carried, and the next query in the prefix is what pays it.

The check runs before the answer exists, so the token it spends is a deposit and
the remainder is billed afterwards - there is no way to refuse a datagram for the
size of an answer that has not been packed yet. What makes that sound is the
bucket: the debt is still in it when the next query arrives.

Counted exactly rather than approximately, because the arithmetic is the claim:
one 1232-byte answer at an estimate of 128 is ten tokens of the two hundred a
full bucket holds, so a hundred and ninety small answers are left and not a
hundred and ninety-one.
*/
@(test)
test_an_oversized_answer_is_paid_for_by_the_next_query :: proc(t: ^testing.T) {
	RATE :: 100
	ESTIMATE :: 128
	r := make_rate_limiter(RATE, 0, response_size_estimate = ESTIMATE)
	defer destroy_rate_limiter(r)

	client := v4(203, 0, 113, 64)
	testing.expect_value(t, rate_check(r, client, limiter_tick(0)), Rate_Verdict.Allow)
	rate_charge_response(r, client, config.DEFAULT_MAX_UDP_RESPONSE, limiter_tick(0))

	// 1232 bytes at 128 is ten tokens: the one the check took and nine more.
	COST :: 10
	left := 0
	for _ in 0 ..< 1000 {
		if rate_check(r, client, limiter_tick(0)) != .Allow {
			continue
		}
		rate_charge_response(r, client, 60, limiter_tick(0))
		left += 1
	}
	expected := RATE * RRL_BURST_SECONDS - COST
	testing.expectf(
		t,
		left == expected,
		"one 1232-byte answer left %d small ones in the bucket, expected %d",
		left,
		expected,
	)
}

/*
The other pools are not charged for a datagram's size.

The separation the top of `ratelimit.odin` argues for, asked of the size charge:
a prefix whose answers are large must not thereby lose the connections it may
open or the queries it may ask over them. Nothing about a large UDP answer says
anything about the work behind a query on a connection, and a size charged to the
`Connection` pool would be a datagram deciding whether a stranger's clients may
connect - which is the hole a separate pool exists to close.

The two transports here; `Slip` is the third, and it is the recourse rather than
a transport, so it is asked for on its own below.
*/
@(test)
test_the_size_charge_is_the_datagram_pool_alone :: proc(t: ^testing.T) {
	RATE :: 10
	ESTIMATE :: 128
	r := make_rate_limiter(RATE, 0, response_size_estimate = ESTIMATE)
	defer destroy_rate_limiter(r)

	client := v4(203, 0, 113, 65)
	// The datagram pool spent and overspent: a full bucket of large answers,
	// admitted and then billed, which is both the order the server does it in and
	// the only one that leaves the pool owing rather than at zero.
	overdraw(t, r, client, RATE)
	testing.expect_value(t, rate_check(r, client, limiter_tick(0)), Rate_Verdict.Drop)

	streamed := count_passed(r, client, 0, RATE * RRL_BURST_SECONDS, check = .Stream)
	testing.expectf(
		t,
		streamed == RATE * RRL_BURST_SECONDS,
		"large datagram answers took %d of the %d queries the prefix's connections were owed",
		streamed,
		RATE * RRL_BURST_SECONDS,
	)

	opened := count_passed(r, client, 0, RATE * RRL_BURST_SECONDS, check = .Conn)
	testing.expectf(
		t,
		opened == RATE * RRL_BURST_SECONDS,
		"large datagram answers took %d of the %d connections the prefix could open",
		opened,
		RATE * RRL_BURST_SECONDS,
	)

	rescued := 0
	for _ in 0 ..< RATE * RRL_BURST_SECONDS {
		if spend_token(r, client, limiter_tick(0), .Proven) {
			rescued += 1
		}
	}
	testing.expectf(
		t,
		rescued == RATE * RRL_BURST_SECONDS,
		"large datagram answers took %d of the %d rescues the prefix's cookie clients were owed",
		rescued,
		RATE * RRL_BURST_SECONDS,
	)
}

/*
And the way out is still open to a prefix that owes tokens.

The one property the debt must not cost, since it is the only thing a real client
caught behind a spoofed flood has: `slip` answers one in `slip` over-limit
datagrams truncated, which is what tells that client to come back over TCP, where
the handshake proves its address and no datagram budget follows it. A `Slip` pool
charged for a datagram's size would close that door exactly when a flood of large
answers had opened the debt - the clients who need the invitation are the ones
whose prefix is deepest overdrawn.

Nothing charges it, because `rate_charge_response` touches the pool that admitted
the datagram, `Datagram` or `Proven`, and no other. Asserted against a bucket that is not merely empty but owing: a full
bucket admitted and then billed, which is the burst the read loop lets through
before the first answer is weighed.
*/
@(test)
test_a_prefix_in_debt_is_still_offered_its_slip :: proc(t: ^testing.T) {
	RATE :: 100
	SLIP :: 2
	ESTIMATE :: 128
	r := make_rate_limiter(RATE, SLIP, response_size_estimate = ESTIMATE)
	defer destroy_rate_limiter(r)

	client := v4(203, 0, 113, 68)
	overdraw(t, r, client, RATE)

	// A second of refill leaves the prefix deep in the debt `overdraw` ran up,
	// so every one of these is over the budget - and one in `SLIP` of them comes
	// back truncated anyway.
	slipped := count_passed(r, client, 1000, 10, want = .Truncate)
	testing.expectf(
		t,
		slipped == 10 / SLIP,
		"a prefix in debt was offered %d truncated answers out of 10, expected the %d its slip spacing owes it",
		slipped,
		10 / SLIP,
	)
}

/*
The debt outlives the burst that ran it up, and time is what repays it.

The charge lands after the admission rather than with it, so the read loop can
admit a full bucket of queries before the first answer is billed - which is what
a flood looks like from here. What follows is a prefix that owes for every one of
them, and is quiet until it has paid: two hundred 1232-byte answers at an
estimate of 128 are ten tokens each, eighteen seconds of debt at a hundred a
second once the admissions are counted, so it is still refused one and ten
seconds on and answered again at twenty.

Uncapped on purpose. The overspend is exactly what a floor would forgive - the
burst is where the large answers are - and forgiving it would leave
`responses_per_second * response_size_estimate` an average this server exceeds
whenever a flood pauses. What it costs is written down beside
`rate_charge_response`.
*/
@(test)
test_the_debt_from_a_burst_is_carried_until_it_is_repaid :: proc(t: ^testing.T) {
	RATE :: 100
	ESTIMATE :: 128
	r := make_rate_limiter(RATE, 0, response_size_estimate = ESTIMATE)
	defer destroy_rate_limiter(r)

	client := v4(203, 0, 113, 66)
	// A full bucket admitted and then billed, which is the order the read loop
	// and the query fibers do it in when a flood arrives faster than it is
	// answered.
	overdraw(t, r, client, RATE)

	/*
	Two hundred answers at ten tokens each is two thousand, of which the admits
	paid two hundred: eighteen seconds of debt at a hundred a second. A second of
	refill is not it, and neither is ten.
	*/
	testing.expect_value(t, rate_check(r, client, limiter_tick(1000)), Rate_Verdict.Drop)
	testing.expect_value(t, rate_check(r, client, limiter_tick(10_000)), Rate_Verdict.Drop)
	// And it is repaid rather than permanent: past the eighteen seconds the
	// prefix is answering again.
	testing.expect_value(t, rate_check(r, client, limiter_tick(20_000)), Rate_Verdict.Allow)
}

/*
A prefix in debt is not a prefix somebody else can take the bucket of.

The takeover in `rate_bucket` hands a bucket to a newcomer only once every pool
has refilled to capacity, and a pool below zero is further from that than an
empty one - so the arithmetic that lets a bucket owe tokens cannot be turned into
a way to clear a live prefix's accounting by arriving beside it. The flood of
strangers here is what `test_a_flood_of_prefixes_does_not_reset_a_live_bucket`
does to a bucket that is merely empty, asked again of one that is overdrawn.
*/
@(test)
test_a_prefix_in_debt_keeps_its_bucket :: proc(t: ^testing.T) {
	RATE :: 100
	ESTIMATE :: 128
	r := make_rate_limiter(RATE, 0, response_size_estimate = ESTIMATE)
	defer destroy_rate_limiter(r)

	victim := v4(198, 51, 100, 5)
	/*
	Admitted first and billed after, which is the order the read loop and the
	query fibers do it in - and the only order that leaves the bucket owing rather
	than merely empty. Billing as each answer is admitted stops at zero: the
	check refuses the next datagram the moment the tokens run out, so nothing is
	left to overspend, and a millisecond of refill would hand the prefix an
	answer. Overdrawn is the precondition here, so it is set up as a flood sets
	it up.
	*/
	overdraw(t, r, victim, RATE)
	testing.expect_value(t, rate_check(r, victim, limiter_tick(0)), Rate_Verdict.Drop)

	// Strangers who land on the victim's bucket, which is what the property is
	// about: each shares what is left of it, which is nothing.
	expect_strangers_share_nothing(t, r, victim, 10)
	testing.expect_value(t, rate_check(r, victim, limiter_tick(10)), Rate_Verdict.Drop)
}

/*
Up to `want` prefixes other than `victim`'s whose bucket is `victim`'s own. The
bucket is a keyed hash, so they are found by search: out of sixteen /8s from
10/8, about 64 of the million /24s land on any one bucket, so finding none has a
chance near e^-64. Out of other /8s than the victim's, so a query in its prefix
is never taken for a stranger arriving beside it.
*/
@(private = "file")
bucket_strangers :: proc(r: ^Rate_Limiter, victim: net.Endpoint, want: int) -> []net.Endpoint {
	own := prefix_key(r, victim.address)
	out := make([dynamic]net.Endpoint, 0, want, context.temp_allocator)
	for i := 0; i < 1 << 20 && len(out) < want; i += 1 {
		stranger := v4(u8(10 + (i >> 16)), u8(i >> 8), u8(i), 1)
		key := prefix_key(r, stranger.address)
		if key != own && key % RRL_BUCKETS == own % RRL_BUCKETS {
			append(&out, stranger)
		}
	}
	return out[:]
}

// Strangers on `victim`'s live bucket, at `ms`, are each refused: they share
// what is left of it rather than take it over.
@(private = "file")
expect_strangers_share_nothing :: proc(t: ^testing.T, r: ^Rate_Limiter, victim: net.Endpoint, ms: i64, loc := #caller_location) {
	strangers := bucket_strangers(r, victim, 8)
	testing.expect(t, len(strangers) > 0, "no prefix shares the victim's bucket", loc = loc)
	for s in strangers {
		testing.expectf(t, rate_check(r, s, limiter_tick(ms)) == .Drop, "a stranger on the victim's spent bucket was answered", loc = loc)
	}
}

/*
A limiter that is off allows everything, since that is what a nil one means to
every caller.

Including the size charge, which `udp_job` makes on every answer it sends without
asking whether there is a limiter to charge: `rate_limit.enabled: false` leaves
`Server.limiter` nil, so the nil here is the configuration an operator wrote and
not a defensive guard against nothing.
*/
@(test)
test_rate_limit_disabled_allows_everything :: proc(t: ^testing.T) {
	for i in 0 ..< 1000 {
		testing.expect_value(t, rate_check(nil, v4(192, 0, 2, u8(i % 256)), limiter_tick(0)), Rate_Verdict.Allow)
		rate_charge_response(nil, v4(192, 0, 2, u8(i % 256)), 4096, limiter_tick(0))
		testing.expect(
			t,
			stream_rate_check(nil, v4(192, 0, 2, u8(i % 256)), limiter_tick(0)),
			"a disabled limiter refused a query on a connection",
		)
		// Including the connections themselves: `rate_limit.enabled: false` has
		// to mean the accept loop is back to where it was, or turning the
		// limiter off would leave a bound on nothing an operator asked for.
		testing.expect(
			t,
			conn_rate_check(nil, v4(192, 0, 2, u8(i % 256)), limiter_tick(0)),
			"a disabled limiter refused a connection",
		)
	}
	limited, slipped, conn_limited := rate_limit_stats(nil)
	testing.expect_value(t, limited, u64(0))
	testing.expect_value(t, slipped, u64(0))
	testing.expect_value(t, conn_limited, u64(0))
}

/*
A flood from every prefix there is must not take a quiet client's budget with
it.

The table is a fixed number of buckets, so prefixes collide - and if a colliding
newcomer could take over a bucket that was still being spent, an attacker with
enough source addresses would clear everyone's accounting as fast as it filled.
A bucket is only handed over once it has refilled, which is the point at which
its previous owner has nothing left to lose.
*/
@(test)
test_a_flood_of_prefixes_does_not_reset_a_live_bucket :: proc(t: ^testing.T) {
	RATE :: 4
	r := make_rate_limiter(RATE, 0)
	defer destroy_rate_limiter(r)

	victim := v4(198, 51, 100, 10)
	testing.expect_value(t, count_passed(r, victim, 0, RATE * RRL_BURST_SECONDS), RATE * RRL_BURST_SECONDS)
	testing.expect_value(t, rate_check(r, victim, limiter_tick(0)), Rate_Verdict.Drop)

	// Strangers on the victim's own bucket, at the same instant, so nothing has
	// had a chance to refill.
	expect_strangers_share_nothing(t, r, victim, 0)

	testing.expectf(
		t,
		rate_check(r, victim, limiter_tick(0)) == .Drop,
		"a flood of other prefixes gave the limited one its budget back",
	)
}

/*
Two things a datagram's source can say that no answer could ever reach.

Port 0 receives nothing. Our own listening endpoint is this server talking to
itself: every answer arrives as the next query, and the loop runs at whatever
rate the socket sustains. The wildcard bind is the case that needs care - the
source of our own datagrams is then whichever local address their query was
sent to, not the 0.0.0.0 we bound - so a source on our port from a loopback
address is refused too.
*/
@(test)
test_implausible_sources_are_refused :: proc(t: ^testing.T) {
	socket, err := netx.bound_udp_socket(net.IP4_Loopback, 0)
	if err != nil {
		testing.expectf(t, false, "cannot bind a loopback socket: %v", err)
		return
	}
	defer net.close(socket)
	bound, berr := net.bound_endpoint(socket)
	if berr != nil {
		testing.expectf(t, false, "cannot read the bound port: %v", berr)
		return
	}
	// `plausible_source` reads the bound endpoint and nothing else, so the
	// socket is here only to have bound a port that no other test can hold.
	l := Listeners {
		udp_bound = bound,
	}

	CASES := []Plausible_Case {
		{net.Endpoint{address = net.IP4_Address{192, 0, 2, 1}, port = 40000}, true, "an ordinary client"},
		{net.Endpoint{address = net.IP4_Address{192, 0, 2, 1}, port = 0}, false, "source port zero"},
		{net.Endpoint{address = net.IP4_Loopback, port = bound.port}, false, "our own endpoint"},
		{net.Endpoint{address = net.IP6_Loopback, port = bound.port}, false, "loopback on our port"},
		// Somebody else's resolver on our port is a loop between two servers,
		// but it is not one this end can tell from a client that picked an
		// unusual source port, so it is answered.
		{net.Endpoint{address = net.IP4_Address{192, 0, 2, 1}, port = bound.port}, true, "another host on our port"},
	}

	check_plausible(t, &l, CASES)
}

/*
A source no unicast reply can be addressed to (#297).

Multicast, the limited broadcast and the unspecified address are never the
address of one host waiting for an answer, and with `allow_from: []` nothing
before this check looks at the address at all. Refused on every port, in either
spelling of an IPv4 address, whatever we are bound to.

0.0.0.0 is the sharpest of them: on Linux a datagram sent to it is delivered to
this host, so answering a query spoofed from 0.0.0.0 is this server sending to
itself on a port of the spoofer's choosing.

What stays plausible is asserted beside them, so a check that grew to swallow
its neighbours fails here too: the edges of 224/4 and ff00::/8, the rest of
0.0.0.0/8 and of 240/4 (unicast on stacks that have taken the unicast
extensions, and dropped as martians by the kernel everywhere else), and ::1.
*/
@(test)
test_non_unicast_sources_are_refused :: proc(t: ^testing.T) {
	PORT :: 40000
	binds := []Listeners {
		{udp_bound = net.Endpoint{address = net.IP4_Any, port = 53}},
		{udp_bound = net.Endpoint{address = net.IP6_Any, port = 53}},
		{udp_bound = v4(192, 0, 2, 53, 53)},
	}

	CASES := []Plausible_Case {
		{v4(0, 0, 0, 0, PORT), false, "0.0.0.0"},
		{mapped(0, 0, 0, 0, PORT), false, "::ffff:0.0.0.0"},
		{net.Endpoint{address = net.IP6_Any, port = PORT}, false, "::"},
		{v4(224, 0, 0, 1, PORT), false, "224.0.0.1, all hosts"},
		{v4(224, 0, 0, 251, PORT), false, "224.0.0.251, mDNS"},
		{v4(239, 255, 255, 255, PORT), false, "the top of 224/4"},
		{mapped(239, 255, 255, 250, PORT), false, "239.255.255.250, mapped"},
		{v4(255, 255, 255, 255, PORT), false, "the limited broadcast"},
		{mapped(255, 255, 255, 255, PORT), false, "the limited broadcast, mapped"},
		{net.Endpoint{address = v6_of({0xff02, 0, 0, 0, 0, 0, 0, 1}), port = PORT}, false, "ff02::1, all nodes"},
		{net.Endpoint{address = v6_of({0xff05, 0, 0, 0, 0, 0, 0x1, 0x3}), port = PORT}, false, "ff05::1:3, all DHCP servers"},
		{net.Endpoint{address = v6_of({0xff0e, 0, 0, 0, 0, 0, 0, 0xfb}), port = PORT}, false, "ff0e::fb, global scope"},
		{net.Endpoint{address = v6_of({0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff}), port = PORT}, false, "the top of ff00::/8"},
		// The neighbours, which are clients.
		{v4(223, 255, 255, 255, PORT), true, "just below 224/4"},
		{v4(240, 0, 0, 1, PORT), true, "240/4 past the multicast block"},
		{v4(255, 255, 255, 254, PORT), true, "just below the limited broadcast"},
		{v4(0, 0, 0, 1, PORT), true, "the rest of 0.0.0.0/8"},
		{mapped(0, 0, 0, 1, PORT), true, "the rest of 0.0.0.0/8, mapped"},
		{net.Endpoint{address = v6_of({0xfeff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff}), port = PORT}, true, "just below ff00::/8"},
		{net.Endpoint{address = v6_of({0, 0, 0, 0, 0, 0, 0, 1}), port = PORT}, true, "::1 on a port of its own"},
		{net.Endpoint{address = v6_of({0, 0, 0, 0, 0, 0, 0, 2}), port = PORT}, true, "::2 is not ::"},
		// Not the mapping, so the IPv6 rule applies: `::e000:1` is not 224.0.0.1.
		{net.Endpoint{address = v6_of({0, 0, 0, 0, 0, 0, 0xe000, 0x0001}), port = PORT}, true, "the compat form of 224.0.0.1"},
	}

	for &l in binds {
		check_plausible(t, &l, CASES)
	}
}

/*
The premise the unspecified-address half of the test above rests on: on Linux a
datagram sent to 0.0.0.0 or `::` arrives at this host. A reply to a query
spoofed from either is this server writing to one of its own ports.
*/
@(test)
test_a_reply_to_the_unspecified_address_comes_home :: proc(t: ^testing.T) {
	when ODIN_OS != .Linux {
		return
	}
	check :: proc(t: ^testing.T, loopback, unspecified: net.Address) {
		rx, err := netx.bound_udp_socket(loopback, 0)
		if err != nil {
			log.infof("no socket on %v (%v), skipped", loopback, err)
			return
		}
		defer net.close(rx)
		// Without the timeout a datagram that never arrives hangs the run.
		if oerr := net.set_option(rx, .Receive_Timeout, time.Second); oerr != nil {
			testing.expectf(t, false, "cannot set a receive timeout: %v", oerr)
			return
		}
		bound, berr := net.bound_endpoint(rx)
		if berr != nil {
			testing.expectf(t, false, "cannot read the bound port: %v", berr)
			return
		}
		tx, terr := net.make_unbound_udp_socket(net.family_from_address(loopback))
		if terr != nil {
			testing.expectf(t, false, "cannot make a sending socket: %v", terr)
			return
		}
		defer net.close(tx)
		_, serr := net.send_udp(tx, transmute([]u8)string("x"), net.Endpoint{address = unspecified, port = bound.port})
		buf: [8]u8
		n, _, rerr := net.recv_udp(rx, buf[:])
		testing.expectf(t, serr == nil && rerr == nil && n == 1, "a datagram to %v did not arrive on %v: %v %v", unspecified, loopback, serr, rerr)
	}
	check(t, net.IP4_Loopback, net.IP4_Any)
	check(t, net.IP6_Loopback, net.IP6_Any)
}

/*
Under a wildcard bind, our own datagram to an IPv4 destination comes back mapped.

`plausible_source`'s last line is there for exactly one case: bound to the
wildcard, the source of our own datagrams is whichever local address the route
picked rather than the address we asked for, so a datagram from a loopback
address on our own port is this server talking to itself. On a `::` bind, that
address is `::ffff:127.0.0.1` - which read as a plain IPv6 address is not
`::1`, and so would be taken for a client.

Milder than the budget above, because `handle_query` drops anything with QR set
before it looks at the question, so the exchange is one datagram each way rather
than a loop. It is the same normalisation, and the test above asserts the
unmapped form, so the mapped one is held to it too.

Bound to `::` here, since that is the deployment the mapping arises in at all,
and no socket: `plausible_source` reads `udp_bound` and nothing else.
*/
@(test)
test_mapped_loopback_on_our_own_port_is_not_a_client :: proc(t: ^testing.T) {
	PORT :: 5353
	l := Listeners {
		udp_bound = net.Endpoint{address = net.IP6_Any, port = PORT},
	}

	CASES := []Plausible_Case {
		{mapped(127, 0, 0, 1, PORT), false, "our own datagram to an IPv4 destination"},
		{mapped(127, 1, 2, 3, PORT), false, "the rest of 127/8, mapped"},
		{mapped(127, 255, 255, 254, PORT), false, "the top of 127/8, mapped"},
		{net.Endpoint{address = net.IP4_Loopback, port = PORT}, false, "the unmapped form"},
		{net.Endpoint{address = net.IP6_Loopback, port = PORT}, false, "`::1`, unmapped"},
		{net.Endpoint{address = net.IP6_Any, port = PORT}, false, "the wildcard we bound, claimed as a source"},
		// Loopback is not refused as such - only on our own port, where it can
		// only be us. A local stub resolver asks from 127.0.0.1 like anything else.
		{mapped(127, 0, 0, 1, 40000), true, "a mapped loopback client on a port of its own"},
		{mapped(127, 0, 0, 1, 0), false, "port zero outranks all of it"},
		// The edges of 127/8, which is the whole of what loopback means for IPv4.
		{mapped(126, 255, 255, 255, PORT), true, "just below 127/8, on our port"},
		{mapped(128, 0, 0, 1, PORT), true, "just above it, on our port"},
		{mapped(0, 0, 0, 1, PORT), true, "and 0.0.0.0/8 is not loopback either"},
		// Not the mapping, so not unmapped - the rule `config.address_bytes`
		// applies. `::7f00:1` is the deprecated compat form of 127.0.0.1 and is
		// not an address this stack sources datagrams from.
		{net.Endpoint{address = v6_of({0, 0, 0, 0, 0, 0, 0x7f00, 0x0001}), port = PORT}, true, "the compat form of 127.0.0.1"},
		{
			net.Endpoint{address = v6_of({0, 0, 0, 0, 0xffff, 0, 0x7f00, 0x0001}), port = PORT},
			true,
			"the translated form of 127.0.0.1",
		},
		// An ordinary client, for the same reason the test above has one.
		{mapped(192, 0, 2, 1, 40000), true, "an ordinary mapped client"},
	}

	check_plausible(t, &l, CASES)
}

/*
The address we bound is the address we bound, in either spelling.

The other half of `plausible_source`: a concrete bind refuses a source claiming
to be the address it is answering on, which is the self-talking loop that the
wildcard case above reaches through loopback. `::ffff:192.0.2.53` and
192.0.2.53 are one address, so a source naming one of them while we are bound to
the other is naming us.

Deliberately not a loopback address, so `is_loopback` cannot be what refuses it:
the two checks are layered here, and one that shadows the other is one that is
not being tested. Defence in depth rather than a case seen in the wild - a socket
reports its bound address the way it reports its peers', so the two forms do not
normally meet - which is the reason to have it asserted rather than a reason not
to.
*/
@(test)
test_the_bound_address_is_recognised_through_the_v4_mapping :: proc(t: ^testing.T) {
	PORT :: 5353

	mapped_bind := Listeners {
		udp_bound = mapped(192, 0, 2, 53, PORT),
	}
	v4_bind := Listeners {
		udp_bound = v4(192, 0, 2, 53, PORT),
	}

	testing.expectf(
		t,
		!plausible_source(&mapped_bind, v4(192, 0, 2, 53, PORT)),
		"an unmapped source claiming the mapped address we bound was taken for a client",
	)
	testing.expectf(
		t,
		!plausible_source(&v4_bind, mapped(192, 0, 2, 53, PORT)),
		"a mapped source claiming the address we bound was taken for a client",
	)
	// Same address, either way about, and still only on our own port: it is the
	// pair that makes a loop, not the address.
	testing.expect(t, plausible_source(&mapped_bind, v4(192, 0, 2, 53, 40000)), "a client from that address on a port of its own was refused")
	testing.expect(t, plausible_source(&v4_bind, mapped(192, 0, 2, 53, 40000)), "a client from that address on a port of its own was refused")
	// And a neighbour of it is not it.
	testing.expect(t, plausible_source(&mapped_bind, v4(192, 0, 2, 54, PORT)), "another address on our port was refused")
	testing.expect(t, plausible_source(&v4_bind, mapped(192, 0, 2, 54, PORT)), "another mapped address on our port was refused")
}

/*
A query read off a connection is refused whenever it is over the budget, `slip`
and all.

The TC bit is an instruction to ask again over TCP, and a client that is already
there can do nothing with it but ask again on the connection it is holding - the
same query, charged again. So the slip is a UDP answer, and what must not happen
is a stream caller reinterpreting a `Truncate` into a refusal after `rate_check`
has counted it as an answer that went out: `slipped=` is a figure about truncated
responses this server sent.

The limiter here has a slip configured, which is what makes that observable at
all, and the last part of the test is the same limiter still slipping for UDP -
the slip belongs to the datagram pool, not to a mode the bucket is put into.

The rate is 40 rather than a handful because what that last part asserts is the
1-in-`SLIP` spacing, and the truncated answers come out of a pool of their own at
an eighth of the rate - so the rate has to be large enough that the pool has room
for the slips being counted. `test_the_slip_budget_is_a_pool_of_its_own` is where
running it dry is the subject.
*/
@(test)
test_stream_queries_are_refused_rather_than_truncated :: proc(t: ^testing.T) {
	RATE :: 40
	SLIP :: 2
	r := make_rate_limiter(RATE, SLIP)
	defer destroy_rate_limiter(r)

	client := v4(198, 51, 100, 4)
	testing.expect(t, count_passed(r, client, 0, RATE * RRL_BURST_SECONDS, check = .Stream) == RATE * RRL_BURST_SECONDS, "a connection was refused a query the budget had room for")
	for _ in 0 ..< 20 {
		testing.expect(t, !stream_rate_check(r, client, limiter_tick(0)), "an over-budget query was answered on a connection")
	}

	limited, slipped, _ := rate_limit_stats(r)
	testing.expect_value(t, limited, u64(20))
	testing.expect_value(t, slipped, u64(0))

	// The same limiter, a prefix of its own, over UDP: still every SLIPth one.
	over_udp := v4(198, 51, 101, 4)
	testing.expect_value(t, count_passed(r, over_udp, 0, RATE * RRL_BURST_SECONDS), RATE * RRL_BURST_SECONDS)
	truncated := count_passed(r, over_udp, 0, 10, want = .Truncate)
	testing.expectf(t, truncated == 10 / SLIP, "%d of 10 over-limit datagrams were truncated, expected %d", truncated, 10 / SLIP)
}

/*
A refusal on a connection does not move the slip along.

`over` is the counter the slip is taken off, and the queries it counts have to be
the ones the slip can be spent on: a stream refusal that advanced it would decide
which *datagram* comes back truncated. Alternating traffic is where that shows -
with the connection counted, one interleaving truncates every over-limit datagram,
well past the 1-in-`slip` an operator asked for, and the other truncates none of
them and leaves a client behind a busy NAT with nothing to act on.

Charging the two classes to separate pools is what keeps a connection away from
this counter, so the test reads as one about the pools. It is kept as one about
the slip because that is the behaviour a reader can check: both budgets are spent
dry first, since a refusal is the only way a stream query gets far enough to be
capable of touching `over` at all.

One refusal, then two over-limit datagrams: the first is the slip's first, so it
is dropped, and the second is its second.
*/
@(test)
test_a_stream_refusal_does_not_advance_the_slip :: proc(t: ^testing.T) {
	SLIP :: 2
	r := make_rate_limiter(1, SLIP)
	defer destroy_rate_limiter(r)

	client := v4(198, 51, 102, 7)
	testing.expect(t, count_passed(r, client, 0, RRL_BURST_SECONDS, check = .Stream) == RRL_BURST_SECONDS, "the stream budget refused a query it had room for")
	testing.expect_value(t, count_passed(r, client, 0, RRL_BURST_SECONDS), RRL_BURST_SECONDS)

	testing.expect(t, !stream_rate_check(r, client, limiter_tick(0)), "an over-budget query was answered on a connection")

	testing.expect_value(t, rate_check(r, client, limiter_tick(0)), Rate_Verdict.Drop)
	testing.expect_value(t, rate_check(r, client, limiter_tick(0)), Rate_Verdict.Truncate)

	limited, slipped, _ := rate_limit_stats(r)
	// Three over the budget: the connection's and the two datagrams.
	testing.expect_value(t, limited, u64(3))
	testing.expect_value(t, slipped, u64(1))
}

/*
Nor does a query a connection was *given* put the slip back to the start.

The counter's rule is one rule, not two: `over` counts over-limit datagrams since
the last one a slip could have been spent on, so a query on a connection - which a
slip can never be spent on - has to leave it exactly where it was, answered or
refused. Clearing it would be the same interference as advancing it, from the other
end: one connection in the prefix asking while its neighbours are over the budget
would zero the count between every pair of over-limit datagrams, and at any `slip`
above 2 no datagram would come back truncated at all - the client behind the busy
NAT the slip exists for would be left with nothing to act on.

Three over-limit datagrams, then a query answered on a connection out of the pool
the flood has not touched, and then the fourth datagram - which is the SLIPth and
must be the one that is truncated.
*/
@(test)
test_a_stream_answer_does_not_reset_the_slip :: proc(t: ^testing.T) {
	SLIP :: 4
	r := make_rate_limiter(1, SLIP)
	defer destroy_rate_limiter(r)

	client := v4(198, 51, 103, 9)
	testing.expect_value(t, count_passed(r, client, 0, RRL_BURST_SECONDS), RRL_BURST_SECONDS)
	for _ in 0 ..< SLIP - 1 {
		testing.expect_value(t, rate_check(r, client, limiter_tick(0)), Rate_Verdict.Drop)
	}

	testing.expect(t, stream_rate_check(r, client, limiter_tick(0)), "the stream budget refused a query it had room for")

	testing.expect_value(t, rate_check(r, client, limiter_tick(0)), Rate_Verdict.Truncate)

	limited, slipped, _ := rate_limit_stats(r)
	testing.expect_value(t, limited, u64(SLIP))
	testing.expect_value(t, slipped, u64(1))
}

/*
A budget per prefix per class, and a datagram flood cannot reach the one
connections are answered out of. `test_a_datagram_flood_cannot_stop_a_prefix_connecting`
is the same property for the third of them, the arrivals.

Stated as the attack rather than as a property, because the attack is the reason
the separation is there. The bucket is keyed on the query's source address, and over
UDP the sender writes that field: somebody spoofing sources inside prefix P, at
more than the configured rate, keeps P's datagram pool empty for as long as they
care to run it. Were one pool to serve both, every genuine TCP, DoT or DoH
connection from P would then have its first query refused and its connection
closed - so a party who could not receive a byte at P, and who was asking none of
P's questions, would decide what this server did for the clients who live there, on
a default configuration. It would also empty the budget the slip's own advice sends
a client to, which is the whole of what a truncated answer is for.

Both directions, since a pool that can be drained from the other side is not a
separate pool: the flood must not reach the connections, and a client pipelining
over a connection must not empty what its neighbours' datagrams are answered out
of.

The cost of the split is asserted here too rather than left implicit. The prefix
draws RATE*BURST out of each pool, so a client willing to use every way in gets a
multiple of what an operator configured - a constant, and the trade is argued at
the top of `ratelimit.odin`. What must not come back is one pool lending to the
other.
*/
@(test)
test_the_stream_budget_is_not_the_datagram_one :: proc(t: ^testing.T) {
	RATE :: 10
	r := make_rate_limiter(RATE, 0)
	defer destroy_rate_limiter(r)

	// The flood: one prefix's datagram pool spent dry and held there.
	victim := v4(203, 0, 113, 20)
	testing.expect_value(t, count_passed(r, victim, 0, RATE * RRL_BURST_SECONDS), RATE * RRL_BURST_SECONDS)
	for _ in 0 ..< 50 {
		testing.expect_value(t, rate_check(r, victim, limiter_tick(0)), Rate_Verdict.Drop)
	}

	// A real client in the same /24, over a connection: a budget of its own, and
	// the whole of it.
	answered := count_passed(r, v4(203, 0, 113, 21), 0, RATE * RRL_BURST_SECONDS, check = .Stream)
	testing.expectf(
		t,
		answered == RATE * RRL_BURST_SECONDS,
		"a datagram flood took %d of the %d answers the prefix's connections were owed",
		answered,
		RATE * RRL_BURST_SECONDS,
	)
	// A budget of its own, not an exemption.
	testing.expect(
		t,
		!stream_rate_check(r, v4(203, 0, 113, 22), limiter_tick(0)),
		"the stream budget answered past what it holds",
	)

	// The other way about, on a prefix of its own: a pipelining client spends the
	// stream pool dry and its neighbours' datagrams are answered anyway.
	stream_first := v6(0xcccc, 1)
	testing.expect(t, count_passed(r, stream_first, 0, RATE * RRL_BURST_SECONDS, check = .Stream) == RATE * RRL_BURST_SECONDS, "the stream budget refused a query it had room for")
	testing.expect(t, !stream_rate_check(r, stream_first, limiter_tick(0)), "the stream budget answered past what it holds")
	testing.expect_value(t, rate_check(r, v6(0xcccc, 2), limiter_tick(0)), Rate_Verdict.Allow)
}

/*
Opening a connection is charged, a load no other pool here sees.

The client this is about asks nothing at all: it dials, completes a TLS handshake
and hangs up. So it spends no datagram budget and no stream budget however fast it
goes, and the connection table it touches is a table it holds one slot of for the
length of a handshake - measured, 6,922 of them a second and 1.4 of four cores,
with every counter this server published reading zero
(`bench/results/2026-09-03-handshake-floods.md`).

The numbers are the same shape as every other pool: `rate * RRL_BURST_SECONDS`
banked, and a second of quiet worth a second of the rate.
*/
@(test)
test_connections_are_charged_to_a_budget_of_their_own :: proc(t: ^testing.T) {
	RATE :: 100
	r := make_rate_limiter(RATE, 0)
	defer destroy_rate_limiter(r)

	client := v4(203, 0, 113, 40)
	opened := count_passed(r, client, 0, 1000, check = .Conn)
	testing.expectf(
		t,
		opened == RATE * RRL_BURST_SECONDS,
		"a full bucket accepted %d connections at once, expected %d",
		opened,
		RATE * RRL_BURST_SECONDS,
	)
	testing.expect(t, !conn_rate_check(r, client, limiter_tick(0)), "a connection was accepted past what the pool holds")

	// A quarter of a second is a quarter of the rate, and not a connection more.
	refilled := count_passed(r, client, 250, 1000, check = .Conn)
	testing.expectf(t, refilled == RATE / 4, "a quarter second refilled %d connections, expected %d", refilled, RATE / 4)

	// Counted, and counted apart from the queries: nothing was asked here, so
	// `limited=` must not move for it - a handshake flood and a query flood are
	// different problems with different settings behind them.
	limited, slipped, conn_limited := rate_limit_stats(r)
	testing.expect_value(t, limited, u64(0))
	testing.expect_value(t, slipped, u64(0))
	// Every dial above that was not accepted: 1000 less the burst, the one
	// asserted refusal between the loops, and 1000 less the quarter-second refill.
	refusals := u64(1000 - opened) + 1 + u64(1000 - refilled)
	testing.expectf(t, conn_limited == refusals, "conn_limited counted %d refusals, expected %d", conn_limited, refusals)
}

/*
A spoofed datagram flood must not be able to stop a prefix's clients connecting.

The sharper half of the separation the top of `ratelimit.odin` argues for. A UDP
source address is written by whoever sent the datagram, so if arrivals were
charged to the datagram pool, anyone with a raw socket could keep prefix P's pool
empty and P's real clients would be refused *on accept* - not refused an answer
they could retry for, but unable to get a connection at all. That is a door
further out than the one the stream pool closed.

Both ways round, since a pool that can be drained from the other side is not a
separate pool: the flood must not reach the arrivals, and a client dialling flat
out must not empty what its neighbours' datagrams and queries are answered out of.
*/
@(test)
test_a_datagram_flood_cannot_stop_a_prefix_connecting :: proc(t: ^testing.T) {
	RATE :: 10
	SLIP :: 2
	r := make_rate_limiter(RATE, SLIP)
	defer destroy_rate_limiter(r)

	// The flood: one prefix's datagram pool spent dry, and its slip pool with it.
	victim := v4(198, 51, 100, 30)
	for _ in 0 ..< 1000 {
		_ = rate_check(r, victim, limiter_tick(0)) // lint:allow spending the pool, the verdict is the next line's
	}
	testing.expect_value(t, rate_check(r, victim, limiter_tick(0)), Rate_Verdict.Drop)

	// A real client in the same /24 opens its prefix's whole allowance anyway.
	opened := count_passed(r, v4(198, 51, 100, 31), 0, RATE * RRL_BURST_SECONDS, check = .Conn)
	testing.expectf(
		t,
		opened == RATE * RRL_BURST_SECONDS,
		"a datagram flood took %d of the %d connections the prefix was owed",
		opened,
		RATE * RRL_BURST_SECONDS,
	)
	// A budget of its own, not an exemption.
	testing.expect(
		t,
		!conn_rate_check(r, v4(198, 51, 100, 32), limiter_tick(0)),
		"the connection budget accepted past what it holds",
	)

	// The other way about, on a prefix of its own: a client dialling flat out
	// spends the connection pool dry, and the prefix's datagrams and its queries
	// on the connections it did get are answered regardless.
	dialer := v6(0xdddd, 1)
	testing.expect(t, count_passed(r, dialer, 0, RATE * RRL_BURST_SECONDS, check = .Conn) == RATE * RRL_BURST_SECONDS, "a connection was refused that the pool had room for")
	testing.expect(t, !conn_rate_check(r, dialer, limiter_tick(0)), "the connection budget accepted past what it holds")
	testing.expect_value(t, rate_check(r, v6(0xdddd, 2), limiter_tick(0)), Rate_Verdict.Allow)
	testing.expect(t, stream_rate_check(r, v6(0xdddd, 2), limiter_tick(0)), "dialling emptied the pool the queries are answered out of")
}

/*
The arrival budget is per prefix, like everything else here.

Same reasoning: an attacker picks addresses freely inside the range they hold, so
a bound kept per address is one they multiply by picking another - and a bound
kept globally would let one dialer decide whether anybody else may connect, which
is the failure a shared bound always is. Two addresses in one /24 share; two /24s
do not.
*/
@(test)
test_the_connection_budget_is_kept_per_prefix :: proc(t: ^testing.T) {
	RATE :: 10
	r := make_rate_limiter(RATE, 0)
	defer destroy_rate_limiter(r)

	// One /24 dialled dry, one address at a time.
	opened := 0
	for i in 0 ..< 1000 {
		if conn_rate_check(r, v4(203, 0, 113, u8(i % 256)), limiter_tick(0)) {
			opened += 1
		}
	}
	testing.expectf(
		t,
		opened == RATE * RRL_BURST_SECONDS,
		"256 addresses in one /24 opened %d connections, expected the prefix's %d",
		opened,
		RATE * RRL_BURST_SECONDS,
	)

	// The /24 beside it has its own, untouched.
	testing.expect(t, conn_rate_check(r, v4(203, 0, 114, 1), limiter_tick(0)), "a neighbouring /24 was refused a connection")
	// And so does another /64.
	testing.expect(t, conn_rate_check(r, v6(0xeeee, 1), limiter_tick(0)), "an IPv6 prefix was refused a connection")
}

// Which of a prefix's pools a charging thread below spends from. All three
// entry points are hammered, because all three decrement under the one lock.
@(private = "file")
Charge :: enum {
	Datagram,
	Stream,
	Connection,
}

// One charging thread's share of the work below, and what it saw.
@(private = "file")
Hammer :: struct {
	limiter:   ^Rate_Limiter,
	client:    net.Endpoint,
	charge:    Charge,
	rounds:    int,
	allowed:   int,
	truncated: int,
}

@(private = "file")
hammer :: proc(h: ^Hammer) {
	for _ in 0 ..< h.rounds {
		switch h.charge {
		case .Stream:
			if stream_rate_check(h.limiter, h.client, limiter_tick(0)) {
				h.allowed += 1
			}
		case .Connection:
			if conn_rate_check(h.limiter, h.client, limiter_tick(0)) {
				h.allowed += 1
			}
		case .Datagram:
			switch rate_check(h.limiter, h.client, limiter_tick(0)) {
			case .Allow:
				h.allowed += 1
			case .Truncate:
				h.truncated += 1
			case .Drop:
			}
		}
	}
}

/*
The bucket table is reached from every event loop's thread at once, and this is
what says the accounting survives it.

Every stream connection charges the queries it reads on the loop it runs on, so
the table has as many writers as there are loops. What an unguarded write costs
is not a crash but a limiter that under-counts at the moment it is
counting something: `tokens` read, decremented and written back by two threads at
once loses one of the two decrements, and `over` loses slips the same way. Both
are counted here rather than only the first, because the numbers an operator reads
are as much of the limiter as the verdicts are.

A third of the threads charge datagrams, a third queries on connections and a
third connections opened, so all three pools are spent concurrently and each is
asserted to the token: they live in one bucket behind one lock, and a pool that
came out over its capacity would be one the others' decrements had raced with. The
arrival pool belongs here as much as the other two - there is an accept loop per
stream transport, so three threads charge it whatever the connections are doing.

Every thread charges the same prefix at the same instant, so nothing refills
during the run and the arithmetic is exact: a full pool and no more, whoever spent
it. Unlocked, the totals come out above the capacity - by how much depends on the
interleaving, which is why the assertions are equalities rather than thresholds.
*/
@(test)
test_rate_limit_accounts_exactly_under_concurrent_callers :: proc(t: ^testing.T) {
	RATE :: 80
	SLIP :: 2
	// One per class, three deep, so every pool has several threads on it.
	PER_CLASS :: 3
	THREADS :: PER_CLASS * len(Charge)
	ROUNDS :: 500
	CAPACITY :: RATE * RRL_BURST_SECONDS
	// The slip pool, an eighth of the rate; 80 so that eighth divides evenly.
	SLIPS :: RATE / RRL_SLIP_SHARE * RRL_BURST_SECONDS

	r := make_rate_limiter(RATE, SLIP)
	defer destroy_rate_limiter(r)

	client := v4(192, 0, 2, 40)
	hammers: [THREADS]Hammer
	threads: [THREADS]^thread.Thread
	for i in 0 ..< THREADS {
		hammers[i] = Hammer {
			limiter = r,
			client  = client,
			charge  = Charge(i % len(Charge)),
			rounds  = ROUNDS,
		}
		threads[i] = thread.create_and_start_with_poly_data(&hammers[i], hammer)
		if threads[i] == nil {
			testing.expect(t, false, "could not start a charging thread")
			for started in threads[:i] {
				thread.join(started)
				thread.destroy(started)
			}
			return
		}
	}
	spent: [Charge]int
	truncated := 0
	for i in 0 ..< THREADS {
		thread.join(threads[i])
		thread.destroy(threads[i])
		spent[hammers[i].charge] += hammers[i].allowed
		truncated += hammers[i].truncated
	}

	for charge in Charge {
		testing.expectf(
			t,
			spent[charge] == CAPACITY,
			"%d threads spent %d out of the %s pool, which holds %d",
			PER_CLASS,
			spent[charge],
			charge,
			CAPACITY,
		)
	}

	limited, slipped, conn_limited := rate_limit_stats(r)
	// Each third spent its own pool, so each went over by its own rounds less that
	// pool's capacity.
	over := u64(PER_CLASS * ROUNDS - CAPACITY)
	/*
	`limited` is the datagrams and the queries, and the connections are counted
	apart - see `Rate_Limiter.conn_limited`. A change that folded the two together
	would leave this test passing on the sum and lose the distinction an operator
	reads the counters for, so both are asserted.
	*/
	testing.expect_value(t, limited, over * 2)
	testing.expect_value(t, conn_limited, over)
	/*
	The slip pool spent to the token, like the other three: this flood offers far
	more than `SLIPS` over-limit datagrams, so what comes back truncated is the
	pool and not a share of the arrival rate - and it is that exactly, which a
	decrement lost between two threads would put it over. Neither the connections'
	queries nor their arrivals are among them: they reach neither the pool nor
	`over`.
	*/
	testing.expect(t, over / SLIP > SLIPS, "the flood was too small to run the slip pool dry")
	testing.expect_value(t, slipped, u64(SLIPS))
	testing.expect_value(t, u64(truncated), u64(SLIPS))
}

/*
An override, written the way the loader hands one over.

The loader fills `slip` in from the top-level figure when an entry does not name
one, so a helper that left it at zero here would be testing a configuration the
loader cannot produce - `slip: 0` means "drop them all" rather than "inherit".
*/
@(private = "file")
override :: proc(text: string, rps: int, slip: int) -> config.Rate_Limit_Override {
	p, ok := config.parse_prefix(text)
	if !ok {
		panic("the test named a prefix that does not parse")
	}
	return {prefix = p, responses_per_second = rps, slip = slip}
}

/*
How many datagrams a prefix is answered in full, out of a bucket brought to
`ms`, offering far more than any budget under test.
*/
@(private = "file")
drain :: proc(r: ^Rate_Limiter, client: net.Endpoint, ms: i64 = 0) -> int {
	return count_passed(r, client, ms, 20_000, want = .Allow)
}

/*
A named network is answered out of its own figure, and nothing else moves.

The whole of #234: the budget is kept per /24 and per /64 because that is the
granularity an attacker picks addresses within, and the consequence is that the
unit means "a household" on a LAN and "thousands of subscribers behind carrier
NAT" on the internet - with one figure for both and no way to say which a given
prefix was. So a prefix can be named and given its own.

Asserted in both directions, because an override that leaked would be worse than
one that did nothing: the named network gets its figure, and the /24 beside it
gets the default rather than the override's.
*/
@(test)
test_an_override_gives_a_named_network_its_own_budget :: proc(t: ^testing.T) {
	RATE :: 10
	CGNAT :: 100
	overrides := []config.Rate_Limit_Override{override("198.51.100.0/24", CGNAT, 2)}

	r := make_rate_limiter(RATE, 2, overrides)
	defer destroy_rate_limiter(r)

	named := drain(r, v4(198, 51, 100, 7))
	testing.expectf(
		t,
		named == CGNAT * RRL_BURST_SECONDS,
		"the named /24 was answered %d datagrams, expected its own %d",
		named,
		CGNAT * RRL_BURST_SECONDS,
	)

	// The /24 next door, which the file says nothing about.
	other := drain(r, v4(198, 51, 101, 7))
	testing.expectf(
		t,
		other == RATE * RRL_BURST_SECONDS,
		"an unnamed /24 was answered %d datagrams, expected the default %d",
		other,
		RATE * RRL_BURST_SECONDS,
	)

	// And it refills at its own rate too, not the default's: a tier that got the
	// capacity right and the rate wrong would pass the two checks above.
	refilled := drain(r, v4(198, 51, 100, 7), 1000)
	testing.expectf(
		t,
		refilled == CGNAT,
		"a second of refill answered %d datagrams, expected the named network's %d",
		refilled,
		CGNAT,
	)
}

/*
Where two entries both contain a client, the more specific one decides.

An operator who writes `10.0.0.0/8` beside `10.1.2.0/24` means the /24's figure
inside it and the /8's everywhere else, which is how every routing table and
every ACL they have met behaves. The alternative - first match wins - would make
the figure a client gets depend on the order the file happens to list the
networks in, which is the one thing `config.prefix_match` promises does not
decide anything.
*/
@(test)
test_the_most_specific_override_decides :: proc(t: ^testing.T) {
	RATE :: 10
	WIDE :: 50
	NARROW :: 500
	// Written widest first, so a first-match implementation would answer with
	// `WIDE` for the /24 and pass nothing below.
	overrides := []config.Rate_Limit_Override {
		override("10.0.0.0/8", WIDE, 2),
		override("10.1.2.0/24", NARROW, 2),
	}

	r := make_rate_limiter(RATE, 2, overrides)
	defer destroy_rate_limiter(r)

	inside := drain(r, v4(10, 1, 2, 3))
	testing.expectf(
		t,
		inside == NARROW * RRL_BURST_SECONDS,
		"the /24 inside the /8 was answered %d, expected the /24's %d",
		inside,
		NARROW * RRL_BURST_SECONDS,
	)

	elsewhere := drain(r, v4(10, 9, 9, 9))
	testing.expectf(
		t,
		elsewhere == WIDE * RRL_BURST_SECONDS,
		"a /24 elsewhere in the /8 was answered %d, expected the /8's %d",
		elsewhere,
		WIDE * RRL_BURST_SECONDS,
	)

	outside := drain(r, v4(192, 0, 2, 1))
	testing.expectf(
		t,
		outside == RATE * RRL_BURST_SECONDS,
		"a /24 outside both was answered %d, expected the default %d",
		outside,
		RATE * RRL_BURST_SECONDS,
	)
}

/*
An override carries its own `slip`, because the two settings are one decision.

A public prefix wants a large budget and often `slip: 0`: a truncated answer is
an invitation to open a connection, and an operator who has concluded that
nobody legitimate is behind the address being flooded does not want to send one.
A LAN wants the small budget and `slip: 2`. Under one global `slip` those two
shapes cannot both be configured, which is what #234 means by "two coherent
profiles rather than four independent knobs".
*/
@(test)
test_an_override_carries_its_own_slip :: proc(t: ^testing.T) {
	RATE :: 10
	overrides := []config.Rate_Limit_Override{override("203.0.113.0/24", RATE, 0)}

	r := make_rate_limiter(RATE, 2, overrides)
	defer destroy_rate_limiter(r)

	/*
	Counted in the same pass that spends the budget, not after it.

	The slip pool is an eighth of the figure and holds two seconds of that, so at
	`RATE` 10 it is two tokens: a first pass that drained the datagram budget
	would spend both on the way and leave a second pass reading zero whatever the
	`slip` was. That is the pool doing its job, and it would have made this case
	pass for the wrong reason.
	*/
	named, elsewhere := 0, 0
	for _ in 0 ..< 1000 {
		if rate_check(r, v4(203, 0, 113, 9), limiter_tick(0)) == .Truncate {
			named += 1
		}
		if rate_check(r, v4(192, 0, 2, 9), limiter_tick(0)) == .Truncate {
			elsewhere += 1
		}
	}
	testing.expectf(t, named == 0, "a network configured slip: 0 was sent %d truncated answers", named)
	// The network on the default is still invited to TCP, so the row above is
	// this entry's `slip` and not a limiter that stopped slipping.
	testing.expect(t, elsewhere > 0, "the default slip stopped working once an override set slip: 0")
}

/*
A bucket handed from one prefix to another is accounted on the newcomer's
figures.

The one ordering hazard in `rate_bucket`. The takeover test has to weigh what is
in the bucket against the capacity of the prefix that *has* it, and the claim has
to fill it to the capacity of the prefix taking it over. Read the other way round,
a newcomer from a network with a large figure would find a small bucket "not yet
refilled" and never take it, and a newcomer with a small figure would be handed a
bucket filled past anything it is entitled to.

Reaching it needs an actual collision, and the table is 16,384 buckets behind a
keyed hash - so the collision is searched for rather than constructed, and the
test does not hang on the layout one key gives. Every /24 in `10.0.0.0/8` is walked to fill the table, then a /24
outside the override is tried until it lands on a bucket a `10.x` prefix already
holds. With four times as many prefixes as buckets the first candidate normally
does.
*/
@(test)
test_a_bucket_changing_hands_takes_the_new_prefixs_figures :: proc(t: ^testing.T) {
	RATE :: 10
	WIDE :: 500
	overrides := []config.Rate_Limit_Override{override("10.0.0.0/8", WIDE, 2)}

	r := make_rate_limiter(RATE, 2, overrides)
	defer destroy_rate_limiter(r)

	// Which bucket each /24 of the override lands in, so a collision can be
	// looked up rather than hunted pairwise.
	owners := make(map[u64]net.Endpoint, 1 << 16)
	defer delete(owners)
	for a in 0 ..< 256 {
		for b in 0 ..< 256 {
			client := v4(10, u8(a), u8(b), 1)
			owners[prefix_key(r, client.address) % RRL_BUCKETS] = client
		}
	}

	// A /24 on the default tier that shares a bucket with one on the override's.
	newcomer: net.Endpoint
	incumbent: net.Endpoint
	found := false
	search: for a in 0 ..< 256 {
		for b in 0 ..< 256 {
			candidate := v4(192, u8(a), u8(b), 1)
			slot := prefix_key(r, candidate.address) % RRL_BUCKETS
			if owner, ok := owners[slot]; ok {
				newcomer, incumbent, found = candidate, owner, true
				break search
			}
		}
	}
	if !testing.expect(t, found, "no collision was found, so the takeover path was never reached") {
		return
	}

	/*
	The incumbent spends its own budget dry and is left there. Its bucket now
	holds nothing, and nothing is below the *default* capacity as well as below
	the override's - so a takeover test that weighed the newcomer's figures would
	refuse the handover just the same, and this half of the case says only that
	the bucket is occupied.
	*/
	testing.expect_value(t, drain(r, incumbent), WIDE * RRL_BURST_SECONDS)

	/*
	A second later the incumbent's pools have refilled by a second of `WIDE`,
	which is under its own capacity of `WIDE * 2`, so the bucket is *not* handed
	over - and the newcomer shares what is in it. What it can spend there is the
	incumbent's tokens, at the incumbent's rate, because that is what sharing a
	bucket has always meant: `RRL_BUCKETS` calls it "what collides shares a
	budget", and with figures per prefix it is a rate as well.

	Asserted rather than glossed over, because it is the one direction of this
	change that gives a prefix *more* than its own configuration says. It is not
	reachable on purpose: the collision was hunted for above over 65,536 prefixes
	with the table's key in hand, which an attacker outside a running server, whose
	key is process entropy, does not have. See `Rate_Bucket.tier`.
	*/
	shared := drain(r, newcomer, 1000)
	testing.expectf(
		t,
		shared == WIDE,
		"a client sharing a named network's bucket was answered %d, expected the second of %d that bucket had accrued",
		shared,
		WIDE,
	)

	/*
	And once the incumbent has been quiet long enough to be entitled to
	everything, the bucket does change hands - to the newcomer's figures and not
	the incumbent's. This is the half that would break if the claim filled the
	bucket to the tier it read before reassigning.
	*/
	taken := drain(r, newcomer, 60_000)
	testing.expectf(
		t,
		taken == RATE * RRL_BURST_SECONDS,
		"the newcomer took over a refilled bucket and was answered %d, expected its own %d",
		taken,
		RATE * RRL_BURST_SECONDS,
	)
}

/*
A limiter with no overrides is the configured pair and nothing more.

The guard on the whole change: `tiers[0]` is the configured pair, every bucket
starts on tier 0, and `resolve_tier` returns 0 without looking at anything when
the list is empty. So a deployment that names no network pays nothing for the
setting existing - not a walk per bucket claim, and not a byte in the table.
*/
@(test)
test_no_overrides_is_the_default_everywhere :: proc(t: ^testing.T) {
	RATE :: 25
	r := make_rate_limiter(RATE, 2)
	defer destroy_rate_limiter(r)

	testing.expect_value(t, len(r.tiers), 1)
	testing.expect_value(t, len(r.prefixes), 0)
	testing.expect_value(t, r.tiers[0].slip, 2)
	testing.expect_value(t, resolve_tier(r, v4(198, 51, 100, 1).address), u8(0))

	for client in ([]net.Endpoint{v4(198, 51, 100, 1), v4(10, 0, 0, 1), v6(0xabcd, 1)}) {
		got := drain(r, client)
		testing.expectf(
			t,
			got == RATE * RRL_BURST_SECONDS,
			"a prefix was answered %d datagrams with no overrides configured, expected %d",
			got,
			RATE * RRL_BURST_SECONDS,
		)
	}
}

/*
An IPv6 override is keyed on the /64, like everything else here.

The families are separate all the way down - `client_prefix` reads three bytes of
IPv4 and eight of IPv6, and `config.prefix_match` refuses to compare one against
the other - so this is the half of the change that a v4-only test would not have
reached.
*/
@(test)
test_an_ipv6_override_is_keyed_on_the_64 :: proc(t: ^testing.T) {
	RATE :: 10
	BIG :: 200
	// The /32 the `v6` helper's addresses sit in. It varies the third group, so
	// `2001:db8::/32` is the shortest entry that covers every /64 it can
	// produce - a /48 would claim one of them and miss the rest.
	overrides := []config.Rate_Limit_Override{override("2001:db8::/32", BIG, 2)}

	r := make_rate_limiter(RATE, 2, overrides)
	defer destroy_rate_limiter(r)

	inside := drain(r, v6(0x1111, 1))
	testing.expectf(
		t,
		inside == BIG * RRL_BURST_SECONDS,
		"a /64 inside the named /32 was answered %d, expected %d",
		inside,
		BIG * RRL_BURST_SECONDS,
	)

	// An IPv4 client is not inside an IPv6 entry, however the bytes line up.
	outside := drain(r, v4(32, 1, 13, 184))
	testing.expectf(
		t,
		outside == RATE * RRL_BURST_SECONDS,
		"an IPv4 client matched an IPv6 override: answered %d, expected the default %d",
		outside,
		RATE * RRL_BURST_SECONDS,
	)
}

/*
A v4-mapped client matches an IPv4 override.

The deployment `config.source_allowed` goes out of its way to support - an IPv4
client arriving on a socket bound to `::` - and the one every judgement about a
source has to make the same way. An override resolved without undoing the
mapping would read such a client as IPv6, miss the entry, and put the whole IPv4
side of a wildcard listener on the default while its operator was looking at a
configuration that said otherwise.
*/
@(test)
test_a_mapped_client_matches_an_ipv4_override :: proc(t: ^testing.T) {
	RATE :: 10
	BIG :: 100
	overrides := []config.Rate_Limit_Override{override("198.51.100.0/24", BIG, 2)}

	r := make_rate_limiter(RATE, 2, overrides)
	defer destroy_rate_limiter(r)

	got := drain(r, mapped(198, 51, 100, 7))
	testing.expectf(
		t,
		got == BIG * RRL_BURST_SECONDS,
		"a v4-mapped client was answered %d, expected the IPv4 override's %d",
		got,
		BIG * RRL_BURST_SECONDS,
	)
}

/*
The lines an operator reads name the network and the figures it will be charged.

These lines are the whole of the visibility this setting has: the counters are
not labelled per prefix, so nothing else can say which figures a client was
accounted against, and the commonest way to get a per-prefix setting wrong is an
entry that does not match the clients it was meant for. A renderer that dropped a
network, or printed a figure the limiter does not use, would leave that mistake
undiagnosable.

The truncated-answer budget is the one worth asserting: an eighth of the figure
and at least one a second, which is arithmetic the operator did not write and
cannot check against the file.
*/
@(test)
test_the_override_lines_say_what_will_be_charged :: proc(t: ^testing.T) {
	overrides := []config.Rate_Limit_Override {
		override("198.51.100.0/24", 4000, 2),
		override("203.0.113.0/24", 50, 0),
	}
	lines := rate_limit_override_lines(overrides, allocator = context.temp_allocator)
	// A header and one line per network.
	if !testing.expect_value(t, len(lines), 3) {
		return
	}

	testing.expect(t, strings.contains(lines[0], "2 network(s)"), "the header did not count the networks")
	// And says what decides where they overlap, since the lines are in file
	// order and file order decides nothing.
	testing.expect(t, strings.contains(lines[0], "most specific"), "the header did not say which entry wins")

	testing.expect(t, strings.contains(lines[1], "198.51.100.0/24"), "the first network was not named")
	testing.expect(t, strings.contains(lines[1], "4000 responses/s"), "the first figure was not printed")
	// 4000/8, derived by `make_rate_tier` and nowhere in the file.
	testing.expect(t, strings.contains(lines[1], "500 truncated answers/s"), "the derived slip budget was not printed")

	testing.expect(t, strings.contains(lines[2], "203.0.113.0/24"), "the second network was not named")
	testing.expect(t, strings.contains(lines[2], "50 responses/s"), "the second figure was not printed")
	// `slip: 0` is a different sentence, not a slip budget of zero.
	testing.expect(t, strings.contains(lines[2], "dropped"), "slip: 0 was not reported as dropping")

	// Nothing configured, nothing said - so a deployment with no overrides gets
	// no line at startup and none under `--check`.
	testing.expect_value(t, len(rate_limit_override_lines(nil, allocator = context.temp_allocator)), 0)
	free_all(context.temp_allocator)
}

/*
And an override's count is multiplied out too, wherever the estimate bites.

`response_size_estimate` is one figure for the server, so it denominates a
network's own budget exactly as it denominates the default one: at 128 bytes a
full-size answer costs ten tokens, and an operator who raised a network to 4000/s
because they know it is a carrier NAT is being told about 4000 answers when what
they have bought is 500 KB/s. The default tier's line says its product out loud -
`rate_limit_denomination_line` - and a line beside it that said only the count
would be the same figure in two units, one of them the one nobody meant.

Silent where the estimate cannot bite, which is every configuration that does not
write one: the loader resolves an unset estimate to `server.max_udp_response`, so
`estimate < ceiling` is false and these lines read exactly as they would with no
second figure.
*/
@(test)
test_the_override_lines_say_what_the_estimate_makes_of_them :: proc(t: ^testing.T) {
	overrides := []config.Rate_Limit_Override {
		override("198.51.100.0/24", 4000, 2),
		override("203.0.113.0/24", 50, 0),
	}
	// 128 bytes under a 1232-byte ceiling, which is the shipped ceiling and the
	// estimate the documentation works its example at.
	lines := rate_limit_override_lines(overrides, estimate = 128, ceiling = config.DEFAULT_MAX_UDP_RESPONSE, allocator = context.temp_allocator)
	if !testing.expect_value(t, len(lines), 3) {
		return
	}
	// 4000 * 128 and 50 * 128, rendered by the `%.1M` every other byte figure
	// this server prints is rendered by.
	testing.expectf(
		t,
		strings.contains(lines[1], "500.0KiB/s"),
		"the raised network's line did not say what its budget comes to: %q",
		lines[1],
	)
	testing.expectf(
		t,
		strings.contains(lines[2], "6.2KiB/s"),
		"the lowered network's line did not say what its budget comes to: %q",
		lines[2],
	)

	// And nothing at all when the estimate is the ceiling, which is what a file
	// that does not write one resolves to.
	quiet := rate_limit_override_lines(
		overrides,
		estimate = config.DEFAULT_MAX_UDP_RESPONSE,
		ceiling = config.DEFAULT_MAX_UDP_RESPONSE,
		allocator = context.temp_allocator,
	)
	if testing.expect_value(t, len(quiet), 3) {
		testing.expectf(
			t,
			!strings.contains(quiet[1], "/s of answers"),
			"a default estimate put a byte figure on an override's line: %q",
			quiet[1],
		)
	}
	free_all(context.temp_allocator)
}
