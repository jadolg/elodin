package itest

import "core:fmt"
import "core:slice"
import "core:strings"
import "core:time"
import "elodin:dns"
import "elodin:server"

/*
Parity: does elodin hand the client what its upstream handed elodin?

The rest of this suite asks whether particular answers are right. This asks a
different question, and one no fixed case can: whether anything at all is lost
between the two sides of the resolver. A generator makes queries nobody wrote
down - types this codec has no structure for, options it does not recognise,
names holding bytes a hostname never holds - and every answer is held against
the upstream's, field by field, with every difference either matched to a
written-down reason or failed.

Two modes, and they ask subtly different things:

  mock  the reference is the very bytes a synthetic upstream put on the wire, so
        any difference is elodin's doing and nothing else's. Hermetic and
        deterministic; this is the one that gates a change.
  live  the reference is a second, byte-identical query put straight to a real
        resolver. Weaker, because a real resolver may answer twice in two ways,
        and everything it reports has to survive that. What it buys is answers
        no mock would think to serve.

Neither runs as part of `mise run itest`: the mock mode takes a minute and the
live mode needs the network. `mise run parity` runs the mock mode; the live one
is asked for by name, since a task that reaches a public resolver is not one to
put behind a bare `mise run`:

    ./bin/itest --parity --parity-upstream 1.1.1.1:53
*/

// The datagram ceiling the parity configuration pins, kept next to the
// comparison that depends on it rather than only in the yaml that sets it. A
// literal, so a change to the shipped default does not move the parity run.
PARITY_MAX_UDP_RESPONSE :: 1232

Parity_Options :: struct {
	// Queries to send. One is enough to reproduce a known failure; a nightly
	// run sends tens of thousands.
	runs:      int,
	seed:      u64,
	// A resolver to compare against, `host:port`. Empty runs the mock mode.
	upstream:  string,
	// The scenario to run under, by name, or "all" for every one of the mode's.
	// See parity_scenario.odin.
	scenario:  string,
	// Print every difference, allowed ones included. How the allowance table
	// in parity_compare.odin gets written in the first place.
	explain:   bool,
	verbose:   bool,
}

Parity_Stats :: struct {
	sent:       int,
	compared:   int,
	identical:  int,
	// Answered by elodin itself, so there was no upstream answer to compare.
	local:      int,
	// Elodin did not answer at all.
	unanswered: int,
	// The reference was unusable: the mock never saw the query, or the live
	// resolver disagreed with itself.
	skipped:    int,
	// Answered with the block response, as the scenario's rules said they
	// would be. See parity_blocking.odin.
	blocked:    int,
	/*
	Differences the upstream turned out to produce itself: asked again the way
	elodin asks it, it gave the answer elodin gave. See `upstream_also_says`.

	Counted apart from `skipped` because it is a different statement. A skip
	says the run could not establish a reference; this says it established one,
	found a difference against it, and then watched the upstream produce that
	same difference on its own. A run where this climbs is worth looking at -
	it is upstream behaviour, but it is also the number that would hide a real
	divergence if something ever made it large.
	*/
	upstream_split: int,
	failures:   int,
	/*
	Queries sent over each transport.

	Reported because a run that believed it was covering four and covered one
	is a run whose result means less than it says: counted, a run covering
	fewer transports than it believes is visible. A count nobody reads is
	still a count somebody can check.
	*/
	transports: [Parity_Transport]int,
	// How many times each written-down reason was the explanation for a
	// difference, keyed by the reason itself.
	allowances: map[string]int,
}

/*
The tally outlives the per-query arena, so it owns its own memory.

Each reason is cloned in on first sight (`parity_tally`) and freed here. Without
the free the run leaks one string per distinct reason - a handful, not a leak
that matters in a test binary, but `mise run leakcheck` is the one place a
number like that is supposed to be zero.
*/
@(private)
parity_stats_make :: proc() -> Parity_Stats {
	return Parity_Stats{allowances = make(map[string]int, 16, context.allocator)}
}

@(private)
parity_stats_destroy :: proc(stats: ^Parity_Stats) {
	for reason in stats.allowances {
		delete(reason, context.allocator)
	}
	delete(stats.allowances)
}

@(private)
PARITY_POOL := []string {
	"parity.test.",
	"www.parity.test.",
	"deep.nested.parity.test.",
	"a.parity.test.",
	"_dns.resolver.parity.test.",
	"xn--bcher-kva.parity.test.",
	"one.two.three.four.five.parity.test.",
}

run_parity_cases :: proc(r: ^Runner, opts: Parity_Options) {
	if opts.upstream != "" {
		run_parity_live(r, opts)
		return
	}
	run_parity_mock(r, opts)
}

// --- live mode -------------------------------------------------------------

run_parity_live :: proc(r: ^Runner, opts: Parity_Options) {
	name := opts.scenario if opts.scenario != "baseline" else "live"
	scenarios := parity_scenarios_named(name, true)
	if scenarios == nil {
		start_case(r, "parity scenario")
		fail(r, "no live scenario is called %q", name)
		end_case(r)
		return
	}
	/*
	main read the clock before the run; it is read again after each scenario,
	since a run of every scenario takes minutes and a clock can slip in that
	time. A slip fails a case naming the scenario it happened in, whose
	divergences are then the clock's, and stops the scenarios still to come. A
	scenario that sent nothing (skipped, or its server never came up) has no
	divergences to blame on the clock, so the check waits for one that did.
	*/
	for s in scenarios {
		if !run_parity_live_scenario(r, parity_for_scenario(opts, s), s) {
			continue
		}
		if clock := parity_clock_check(); clock.refuse {
			start_case(r, "parity: the host clock")
			fail(r, "the host clock moved during %s: %s", s.name, clock.note)
			end_case(r)
			return
		}
	}
}

@(private = "file")
// Whether the scenario sent its queries; false when it was skipped or never got
// a server to send them through.
run_parity_live_scenario :: proc(r: ^Runner, opts: Parity_Options, s: Parity_Scenario) -> (sent: bool) {
	title := fmt.tprintf("parity against %s: %s - %s (seed %d)", opts.upstream, s.name, s.levers, opts.seed)

	host, port, split_ok := parity_split_host_port(opts.upstream)
	if !split_ok {
		start_case(r, title)
		fail(r, "cannot read %q as host:port", opts.upstream)
		end_case(r)
		return
	}
	resolver, known := parity_resolver(host)
	if parity_needs_tls(s) && !known {
		skip_case(r, title, "no dot or doh name is known for this resolver; see PARITY_RESOLVERS")
		return
	}
	start_case(r, title)
	defer end_case(r)

	udp_port := next_port(r)
	dot_port := next_port(r)
	doh_port := next_port(r)

	tls := r.cert_file != ""
	ports := []int{port}
	ends := Parity_Endpoints {
		host     = host,
		ports    = ports,
		resolver = resolver,
		live     = true,
	}
	cfg := parity_scenario_config(r, s, udp_port, dot_port, doh_port, tls, ends)
	srv, ok := start_server(
		r,
		Server_Options {
			config = cfg,
			udp_port = udp_port,
			tcp_port = udp_port,
			dot_port = tls ? dot_port : 0,
			doh_port = tls ? doh_port : 0,
		},
	)
	if !ok {
		return
	}
	defer stop_server(&srv)

	transports := parity_transports(tls)
	defer delete(transports)
	g := pg_make(opts.seed, PARITY_LIVE_POOL, transports[:])
	// Nothing here may generate a question the resolver would answer locally:
	// live mode has no way to tell that apart from a divergence.
	g.include_local = false

	stats := parity_stats_make()
	defer parity_stats_destroy(&stats)

	for i in 0 ..< opts.runs {
		parity_one_live(r, &srv, host, port, s, &g, opts, &stats, i)
		free_all(context.temp_allocator)
	}

	parity_report(r, opts, stats)
	return true
}

@(private = "file")
PARITY_LIVE_POOL := []string {
	"example.com.",
	"example.org.",
	"iana.org.",
	"cloudflare.com.",
	"www.cloudflare.com.",
	"isc.org.",
	"nlnetlabs.nl.",
	"ietf.org.",
	"kernel.org.",
	"debian.org.",
	"wikipedia.org.",
	"mozilla.org.",
	"github.com.",
	"_25._tcp.mail.ietf.org.",
	"gmail.com.",
	"nist.gov.",
	/*
	Two reverse names, one per address family: `8.8.8.8` and
	`2001:4860:4860::8888`, the same host either way.

	The second is here because of issue #352, which this run walks straight into
	and which nothing else in this pool could: reverse space is a nibble per
	label under `ip6.arpa.`, so the name is thirty-four labels where every other
	name here is two or three, which the chain walk has to accept (#352).
	This run has validation on, so a question about it that comes back
	SERVFAIL while the upstream answers is a divergence rather than something to
	be reasoned about afterwards.

	Both are delegated and signed, and both have answered the same thing for
	years - which is what a live pool needs, the run being a comparison rather
	than a lookup.
	*/
	"8.8.8.8.in-addr.arpa.",
	"8.8.8.8.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.6.8.4.0.6.8.4.1.0.0.2.ip6.arpa.",
	/*
	An unsigned delegation under a name that owns a CNAME (issue #552):
	`bitcoin.sipa.be.` is a CNAME signed by `sipa.be.`, so the chain walk's DS
	question for it comes back as that CNAME, and the walk has to read it as no
	cut to reach the delegation below. Bitcoin Core has shipped this seed for
	over a decade.
	*/
	"seed.bitcoin.sipa.be.",
}

@(private = "file")
parity_one_live :: proc(
	r: ^Runner,
	srv: ^Server,
	host: string,
	port: int,
	s: Parity_Scenario,
	g: ^Parity_Gen,
	opts: Parity_Options,
	stats: ^Parity_Stats,
	index: int,
) {
	q := pg_query(g)
	stats.sent += 1
	stats.transports[q.transport] += 1

	policy := Parity_Policy {
		mode              = .Live,
		dnssec_validation = s.validate,
		ttl_exact         = false,
		transport         = q.transport,
		client_udp_limit  = parity_client_limit(q, parity_max_udp(s)),
		client_cookies    = s.cookies != .Off,
	}

	/*
	Twice, and only a difference that survives both times is reported.

	The stability check below establishes that the resolver answers this name
	the same way twice, which is most of the problem but not all of it: the
	reference queries and elodin's own go to an anycast address, and two of them
	can land on nodes holding different copies. That produces a difference that
	is real, reproducible in the sense that the bytes really did differ, and
	nothing whatever to do with this server. Asking the whole question again is
	what tells the two apart, and it costs one extra exchange per divergence
	rather than one per query.
	*/
	for attempt in 0 ..< 2 {
		outcome, c := parity_live_attempt(srv, host, port, q, policy, stats, attempt == 0)
		switch outcome {
		case .Skipped, .Unanswered:
			return
		case .Compared:
			if !parity_failed(c.diffs[:]) {
				parity_tally(opts, stats, c, attempt == 0)
				return
			}
		}
		if attempt == 1 {
			/*
			Unless the upstream is what differs.

			The two reference asks above establish that the resolver answers
			this question the same way twice - as the *client* asks it. A
			validating elodin does not ask it that way: RFC 4035 section 3.2.2
			has it set CD so it reaches its own verdict rather than inheriting
			the upstream's, and a resolver keeps what it has not validated
			apart from what it has. So the copy elodin is handed comes out of a
			pool the stability check never looked in.

			Where a zone is served by providers that do not agree - `github.com`
			answers from Route53 and from NS1 with different SOA records - that
			pool can hold both, and 1.1.1.1 hands back whichever, while the
			CD=0 answer the reference asked for stays on one of them. The
			difference is then real, reproducible, and produced entirely by the
			upstream: elodin forwarded what it was given.

			So a difference that survived both attempts is held against the
			question asked the way elodin asks it, and reported only if the
			upstream answers *that* consistently too. Up to five further
			exchanges, paid on a divergence and never on a query that agreed -
			the same trade the retry above makes, which is why it is affordable
			at all.
			*/
			if upstream_also_says(host, port, q, c.answer, policy) {
				stats.upstream_split += 1
				return
			}
			parity_report_diffs(r, q, c, opts, stats, index)
		}
	}
}

@(private = "file")
Parity_Outcome :: enum u8 {
	Compared,
	Skipped,
	Unanswered,
}

@(private = "file")
parity_live_attempt :: proc(
	srv: ^Server,
	host: string,
	port: int,
	q: Parity_Query,
	policy: Parity_Policy,
	stats: ^Parity_Stats,
	count_it: bool,
) -> (
	outcome: Parity_Outcome,
	c: Parity_Compare,
) {
	/*
	The reference has to be shown to be a fact about the name rather than about
	the moment. A real resolver rotates rrsets, expires ttls between two
	datagrams and answers from whichever of its anycast nodes took the query, so
	one answer is not a reference - two identical ones are. A name that cannot
	produce them is skipped, and the count of skips is reported, because a mode
	that quietly skipped most of its work would look like a mode that passed.
	*/
	first, first_ok := parity_ask_reference(host, port, q.wire)
	if !first_ok {
		if count_it {
			stats.skipped += 1
		}
		return .Skipped, c
	}
	second, second_ok := parity_ask_reference(host, port, q.wire)
	if !second_ok || !parity_stable_twice(first, second) {
		if count_it {
			stats.skipped += 1
		}
		return .Skipped, c
	}

	answer, answered := parity_ask_elodin(srv, q)
	if !answered {
		if count_it {
			stats.unanswered += 1
		}
		return .Unanswered, c
	}

	c = parity_compare(q, first, answer, policy)
	if count_it {
		stats.compared += 1
		if c.identical {
			stats.identical += 1
		}
	}
	return .Compared, c
}

/*
Whether the upstream itself produces the answer elodin gave.

`parity_live_attempt` establishes the reference by asking twice with the
client's own query, and a difference that survives two attempts is real in the
sense that the bytes differed. It is not yet this server's: a live resolver
answers from whichever anycast node took the query, rotates an RRset between two
datagrams and keeps what it has not validated apart from what it has - and
elodin's copy comes down a path the reference asks never touch, because RFC 4035
section 3.2.2 has a validating resolver set CD to reach its own verdict rather
than inherit the upstream's.

Both halves of that were measured rather than supposed. `github.com` answers
from Route53 and from NS1 with different SOA records, and 1.1.1.1 hands back
either of them under CD while holding to one without it; `github.com A` rotates
its addresses between nodes, so the reference settles on one and elodin is
given another. Neither is something this server did.

So the question is asked again, the way elodin asks it, and the answers are held
against *elodin's* rather than against each other: an upstream that produces the
same answer at all has produced the difference, and there is nothing here to
report.

Five asks, because the disagreements this is for are not coin flips. 1.1.1.1
answers `github.com` with NS1's copy about one time in three and Route53's the
rest, so three asks miss it about three times in ten and the run reports a
difference the upstream made. Five brings that under one in seven, and they are
paid only where something already diverged.

Held to the same policy as the comparison it is excusing, so a probe cannot
agree by a rule the reference was not judged by. A probe that will not complete
proves nothing and does not excuse anything.
*/
@(private = "file")
upstream_also_says :: proc(
	host: string,
	port: int,
	q: Parity_Query,
	answer: []u8,
	policy: Parity_Policy,
) -> bool {
	if len(q.wire) < 4 || len(answer) == 0 {
		return false
	}
	/*
	Built as `server.upstream_query` builds the forwarded query, because it
	differs from the client's in more than CD: RD, one OPT record at
	`server.UPSTREAM_UDP_SIZE` with no options whatever the client sent, and DO
	and CD forced on when validating - and DO is as much a part of what a
	resolver answers from as CD is, which elodin's own cache says out loud by
	keying on both. The generator sets DO on well under half the queries it
	makes, so a probe that only set CD would still be asking in the other half
	about a pool neither side used.
	*/
	forwarded := q
	// The name in the key's case: the generator flips it as a 0x20 stub does.
	forwarded.name = transmute([]u8)dns.name_fold(string(q.name), context.temp_allocator)
	forwarded.rd = true
	forwarded.ad = false
	forwarded.edns = true
	forwarded.udp_size = server.UPSTREAM_UDP_SIZE
	forwarded.version = 0
	if policy.dnssec_validation {
		forwarded.cd = true
		forwarded.do_bit = true
	}
	// Bar the edns-key-tag elodin sends with a DNSKEY question, left off: the
	// generator sends no client's, and RFC 8145 section 4.3 gives a responder no
	// use for the anchors' but to "log or otherwise collect" them.
	forwarded.options = nil
	asked := pg_encode(forwarded, context.temp_allocator)
	seen := make([dynamic][]u8, 0, 5, context.temp_allocator)
	for _ in 0 ..< 5 {
		probe, ok := parity_ask_reference(host, port, asked)
		if !ok {
			return false
		}
		c := parity_compare(q, probe, answer, policy)
		if !parity_failed(c.diffs[:]) {
			return true
		}
		/*
		Or the upstream does not hold still at all.

		The probes are held against each other as well as against elodin,
		because the upstream's answer varies in ways this one question cannot
		show: `org.` bumps its SOA serial every few minutes and 1.1.1.1 keeps
		copies from three different moments, and a copy carrying fewer records
		fits a client's datagram where the full proof does not - so the
		reference truncates on one ask and not on the next. Neither difference
		has to look like elodin's answer to be the upstream's doing, and a rule
		that only recognised its own reflection would report both.
		*/
		for earlier in seen[:] {
			if !parity_stable_twice(earlier, probe) {
				return true
			}
		}
		append(&seen, probe)
	}
	return false
}

/*
Whether a resolver gave the same answer twice.

Compared on the canonical form rather than on the bytes: two answers that list
the same records in a different order are the same answer, and holding a live
resolver to byte equality with itself would skip nearly everything.
*/
@(private = "file")
parity_stable_twice :: proc(a, b: []u8) -> bool {
	x := pw_parse(a, context.temp_allocator)
	y := pw_parse(b, context.temp_allocator)
	if !x.ok || !y.ok {
		return false
	}
	if x.rcode != y.rcode || x.ad != y.ad || x.tc != y.tc || x.aa != y.aa {
		return false
	}
	if !parity_same_options(x, y) {
		return false
	}
	return parity_same_records(x.answer, y.answer) &&
		parity_same_records(x.authority, y.authority) &&
		parity_same_records(x.additional, y.additional)
}

/*
Whether two answers carried the same EDNS options.

Part of the stability check for the same reason the records are, and learned the
hard way: an anycast resolver's nodes do not agree to the letter on the text of
an Extended DNS Error - one says "RRSIG queries not supported here" and another
capitalises it - so an options list taken from one node is not a reference for an
answer that came from the other. Checking only the records let that through as a
stable name and then reported the capital letter as elodin changing the option.
*/
@(private = "file")
parity_same_options :: proc(x, y: Pw_Msg) -> bool {
	if len(x.opt.options) != len(y.opt.options) {
		return false
	}
	taken := make([]bool, len(y.opt.options), context.temp_allocator)
	for a in x.opt.options {
		matched := false
		for b, i in y.opt.options {
			if taken[i] || b.code != a.code {
				continue
			}
			// An extended DNS error is judged on its info-code: the text is the
			// responder's own wording and two nodes of one service word it
			// differently, so holding the reference to its own text would skip
			// every name that carries one.
			ad, bd := a.data, b.data
			if a.code == u16(dns.EDNS_Option_Code.Ext_Error) && len(ad) >= 2 && len(bd) >= 2 {
				ad, bd = ad[:2], bd[:2]
			}
			if slice.equal(ad, bd) {
				taken[i], matched = true, true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

@(private = "file")
parity_same_records :: proc(a, b: []Pw_RR) -> bool {
	if len(a) != len(b) {
		return false
	}
	x := pw_section_keys(a, context.temp_allocator)
	y := pw_section_keys(b, context.temp_allocator)
	for key, i in x {
		if key != y[i] {
			return false
		}
	}
	return true
}

// --- fixed cases -----------------------------------------------------------

/*
A divergence a generated run turned up, asked for by name.

A seed is no use for this one. `parity-regression` replays four hundred queries
per seed, and the shape below occurs about once in a hundred thousand - it was
query 2774 of one run and query 12467 of another, so the seeds that found it
would replay four hundred ordinary queries and pass. The query is written down
instead, and this runs in the ordinary suite where it gates a pull request
rather than behind `--parity`, which nothing gates.
*/
run_parity_fixed_cases :: proc(r: ^Runner) {
	parity_additional_dropped_case(r)
	parity_race_drain_case(r)
}

/*
The name the run that found it asked about.

Verbatim, because the mock synthesises its zone from a hash of the name and the
type (`parity_synth_reply`): a name somebody typed would be answered with some
other shape, and the shape is the whole of what this case needs. Lower case
where the run's was mixed, which is the same name - the mock folds the question
before it hashes it.

Three labels of sixty, which is what makes the reply overflow the client's
datagram by one record rather than by ten.
*/
@(private = "file")
PARITY_286_NAME ::
	"pe3ejfjex8s2vf5cvcgt9dzueqrilmudabo8rtn6yewyef0n4vlnpkihf2pr." +
	"1-ru_xmfmm0qnxytsoewoac2hxp0a-2fp23jqg28t0xnlvhp2s1xwx_1stc7." +
	"qmbcprg7q7aszhfzwprbgzauaexahf6z7a0yvaib2cqigzgej7jdd5hfdhkd." +
	"_dns.resolver.parity.test."

// The datagram this client can be sent, and the ceiling the answer is fitted
// into: the bare 512 of RFC 1035 section 4.2.1, which is also what the query
// below advertises.
@(private = "file")
PARITY_286_CEILING :: 512

/*
A glue record left out to fit the client's datagram is not a divergence (#286).

RFC 2181 section 9: a responder that could not fit additional data leaves the
whole RRSet out and sends the reply as it is, with TC clear. The client asked a
question and has its answer; the address it did not get is ordinary additional
data it can go and ask for. `encode_message` in src/dns/encode.odin does exactly
that, and the comparison had no allowance for it - the record fell through to a
bare "a record missing from the additional section" with no reason beside it,
and a run of the length worth running failed on something nobody did wrong.

The shape is the one the run found: a DNSKEY question the mock answers with
three keys, one NS in the authority section and its A and AAAA glue in the
additional one. That comes to 632 bytes against a client that can take 512, and
elodin writes 511 of them - the answer whole, the authority whole, the A glue,
the OPT record, and no AAAA.

Every part of that shape is checked before the comparison is asked about it. A
case whose fixture stopped holding a record to drop would otherwise agree with
an answer that never dropped one, which is a case that passes and tests nothing.
*/
@(private = "file")
parity_additional_dropped_case :: proc(r: ^Runner) {
	start_case(
		r,
		"parity: a glue record dropped to fit the client's datagram is not a divergence",
	)
	defer end_case(r)

	udp_port := next_port(r)
	mock_port := next_port(r)

	mock := mock_make("parity-fixed", mock_port)
	mock_parity_all(mock)
	if !mock_start(mock) {
		fail(r, "the parity mock did not start on port %d", mock_port)
		mock_stop(mock)
		return
	}
	defer mock_stop(mock)

	// The same configuration a generated run uses, so the answer is fitted the
	// same way: no cache, no blocking, no rewrites, one attempt per query.
	cfg := parity_scenario_config(
		r,
		PARITY_SCENARIOS[0],
		udp_port,
		0,
		0,
		false,
		Parity_Endpoints{ports = []int{mock_port}},
	)
	srv, ok := start_server(
		r,
		Server_Options{config = cfg, udp_port = udp_port, tcp_port = udp_port},
	)
	if !ok {
		return
	}
	defer stop_server(&srv)

	q := parity_fixed_query(PARITY_286_NAME, u16(dns.Type.DNSKEY), PARITY_286_CEILING)
	mock_reset_replies(mock)
	res := query_udp(srv.udp_port, q.wire, context.temp_allocator)
	if !check(r, res.ok, "no answer came back over udp") {
		return
	}
	/*
	The last reply, not the only one.

	This client advertised 512 and the forwarded query carries the client's OPT
	record as it is, so the mock cuts its own reply to 512 and sets TC, and
	src/upstream/plain.odin asks again over TCP. Two replies for one client
	query, and the second is the whole answer and the one to hold elodin's
	against. `parity_one_mock` reads the last reply for the same reason.
	*/
	reference, _ := mock_last_reply(mock)
	if !check(r, reference != nil, "the mock sent no reply") {
		return
	}

	up := pw_parse(reference, context.temp_allocator)
	el := pw_parse(res.wire, context.temp_allocator)
	if !parity_286_shape(r, up, el) {
		return
	}

	policy := Parity_Policy {
		mode              = .Mock,
		dnssec_validation = false,
		ttl_exact         = true,
		transport         = .UDP,
		client_udp_limit  = PARITY_286_CEILING,
		client_cookies    = true,
	}
	c := parity_compare(q, reference, res.wire, policy)
	/*
	Both halves of it: nothing unexplained, and every record that went missing
	explained by the allowance this case is about rather than by one of the
	others happening to cover it.
	*/
	dropped := len(up.additional) - len(el.additional)
	named := 0
	for d in c.diffs {
		if d.reason == "" {
			fail(r, "%s: upstream %s, elodin %s", d.what, d.upstream, d.elodin)
			continue
		}
		if d.kind == .Additional && strings.contains(d.reason, "RFC 2181 section 9") {
			named += 1
		}
	}
	check(
		r,
		named == dropped,
		"%d of the %d records the datagram cost the additional section were matched to that reason",
		named,
		dropped,
	)
}

/*
The shape the case needs, checked before the comparison is asked about it.

None of this is the point of the case; all of it has to hold for the case to
have a point at all. The mock synthesises its zone from a hash of the name, so
a change there could leave this name answered with something that fits a
datagram whole - and a case that compared two identical messages would agree
with them and report a pass. Each check says what stopped holding, and the way
to fix one is to find a name the mock still answers this way and put it in
`PARITY_286_NAME`.
*/
@(private = "file")
parity_286_shape :: proc(r: ^Runner, up, el: Pw_Msg) -> bool {
	if !check(r, up.ok, "the upstream's reply does not parse: %s", up.err) {
		return false
	}
	if !check(r, el.ok, "elodin's answer does not parse: %s", el.err) {
		return false
	}
	if !check(
		r,
		up.size > PARITY_286_CEILING,
		"the upstream's reply is %d bytes, which fits a %d-byte datagram whole, so nothing had to be left out of it",
		up.size,
		PARITY_286_CEILING,
	) {
		return false
	}
	if !check(
		r,
		el.size <= PARITY_286_CEILING,
		"elodin wrote %d bytes to a client that can take %d",
		el.size,
		PARITY_286_CEILING,
	) {
		return false
	}
	if !check(
		r,
		len(el.answer) == len(up.answer) && len(el.authority) == len(up.authority),
		"the cut reached past the additional section: answer %d of %d, authority %d of %d",
		len(el.answer),
		len(up.answer),
		len(el.authority),
		len(up.authority),
	) {
		return false
	}
	/*
	Fewer, not one fewer.

	The fixture has a byte of slack - 511 written into 512 - so a reply that
	grew by two would push the A glue out as well, and a count pinned at one
	would turn the ordinary suite red over something that is not a bug and not
	say why. What the case needs is that the datagram cost the additional
	section a record; how many is the comparison's business, and every one of
	them is held to the allowance below.
	*/
	if !check(
		r,
		len(el.additional) < len(up.additional),
		"elodin kept all %d of the upstream's additional records, so the datagram cost this answer nothing and there is no drop to judge",
		len(up.additional),
	) {
		return false
	}
	// The bit the whole case turns on: TC clear, so nothing tells the client to
	// come back over TCP and nothing in the comparison can read the drop off a
	// flag.
	return check(
		r,
		!el.tc,
		"elodin set tc, which RFC 2181 section 9 says not to do for additional data that would not fit",
	)
}

/*
A query written down rather than generated.

`pg_query` builds one out of a seed, which is what a run wants and what a fixed
case cannot have. The fields have to say what the bytes say, because the
comparison reads both: the question that comes back is held against `name`,
`qtype` and `qclass`, and the header bits against `rd`, `cd` and `do_bit`.
*/
@(private = "file")
parity_fixed_query :: proc(name: string, qtype: u16, udp_size: u16) -> Parity_Query {
	q := Parity_Query {
		id        = 0x286a,
		qtype     = qtype,
		qclass    = 1,
		rd        = true,
		edns      = true,
		udp_size  = udp_size,
		transport = .UDP,
		desc      = name,
	}
	q.wire = build_query(name, qtype, id = q.id, class = q.qclass, edns_size = udp_size)
	// The question as sent, which is what the echo is compared against. Read
	// back out of the bytes rather than encoded a second time here.
	m := pw_parse(q.wire, context.temp_allocator)
	if m.ok && len(m.question) == 1 {
		q.name = m.question[0].name
	}
	return q
}

/*
A race is not over until its loser's whole reply is in (#573).

Under `strategy: race` the losers run on after the winner has answered. With the
cache on every query is asked twice and the second ask is a cache hit, so the
first ask's UDP loser could record its truncated reply after the second ask's
reset and its retry over TCP only after the second ask's reference had been
read. The reference was then that stub against a whole cached answer: "tc
(truncated): upstream 1, elodin 0" and a page of records "the upstream did not
send".

The race scenario's two members are played here by hand against the mocks a run
uses - the loser's datagram and its retry over TCP on one, the winner's whole
reply on the other - and `parity_upstreams_drain` is asked after each with a
deadline already past, so what it says rests on what is on record and on nothing
timed. The winner's reply alone does not end the race: every member's has to be
in, a reply to another question behind it does not take it back out, and a stub
behind it does. The query is the one #286 found, a known shape that overflows
512 bytes, so the stub is a stub.
*/
@(private = "file")
parity_race_drain_case :: proc(r: ^Runner) {
	start_case(r, "parity: a race is not over until the loser's whole reply is in")
	defer end_case(r)

	ups, started := parity_upstreams_start(r, Parity_Scenario{kinds = {.UDP, .TCP}})
	defer parity_upstreams_stop(&ups)
	if !started {
		return
	}
	mock, mock_port, winner_port := ups.mocks[0], ups.ports[0], ups.ports[1]

	q := parity_fixed_query(PARITY_286_NAME, u16(dns.Type.DNSKEY), PARITY_286_CEILING)
	parity_upstreams_reset(&ups)
	check(r, !parity_upstreams_drain(&ups, q, time.tick_now()), "drained before the loser had sent anything")

	// The loser's datagram: a stub, and the premise is that it is one - the
	// reference rule reads exactly this as the upstream having been asked.
	res := query_udp(mock_port, q.wire, context.temp_allocator)
	stub, count := mock_last_reply(mock)
	if !check(r, res.ok, "the mock did not answer the loser's datagram") ||
	   !check(r, count == 1 && len(stub) > 2 && !parity_whole(stub), "the loser's reply is not one truncated reply (count %d)", count) {
		return
	}
	_, _, asked := parity_upstreams_reference(&ups, q)
	check(r, asked, "a stub on record alone is not read as the upstream having been asked")

	// The winner's whole reply, with the loser's retry still to come: neither
	// the winner's reply nor the loser's stub ends the race.
	if !check(r, query_tcp(winner_port, q.wire, context.temp_allocator).ok, "the mock did not answer the winner's query over tcp") {
		return
	}
	check(r, !parity_upstreams_drain(&ups, q, time.tick_now()), "drained on the winner's whole reply and the loser's stub, before its retry over TCP")

	// The loser's retry over TCP, and the race is over.
	tcp := query_tcp(mock_port, q.wire, context.temp_allocator)
	if !check(r, tcp.ok, "the mock did not answer the retry over tcp") {
		return
	}
	check(r, parity_upstreams_drain(&ups, q, time.tick_now()), "not drained once the whole reply was in")

	// The reset clears the count and leaves the reply: a whole answer to an
	// earlier ask is not this one's.
	parity_upstreams_reset(&ups)
	check(r, !parity_upstreams_drain(&ups, q, time.tick_now()), "drained on a whole reply from before the reset")

	// Whole replies since the reset, from every member, to another question.
	other := parity_fixed_query(PARITY_286_NAME, u16(dns.Type.A), PARITY_286_CEILING)
	if !check(r, query_tcp(mock_port, other.wire, context.temp_allocator).ok, "the mock did not answer the other question") ||
	   !check(r, query_tcp(winner_port, other.wire, context.temp_allocator).ok, "the winner did not answer the other question") {
		return
	}
	check(r, !parity_upstreams_drain(&ups, q, time.tick_now()), "drained on whole replies to another question")

	// Both members' whole answers to `q`, and then a lookup the server made on
	// its own reaching the loser with the other question: its answer to `q` is
	// in, whatever came after it.
	if !check(r, query_tcp(mock_port, q.wire, context.temp_allocator).ok, "the mock did not answer the loser's query over tcp") ||
	   !check(r, query_tcp(winner_port, q.wire, context.temp_allocator).ok, "the winner did not answer over tcp") ||
	   !check(r, query_tcp(mock_port, other.wire, context.temp_allocator).ok, "the mock did not answer the other question after it") {
		return
	}
	last, _ := mock_last_reply(mock) // lint:allow a count, not an error: the premise is which question the last reply answers
	if check(r, !parity_answers_question(last, q), "the loser's last reply answers the question under test, which leaves nothing behind it") {
		check(r, parity_upstreams_drain(&ups, q, time.tick_now()), "not drained once a reply to another question followed the loser's whole answer")
	}

	// The winner's last reply to the other question too: the answers to `q` are
	// still the reference, and the ask still one an upstream answered.
	if !check(r, query_tcp(winner_port, other.wire, context.temp_allocator).ok, "the winner did not answer the other question after it") {
		return
	}
	reference, _, answered := parity_upstreams_reference(&ups, q)
	check(r, answered && parity_whole(reference), "no whole reference once every member's last reply answered another question")

	// A stub for `q` behind the loser's whole answer: its retry is to come.
	if !check(r, query_udp(mock_port, q.wire, context.temp_allocator).ok, "the mock did not answer the loser's second datagram") {
		return
	}
	check(r, !parity_upstreams_drain(&ups, q, time.tick_now()), "drained on an earlier whole answer with a stub's retry over TCP still to come")
	if !check(r, query_tcp(mock_port, q.wire, context.temp_allocator).ok, "the mock did not answer the second retry over tcp") {
		return
	}
	check(r, parity_upstreams_drain(&ups, q, time.tick_now()), "not drained once the second stub's retry was in")

	// More replies to the other question than a member keeps, then the answers
	// to `q`: the latest replies are the ones kept.
	parity_upstreams_reset(&ups)
	for _ in 0 ..< REPLY_LOG_KEPT {
		if !check(r, query_tcp(mock_port, other.wire, context.temp_allocator).ok, "the mock did not answer the other question") {
			return
		}
	}
	if !check(r, query_tcp(mock_port, q.wire, context.temp_allocator).ok, "the mock did not answer the loser's query over tcp") ||
	   !check(r, query_tcp(winner_port, q.wire, context.temp_allocator).ok, "the winner did not answer over tcp") {
		return
	}
	check(r, parity_upstreams_drain(&ups, q, time.tick_now()), "not drained on a whole answer behind more replies than a member keeps")

	// And the oldest is the one let go: an answer with as many replies behind
	// it as a member keeps is gone.
	parity_upstreams_reset(&ups)
	if !check(r, query_tcp(mock_port, q.wire, context.temp_allocator).ok, "the mock did not answer the loser's query over tcp") ||
	   !check(r, query_tcp(winner_port, q.wire, context.temp_allocator).ok, "the winner did not answer over tcp") {
		return
	}
	for _ in 0 ..< REPLY_LOG_KEPT {
		if !check(r, query_tcp(mock_port, other.wire, context.temp_allocator).ok, "the mock did not answer the other question") {
			return
		}
	}
	check(r, !parity_upstreams_drain(&ups, q, time.tick_now()), "an answer with a member's whole log behind it is still kept")
}
