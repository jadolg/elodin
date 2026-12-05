package upstream

import "core:mem"
import "core:slice"
import "core:sync"
import "core:time"
import "elodin:config"
import "elodin:dns"
import "elodin:logx"
import "elodin:loop"

/*
A set of upstreams plus the policy for choosing between them.

  Failover     ask each server in configured order until one answers
  Round_Robin  the same, but the starting position advances per query
  Race         ask every healthy server at once and take the first answer
*/
Group :: struct {
	servers:    []^Upstream,
	strategy:   config.Strategy,
	timeout:    time.Duration,
	attempts:   int,
	cursor:     u64,
	allocator:  mem.Allocator,
	/*
	Racers still running against this group's servers.

	A racer outlives the caller that started it - see `Race_State` - so a
	group the caller is done with is not yet a group nothing is using. A
	configuration reload that replaces the group reads this before destroying
	it; see `busy`.
	*/
	racing:     int,
	// The budget every racer this group starts is counted in; nil is none.
	racers:     ^Racer_Budget,
}

/*
Race legs in flight across every group that shares it, and how many there may be.

Every leg is counted from its start to its end: while its query waits, and after,
since a race's losers run on to their own timeout once the query has its answer
(see `Race_State`), each holding a socket while the query that started them is no
longer counted against `server.max_pending`. The server sizes it at every query
in flight racing its widest group (`server.race_width`), so ordinary load never
reaches it; what does is losers piling up behind a member that does not answer.
Past it a race starts as many legs as there is room for, and with no room at all
asks its members in turn instead (`resolve_sequential`).
*/
Racer_Budget :: struct {
	in_flight: int,
	// Zero or less is none.
	limit:     int,
}

@(private)
take_racer :: proc(b: ^Racer_Budget) -> bool {
	if b == nil {
		return true
	}
	for {
		n := sync.atomic_load(&b.in_flight)
		limit := sync.atomic_load(&b.limit)
		if limit > 0 && n >= limit {
			return false
		}
		if _, taken := sync.atomic_compare_exchange_weak(&b.in_flight, n, n + 1); taken {
			return true
		}
	}
}

@(private)
release_racer :: proc(b: ^Racer_Budget) {
	if b != nil {
		sync.atomic_sub(&b.in_flight, 1)
	}
}

/*
The group of `cfg`'s servers, in `allocator`. `Out_Of_Memory` when `allocator`
refuses an allocation, with nothing kept: a group short a member would apply a
configuration nobody wrote. A server that cannot be built otherwise, OpenSSL
failing a TLS context included, is logged and left out, and `Not_Resolved`
comes back when that leaves none.
*/
make_group :: proc(
	cfg: config.Upstream_Config,
	allocator := context.allocator,
	// Whether plain upstreams are asked with a DNS cookie; see upstream/cookie.odin.
	cookies := false,
	// Queries one pipelined connection may carry at once; see `pipeline_outstanding`.
	outstanding := 0,
	// What the group's racers are counted in; see `Racer_Budget`.
	racers: ^Racer_Budget = nil,
	// Whether each server's hostname is looked up here; see `make_upstream`.
	resolve := true,
) -> (
	g: ^Group,
	err: Error,
) {
	g = new(Group, allocator)
	if g == nil {
		return nil, .Out_Of_Memory
	}
	g.racers = racers
	g.strategy = cfg.strategy
	g.timeout = cfg.timeout
	g.attempts = max(cfg.attempts, 1)
	g.allocator = allocator

	// Sized for every server, so no `append` below can be refused.
	servers, merr := make([dynamic]^Upstream, 0, len(cfg.servers), allocator)
	if merr != nil {
		free(g, allocator)
		return nil, .Out_Of_Memory
	}
	for spec in cfg.servers {
		u, uerr := make_upstream(spec, cfg.max_idle, cfg.idle_timeout, allocator, cookies = cookies, outstanding = outstanding, resolve = resolve)
		if uerr == .Out_Of_Memory {
			// A group short a member would apply a configuration nobody
			// wrote; refused whole, a reload keeps the running one.
			g.servers = servers[:]
			destroy_group(g)
			return nil, .Out_Of_Memory
		}
		if uerr != .None {
			logx.errorf("upstream %s: not usable (%v)", spec.name, uerr)
			continue
		}
		append(&servers, u)
	}
	if len(servers) == 0 {
		// Released here: a reload that cannot build a group keeps running, so
		// what this call took would otherwise be lost on every such SIGHUP.
		delete(servers)
		free(g, allocator)
		return nil, .Not_Resolved
	}
	g.servers = servers[:]
	return g, .None
}

// Look up the hostname of each server in `g` that has no address yet, through
// the bootstrap servers; one that cannot be is looked up again by its first
// exchange.
resolve_group :: proc(g: ^Group) {
	for u in g.servers {
		if !sync.atomic_load_explicit(&u.resolved, .Acquire) {
			resolve_endpoint(u)
		}
	}
}

/*
Whether a racer is still using one of this group's servers.

Nothing new can start once every caller is done with the group, so a group
that reads idle here after that stays idle and is safe to destroy.
*/
busy :: proc(g: ^Group) -> bool {
	return g != nil && sync.atomic_load(&g.racing) > 0
}

destroy_group :: proc(g: ^Group) {
	if g == nil {
		return
	}
	for u in g.servers {
		destroy(u)
	}
	delete(g.servers, g.allocator)
	free(g, g.allocator)
}

/*
Resolve `query` through the group.

Returns the upstream response bytes, allocated from `allocator`, along with the
upstream that produced them for logging.
*/
resolve :: proc( // lint:allow the server package's route tests ask a group across packages
	g: ^Group,
	query: []u8,
	allocator := context.allocator,
	/*
	Where non-nil, every member this call asked and could not reach is appended.
	`resolve_insisting` reads it so its sweep does not spend another `g.timeout`
	on a server that has just proved silent; see there.

	Filled by the sequential paths, which learn of a failure by waiting for it.
	A race of two or more fills nothing: it returns the moment the first member
	answers, and the member that is not there says so only at the end of its own
	timeout, long after - so at the point this returns there is nothing true to
	report. That is the strategy `resolve_insisting` already names as the one
	paying most for a sweep, and the fix for it is the same one sketched there:
	take the first *acceptable* reply inside the race.
	*/
	unreachable: ^[dynamic]^Upstream = nil,
) -> (
	response: []u8,
	winner: ^Upstream,
	err: Error,
) {
	return resolve_within(g, query, query_budget(g), allocator, unreachable)
}

// `resolve` on a budget of `budget`, which is `query_budget` or less: what a
// client question has left of its deadline. See `resolve_insisting`.
@(private)
resolve_within :: proc(
	g: ^Group,
	query: []u8,
	budget: time.Duration,
	allocator: mem.Allocator,
	unreachable: ^[dynamic]^Upstream,
) -> (
	response: []u8,
	winner: ^Upstream,
	err: Error,
) {
	switch g.strategy {
	case .Race:
		return resolve_race(g, query, budget, allocator, unreachable)
	case .Round_Robin:
		start := int(sync.atomic_add(&g.cursor, 1) % u64(len(g.servers)))
		return resolve_sequential(g, query, start, budget, allocator, unreachable)
	case .Failover:
		return resolve_sequential(g, query, 0, budget, allocator, unreachable)
	}
	return nil, nil, .IO_Error
}

/*
Resolve `query`, insisting on a reply that says something about the name.

`resolve` hands back whatever the first upstream to reply said, and SERVFAIL is
a reply: `exchange` reads the rcode only for BADCOOKIE, so a server answering
"I could not" ends a search that a server which could would have finished. For
a client's own question that is right - the rcode is the answer, and passing it
on is honest. For a lookup this server makes on its own account, walking the
DNSSEC chain, it is not. NOERROR and NXDOMAIN are the only rcodes that say
anything about a delegation; anything else leaves the chain unestablished, and
an unestablished chain is a SERVFAIL for a name that may be perfectly good.

The ordinary path is untouched: an answerable reply returns from the first
exchange and none of the sweep runs. Where nobody in the group can manage one
the first reply comes back as it stands, rcode and all, for the caller to read
and decide on - see `resolve_insisting`, which is the sweep both of these are.
*/
resolve_answerable :: proc(
	g: ^Group,
	query: []u8,
	allocator := context.allocator,
	// The client question's deadline, set by the caller and shared by every
	// call made for it; see `resolve_insisting`. Nil or zero for none.
	deadline: ^time.Tick = nil,
) -> (
	response: []u8,
	winner: ^Upstream,
	err: Error,
) {
	return resolve_insisting(g, query, answerable, allocator, deadline)
}

/*
`resolve_answerable`, holding out for the one answerable reply `proves` will have.

For a question where one particular answer is wanted and the group's members
can disagree about it (issue #245). A routed apex's `DS` is that question: the
parent's NODATA proof is what it was sent for, and an NXDOMAIN or a `DS` RRset
from one member says nothing about whether the member beside it publishes the
proof. Two upstreams disagreeing about an empty non-terminal - one NXDOMAIN, one
NODATA, the RFC 8020 violation common in the field - is how that arises, and a
sweep that stops at the first answerable reply has `Race` and `Round_Robin`
answering from whichever member they reach.

So the sweep goes on past an answerable reply that is not the proof, under the
same rules and the same budget as every other sweep. Where no member proves
anything, the first answerable reply stands, and failing that the first reply:
what the caller would have had from `resolve_answerable`, reached by asking
everybody. The first exchange still decides the ordinary case: a reply that is
the proof returns from it and none of the sweep runs.

`data` is handed to `proves` untouched, being what it needs beyond the reply.
`proves` sees each reply `acceptable` takes, once and in the order they arrive,
so the first reply it sees is the one that stands where none proves anything.
*/
resolve_proving :: proc(
	g: ^Group,
	query: []u8,
	proves: proc(response: []u8, data: rawptr) -> bool,
	data: rawptr,
	allocator := context.allocator,
	// As `resolve_answerable`'s.
	deadline: ^time.Tick = nil,
) -> (
	response: []u8,
	winner: ^Upstream,
	err: Error,
) {
	return resolve_insisting(g, query, answerable, allocator, deadline, proves, data)
}

/*
Resolve `query`, insisting on a reply the client's own question can be answered
with: an rcode it can read, and one that says something about the name.

`dns.peek_rcode` composes twelve bits - the header's four, and eight more out of
the OPT record's TTL (RFC 6891 section 6.1.3). A stub reads the four. So an
extended rcode reaches the client as a different rcode entirely, and where its
low nibble is zero it reaches it as a plausible one: BADVERS is 16, so a client
handed that reply sees NOERROR over an empty answer section, which is a NODATA.
The upstream said "not in that EDNS version"; the client is told the name has no
such record. A DANE or MTA-STS client that believes it downgrades.

Which makes it neither a reply to pass on nor a verdict about the name: it is a
server declining the transport this one asked in. elodin only ever sends EDNS
version 0, which every EDNS implementation is required to support, so a BADVERS
in answer to one is that server violating the protocol rather than saying
anything about the question. The rest of the group is asked, the way a chain
lookup asks past a server that would not answer it.

SERVFAIL and REFUSED are swept past for a plainer reason: neither is an answer
about the name. RFC 2308 section 7.1 reads SERVFAIL as the responder reporting
on itself, and REFUSED is it declining to be asked at all - policy, or an ACL
that no longer lists this server. A failover group exists so that one member can
be in that state, and parking does not help with it (#309): `record_failure`
counts transport failures only, so without the sweep a member that answers
REFUSED to everything, promptly and forever, would never be parked and every
client query would stop at it while the member beside it held the answer. dnsmasq, Unbound and BIND all move to the next server
on these two.

And a referral, a NOERROR that says only who else to ask (issue #410,
`dns.peek_referral`): a member that does not recurse for the name sends one,
and a client handed it reads the empty answer as NODATA.

The ordinary path is untouched: a usable reply returns from the first exchange
and none of the sweep runs. Where no member of the group can manage one the
first reply still comes back, rcode and all - which is what a group of one, the
ordinary deployment, gets for every SERVFAIL its upstream states.
`resolve_query` reads it and decides, because turning one reply into another is
no more this procedure's business here than it is below.
*/
resolve_readable :: proc(
	g: ^Group,
	query: []u8,
	allocator := context.allocator,
	// The client question's deadline, set by the caller and shared by every
	// call made for it; see `resolve_insisting`. Nil or zero for none.
	deadline: ^time.Tick = nil,
) -> (
	response: []u8,
	winner: ^Upstream,
	err: Error,
) {
	return resolve_insisting(g, query, usable_rcode, allocator, deadline)
}

/*
Ask the group, and sweep it once when what came back is not a reply `acceptable`
will have.

The callers above differ only in what they will take - a chain lookup wants
a reply that says something about the name, a client's own question wants one
whose rcode the client can read - and everything else about the sweep is common
to all of them, so it is written once here.

Transport failures are deliberately not retried: `resolve` has already exhausted
them, every server for `attempts` rounds within its budget: two timeouts, or
what is left of the question's deadline if that is less.
What it leaves unretried is the reply that did arrive and was no use, so that
is what this asks again.
*/
@(private)
resolve_insisting :: proc(
	g: ^Group,
	query: []u8,
	acceptable: proc(response: []u8) -> bool,
	allocator: mem.Allocator,
	deadline: ^time.Tick,
	// What the sweep holds out for, past an acceptable reply; see
	// `resolve_proving`. Nil holds out for nothing more than `acceptable`.
	proves: proc(response: []u8, data: rawptr) -> bool = nil,
	data: rawptr = nil,
) -> (
	response: []u8,
	winner: ^Upstream,
	err: Error,
) {
	/*
	One budget per client question, not per call (issue #439). A question can
	make several of these calls - a DNSSEC chain walk makes up to
	`MAX_LOOKUPS_PER_QUERY`, an apex `DS` on a zone route asks two groups, a
	rewrite alias forwards its target - and each would otherwise wait up to
	`query_budget` of its own, so a degraded group held a query in flight for
	the sum of them.

	The caller owns the deadline and sets it; this only spends it. Every call
	gets the lesser of its own `query_budget` and what is left, and a call that
	finds none left asks nobody - no exchange, so no member is charged for it.
	The rules within a call are unchanged - every exchange charged, a member's
	own timeout never shortened, the exchange that crosses the line allowed to
	finish - so a call started with any time left can overrun the deadline by
	one timeout and no more, and a question's worst wait is its span plus one
	timeout however many calls it makes: `exchange` holds itself to its timeout
	whatever it does inside (issue #449). Zero, or nil, is no deadline.

	On the tick clock, for the reason `resolve_sequential` gives.
	*/
	budget, open := insisting_budget(g, deadline)
	if !open {
		return nil, nil, .Deadline
	}

	// Scratch, in the request's own, which the caller resets - and only ever as
	// long as the group.
	// No capacity asked for: the fast path is a first reply the caller can use,
	// where nothing is ever appended and this stays an empty header.
	unreachable: [dynamic]^Upstream
	unreachable.allocator = context.temp_allocator

	started := loop.tick_now()
	response, winner, err = resolve_within(g, query, budget, allocator, &unreachable)
	if err != .None {
		return response, winner, err
	}
	// Whether the reply in hand is one the caller can use, kept rather than
	// read again: `takes` walks the whole reply for its OPT records.
	in_hand := takes(acceptable, response)
	if in_hand && (proves == nil || proves(response, data)) {
		return response, winner, err
	}

	/*
	One pass, and the server that already spoke is skipped: it gave its answer
	and asking it again gets the same one. That bounds the sweep by the server
	count. A chain walk calling this is itself bounded by
	MAX_LOOKUPS_PER_QUERY, and a client's own question reaches it once, so no
	client can turn one question into an unbounded fan-out.

	Health is left alone where the rcode is concerned, on purpose. SERVFAIL is a
	legitimate answer to plenty of questions, and a server that gives one has not
	failed in the sense `record_failure` tracks - it answered, promptly, and it
	keeps its place at the head of the failover order. What parking it would cost
	is a member the group no longer has when the next one times out.

	The sweep's own cost is worth stating plainly, because SERVFAIL is a far more
	common reply than an unreadable rcode. A group of
	two pays one extra exchange for a name its first member cannot answer. A
	group of three or more pays up to one per remaining member, and a member that
	is unreachable but not parked - a fresh start before its third failure, or
	the queries that reach it after a cooldown expires, until one of them
	fails - costs `g.timeout` of that on the
	client's own latency path before the next is tried. The same arithmetic
	applies to upstream traffic: a client asking names that SERVFAIL turns each
	of its queries into up to one exchange per member of the group. Both are the
	price of the group having somewhere else to go (#309).

	An unreadable rcode is left alone for a sharper reason: those eight bits are
	two bytes an on-path attacker can write into any reply it can reach. Counting
	them as a failure would let it park a healthy upstream, and then every member
	of the group in turn, from one forged packet per query - which is a worse
	outage than the answer this sweeps past.

	A server already in its cooldown is another matter, and is skipped. It is
	there because its own exchanges timed out three times over, so what asking it
	again buys is `g.timeout` of waiting per parked member before this returns -
	and the callers cannot afford it. A chain walk pays that at every step of a
	descent bounded by `MAX_LOOKUPS_PER_QUERY`, and `resolve_query` puts a
	client's own apex `DS` through here, where a validating stub gives up in two
	to five seconds. `resolve_sequential`'s first round skips parked servers for
	the same reason, and its second round tries them anyway because it has
	nothing else to offer; this has the rest of the group.

	A group whose every member is parked therefore sweeps nobody, and the first
	reply stands: a group that has nothing to give gives the reply it had,
	without the wait.

	Under `strategy: race` the sweep asks members the race has already asked in
	parallel, and whose replies `resolve_race` threw away once it had a winner.
	That is real duplicated work - up to one sequential exchange per remaining
	member, at `g.timeout` each where they do not answer - and it is still the
	right trade here: the reply that won the race is one the caller cannot use,
	and the answer another member gave microseconds later is the client's answer
	rather than a SERVFAIL. Taking the first *acceptable* reply inside the race
	instead would spend nothing at all, and wants its own change: it means
	teaching `Race_State` to keep a reply it will not return yet, on the one
	path where a racer can outlive the caller.

	That cost is worth reading twice, because a racing group has a way of
	paying it on every query. `resolve_race` returns the first reply to arrive
	whatever its rcode, and the member that REFUSES this server on an ACL is the
	member that answers in microseconds - so it wins the race essentially always,
	and the sweep runs behind every race rather than behind a rare unreadable
	rcode. A racing group with a member in that
	state is a group running at up to two exchanges per member per query, with
	the client waiting on the sequential half. `strategy: failover` pays one
	exchange for it instead, and the upgrade path above is what would fix it in
	place.

	What bounds it meanwhile is the sweep's budget below: the waiting is capped
	by what the call may spend, whatever the members left. What a racing group
	pays is therefore duplicated exchanges rather than waiting - its members are
	there and answer, they simply answer the same unusable thing.
	*/
	/*
	Counted here, against the member whose reply sent the group looking, and
	once per such reply rather than once per exchange the sweep then makes.

	Before where the sweep succeeds, and before knowing whether it will ask
	anybody at all, because the question the figure answers is which member is
	answering what its group cannot use - and the arrangement that most needs an
	answer to it is the one where the sweep finds nowhere to go: a member
	REFUSING everything beside a member in its cooldown breaks every query this
	server takes, while `failures` and `up` both report it well. What the sweep
	spends is a different question, and `elodin_upstream_queries_total` per
	member is where it is already answered.

	Not where the reply was acceptable and only `proves` sent the group on:
	that member answered, and an NXDOMAIN its neighbour contradicts is the
	group disagreeing, not a member failing its group.
	*/
	if !in_hand {
		note_swept_rcode(winner)
	}

	/*
	And the sweep has at most one `g.timeout` of waiting to spend, and never
	more than what `resolve` left of the call's budget (issue #426): the
	two are one budget, not one on top of the other. A group whose first member
	is silent and whose second recurses for most of a timeout before saying
	SERVFAIL hands the reply back near the end of the budget, and a fresh
	timeout for the sweep would then let a slow third and a silent fourth take
	the query to four timeouts - the twenty seconds of issue #327.
	What `resolve` took is read off the tick clock around the whole call rather
	than added up by it, so every wait in it counts, answered exchanges and
	failures that cost nothing included.

	Counted as it is spent: every exchange costs what it took, answered or not,
	and once the total reaches the budget the members after it are left alone.
	Answered or not, because a member that recurses for most of the timeout and
	then says SERVFAIL has cost this query what a member that said nothing did.

	The budget is checked before each exchange, and since an exchange runs to
	its own timeout the one that crosses the line is allowed to finish. So the
	call's worst wait is three timeouts, `resolve_sequential`'s own: two spent
	getting to the line, one for the exchange that stepped over it. The sweep
	cannot add a fourth, because an exchange only starts under the line.

	On the tick clock, not the wall clock. `time.now` is `CLOCK_REALTIME`, and
	an NTP step backwards between two readings of it - routine enough on the
	machines this runs on - gives a negative interval, which would leave the
	total short of the budget for as long as the sweep ran and take away the
	bound exactly when it is doing its job.

	What that bounds is the group of several spares none of which can be
	reached. At the full timeout apiece a group of four spends three of them -
	fifteen seconds as elodin ships - to hand back the reply it had in the first
	millisecond, holding one of `server.max_pending` queries in flight for the
	whole wait; a client repeating one such name is then a way to fill it.

	Waiting, and not attempts, because the two are not the same thing at all.
	`exchange` refuses an upstream whose hostname it cannot resolve before it
	sends anything. With no bootstrap servers that costs nothing, and counting
	attempts would stop there on every sweep until the member parked and never
	reach the member behind it, the failure issue #309 is about. A failure
	that cost no time is simply passed over. With a bootstrap resolver that is
	down it costs seconds, and is charged like any other wait; `exchange`
	records it as a failure, so the member parks like a dead one rather than
	spending the budget on every query (issue #327).

	Nor by dividing the timeout between the members: `exchange` counts a timeout as a failure, so a member cut off by a
	share it would have answered inside gets marked down for being asked
	impatiently, and three of those park the spare the sweep exists to reach.
	The wait is what must be bounded; what a member is judged on has to go on
	being the group's own timeout.

	What remains is a live spare standing behind one that is dead rather than
	unresolvable: the dead one is asked first, takes the budget, and the client
	gets the reply in hand. That is three queries long. Each of those exchanges
	is a real failure at the real timeout, so the dead member parks, the sweep
	skips it from then on and reaches the live one - and after each cooldown
	expiry one query pays for it again, which is the arrangement every other
	part of this file already makes.
	*/
	sw := Sweep {
		g           = g,
		query       = query,
		acceptable  = acceptable,
		proves      = proves,
		data        = data,
		allocator   = allocator,
		response    = response,
		winner      = winner,
		in_hand     = in_hand,
		unreachable = unreachable[:],
		// The member that gave the first reply, which `winner` stops naming once a
		// later reply takes its place in hand.
		first       = winner,
	}
	sweep_rest(&sw, min(g.timeout, budget - loop.tick_since(started)), started)
	// Nobody could answer, or prove. The best reply stands, rcode and all: the
	// caller reads it and decides, and turning one verdict into another is not
	// this procedure's business.
	return sw.response, sw.winner, .None
}

/*
The lesser of `g`'s `query_budget` and what is left of the question's `deadline`
(zero, or nil, is none); `open` false when nothing is left.
*/
@(private)
insisting_budget :: proc(g: ^Group, deadline: ^time.Tick) -> (budget: time.Duration, open: bool) {
	budget = query_budget(g)
	if deadline != nil && deadline^ != {} {
		left := time.tick_diff(loop.tick_now(), deadline^)
		if left <= 0 {
			logx.debugf("this query's upstream deadline has passed, not asking the group again for it")
			return 0, false
		}
		budget = min(budget, left)
	}
	return budget, true
}

// A sweep in progress over the rest of a group: what the caller will take, the
// reply in hand and who gave it, and the members this call could not reach.
@(private)
Sweep :: struct {
	g:           ^Group,
	query:       []u8,
	acceptable:  proc(response: []u8) -> bool,
	proves:      proc(response: []u8, data: rawptr) -> bool,
	data:        rawptr,
	allocator:   mem.Allocator,
	response:    []u8,
	winner:      ^Upstream,
	in_hand:     bool,
	unreachable: []^Upstream,
	first:       ^Upstream,
}

// Ask the rest of `sw.g` in order until a reply takes the place of the one in
// hand for good, or the waiting reaches `budget`.
@(private)
sweep_rest :: proc(sw: ^Sweep, budget: time.Duration, started: time.Tick) {
	spent: time.Duration
	for u in sw.g.servers {
		if spent >= budget {
			logx.debugf("this query has waited %v on its upstreams, leaving the rest of the group unswept", loop.tick_since(started))
			break
		}
		if sweep_passes_over(sw, u) {
			continue
		}
		// No room for the copy is this server's memory and not the member's:
		// the sweep stops, and the reply in hand stands.
		asked, copied := sweep_query(sw.query)
		if !copied {
			break
		}
		before := loop.tick_now()
		resp, xerr := exchange(u, asked, sw.g.timeout, sw.allocator)
		// Charged whatever the exchange did, because what is being bounded is
		// the client's wait and an upstream can spend the time either way: a
		// member that recurses for most of the timeout and then says SERVFAIL
		// has cost this query exactly what a member that said nothing did.
		spent += loop.tick_since(before)
		// A failed exchange is left to `exchange`, which says why.
		if xerr == .None && sweep_takes(sw, u, resp) {
			return
		}
	}
}

// Whether the sweep leaves `u` alone: the member that already spoke, one this
// call could not reach, one in its cooldown, or one not known to be answering
// while a usable reply is in hand.
@(private)
sweep_passes_over :: proc(sw: ^Sweep, u: ^Upstream) -> bool {
	if u == sw.first {
		return true
	}
	/*
	And a server this very call already failed to reach is skipped too,
	which the cooldown check below does not cover: three consecutive failures is
	what parks a server, so the first two cost `g.timeout` each and leave it
	`healthy`. Without this, a group of one unreachable member and one that
	answers REFUSED pays that timeout twice for one question - once in
	`resolve`, once more here - to be handed the same REFUSED, a second
	`timeout` added to a query whose first exchange took one (issue #309).

	Only what this call proved. A failure from a minute ago is somebody
	else's news and the member goes on being asked, because a group whose
	second member is reached only when the first breaks would otherwise
	carry a stale failure for as long as the first one holds.

	Under `strategy: race` this list is empty for a group of two or more, so
	the saving is the sequential strategies'. `resolve` says why: the race
	is over before a dead member has finished not answering.
	*/
	if slice.contains(sw.unreachable, u) {
		logx.debugf("upstream %s did not answer this query, not asked again for it", u.spec.name)
		return true
	}
	if !healthy(u) {
		logx.debugf("upstream %s is in its cooldown, not asked again for this one", u.spec.name)
		return true
	}
	/*
	And with a usable reply already in hand, only a member known to be
	answering is asked for the proof. The caller holds out for it to get a
	better answer, not to get one at all, so the wait on a dead member that
	has not yet parked - a failover spare nobody asks, a fresh start, the
	two timeouts before the third - is spent on a client that was already
	answered. For a routed private zone under a public parent that is every
	query: each member answers NXDOMAIN and none holds a proof, so one dead
	spare would put `g.timeout` in front of every cache miss, past a
	validating stub's patience - issue #227's failure, arriving through the
	sweep meant to prevent its cousin.

	What it costs is the proof held only by a member that is not known to
	be answering, which is the reply the caller had before it held out: a
	failover spare is asked for nothing else and so is never swept for the
	proof. A group whose members disagree under `race` or `round_robin`,
	where issue #245's flap lives, asks every member and so knows which
	ones answer.
	*/
	if sw.in_hand && !answering(u) {
		logx.debugf("upstream %s is not known to be answering, not held out for", u.spec.name)
		return true
	}
	return false
}

// Weigh `u`'s reply `resp` against the one in hand: true when it ends the sweep
// as the answer, else it takes the hand's place or is let go.
@(private)
sweep_takes :: proc(sw: ^Sweep, u: ^Upstream, resp: []u8) -> bool {
	taken := takes(sw.acceptable, resp)
	if taken && (sw.proves == nil || sw.proves(resp, sw.data)) {
		if sw.in_hand {
			logx.debugf("upstream %s's reply was not the one this question holds out for, swept past it to %s", sw.winner.spec.name, u.spec.name)
		} else {
			report_swept(sw.winner, sw.response, u)
		}
		// The reply in hand is superseded. It came from the caller's
		// allocator, which is an arena per request on the query path,
		// where this is a no-op; it matters where one is not.
		_ = delete(sw.response, sw.allocator)
		sw.response, sw.winner = resp, u
		return true
	}
	/*
	Only where `proves` holds out for more than `acceptable`: a reply the
	caller can use, though not the one it is holding out for, replaces one
	it cannot - so a group where nobody proves anything still leaves the
	caller what `resolve_answerable` would have, and not the first reply.
	*/
	if taken && !sw.in_hand {
		report_swept(sw.winner, sw.response, u)
		_ = delete(sw.response, sw.allocator)
		sw.response, sw.winner, sw.in_hand = resp, u, true
		return false
	}
	_ = delete(resp, sw.allocator)
	return false
}

// What the sweep took in place of `response`, a reply its caller could not use.
@(private)
report_swept :: proc(winner: ^Upstream, response: []u8, u: ^Upstream) {
	// Said here rather than before the sweep, because what makes a filtering
	// member's block bypassed is another member *answering* - a second
	// REFUSED from behind the same ACL bypasses nothing, and warning about it
	// would spend the one-shot line on it.
	report_swept_refusal(winner, response)
	// The rcode as a number: most of the 4096 composed values have no name,
	// and `%v` renders one of those as a placeholder - the same reading
	// `unreadable_rcode_refusal` gives its own line.
	logx.debugf(
		"upstream %s answered rcode %d%s%s, swept past it to %s",
		winner.spec.name,
		u16(dns.peek_rcode(response)),
		// Gated: arguments are evaluated whether or not the line is written.
		" (a referral)" if logx.enabled(.Debug) && dns.peek_referral(response) else "",
		" (an OPT record it cannot account for)" if logx.enabled(.Debug) && dns.peek_opt_unreadable(response) else "",
		u.spec.name,
	)
}

/*
Whether `acceptable` will have the reply, and its EDNS can be accounted for.

A reply with an OPT record outside the additional section, a second one, one
owned by a name other than the root, or one whose options do not parse
(`dns.peek_opt_unreadable`) is malformed - RFC 6891 sections 6.1.1 and 6.1.2 -
and is not one a client can be handed or a chain lookup read, so whichever
caller is asking, the rest of the group is asked past it. Unbound and BIND both
treat it as FORMERR and move on to the next server. Where no member does better
`resolve_query` refuses it. Issues #353 and #301.
*/
@(private)
takes :: proc(acceptable: proc(response: []u8) -> bool, response: []u8) -> bool {
	return acceptable(response) && !dns.peek_opt_unreadable(response)
}

// The two rcodes that say something about the name that was asked for. The
// same test `dnssec.answerable_rcode` makes, over the wire bytes this package
// deals in rather than a decoded message - and not a referral, which is a
// NOERROR that says only who else to ask (issue #410, `dns.peek_referral`).
// `dnssec.answerable_rcode` does not make that second test: `validator_query`
// refuses a referral this sweep could not get past before the walk reads it.
@(private)
answerable :: proc(response: []u8) -> bool {
	#partial switch dns.peek_rcode(response) {
	case .No_Error:
		return !dns.peek_referral(response)
	case .NX_Domain:
		return true
	}
	return false
}

/*
The query as it goes to the next server in the sweep: the same bytes under a
transaction ID of its own.

RFC 5452 section 9.2, and the same reasoning `resolve_query` gives for drawing a
fresh ID before its second exchange - each exchange is a new one on the wire. It
matters more here than there. What triggers this sweep is a reply, so the server
that sent the first one chooses the moment: an upstream that is hostile, or one
whose traffic an attacker can read, answers with something the caller cannot use
and thereby induces a second query for the same name to another member of the
group - carrying, if the ID went unchanged, the ID it has just been told. That
leaves only the fresh source port between an off-path forgery and an answer this
server would cache for every client behind it. `cookie_matches` does not cover
the gap either: a reply with no COOKIE option is accepted from an upstream that
has never issued one, which is what a spoofed datagram would send.

A copy, because `query` is the caller's buffer and is sent again after this
returns - `resolve_query` re-sends it to the route, and `attach_cookie` reads it
per upstream. Scratch space, as `exchange` itself uses for the cookie copy: the
sweep runs in the request's own scratch, which the caller resets.

A message too short to hold a header is handed on untouched. `exchange` is where
that is refused; inventing bytes for it here would only hide it. `ok` is false
where the copy cannot be had.
*/
@(private)
sweep_query :: proc(query: []u8) -> (out: []u8, ok: bool) {
	if len(query) < dns.HEADER_SIZE {
		return query, true
	}
	out = dns.alloc_slice([]u8, len(query), context.temp_allocator) or_return
	copy(out, query)
	dns.set_id_in_place(out, dns.random_id())
	return out, true
}

/*
The RFC 8914 extended errors that make a SERVFAIL a statement about the name
rather than about the server: every one of them says the data for this name
could not be made to verify.

Which is the exception to the paragraph below, and the sharper half of what
`usable_rcode` decides. A validating upstream that has found a zone bogus
answers SERVFAIL; sweeping past it asks the next member of the group, and if
that one does not validate, what comes back is the forgery - cached here, and
served to every client behind this server. An extended error is how the first
member says which of the two SERVFAILs it meant, so where there is one, it is
taken at its word.

How far that reaches is worth stating exactly, because it is less than the whole
of the case. Cloudflare and Google attach these, and so does PowerDNS Recursor
from 5.0, where it is on by default. Unbound has them from 1.16 but `ede:`
defaults to `no`. BIND 9.18 shipped only codes 3, 18 and 19 - none of them these
- with the DNSSEC ones arriving later. dnsmasq sends none at all. So a bogus
SERVFAIL from an upstream in its default configuration may well carry nothing to
read, and this check will let the sweep go on.

Which is why it is a second line rather than the defence. `dnssec.enabled` is on
as elodin ships, and with it on two things are true at once: the question goes
out with CD set, so a validating upstream hands over the bogus data rather than
a SERVFAIL and there is no extended error to read at all, and `validate` refuses
that data here whichever member of the group supplied it. What this covers is
the deployment that turned validation off and left a mixed group behind - and it
covers as much of it as the upstream is willing to say.

The question goes out with an OPT record whatever the client sent
(`server.upstream_query`), so the reply can carry an extended error for a
client that asked without EDNS as well.

Only the first extended error in a reply is read, which is what
`peek_edns_option` returns. RFC 8914 section 2 permits several, and a reply
whose validation code is not the first would be swept past - the same outcome as
the far more common reply that carries no extended error at all, and no worse
than it.

Codes 6 to 12 of RFC 8914 section 4 - bogus, the two signature-validity ones,
DNSKEY and RRSIG missing, the zone key bit, NSEC missing. Not 0 (`Other`), which
carries no such claim, and not the policy codes: a REFUSED or a SERVFAIL over an
ACL is exactly what the sweep is for.

The cost of believing any of them is that a validator which is itself broken
holds the group. A member whose clock has drifted says Signature Expired about
every signed name it is asked; one carrying a stale root key says DNSSEC Bogus
about them just as widely. Either pins this server on that member for those
names and no failover happens - issue #309's own failure, for the subset of
names that are signed, and a quiet one: the reply is accepted rather than swept,
so `note_swept_rcode` is not called and nothing in the metrics names the member.
What an operator has then is the SERVFAILs their clients report and a group whose
every figure looks well, which is where #309 started. The two cannot be told
apart from here: a validator that
has found a zone bogus and a validator that is wrong about every zone send the
same bytes, and reading the claim is the only way to protect the client that
this does not cover otherwise. So it stands, with the remedy being the
`dnssec.enabled` that is on by default - where elodin decides this for itself -
or an operator taking the broken member out of the group. Narrowing the set to
code 6 alone would not change the shape, only which broken validator does it.
*/
@(private)
BOGUS_EDE_FIRST :: dns.EDE_DNSSEC_BOGUS
@(private)
BOGUS_EDE_LAST :: dns.EDE_NSEC_MISSING

/*
And the extended errors that make a REFUSED a statement about the name: 15
(Blocked), 16 (Censored) and 17 (Filtered) of RFC 8914 section 4. Each one says
the responder holds an answer and will not give it *for this name* - an internal
blocklist, an external requirement, or a list the client itself asked for.

Which is a policy about the question rather than a report about the server, so
it is the client's answer and the group is not swept. It is also the one thing
that keeps a filtering resolver usable as a member of a group: elodin in front
of AdGuard Home, Blocky or an RPZ rule that blocks with REFUSED, with a public
resolver beside it for everything else, would otherwise have every blocked name
re-asked of the public one and answered.

Not 18 (Prohibited), which is the opposite case and the one the sweep is for:
that is the responder declining *this client* - an ACL that no longer lists this
server - and it says nothing about the name at all.

Believing it costs what believing the SERVFAIL codes costs, and in the same
quiet way: a filtering member whose blocklist has gone wrong, or one that says
Blocked where it means Prohibited, states this about every name and is taken at
its word, so the group is pinned on it while `failures` stays at zero, `up` at
one and `swept_rcode` at zero - the reply was accepted rather than swept, so
nothing counts it. What an operator has is clients being refused everything and
a group whose figures all look well. The remedy is the same: the member that is
refusing is named in its own logs, and an upstream meant to filter belongs on
its own rather than in a group.
*/
@(private)
POLICY_EDE_FIRST :: dns.EDE_BLOCKED
@(private)
POLICY_EDE_LAST :: dns.EDE_FILTERED

/*
Whether a reply is one the client's own question can be answered with.

Three ways it is not, and `resolve_readable` argues all three.

An rcode of 16 or above, because the rcode a client reads off the header is then
not the rcode the responder meant - the upper eight bits live in the OPT
record's TTL, which a stub does not look at. A reply too short to hold a header,
or one carrying no OPT record, reads as its header's own four bits, which is
what `peek_rcode` returns for both.

SERVFAIL or REFUSED, because neither says anything about the name asked for
(RFC 2308 section 7.1): the first is the responder reporting on itself and the
second is it declining to be asked, and the next member of the group may well
know the answer. Unless the reply says otherwise in an extended error - a
validation failure behind the SERVFAIL (`BOGUS_EDE_FIRST`) or a blocklist behind
the REFUSED (`POLICY_EDE_FIRST`), each of which is about the name after all.

These two and no others, which is a boundary worth stating because FORMERR (1)
and NOTIMP (4) would pass the same test: neither is a verdict about the name
either, and a forwarder that answers NOTIMP to every `SVCB` it is asked - an old
CPE box - is the shape of issue #309 as exactly as a REFUSED is. They are left
alone here because the report named these two and because they are rarer by
orders of magnitude on a forwarding path, so the sweep they would add is work
this has no measurement of. A resolver that meets one is a second report and a
line in this switch, not a guess made now.

Every other rcode a stub can read is a statement about the name, or close enough
to one, and stands as the client's answer - except a NOERROR that is a referral
(issue #410). A member that does not recurse for the name sends one, and the
client would read it as NODATA; `resolve_query` refuses it where no member of
the group does better.
*/
@(private)
usable_rcode :: proc(response: []u8) -> bool {
	rcode := dns.peek_rcode(response)
	#partial switch rcode {
	case .No_Error:
		return !dns.peek_referral(response)
	case .Serv_Fail:
		return extended_error_within(response, BOGUS_EDE_FIRST, BOGUS_EDE_LAST)
	case .Refused:
		return extended_error_within(response, POLICY_EDE_FIRST, POLICY_EDE_LAST)
	}
	return u16(rcode) <= 0xf
}

// In `resolve_sequential`'s `asked`: the member refused this query with a 429
// or 503, and is not asked it again.
@(private = "file")
REFUSED_IN_QUERY :: -1

/*
Say once, at warn, that a REFUSED carrying no policy extended error was swept.

The deployment this sweep can quietly break: a filtering resolver as a member of
a group - AdGuard Home in its REFUSED blocking mode, Blocky, an RPZ rule - beside
a public resolver for everything else. A blocked name is re-asked of the member
beside it and answered, and where the filtering member
says why it refused (`POLICY_EDE_FIRST`) that does not happen; where it says
nothing, which is most of them today, it does. An operator's first sign would
otherwise be the ads coming back.

Once a window per upstream at warn and at debug between, the shape
`unreadable_rcode_refusal` uses and for the same reason: the line names bytes an upstream chose, so a
per-query warn would let one decide how much this server writes to disk.

Only REFUSED. A swept SERVFAIL is the ordinary business of this sweep - a name
whose authority is down produces them all day - and warning about those would
bury the one line that means something.
*/
@(private)
report_swept_refusal :: proc(u: ^Upstream, response: []u8) {
	if dns.peek_rcode(response) != .Refused {
		return
	}
	// And only where the reply really said nothing. `resolve_insisting` is
	// shared with the chain lookups, whose `answerable` takes NOERROR and
	// NXDOMAIN alone - so a REFUSED carrying a policy code is swept there, and
	// a line saying it carried none would be false and would spend this
	// upstream's warning for the window on saying so.
	if extended_error_within(response, POLICY_EDE_FIRST, POLICY_EDE_LAST) {
		return
	}
	loud, held := logx.gate_pass_now(&u.swept)
	if !loud {
		logx.debugf("upstream %s refused this name without saying why; another member answered it", u.spec.name)
		return
	}
	logx.warnf_held(
		held,
		"upstream %s refused a name without an extended error saying why, and another member of its group answered it: if %s is a filtering resolver, its blocks are being asked elsewhere - see elodin_upstream_swept_rcode_total",
		u.spec.name,
		u.spec.name,
	)
}

// Whether the reply carries an RFC 8914 extended error between `first` and
// `last`, which is how both exceptions above are read. A reply with no OPT
// record, no extended error, or an option too short to hold the two-byte
// info-code makes no such claim.
@(private)
extended_error_within :: proc(response: []u8, first, last: u16) -> bool {
	data, found := dns.peek_edns_option(response, .Ext_Error)
	if !found || len(data) < 2 {
		return false
	}
	info := u16(data[0]) << 8 | u16(data[1])
	return first <= info && info <= last
}

// The waiting one `resolve_insisting` call may do, `resolve` and its sweep
// together; `resolve_sequential` says why it is two timeouts. Also what a
// caller spans a question's deadline from.
query_budget :: proc(g: ^Group) -> time.Duration {
	return 2 * g.timeout
}

@(private)
resolve_sequential :: proc(
	g: ^Group,
	query: []u8,
	start: int,
	// `query_budget`, or what is left of a client question's deadline.
	budget: time.Duration,
	allocator: mem.Allocator,
	unreachable: ^[dynamic]^Upstream = nil,
) -> (
	response: []u8,
	winner: ^Upstream,
	err: Error,
) {
	last_err := Error.Unhealthy

	/*
	Two timeouts of waiting per query, however many members and attempts there
	are (issue #327). Without it this is `attempts` rounds over every member at
	the full timeout each - twenty seconds as elodin ships, with two members
	black-holing a name - holding one of `server.max_pending` queries in flight
	for four times what a stub waits, so a client repeating such names fills it.
	dnsmasq and Unbound bound a forward near one query timeout.

	Two rather than one so that failover still happens inside the query: a dead
	first member costs its timeout, and the second is asked with its own. The
	rules are the sweep's in `resolve_insisting`, for its reasons. Checked after
	each exchange, so the one that crosses the line finishes and the worst wait
	is three timeouts rather than two. Every exchange is charged what it took,
	on the tick clock so an NTP step cannot take the bound away, and a later
	round still gives a group that fails fast its retry. The
	member's own timeout is never shortened to fit, since `exchange` counts a
	timeout against the member and one cut short would park a spare for being
	asked impatiently.

	The invariant, which the two halves of this depend on each other for: every
	wait is charged, and every failure that costs waiting counts towards
	parking the member. Charging alone would let a member that never parks -
	an upstream whose bootstrap resolver has gone quiet, were `exchange` not to
	record that failure - spend the budget on every query and keep the live
	members behind it unasked for good; not charging it would leave the wait
	unbounded again. With both, it costs what a dead member costs.

	What it costs: a live member behind two dead ones is not reached until they
	park, three queries later, as with the sweep. `strategy: race` is the
	answer for a group that must not wait on a dead member at all.
	*/
	spent: time.Duration
	// The round, from 1, in which this query asked each member; 0 for not yet.
	// Scratch, like `resolve_race`'s candidates: the caller resets the arena.
	asked, asked_built := dns.alloc_slice([]int, len(g.servers), context.temp_allocator)
	if !asked_built {
		return nil, nil, .Out_Of_Memory
	}

	for round in 1 ..= g.attempts {
		/*
		The first round skips upstreams in cooldown; a later one takes them
		anyway, so a total outage still gets an honest try - and takes them
		first, before asking again a member this query has just seen fail. Under
		the budget that order decides who is asked at all: one member gone quiet
		and one parked that has come back would otherwise spend the second
		timeout on the quiet one again and never reach the other.

		By what this query asked, not by `healthy` read again: the quiet member
		may have parked on this query's own timeout, or the parked one come out
		of its cooldown meanwhile, and either would put them in the wrong pass.
		*/
		for pass in 0 ..< (1 if round == 1 else 2) {
			for offset in 0 ..< len(g.servers) {
				i := (start + offset) % len(g.servers)
				u := g.servers[i]
				skip: bool
				if pass == 0 {
					// Members this query has not asked yet; in the first round
					// only those out of their cooldown.
					skip = asked[i] != 0 || round == 1 && !healthy(u)
				} else {
					// Then those it asked in an earlier round, asked again -
					// except one that refused this query (`REFUSED_IN_QUERY`), or
					// whose `Retry-After` from another asks to be left alone
					// (RFC 9110 10.2.3): neither is a failure another try may get
					// past.
					skip = asked[i] == round || asked[i] == REFUSED_IN_QUERY || throttled(u)
				}
				if skip {
					continue
				}
				asked[i] = round
				before := loop.tick_now()
				resp, xerr := exchange(u, query, g.timeout, allocator)
				if xerr == .None {
					return resp, u, .None
				}
				// A 429 or 503, with a `Retry-After` or without, is the server
				// turning this query away, not one more try may get past.
				if xerr == .Throttled || xerr == .Unavailable {
					asked[i] = REFUSED_IN_QUERY
				}
				// Charged whatever it was, a hostname the bootstrap spent the
				// member's timeout failing on included; `exchange` records that
				// failure like any other, so such a member parks rather than
				// taking the budget on every query.
				spent += loop.tick_since(before)
				last_err = xerr
				if unreachable != nil {
					append(unreachable, u)
				}
				if spent >= budget {
					logx.debugf("this query has waited %v on its upstreams, leaving the rest of the group unasked", spent)
					return nil, nil, last_err
				}
			}
		}
	}
	return nil, nil, last_err
}

/*
Racing state, shared between the caller and the racers it started.

Everything a racer touches is heap-allocated and reference counted. A racer can
outlive the caller — the caller gives up at the group timeout while a racer
sits in its own socket timeout — so nothing here may live in the
caller's per-request arena, including the query bytes and the response buffers.
The last reference to leave frees the block.
*/
@(private)
Race_State :: struct {
	mu:          sync.Mutex,
	sema:        loop.Sema,
	refs:        int,
	// Set once a winner is recorded; later arrivals discard their answers.
	done:        bool,
	outstanding: int,
	response:    []u8,
	winner:      ^Upstream,
	last_err:    Error,
	query:       []u8,
	timeout:     time.Duration,
	jobs:        []Race_Job,
	// Whose `racing` each racer is counted in until it is done.
	group:       ^Group,
}

@(private)
Race_Job :: struct {
	upstream: ^Upstream,
	state:    ^Race_State,
}

@(private)
race_state_release :: proc(st: ^Race_State) {
	sync.mutex_lock(&st.mu)
	st.refs -= 1
	should_free := st.refs == 0
	sync.mutex_unlock(&st.mu)
	if !should_free {
		return
	}
	if st.response != nil {
		delete(st.response)
	}
	delete(st.query)
	delete(st.jobs)
	free(st)
}

@(private)
race_worker :: proc(data: rawptr) {
	// The scratch `exchange` takes is this racer's own, and goes with it - a
	// fiber's when on a loop, a thread's otherwise.
	defer free_all(context.temp_allocator)

	job := cast(^Race_Job)data
	st := job.state

	// Responses go on the heap: the caller's arena may already be gone.
	resp, err := exchange(job.upstream, st.query, st.timeout, context.allocator)

	sync.mutex_lock(&st.mu)
	won := false
	if err == .None && !st.done {
		st.done = true
		st.response = resp
		st.winner = job.upstream
		won = true
	} else if err != .None {
		st.last_err = err
	}
	st.outstanding -= 1
	last_one := st.outstanding == 0
	sync.mutex_unlock(&st.mu)

	if err == .None && !won {
		delete(resp)
	}
	if won || last_one {
		loop.sema_post(&st.sema)
	}
	// Last, after the racer's final touch of `job.upstream`: a reload may
	// destroy the group the moment this reaches zero.
	group := st.group
	race_state_release(st)
	// The budget outlives every group; the group may not outlive the next line.
	release_racer(group.racers)
	sync.atomic_sub(&group.racing, 1)
}

@(private)
resolve_race :: proc(
	g: ^Group,
	query: []u8,
	/*
	Passed on to the sequential fallback, and not a bound on the race's own
	wait: a race started with any of it left waits its `g.timeout` out, the way
	`resolve_sequential` lets the exchange that crosses the line finish. Waiting
	less would send every member a query and throw the answers away.
	*/
	budget: time.Duration,
	allocator: mem.Allocator,
	unreachable: ^[dynamic]^Upstream = nil,
) -> (
	response: []u8,
	winner: ^Upstream,
	err: Error,
) {
	// Reserved whole, so no append below can drop a member.
	candidates, listed := dns.alloc_list([dynamic]^Upstream, len(g.servers), context.temp_allocator)
	if !listed {
		return nil, nil, .Out_Of_Memory
	}
	for u in g.servers {
		if healthy(u) {
			append(&candidates, u)
		}
	}
	if len(candidates) == 0 {
		for u in g.servers {
			append(&candidates, u)
		}
	}
	if len(candidates) == 1 {
		resp, xerr := exchange(candidates[0], query, g.timeout, allocator)
		return resp, candidates[0], xerr
	}

	st := new(Race_State)
	if st == nil {
		return nil, nil, .Out_Of_Memory
	}
	st.refs = 1
	st.last_err = .Timeout
	st.timeout = g.timeout
	st.group = g
	defer race_state_release(st)
	query_built, jobs_built: bool
	st.query, query_built = dns.alloc_slice([]u8, len(query), context.allocator)
	st.jobs, jobs_built = dns.alloc_slice([]Race_Job, len(candidates), context.allocator)
	if !query_built || !jobs_built {
		return nil, nil, .Out_Of_Memory
	}
	copy(st.query, query)

	submitted := 0
	for u, i in candidates {
		if !take_racer(g.racers) {
			break
		}
		st.jobs[i] = Race_Job {
			upstream = u,
			state    = st,
		}
		sync.mutex_lock(&st.mu)
		st.refs += 1
		st.outstanding += 1
		sync.mutex_unlock(&st.mu)
		sync.atomic_add(&g.racing, 1)

		/*
		A fiber beside the caller's on its loop: the racers wait on the network
		while the caller waits on them, and none of them holds a thread.
		*/
		if !loop.go(race_worker, &st.jobs[i]) {
			// The loop is shutting down; undo this leg's bookkeeping.
			sync.mutex_lock(&st.mu)
			st.refs -= 1
			st.outstanding -= 1
			sync.mutex_unlock(&st.mu)
			release_racer(g.racers)
			sync.atomic_sub(&g.racing, 1)
			continue
		}
		submitted += 1
	}
	if submitted == 0 {
		return resolve_sequential(g, query, 0, budget, allocator, unreachable)
	}

	answered := loop.sema_wait_with_timeout(&st.sema, g.timeout)
	if !answered {
		// Nobody answered in time. Workers still running will see `done` and
		// throw their answers away rather than writing into a dead frame.
		sync.mutex_lock(&st.mu)
		st.done = true
		sync.mutex_unlock(&st.mu)
		return nil, nil, .Timeout
	}

	sync.mutex_lock(&st.mu)
	defer sync.mutex_unlock(&st.mu)
	if st.response == nil {
		return nil, nil, st.last_err
	}
	// Hand the caller a copy in its own allocator; the shared buffer is freed
	// with the state once the last racer has let go of it. No room for the copy
	// is this server's failure: an empty reply would read as a usable NOERROR.
	out, built := dns.alloc_slice([]u8, len(st.response), allocator)
	if !built {
		return nil, nil, .Out_Of_Memory
	}
	copy(out, st.response)
	return out, st.winner, .None
}

// Close idle connections that have been sitting around too long, or every idle
// one when `all` - for a group a reload has replaced, which nothing new will ask.
groom :: proc(g: ^Group, all := false) -> (closed: int) {
	for u in g.servers {
		closed += close_idle(u, all)
	}
	return
}
