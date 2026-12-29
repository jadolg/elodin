package server

import "core:fmt"
import "core:mem"
import "core:slice"
import "core:sync"
import "core:time"
import "elodin:cache"
import "elodin:config"
import "elodin:dns"
import "elodin:dnssec"
import "elodin:filter"
import "elodin:logx"
import "elodin:netx"
import "elodin:loop"
import "elodin:upstream"

Protocol :: enum u8 {
	UDP,
	TCP,
	DoT,
	DoH,
}

Outcome :: enum u8 {
	Forwarded,
	Cached,
	Blocked,
	Rewritten,
	Local,
	Failed,
	Refused,
}

Stats :: struct {
	queries:      u64,
	blocked:      u64,
	cached:       u64,
	forwarded:    u64,
	failed:       u64,
	rewritten:    u64,
	/*
	Queries refused before any work was done: `server.max_pending` was reached
	or the query could not be started, the source was one no answer could
	reach - see `plausible_source` - or the message was a response (QR set). Queries the rate limiter withheld are counted
	by the limiter itself.
	*/
	dropped:      u64,
	/*
	Traffic turned away because of `server.allow_from`: a datagram on UDP, and a
	connection on the stream transports, where the check runs on accept before a
	byte has been read. The number is the sum of the two units rather than a
	count of queries, which is what the log line's wording says of each one.

	Counted apart from `dropped` because the two ask different questions of an
	operator. A rising `dropped` is a server that cannot keep up, or datagrams
	from sources no answer could reach, which are dropped ahead of the list and
	so never reach `refused`; a rising `refused` is a client that is not on the
	list - which is either the internet finding an open port, or somebody's own
	subnet that nobody added.
	*/
	refused:      u64,
	/*
	Connections turned away for want of a slot: `server.max_connections` full,
	or this client's prefix already holding all of
	`server.max_connections_per_prefix` that it may.

	Counted rather than only logged, because the log says it once. The line for
	this is demoted to `debug` after the first, on the reasoning that a peer
	opening connections past the limit would otherwise decide how much this
	server writes to disk - and that reasoning only holds if something else goes
	on counting. Without this, a server sitting at its limit for a week shows one
	`warn` from the first minute and nothing since.

	The two limits share the counter because they are the same event to whoever
	is watching it: a client this server would serve, refused because there is no
	room for it. Which figure did the refusing is in the `warn` line, and it has
	to be, since raising the wrong one of the two makes the other worse.

	Apart from `refused`, which is the allow list turning a source away, and
	apart from `conn_failed`, which is nothing here deciding anything.
	*/
	conn_refused: u64,
	/*
	Connections turned away because the OS would not map a fiber stack for one,
	or give the memory to track it.

	Counted apart from `conn_refused` because it happens *below* every limit
	here - `RLIMIT_AS`, a cgroup `memory.max`, or `vm.max_map_count` - and the
	two point an operator in opposite directions. Folded together, a host that
	ran out of memory at a tenth of `max_connections` would read as a server that
	had filled it, and the obvious response would be to raise a number that was
	never the bound.
	*/
	conn_failed:  u64,
	/*
	Times a listener waited before trying an accept again.

	Not a count of connections, which is what sets it apart from every counter
	above: an accept that fails for want of a descriptor leaves the peer on the
	queue, so nothing was turned away and nobody was refused - what happened is
	that this server stopped taking connections for a second. Counting it as
	`conn_failed=` would report a refusal that did not occur, and would report
	one per second of the outage rather than one per client.

	So it climbs for as long as accepts are failing - quickly at first, while the
	wait is escalating, and then about once a second per listener once it has
	reached the ceiling. That is the shape to read it in: a handful is a burst
	that cleared, and a rate that sits near one per listener is a server that is
	not accepting at all. The `warn` beside it says which listener and why, and
	is only said once the wait has stopped escalating.
	*/
	accept_backoff: u64,
	/*
	TLS handshakes that completed, on the DoT and DoH listeners together.

	The cost of arriving, which no other counter here sees. Every figure beside
	this one is about a query, and a client that dials, handshakes and hangs up
	asks none - so a flood of exactly that showed up in nothing at all: not
	`queries`, not the limiter's `limited`, and not `conn_refused`, which stayed
	at zero right through the flood that drew 1.4 of four cores in
	`bench/results/2026-09-03-handshake-floods.md`. A handshake was about 205 µs
	of CPU there, so this number times that is roughly what the listeners spent
	getting clients in the door - the quantity that tells a busy resolver from a
	flooded one.

	Completed ones, and only those. A handshake that failed is logged at `debug`
	and left uncounted: it is a scanner, a client that trusts no certificate here,
	or a probe, and none of them is the load this exists to make visible - while a
	figure covering both would move for reasons an operator cannot act on.
	`conn_rate_limited=` is the refusals, which is the other side of the same
	question.

	Plain TCP is not here. There is no handshake to complete, so the name would be
	a lie, and a bare accept is not the cost this measures.
	*/
	handshakes:   u64,
	// Answers that carried a valid chain of signatures, and answers refused
	// because they did not.
	secure:       u64,
	bogus:        u64,
	/*
	Answers withheld because a public name was pointed into private address
	space - see `rebind.odin`.

	Counted apart from `blocked`, which is the filter engine, because the two
	answer different questions. A rising `blocked` is the lists doing their job
	on names clients asked for; a rising `rebind` is either an attack or a split
	horizon that nobody exempted, and folding it into the first would hide both
	inside a number that is meant to be large.
	*/
	rebind:       u64,
	/*
	Queries answered out of the RFC 6761/6762/7686 table rather than forwarded -
	see `localzones.odin`.

	Counted, where the other things this server answers from itself are not,
	because this one is a privacy control and the count is the only aggregate
	evidence it worked. `answer_chaos` serves an identity and DDR serves a
	discovery probe, and nobody needs to know how many of either went by; a
	rising `special_use` says something specific and worth seeing, that clients
	on this network are asking for `.onion` or `localhost.` names and that those
	questions stopped here. Without it an operator has to turn query logging on
	to learn whether the table has ever done anything.

	Apart from `blocked` for the reason `rebind` is: the lists are meant to
	produce a large number, and a handful of stopped leaks folded into it would
	be invisible in both directions.
	*/
	special_use:  u64,
	/*
	Upstream replies refused because the rcode a client would read off the
	header is not the rcode the responder meant - see
	`unreadable_rcode_refusal`.

	Counted rather than only logged, for the reason `conn_refused` is: the line
	beside this is said once a window and demoted to debug between, because the
	two bytes that trigger it are ones an on-path attacker can write into any
	reply it can reach, and that reasoning only holds if something else goes on
	counting. Without this, a deployment whose only upstream started answering
	an extended rcode - every query a SERVFAIL - would show one `warn` a minute
	and a `failed=` that says nothing about how many.

	Apart from `failed`, which it also adds to. `failed` is every query this
	server could not answer, and a rising one of those is the question "what is
	wrong"; this is one specific answer to it, in a figure small enough to see.
	*/
	unreadable_rcode: u64,
	/*
	Queries given an identical in-flight query's outcome rather than their own
	(see `inflight.odin`): its answer, counted in `cached` although the cache
	never held it - so without this `cached` climbs past `cache_hits` with
	nothing to account for the gap - or its failure, counted in `failed`.
	*/
	coalesced:        u64,
	/*
	Queries counted in `server.max_pending` that would have waited on an
	upstream while as many already were as `upstream_wait_ceiling` allows, and
	were answered as an unreachable upstream answers instead - the expired entry
	where one is held, SERVFAIL otherwise (issue #623). Also in `failed` or
	`cached`, whichever the client got; a detached refresh, which has no client,
	is counted here alone.
	*/
	upstream_shed:    u64,
}

// Stamped at build time from the git tag; see ELODIN_VERSION in mise.toml. A
// build that bypasses mise reports "dev" rather than claiming a release number.
VERSION :: #config(ELODIN_VERSION, "dev")
// The name this server gives itself, in its CHAOS answers and `Server` fields.
PRODUCT :: "elodin"

Server :: struct {
	/*
	The configuration and everything built from it, as a test that builds this
	struct as a literal sets it. A running server keeps these in generations
	instead (`gens`) and leaves this zero; either way a request reads them
	through `live`. See `generation.odin`.
	*/
	using live:   Live,
	gens:         Generations,
	filters:      ^filter.Engine,
	// Which lists the rules in `filters` were built with, by `list_key`: by
	// where a list comes from rather than its position, so a reload that adds,
	// removes or moves lists leaves it as it is and never touches it beside a
	// running rebuild. Nil before the first load. The caller that built this
	// `Server` frees it. See `reload_filters_from`.
	lists_loaded: map[u64]bool,
	// The last rebuild ran out of memory, and left a list out or was dropped,
	// so it is retried whatever the network and the refresh interval say
	// (`retry_after`). Written by the rebuild, read once it is collected.
	rules_no_memory: bool,
	/*
	What signs the Apple configuration profile, or nil when the DoH listener or
	its profile endpoint is off.

	Held here rather than beside the TLS contexts it takes its identity from
	because the request handlers reach the server and not the listeners. It owns
	its references to the certificate and key, so it needs none of the locking
	that guards those contexts against a reload; `reload_tls` hands it the new
	identity instead. See `profile.odin`.
	*/
	profiles:     ^Profile_Signer,
	/*
	The event loops the server runs on, one thread each. Set once before the
	listeners start and never changed; a `Server` built as a literal - the tests -
	has none, or the one its test started. See `queries.odin`.
	*/
	loops:        []^loop.Loop,
	// Queries in flight on fibers of their own, against `max_pending`. See
	// `submit_query`.
	pending:      int,
	// Those of them waiting on an upstream, against `upstream_wait_ceiling`.
	upstream_waits: int,
	// Bytes of answers waiting on their clients past their connections' own
	// share, against `answer_pool_size`; see `answer_charge`. Atomic.
	answer_pool:  int,
	// Where the next accepted connection goes; see `next_loop`.
	next_loop:    uint,
	// Race legs in flight in every group, against `max_pending`; see `build_upstreams`.
	racers:       upstream.Racer_Budget,
	/*
	The expired entries being refreshed right now, one slot per cache key.

	Only `cache.serve_stale` reaches it, and only through `refresh.odin`, which
	is where the whole mechanism is argued. The zero value is no refresh in
	flight, which is what a `Server` built as a literal wants.
	*/
	refreshes:    Refresh_Table,
	// The questions being forwarded right now, so an identical one waits for
	// the answer instead of asking again. See `inflight.odin`; the zero value is
	// nothing in flight.
	inflight:     Inflight_Table,
	stats:        Stats,
	// When this process began serving, as an epoch time. Not a setting and not
	// a counter: the metrics endpoint reports it as Prometheus's
	// `process_start_time_seconds`, which is what every client library calls
	// the same thing.
	started:      time.Time,
	// The same instant on the moment clock, which uptime is measured on so a
	// step of the wall clock does not move it (issue #557).
	up_since:     loop.Moment,
	running:      bool,
	// Which encrypted listeners `_dns.resolver.arpa` designates. See `ddr.odin`.
	ddr:          DDR_Designation,
}

/*
Answer one query.

`query` is the raw client message. The returned bytes are allocated from
`allocator` — callers pass a per-request scratch allocator and release it once
the response has been written to the wire.

`ok` is false only when no response should be sent at all, which is the right
behaviour for a datagram too malformed to derive a header from.
*/
handle_query :: proc(
	s: ^Server,
	query: []u8,
	proto: Protocol,
	client: string,
	allocator := context.allocator,
	/*
	Which queries this one is among: `.Shared` for those counted against
	`server.max_pending` - UDP, HTTP/2 and the TCP and DoT queries beside a
	connection's own place, which `submit_query` starts on fibers of their own -
	and `.Connection` for a connection's own place, one per connection and
	bounded by `max_connections` instead. Read by
	the DNSSEC chain-walk bound and the follower ceiling, each of which keeps a
	reserve per population; see `dnssec.Walk_Pool`.

	Defaulted to the counted reading so that a caller which has not thought
	about it gets the tighter guard; those that answer in a connection's own place
	say so.
	*/
	pool := dnssec.Walk_Pool.Shared,
	/*
	Where a DoH caller wants the `Cache-Control: max-age` for the answer: see
	`doh_max_age`. Worked out here, off the bytes about to leave, because this
	is where the request's arena and its decode counter live - so reading the
	answer once more to tell a denial from an answer is charged like every other
	reading this request makes, rather than on top of the bound.
	*/
	max_age: ^u32 = nil,
) -> (
	response: []u8,
	outcome: Outcome,
	ok: bool,
) {
	// One generation from the first read of the configuration to the last,
	// whatever transport brought the query; see `generation.odin`.
	pin_scope(s)
	started := loop.tick_now()
	/*
	A response arriving on a listener port is not something to answer, and is
	not a query to count (RFC 1035 section 4.1.1). Dropped off the header before
	it is decoded, as Unbound and BIND do: whatever it decodes to, even a
	FORMERR, would answer it all the same, and answering responses is what lets
	two servers bounce one spoofed datagram between them.
	*/
	if dns.peek_is_response(query) {
		sync.atomic_add(&s.stats.dropped, 1)
		return nil, .Failed, false
	}
	sync.atomic_add(&s.stats.queries, 1)

	if len(query) < dns.HEADER_SIZE {
		return nil, .Failed, false
	}

	/*
	What this request has taken out of its arena reading messages.

	Owned here because this is where the arena's life is: `allocator` is the
	per-request scratch the caller drops once the answer is on the wire, and
	every reading below - the client's query, the upstream's reply twice over,
	the re-encode for the client's limit, and one per step of the validator's
	chain walk - allocates into it. Each reading is bounded on its own by the
	length of the message it reads, and a request holds about thirty-five, so
	without this the bound is the reading's and the arena's is thirty-five times
	larger. See `dns.REQUEST_DECODE_BUDGET` and issue #354.

	A request that read past the ordinary allowance holds one of the process's
	heavy slots until it is answered; see `dns.REQUEST_ORDINARY_DECODE`.
	*/
	spent: int
	defer dns.request_release(&spent)

	msg, derr := dns.decode_message(query, allocator, &spent)
	limit := response_limit(s, msg, proto)
	advertise := advertised_udp_size(s, msg, proto)
	if derr != .None {
		rcode := query_decode_rcode(derr)
		out, built := dns.error_response(query, {}, rcode, allocator, limit)
		return advertise_udp_size(out, advertise, proto), .Failed, built
	}

	/*
	EDNS this server cannot account for is refused before anything is read out of
	it.

	FORMERR because RFC 6891 section 6.1.1 says exactly that of a query carrying
	more than one OPT record, and because RDATA that is not a well-formed option
	list is no more answerable: every option in it is one this server can neither
	see nor take back out, while the upstream reading the same bytes can. An OPT
	record owned by a name other than the root breaks the MUST of section 6.1.2,
	and Unbound and BIND answer it FORMERR as well.

	Ahead of `inspect_cookie` for the reason the version check below is ahead of
	`resolve_query`: this is a property of the request and not of the name. A gate
	any lower answers identical bytes differently depending on what else happened
	to be true - FORMERR on a cache miss, the entry on a hit, a blocklist verdict
	or a rewrite where a rule matches the name - and the client's cookie would by
	then have been looked for in the first OPT record, found absent, and left
	standing in the second one all the way to the upstream.

	Not counted, matching the malformed-cookie FORMERR below and the class, XFR
	and RD refusals: none of those has a counter either. It reaches the query log
	as `outcome=failed detail=opt` and goes no higher - a line an
	unauthenticated peer can print once per datagram does not belong at warn.
	*/
	if !edns_opt_readable(msg) {
		out, built := dns.error_response(query, msg, .Form_Err, allocator, limit)
		// As the version gate below: this runs before the question count is
		// checked, so there may be no question to name.
		q: dns.Question
		if len(msg.question) > 0 {
			q = msg.question[0]
		}
		log_query(s, client, proto, q, .Failed, "opt", started)
		return advertise_udp_size(out, advertise, proto), .Failed, built
	}

	cookie := inspect_cookie(live(s).cookies, msg, client)

	// A cookie of an impossible length is the one case RFC 7873 section 5.2.2
	// answers with FORMERR, and the one response that carries no cookie back:
	// there is no telling which eight of those bytes were the client's.
	if cookie.verdict == .Malformed {
		out, built := dns.error_response(query, msg, .Form_Err, allocator, limit)
		out = advertise_udp_size(out, advertise, proto)
		// Padded like any other answer to this client. The two refusals above
		// are not, and cannot be: one has a query that did not decode and the
		// other a query whose EDNS this server has just declined to read, so
		// neither can say whether padding was asked for. This one can.
		return pad_answer(out, msg, proto, limit, advertise, allocator), .Failed, built
	}

	ede: u16
	// How long the answer is as stored, where it came out of the cache cut to
	// `limit`; see `Resolution.answer_len`.
	answer_len := 0

	/*
	A requestor asking in an EDNS version this server does not implement is told
	so, and nothing is looked up on its behalf.

	RFC 6891 section 6.1.3 requires BADVERS for a VERSION the responder does not
	implement, and 0 is the only version implemented here. Refused ahead of
	`resolve_query` rather than somewhere inside it because the version is a
	property of the request and not of the name: a rewrite, a blocklist hit, a
	CHAOS answer and a cache hit would each otherwise reply in a version the two
	ends never agreed on, and the forwarding path would put the question to an
	upstream in the version this server chose rather than the one asked for.

	The response `error_response` builds carries the extended half of rcode 16 in
	its own OPT record, and states version 0 in the same field, which is the rest
	of what section 6.1.3 asks for.

	Not counted, matching the class, XFR and RD refusals it belongs with: none of
	those has a counter, and `Stats.refused` is `server.allow_from` turning a
	source away before there is a query at all. Logged for the same reason those
	are - BADVERS answers leaving a server with nothing in the query log to
	account for them are answers an operator has no way to trace back to here.

	Not for a QUERY asking more than one question, which is FORMERR whatever
	version it asks in (RFC 9619 section 4): the count is read before the EDNS, as
	Unbound reads it, and `answer_locally` answers it.
	*/
	if dns.edns_version(msg) > 0 && !(msg.flags.opcode == .Query && len(msg.question) > 1) {
		out, built := dns.error_response(query, msg, .Bad_Vers, allocator, limit)
		// A QUERY with more than one question is let through to `answer_locally`
		// above, so the one that reaches here with nothing to name is one with
		// no question, which is refused for its version all the same.
		q: dns.Question
		if len(msg.question) > 0 {
			q = msg.question[0]
		}
		log_query(s, client, proto, q, .Refused, "edns", started)
		response, outcome, ok = out, .Refused, built
	} else {
		r := resolve_query(s, query, msg, proto, client, limit, cookie, started, &spent, allocator, pool = pool)
		response, outcome, ok, ede = r.response, r.outcome, r.ok, r.ede
		answer_len = r.answer_len
	}
	if ok {
		/*
		The answer's OPT record is made to match the request's before anything
		is written into it.

		Ahead of the cookie and the payload size because both of those write
		*into* an OPT record, and until this has run there is no telling whether
		the one they find belongs to this client. A forwarded or cached answer
		carries the upstream's, and the cache key is the question plus DO and CD
		- not whether the client sent an OPT at all - so the same entry is
		served to clients on both sides of that question.

		`outcome` is passed because the contents of that record are the
		upstream's on exactly two of these paths and this server's own on the
		rest; see `match_client_opt`, where the difference is argued.
		*/
		response = match_client_opt(response, msg, advertise, limit, outcome, &spent, allocator, answer_len = answer_len)
		response = attach_cookie(live(s).cookies, response, cookie, msg, limit, advertise, &spent, allocator)
		// And this server's idle timeout, for a client on a connection that
		// asked what it is. It writes into the same record the cookie does, so
		// it sits behind that and ahead of everything below which measures the
		// result; `attach_keepalive` argues the three conditions on it.
		response = attach_keepalive(s, response, msg, proto, limit, advertise, &spent, allocator)
		// And the extended error this server chose about the answer, behind the
		// same two for the same reason. See `attach_answer_ede`.
		response = attach_answer_ede(response, msg, outcome, ede, limit, advertise, &spent, allocator)
		/*
		Last, so that nothing after it can put another number back.

		The ways an answer reaches this point disagree about what its OPT record
		says: a locally built one echoes the client's figure, a forwarded or
		cached one carries the upstream's, a minted one carries what
		`match_client_opt` was passed, and `attach_cookie` re-encodes over the top
		of any of them. Writing it here rather than in each of them is what makes
		the guarantee hold for a path added later, and the cached case needs it
		here anyway - the stored wire is shared between clients and is not this
		server's number to begin with.
		*/
		response = advertise_udp_size(response, advertise, proto)
		// After that rather than before it: padding is a statement about the
		// length of the bytes that leave, so nothing may change the length -
		// or, as `set_edns_udp_size` would, rewrite the OPT record - behind it.
		response = pad_answer(response, msg, proto, limit, advertise, allocator)
		if max_age != nil {
			max_age^ = doh_max_age(response, allocator, &spent)
		}
	}
	return response, outcome, ok
}

/*
The ceiling on a UDP response, floored at the smallest response there is.

Every `Config` in a running server comes from `default_config` and is then
validated, so the field is never below 512 there. But a zero one - a `Config`
built literally, which is a thing a caller can do - would truncate every answer
to nothing, and a resolver that answers nothing at all is too quiet a failure to
leave resting on a convention held one package away.
*/
@(private)
udp_ceiling :: proc(s: ^Server) -> int {
	return max(live(s).cfg.server.max_udp_response, config.MIN_UDP_RESPONSE)
}

/*
The UDP payload size this server advertises to an upstream.

The counterpart of `udp_ceiling` pointed the other way: that one is what this
server will send a client, this is what it is willing to have an upstream send
it. 1232 is the DNS Flag Day 2020 figure (RFC 9715) and what dnsmasq, Unbound,
BIND and dnsproxy all default their own outgoing figure to, for the reason RFC
6891 section 6.2.5 gives - a datagram past the path MTU is fragmented, and the
second fragment carries no port and no transaction ID, so anything on the path
can supply it. A signed answer still rarely fits in 512 bytes, which is why this
is not simply left unset; what it is not is 4096.

Lowered on the two DNSSEC paths as well, which chose their own figure and were
never the hole - 4096 is simply over an ordinary 1500-byte path MTU, which is
the whole of what flag day was about, and a signed answer is the message most
likely to be that large. The cost is a truncation and a TCP fetch for a DNSKEY
set or a large RRset, and against a `udp://` upstream with no TCP service at all
a failure: `exchange_pipelined` cannot dial, and `record_failure` counts it. Three
*consecutive* ones park the server - `record_success` zeroes the count, so
ordinary traffic in between clears it - and such an upstream is already failing
every client that asks without EDNS, which is held to 512 by RFC 1035. That is
the trade every comparable resolver made in 2020.

Not configurable, and deliberately: an operator lowering it gains nothing TCP
does not already give them, and one raising it is asking for the fragments.
*/
UPSTREAM_UDP_SIZE :: dns.EDNS_UDP_SIZE

/*
The UDP payload size this server puts in an answer's OPT record.

RFC 6891 section 6.2.4 makes that field the responder's own maximum rather than
a copy of the requestor's - the counterpart to `max-udp-size` in BIND and
Unbound, both of which report their own figure independently of what was asked
for. So it is the ceiling, not `response_limit`: the two differ for a client that
advertised less than the ceiling, and reporting the smaller number there is the
same defect as reporting the larger one, inverted. A downstream forwarder that
advertised a conservative 512 would read 512 back, conclude this server cannot
deliver more, and keep paying for TC bits and TCP retries the 1232 ceiling would
have spared it.

What bounds the answer itself is still `response_limit`, which is the smaller of
the two. The field says what this server can deliver; it was never a statement
about one reply.

On the stream transports the limit is the DNS framing rather than a datagram, so
there is no payload size of ours to report - writing the ceiling there would
claim a UDP bound on a transport it does not apply to, and writing
`response_limit` would advertise 65535, which is not a payload size at all. The
answer's OPT goes back as it stands, whatever it says.
*/
@(private)
advertised_udp_size :: proc(s: ^Server, query: dns.Message, proto: Protocol) -> u16 {
	if proto != .UDP {
		return dns.edns_udp_size(query)
	}
	return udp_advertised(s)
}

// The payload size this server states on a UDP answer: `udp_ceiling` as the
// two-byte field.
@(private)
udp_advertised :: proc(s: ^Server) -> u16 {
	// `udp_ceiling` already lands in [512, 4096] for every `Config` this server
	// runs on. Clamped anyway, because what is being written is two bytes of a
	// field with its own range, and a number from outside it would be truncated
	// into something arbitrary rather than refused.
	return u16(clamp(udp_ceiling(s), config.MIN_UDP_RESPONSE, config.MAX_UDP_RESPONSE))
}

/*
Write that size onto an answer that is already encoded.

A no-op for a client that asked without EDNS: there is no OPT record to carry a
number and none is invented for one. On the answers `handle_query` runs
`match_client_opt` over first, an OPT record is missing here only because the
client asked with none - or because the mint failed or would not have fit, either
of which leaves the answer as it stands. Of the three refusals that return ahead
of `match_client_opt`, two reach this with the OPT record `dns.error_response`
echoed from the query, which is the same answer for the same reason. The third -
the FORMERR for a query that did not decode - hands `error_response` an empty
`dns.Message`, so it echoes nothing and this is a no-op whatever the client sent:
a datagram this server could not read is not one to derive an EDNS record from.
A no-op on the stream transports too, where the field bounds nothing and the
answer's own OPT is left as it is.
*/
@(private)
advertise_udp_size :: proc(wire: []u8, size: u16, proto: Protocol) -> []u8 {
	if proto != .UDP || len(wire) < dns.HEADER_SIZE {
		return wire
	}
	_ = dns.set_edns_udp_size(wire, size)
	return wire
}

/*
Make the answer's OPT record match the request's: one back for a client that
sent one, none for a client that did not - and in the one that goes back, this
server's own version and flags rather than an upstream's, carrying none of the
options an upstream wrote.

Whether a response carries an OPT record is a fact about the request it answers,
not about the answer. RFC 6891 section 6.1.1 puts it as a prohibition - an OPT
record MUST NOT be cached or forwarded - and both halves of what that rules out
are reachable here, because answers pass through this server as the bytes they
arrived as and the cache key (`cache.make_key`) does not carry EDNS presence. So
one entry answers a client that asked with EDNS and a client that asked without,
and whichever of the two filled it decided what the other one got:

  - a client that never negotiated EDNS receives an OPT record advertising a
    payload size it did not ask about, which a strict stub is entitled to read as
    a malformed reply;
  - a client that did negotiate it receives no OPT record at all, so the answer
    says nothing about what this server can deliver - `advertise_udp_size` has no
    field to write the ceiling into - and a downstream forwarder falls back to
    512 and pays for the TC bits and TCP retries the ceiling would have spared
    it.

Fixed here rather than by keying the cache on EDNS presence, which would settle
both halves too. That would double the entries for a name asked about from both
sides - most names, for a forwarder in front of a mixed LAN - and it would still
be storing an OPT record and handing it out, under a finer key. This costs work
on the hits that need it instead, and only those: an answer that already agrees
with the request is returned as it stands, which is every locally built one
(`dns.make_response` echoes the client's OPT) and every forwarded one whose
upstream did EDNS.

A minted record carries nothing but the payload size, which is the whole of what
a response's OPT record says here once the cookie and the padding have been
written by the two procedures after this one.

`advertise` is the number a minted record states, and it is written again a
moment later on UDP; on the stream transports nothing writes it again and it is
the client's own figure, which is what `make_response` puts in a locally built
answer there. See `attach_cookie`, which mints under the same rule and passes the
same number.

This is where the ceiling on an answer is held, and it is held last: every path
out of here ends in `fit_response`, with the OPT record already settled, and
nothing between here and the wire shortens the message again. Every path but the
guard below, which is the one return that does not, and does not have to: what it
hands back is too short to hold a header, and so shorter than any `limit` this is
reached with - `response_limit` floors at `config.MIN_UDP_RESPONSE` on UDP and is
`dns.MAX_MESSAGE` on the stream transports. Nothing reaches it today either,
since an answer `resolve_query` reports success for is one it decoded or built.

That ordering is the point rather than a tidying-up. `encode_message` keeps room
behind a cut for the OPT record of the message it is handed, which on a forwarded
or a cached answer is the upstream's, options and all - so an answer fitted while
it still carried them would be packed against a ceiling lower than the one it goes
out under by exactly the length of the options stripped afterwards, and nothing
would put back the records dropped for the difference: a client sent to TCP for
records that fit its datagram, or an additional address lost with no TC bit to
say it was ever there. So the forwarded and the cached path hand
their answers over unfitted, and `normalise_client_opt` strips without refitting.
Issue #281. What they hand over may already be cut by `dns.cut_to_fit`, which
leaves out records no fit to `limit` could write and additional data, and keeps
the OPT record. A cut may come in within `limit` where the answer it was cut
from did not, so the answer is judged by `answer_len`, its length before
`cache.get` cut it, and fitted as that answer would be.

Which direction overflows decides what is given up for it:

  - a strip or a removal that comes back over the limit has records that
    genuinely will not fit, and dropping them with TC set is what the client
    needs to hear. `dns.remove_opt` and `dns.strip_edns_options` cut bytes only
    where the record is the tail of the message and rebuild it where it is not,
    so what comes back from those paths is an encoding of the answer rather than
    a shortening of it, and is not bounded by what went in either.
  - a mint that is itself what overflows is abandoned, once the answer
    compressed has been tried too (`dns.ensure_opt_compressed`: the record is
    appended to the bytes as sent, which may be longer than the encoder would
    write them). Eleven bytes longer is a message that may no longer fit, and
    an answer whose only overflow is the record being minted has nothing to
    drop: `encode_message` writes the answer section, finds the OPT will not
    fit behind it, and reports a truncation - so the client would be handed a
    complete answer with TC set and *still* no OPT record, and would ask again
    over TCP for bytes it already had. Measured on a 504-byte cached answer
    with a client advertising 512: minting gives TC where there is none
    without it, and the same absent OPT record either way. So the answer goes
    as it stands - which is the outcome an upstream that drops EDNS produces
    anyway.
  - an answer already over the limit before the mint keeps the minted record
    instead. It is being cut and marked whatever happens, and that record is what
    carries the payload size to ask again with, so it goes in and the cut is made
    with its room kept behind it - the trade `encode_message` argues for every
    other truncation.

A failed mint keeps the answer rather than withholding it - the OPT mismatch is
worth correcting, and not worth costing a client its answer. A failed strip does
not: the answer would carry the upstream's options, so it is SERVFAIL instead
(see `normalise_client_opt`). Both still go through `fit_response`, so the one
procedure that holds the ceiling is reached whichever step failed.

The record that does go back is then made this server's own, which is the rest
of the sentence in RFC 6891 section 6.1.1: presence is what a client reads first,
but everything written *inside* a forwarded or cached record crossed too.
`normalise_client_opt` is where the three fields are written and where each is
argued.
*/
@(private)
match_client_opt :: proc(
	answer: []u8,
	query: dns.Message,
	advertise: u16,
	limit: int,
	outcome: Outcome,
	spent: ^int,
	allocator: mem.Allocator,
	// How long `answer` was before `cache.get` cut it; see
	// `Resolution.answer_len`.
	answer_len := 0,
) -> []u8 {
	if len(answer) < dns.HEADER_SIZE {
		return answer
	}
	// The answer as it came, which is what is judged against `limit` below.
	whole := max(answer_len, len(answer))
	// Each step below walks the message to its OPT record: on an entry of
	// thousands of records they cost more than the fit does, so they walk what
	// can reach the client (issue #797). `fit_response` reads the same records.
	wire := answer
	kept := len(answer)
	if len(answer) > limit {
		wire, kept = dns.cut_to_fit(answer, limit, allocator, spent)
	}
	// Where records were cut, the answer they came from, which the fit reports
	// as truncated even where the cut fits. An answer over the limit only by
	// the options `normalise_client_opt` strips loses nothing.
	cut_from := whole if kept < len(answer) || answer_len > len(answer) else 0

	if dns.edns_present(query) {
		out, ok := dns.ensure_opt(wire, advertise, allocator, spent)
		/*
		The record is appended to the bytes as they arrived, which on an answer
		from an upstream that writes its names in full is longer than the same
		answer compressed. A mint that overflows is tried again on the answer as
		this server would encode it - the decode the append avoids, paid only
		here - before it is given up below, or before `fit_response` cuts it. An
		answer already over the limit is decoded for that cut anyway, so it is
		not singled out. An answer that carries its own record comes back
		unchanged and has nothing to mint, so it is not tried again.
		*/
		if ok && len(out) > limit && len(out) > len(wire) {
			out, ok = dns.ensure_opt_compressed(wire, advertise, allocator, spent)
		}
		/*
		A record that will not fit is a record not minted; see above.

		Asked of the mint rather than of the answer, which is what the ordering
		below makes possible: the answer may already be past the limit, cut or
		not, and one that is going to be cut whatever happens is one the record goes
		into - `encode_message` keeps its room behind the cut, and the client
		reads the payload size it needs for the retry off it. What is abandoned
		is a mint that would cut an answer which otherwise fits.
		*/
		if !ok || (len(out) > limit && whole <= limit) {
			out = wire
		}
		// On both, so that an answer whose mint was abandoned is still answered
		// in this server's own version if it turned out to have a record after
		// all, and so that nothing is left resting on which of the two returned.
		out = normalise_client_opt(out, query, outcome, spent, allocator)
		return fit_response(out, limit, query, spent, allocator, cut_from = cut_from)
	}

	/*
	An rcode of 16 or more lives half in the header and half in the OPT record
	(RFC 6891 section 6.1.3), so stripping the record from one of those answers
	would leave the low four bits behind as a different rcode - BADVERS read as
	NOERROR over an empty answer section, which is a NODATA. The extra OPT record
	is the smaller of the two faults, so it stays.

	Not reachable from here today, and written down rather than left implicit:
	`unreadable_rcode_refusal` turns an upstream reply like that into a SERVFAIL
	before the cache or the client sees it, and the two composed rcodes this
	server writes itself both answer a query that carried an OPT record by
	definition - the BADVERS from the version gate, which read the version out of
	that record, and the BADCOOKIE from `cookie_must_be_refused`, which read a
	cookie option out of it. All three are one procedure away from a change that
	would make this the last thing between a rewritten byte and a client reading
	the wrong rcode.
	*/
	if u16(dns.peek_rcode(wire)) > 0xf {
		// The record crosses to a client that asked for none, so what is written
		// inside it is still this server's to own - the same normalisation the
		// EDNS branch runs, on the one answer this branch does not strip the
		// record from.
		return fit_response(normalise_client_opt(wire, query, outcome, spent, allocator), limit, query, spent, allocator, cut_from = cut_from)
	}

	out, ok := dns.remove_opt(wire, allocator, spent)
	if !ok {
		// The record stays after all, so its contents are owned as above.
		out = normalise_client_opt(wire, query, outcome, spent, allocator)
	}
	return fit_response(out, limit, query, spent, allocator, cut_from = cut_from)
}

/*
Make the contents of the answer's OPT record this server's own statement.

RFC 6891 section 6.1.1 forbids caching or forwarding an OPT record, and
`match_client_opt` above settles the half a client reads first - whether a record
is there at all. This is the rest of it. An answer passes through this server as
the bytes it arrived as, so a forwarded or cached one carries the fields the
upstream wrote, and three of them are statements about a conversation this
client was not part of.

The version and the flags first, on every answer that carries a record out.
Both are the responder's own (RFC 6891 section 6.1.3, RFC 3225 section 3), and
this server is the responder for the answer it sends:

  - VERSION is stated as 0, the one version implemented here. It is also the one
    `handle_query` refuses a *query* in any other value of, with BADVERS, a
    screen earlier - so passing an upstream's version on would be this server
    holding requestors to a rule it does not hold itself to, and answering a
    client in a version it may not implement.
  - DO is taken from the query. RFC 3225 section 3: "The DO bit of the query
    MUST be copied in the response." What arrives in a forwarded answer is the
    upstream's copy of the bit *this server* sent it, which on a validating
    resolver is not the bit the client sent at all. This is also what
    `strip_dnssec_records` does when it rebuilds an answer for a client that
    asked without DO, so the two paths agree.
  - the remaining fifteen flag bits are reserved and MUST be zero (RFC 6891
    section 6.1.4). `dns.set_edns_version_and_flags` writes them rather than
    masking, for the same reason: an upstream that set one is not a reason to
    repeat it.

The EXTENDED-RCODE byte is deliberately not touched. On a response it is the top
half of an rcode somebody meant - the BADVERS from the version gate, the
BADCOOKIE from `cookie_must_be_refused` - and clearing it would leave the low
nibble behind as a different rcode, which is the fault `match_client_opt`
declines to introduce by stripping a record for the same reason. Nothing
forwarded can carry one: `unreadable_rcode_refusal` turns an upstream reply with
a composed rcode above 15 into a SERVFAIL before the cache or the client sees it.

Then the options, and only on the two outcomes whose bytes came from elsewhere.
`dns.remove_edns_option` is per code and what an upstream may have written is
open-ended - NSID, an extended error, a cookie, whatever a future upstream
invents - so the rule is an allowlist rather than a list of things to drop, and
on those two paths the allowlist is empty. NSID is the plain case: it names the
instance that answered a question this client never asked, and out of the cache
it names it to every client that hits the entry.

`.Forwarded` and `.Cached` rather than all of them, because the option this
server writes itself has to survive. `attach_extended_error` runs on the refusal
paths - a DNSSEC failure, a rebind block, an upstream rcode no client can read -
and it runs *before* this, so an unconditional strip would take this server's own
extended DNS error with it and leave the client a bare SERVFAIL with nothing
saying why. Those answers are built here by `dns.make_response`, whose OPT record
starts empty, so what is in one is exactly what this server put there and there
is nothing to take out. The cookie and the padding are the other two this server
writes, and both are written after `match_client_opt` returns.

What that leaves standing is an upstream's extended error on an answer this
server forwards - dropped here rather than passed on. RFC 8914 section 3 makes
that the implementation's call ("whether or not (and how) to pass along EDE
information on to their original client is implementation dependent") and gives
the reason to drop it in the next sentence: an option received by the original
client "will appear to have come from the resolver or forwarder sending it", so
a copy forwarded unattributed is this server appearing to say something it never
looked at. The ones this server does send name the upstream in their EXTRA-TEXT,
which is what that section asks of a sender.

What that costs is worth writing down rather than leaving to be discovered. An
operator forwarding to a filtering upstream - Quad9, CleanBrowsing, a corporate
resolver - has clients that read its reason: EDE 15 (Blocked), 16
(Censored) and 17 (Filtered) ride on the NXDOMAIN or NOERROR that
`cache.put` does store, so those are the codes this drops both on the way past
and for an entry's whole lifetime, and a client that would have been told why a name
was refused reads a bare NXDOMAIN. They are also the codes with the best case
for being kept: unlike an EDE explaining one SERVFAIL, they are statements about
the *name*, which is what the entry is keyed on, so repeating them out of the
cache is not the drift the general argument against caching an EDE is about. The
rule is held to anyway - one that keeps whichever options seem harmless is not a
rule - and if it is to be relaxed, this is the case to relax it for, and the
allowlist is where it would go.

Run here rather than before `cache.put`, so what a cache entry holds is still
the reply as it arrived. That is the letter of "MUST NOT be cached" left
standing, and it is the same trade `match_client_opt` makes just above by
correcting presence on the way out rather than keying the cache on it: the
entry's bytes are shared between clients and nothing in them is this client's
answer until something says so per hit, which the version and the DO bit have to
be anyway. Nothing reaches a client with an upstream's options in it either way,
and doing it once per hit rather than once per entry costs an allocation only on
the entries an upstream actually wrote an option into.

A failed strip keeps the answer with its options rather than withholding it,
which is `match_client_opt`'s reading of the same choice: the leak is worth
closing and is not worth costing a client its answer.

That fail-open is reachable on purpose, and is worth naming rather than leaving
as a kindness. Only the rebuild path can fail, and it fails where the reply will
not decode - so a sender that wants its NSID or its extended error to reach every
client puts one record the decoder rejects behind its OPT record, and the option
list goes out intact and into the cache for the entry's lifetime. An upstream can
do it, and so can anything able to rewrite a reply that crossed the network in
the clear. It stays this way because the alternative is withholding an answer
over an EDNS option, and because the same shape already defeats `remove_opt` on
the other branch, where the cost is an OPT record reaching a client that sent
none. What would actually close it is a reply that does not decode not being
served at all, which is a larger question than this one and is not settled here.

Nothing here fits the answer to the client's datagram, and that is the point:
`match_client_opt` does it after this has run, on every path, once. The strip
hands room back - four bytes of header and however many of payload per option -
and the encoder is what decides which records fit in room like that, measuring
the OPT record as the message stands when it is encoded. Fitted first and
stripped second, the answer was packed against a ceiling lower than the one it
went out under by exactly the length of the options removed, and nothing put back
the records that had been dropped for room the strip returned: a client was sent
to TCP for records that had fitted the datagram, or lost an additional address
with no TC bit to say it was ever there. Issue #281, and
`server/opt_reservation_test.odin` holds both shapes.

The caller's fit is not merely the ceiling being tidied up afterwards, either.
`dns.strip_edns_options` cuts bytes only where the OPT record is the tail of the
message and rebuilds the message where it is not, so what comes back from that
path is an encoding of the answer rather than a shortening of it and is not
bounded by what went in. A re-encode can be longer than the bytes it read - a
name the upstream compressed inside RDATA that `encode_message` writes out in
full is enough - and nothing else downstream would catch it: `attach_cookie`
returns the answer untouched for a client that sent no cookie,
`advertise_udp_size` writes two bytes, and `pad_answer` is a no-op off DoT and
DoH. On UDP that would be a datagram above `server.max_udp_response`, which is
the amplification ceiling `fit_response` exists to hold, and a ceiling that does
not hold on the paths that go wrong is not one.

Written in place at the end, so the answer handed in has to be this request's
own bytes rather than something shared. Every path here satisfies that and none
of them by accident: `cache.get` copies the entry before returning it - which is
what lets `serve_from_cache` set the client's ID into it - and an upstream reply
belongs to the arena the exchange was run on. `dns.strip_edns_options` keeps to
the stricter rule and never writes what it is given, since it is a `dns`
procedure with no way to know that; this is the caller that does know.
*/
@(private)
normalise_client_opt :: proc(
	wire: []u8,
	query: dns.Message,
	outcome: Outcome,
	spent: ^int,
	allocator: mem.Allocator,
) -> []u8 {
	out := wire
	switch outcome {
	case .Forwarded, .Cached:
		/*
		An answer whose upstream options could not be taken out does not go
		out with them: that is the upstream's OPT record forwarded, which RFC
		6891 section 6.1.1 says MUST NOT happen. The strip fails only where the
		message cannot be rebuilt - out of memory, the request's decode budget,
		a message with records after its OPT record that will not decode or
		encode again, or a re-encode that outgrows `dns.MAX_MESSAGE` - so
		SERVFAIL, or nothing where even that cannot be built.
		*/
		stripped, ok := dns.strip_edns_options(wire, allocator, spent)
		if !ok {
			refusal, _ := dns.error_response(nil, query, .Serv_Fail, allocator)
			return refusal
		}
		out = stripped
	/*
	Built here, by `dns.make_response` or `dns.error_response`, whose OPT record
	is minted with no options in it - so what is in one is what this server put
	there, and there is nothing to take out.

	Listed rather than left to a `#partial` or a default, so that the set is
	decided rather than defaulted. An outcome added later stops this compiling
	until somebody says which side of the line it is on, and the side that fails
	open is the one where an upstream's options start reaching clients again with
	no test going red - the two cases below pin `.Forwarded` and `.Cached`, which
	is exactly what a new label would not be. The stale hits are the live example:
	the query log already tells `stale` from `cache`, and the day that becomes its
	own outcome is the day this would have gone quiet.
	*/
	case .Blocked, .Rewritten, .Local, .Failed, .Refused:
	}
	// A no-op on an answer with no OPT record, which is what a mint that failed
	// or would not have fit leaves behind.
	_ = dns.set_edns_version_and_flags(out, 0, dns.edns_do(query))
	return out
}

/*
Round an answer up to a block boundary, on the transports where its length is
worth hiding and for the clients that asked.

Both halves of that are conditions rather than policy. RFC 8467 section 5 rules
out padding on UDP and plain TCP - an observer reading the message does not need
its length - and on UDP it would additionally spend `server.max_udp_response` on
bytes that hide nothing while enlarging the amplification surface that setting
exists to bound. RFC 7830 section 4 rules out padding a client that did not send
the option: a requestor that never asked has not budgeted for the bytes, and on
UDP would be the one paying for them.

468 octets, from RFC 8467 section 4.2, which is what a responder pads to when
the requestor padded to the 128 that section 4.1 names. Not configurable, for
the reason the RFC gives one number rather than a knob: a deployment that picked
its own block would be distinguishable by it, which is the opposite of what the
padding is for.

`limit` is the transport's own ceiling, 65535 on both of these, so a block that
would not fit is a message that is already within 467 bytes of the largest one
there is. It goes out unpadded rather than partway padded - see `dns.pad_response`.

Every caller sits behind `edns_opt_readable`, so an option found here is an
option this server can account for, and the padding written over it is one the
upstream cannot see a second copy of.
*/
@(private)
pad_answer :: proc(
	wire: []u8,
	query: dns.Message,
	proto: Protocol,
	limit: int,
	advertise: u16,
	allocator: mem.Allocator,
) -> []u8 {
	if proto != .DoT && proto != .DoH {
		return wire
	}
	if len(wire) < dns.HEADER_SIZE {
		return wire
	}
	if _, asked := dns.find_edns_option(query, .Padding); !asked {
		return wire
	}
	out, ok := dns.pad_response(wire, dns.PAD_RESPONSE_BLOCK, limit, advertise, allocator)
	if !ok {
		// Nothing to do but send the answer as it stands: an answer withheld
		// would tell the same observer rather more than its length does.
		return wire
	}
	return out
}

/*
Whether this server can account for the EDNS on a message, which is what every
later edit to one depends on.

Four shapes cannot be accounted for. The first two are the same defect read
from either end. A second OPT record is one RFC 6891 section 6.1.1 forbids outright,
and every reader here - `find_opt` on the decoded message, `find_opt_span` on
the wire, and so the cookie check and the version gate - takes the first one
and looks no further, so an option sitting in the second is one this server
answers as though it were not there. An OPT whose RDATA is not a
well-formed option list is the other: `decode_record` keeps RDATA it cannot
parse as raw bytes rather than rejecting the message, so a list ending in three
bytes of a fourth option header arrives as an OPT record holding `Rdata_Raw`,
and every option in front of that stump reads as absent to anything asking the
decoded message - `find_edns_option` included.

Asked of the message rather than of one option, because the answer is the same
for every option in it: a gate per option leaves out whichever option has none,
and the client's cookie - a secret, and more expensive to hand to a stranger than
its subnet - is as much at stake as the subnet is.

Only the additional section is counted for the pair above, because that is the
only section `find_opt` and `find_opt_span` look in. A record of type OPT in the
answer or authority section is not the message's EDNS record, and a client can
put one there for the asking.

Which is the third shape, and the same defect once more: a record this server
does not read is one the client may mean as its EDNS, to a reader taking the
first OPT it meets whatever section that is in (#325). A query has no answer
or authority section to begin with, so nothing legitimate is being turned
away: the records that do belong in one, a prerequisite in an UPDATE or the SOA
of an IXFR, are not OPT records and are not counted here.

The fourth is an OPT record owned by a name other than the root. RFC 6891
section 6.1.2 says NAME MUST be 0, and Unbound (`parse_edns_from_query_pkt`) and
BIND (`dns_message_parse`) answer such a query FORMERR. Read as the query's EDNS
record it is answered with EDNS from the cache, a block or a local zone. The
decoder writes the root as ".", whether it arrived as a zero octet or as a
pointer to one.
*/
@(private)
edns_opt_readable :: proc(msg: dns.Message) -> bool {
	for rec in msg.answer {
		if rec.type == .OPT {
			return false
		}
	}
	for rec in msg.authority {
		if rec.type == .OPT {
			return false
		}
	}
	seen := false
	for rec in msg.additional {
		if rec.type != .OPT {
			continue
		}
		if seen || rec.name != "." {
			return false
		}
		seen = true
		if _, is_opt := rec.data.(dns.Rdata_OPT); !is_opt {
			return false
		}
	}
	return true
}

// Opens once a window per kind of error for a query that got no answer from its
// upstreams, so that one kind of failure does not take the window of another.
@(private)
query_failed_reported: [upstream.Error]logx.Gate

/*
What `resolve_query` hands back for one question.
*/
@(private)
Resolution :: struct {
	response: []u8,
	outcome:  Outcome,
	ok:       bool,
	/*
	The extended error the answer is served with, for `handle_query` to attach
	once the answer's OPT record is this server's own. Only an answer served as
	it arrived - forwarded, or out of the cache - sets it; see `ceiling_ede`.
	*/
	ede:      u16,
	/*
	Set only by a detached refresh, where the upstream produced nothing. The
	request that started the refresh is holding the expired entry and serves it
	itself, so this reports the failure instead of counting a client answer
	against it. See `refresh.odin`.
	*/
	unanswered: bool,
	/*
	How long the answer was as stored, where `response` came out of the cache
	(`Cached_Answer.wire_len`), and zero elsewhere. `cache.get` cuts an answer
	over `limit` to what can be sent (`dns.cut_to_fit`), which may leave it
	within `limit`; `match_client_opt` and `fit_response` judge the answer by
	this, so the cut is fitted as the answer it was cut from would be.
	*/
	answer_len: int,
}

/*
One question on its way through `resolve_query`: the request it came in as,
what each stage has worked out for the stages after it, and the answer once a
stage has one.

Lives in `resolve_query`'s frame and is handed down by pointer, which a leader's
`own_flight` relies on: it sits in the in-flight table until it lands, for as
long as that frame does. A query waiting on its upstream holds this frame for
the whole wait, so nothing in here is sized for the worst case: the cache keys
are the request's, as long as the name (#614).
*/
@(private)
Query_State :: struct {
	// The request, as `resolve_query` was called with it.
	s:                ^Server,
	query:            []u8,
	msg:              dns.Message,
	q:                dns.Question,
	proto:            Protocol,
	client:           string,
	limit:            int,
	cookie:           Cookie_Request,
	started:          time.Tick,
	// What this request has taken out of its arena reading messages, owned by
	// `handle_query`, which owns that arena. See `dns.REQUEST_DECODE_BUDGET`.
	spent:            ^int,
	allocator:        mem.Allocator,
	/*
	This call *is* a detached refresh of an expired entry, rather than a
	client's own query.

	Two things turn on it, and both are about who owns the expired bytes. A
	refresh does not start another one, which is what keeps `serve_stale` from
	recursing a query at a time; and where the upstream produces nothing, it
	reports that in `unanswered` instead of reaching for the entry and counting a
	client answer against it.
	*/
	refresh:          bool,
	pool:             dnssec.Walk_Pool,
	// Holding one of the places `upstream_wait_ceiling` counts; see `wait_on_upstream`.
	waiting:          bool,

	// Settled by `answer_from_cache`.
	validating:       bool,
	key:              string,
	verdict_key:      string,
	over_budget_key:  string,
	generation:       u64,
	stale_hit:        Cached_Answer,
	// Built by `shape_forwarded`.
	forwarded:        []u8,
	// Started by `join_flight`.
	span:             time.Duration,
	deadline:         time.Tick,
	own_flight:       Flight,
	flight:           ^Flight,
	// What `exchange_upstream` got back.
	resp:             []u8,
	winner:           ^upstream.Upstream,
	uerr:             upstream.Error,
	unproven_apex_ds: bool,
	// The validator's extended error, which the store keeps with the answer.
	answer_ede:       u16,
	// The validator proved this answer Secure, whatever AD ends up saying.
	proven:           bool,

	// The answer, once a stage has one.
	using result:     Resolution,
}

/*
Answer one question, which `handle_query` has already found well formed.

The order of the stages below is the server's central invariant. Each one
answers the question or hands it on, and each comment block inside them argues
why it sits where it does:

- `answer_locally`: the opcode, question count, cookie, class and XFR gates,
  then the rewrites, the block lists, the DDR zone and the special-use table -
  everything this server answers without looking anything up;
- `answer_from_cache`: a fresh hit, the RD=0 gate, a remembered refusal (a
  Bogus verdict or a reply over the name budget) and the `serve_stale` refresh -
  everything that answers without an upstream;
- `shape_forwarded`: the outgoing query, built from the cache key rather than
  the client's message;
- `join_flight`: one exchange for every identical question in flight;
- `exchange_upstream`: the zone's route, and the apex `DS` carve-out;
- `judge_reply`: a reply that is no answer, or that the client cannot read;
- `validate_reply`: DNSSEC;
- `finish_answer`: the TTL bounds, the over-budget refusal, the rebinding and
  cloaking checks, the store.

A new rule goes into the stage it belongs to, and the stage's own order says
where inside it.
*/
@(private)
resolve_query :: proc(
	s: ^Server,
	query: []u8,
	msg: dns.Message,
	proto: Protocol,
	client: string,
	limit: int,
	cookie: Cookie_Request,
	started: time.Tick,
	spent: ^int,
	allocator: mem.Allocator,
	// See `Query_State.refresh`.
	refresh := false,
	// See `handle_query`. A refresh is counted in `max_pending`, which is the default.
	pool := dnssec.Walk_Pool.Shared,
) -> Resolution {
	st := Query_State {
		s         = s,
		query     = query,
		msg       = msg,
		proto     = proto,
		client    = client,
		limit     = limit,
		cookie    = cookie,
		started   = started,
		spent     = spent,
		allocator = allocator,
		refresh   = refresh,
		pool      = pool,
	}
	resolve_stages(&st)
	return st.result
}

@(private)
resolve_stages :: proc(st: ^Query_State) {
	if answer_locally(st) || answer_from_cache(st) || shape_forwarded(st) {
		return
	}
	/*
	Everything from here may wait on an upstream - leading the exchange,
	following a leader, walking the chain - so it holds a place among the
	queries that may. See `wait_on_upstream`.
	*/
	if !wait_on_upstream(st) {
		upstream_busy(st)
		return
	}
	defer stop_waiting(st)
	if join_flight(st) {
		return
	}
	defer if st.flight != nil {
		flight_land(st.s, st.flight)
	}
	exchange_upstream(st)
	if judge_reply(st) || validate_reply(st) {
		return
	}
	finish_answer(st)
}

// The answer a stage settled on, and `true` for the stage to return: the
// question goes no further.
@(private)
answered :: proc(st: ^Query_State, response: []u8, outcome: Outcome, ok: bool) -> bool {
	st.response, st.outcome, st.ok = response, outcome, ok
	return true
}

/*
The rcode for a client's query that would not decode.

FORMERR says the query could not be interpreted (RFC 1035 section 4.1.1), and a
stub reads it as an EDNS problem and asks again without one (RFC 6891 section
7). A query this server had no memory to read is SERVFAIL: the query was fine.
Not the request budget, which on the client's own query is spent by nothing but
that query's bytes.
*/
@(private)
query_decode_rcode :: proc "contextless" (err: dns.Decode_Error) -> dns.Rcode {
	return .Serv_Fail if err == .Out_Of_Memory else .Form_Err
}

/*
Everything this server answers for itself, without a cache lookup or an
upstream: the request-shape gates, then the operator's rewrites and block lists,
then the tables. See `resolve_query` for where this sits.
*/
@(private)
answer_locally :: proc(st: ^Query_State) -> bool {
	if st.msg.flags.opcode != .Query {
		out, built := dns.error_response(st.query, st.msg, .Not_Impl, st.allocator, st.limit)
		return answered(st, out, .Refused, built)
	}
	if len(st.msg.question) != 1 {
		rcode, priming := cookie_priming_rcode(st.msg, st.cookie)
		out, built := dns.error_response(st.query, st.msg, rcode, st.allocator, st.limit)
		if !priming {
			// Named by its first question, if it has one: the one echoed.
			q: dns.Question
			if len(st.msg.question) > 0 {
				q = st.msg.question[0]
			}
			log_query(st.s, st.client, st.proto, q, .Failed, "qdcount", st.started)
			return answered(st, out, .Failed, built)
		}
		primed := Outcome.Local if rcode == .No_Error else Outcome.Refused
		log_query(st.s, st.client, st.proto, {}, primed, "cookie", st.started)
		return answered(st, out, primed, built)
	}

	st.q = st.msg.question[0]

	/*
	A client that cannot show a cookie we issued is turned away before any work
	is done, when that is what the configuration asks for.

	This is the whole point of the mechanism: an off-path attacker forging a
	query from someone else's address has never seen a cookie for that address,
	so it cannot get past here, and the answer it was trying to have sent
	somewhere is never looked up. The cost falls on the honest client too - one
	extra round trip the first time it asks - which is why it is off by default
	and meant for use while an attack is actually happening (RFC 7873 section
	5.2.3).
	*/
	if cookie_must_be_refused(live(st.s).cookies, st.cookie, st.proto) {
		out, built := dns.error_response(st.query, st.msg, .Bad_Cookie, st.allocator, st.limit)
		log_query(st.s, st.client, st.proto, st.q, .Refused, "cookie", st.started)
		return answered(st, out, .Refused, built)
	}

	if dns.is_meta_type(st.q.type) {
		/*
		A question about a record that describes one message on one hop means
		nothing to the next hop, so it is not forwarded: FORMERR with extended
		error 30, which RFC 9824 section 3.5 makes a MUST for NXNAME and Unbound
		(`worker_handle_request`) and BIND (`ns_query_start`) answer for the range.
		Ahead of the class gates, since that MUST is for any query.
		*/
		out, built := meta_type_refusal(st.query, st.msg, st.limit, st.allocator)
		log_query(st.s, st.client, st.proto, st.q, .Refused, "meta-type", st.started)
		return answered(st, out, .Refused, built)
	}

	if st.q.class == .CH && answer_chaos(st) {
		return true
	}
	if st.q.class != .IN && st.q.class != .ANY {
		out, built := dns.error_response(st.query, st.msg, .Refused, st.allocator, st.limit)
		log_query(st.s, st.client, st.proto, st.q, .Refused, "class", st.started)
		return answered(st, out, .Refused, built)
	}

	#partial switch st.q.type {
	case .AXFR, .IXFR:
		// Zone transfers make no sense against a forwarder.
		out, built := dns.error_response(st.query, st.msg, .Refused, st.allocator, st.limit)
		log_query(st.s, st.client, st.proto, st.q, .Refused, "xfr", st.started)
		return answered(st, out, .Refused, built)
	case .MAILA, .MAILB:
		// QTYPEs RFC 1035 defines and this server does not implement: NOTIMP,
		// "does not support the requested kind of query" (section 4.1.1).
		out, built := dns.error_response(st.query, st.msg, .Not_Impl, st.allocator, st.limit)
		log_query(st.s, st.client, st.proto, st.q, .Refused, "qtype", st.started)
		return answered(st, out, .Refused, built)
	}

	if out, matched, alias := apply_rewrite(st.s, st.msg, st.q, st.allocator, st.limit); matched {
		counted := false
		// Not in a detached refresh, whose answer is neither served nor - being
		// a rewrite - stored, and which must not start another one.
		if cname, is_alias := alias.?; is_alias && !st.refresh {
			out, counted = chase_rewrite_alias(st, out, cname)
		}
		// Nothing built is a failure, as `shape_forwarded` counts one.
		if !counted {
			count_answer(&st.s.stats.rewritten if len(out) > 0 else &st.s.stats.failed)
		}
		log_query(st.s, st.client, st.proto, st.q, .Rewritten if len(out) > 0 else .Failed, "rewrite", st.started)
		return answered(st, out, .Rewritten, len(out) > 0)
	}

	/*
	The reverse of a rewrite, from the same table and immediately below it.

	`rewrites` is where an operator writes down what their own names resolve to,
	and the address in such a rule has a reverse whether or not they wrote that
	down too - see `reverse.odin`. It is one rule set, so it answers in one
	place: below the explicit rules, since a rule naming a reverse name outright
	is the more specific of the two and must win, and above everything else for
	the same reasons the forward direction is - nothing here can leak, and an
	operator's own configuration outranks a table.

	Counted as a rewrite, because it is one, and separated in the query log:
	`detail=rewrite-ptr` is what tells an operator debugging a reverse lookup
	that this server answered it out of a forward rule rather than forwarding it.
	*/
	if out, matched := apply_reverse_rewrite(st.s, st.msg, st.q, st.allocator, st.limit); matched {
		count_answer(&st.s.stats.rewritten if len(out) > 0 else &st.s.stats.failed)
		log_query(st.s, st.client, st.proto, st.q, .Rewritten if len(out) > 0 else .Failed, "rewrite-ptr", st.started)
		return answered(st, out, .Rewritten, len(out) > 0)
	}

	if live(st.s).cfg.blocking.enabled && st.s.filters != nil {
		typed_only: bool
		if filter.engine_match(st.s.filters, st.q.name, st.q.type, &typed_only) == .Blocked {
			out := build_block_response(st.s, st.msg, st.q, st.allocator, st.limit, typed_only)
			// Nothing built is a failure, as for a rewrite.
			count_answer(&st.s.stats.blocked if len(out) > 0 else &st.s.stats.failed)
			log_query(st.s, st.client, st.proto, st.q, .Blocked if len(out) > 0 else .Failed, "list", st.started)
			return answered(st, out, .Blocked, len(out) > 0)
		}
	}

	/*
	A DDR probe is answered from here and never forwarded - the upstream's
	designated resolvers are not ours to hand a client, and its unsigned answer
	under the signed `arpa` zone does not validate. See `ddr.odin`.

	One rule for everything this server answers for itself, and this is it:
	below the rewrites and the block lists, above the cache and the RD gate. The
	rewrites so that a rule an operator wrote for a name in `resolver.arpa` is
	obeyed over the `ddr.name` designation; the block lists so that an entry an
	operator wrote down wins and is counted as blocked, rather than a table
	answering first and leaving the list looking like it did nothing.

	This sits below the block lists with the reserved-name table below it, under
	one ordering rather than two. The distinction between them is real but thin - a blocklist can plausibly name something
	under `onion.` and cannot plausibly name `resolver.arpa` - and it is not worth
	two orderings for. One place to reason about is worth more than the case it
	gives up, which is this: a list broad enough to match `resolver.arpa`, which
	means a rule over `arpa` itself, blocks a DDR probe instead of having it
	answered here. Such a list is already breaking every reverse lookup on the
	machine, so it is not a configuration this ordering has to protect.
	*/
	if is_resolver_arpa(st.q.name) {
		out := build_resolver_arpa_response(st.s, st.msg, st.q, st.allocator, st.limit)
		// Nothing built is a failure, as for a rewrite.
		if len(out) == 0 {
			count_answer(&st.s.stats.failed)
		}
		log_query(st.s, st.client, st.proto, st.q, .Local if len(out) > 0 else .Failed, "ddr", st.started)
		return answered(st, out, .Local, len(out) > 0)
	}

	/*
	The names that are never forwarded, whatever `upstream.servers` says. See
	`localzones.odin` for which they are and why.

	Placed after the rewrites and the block lists on purpose. Both of those are
	the operator having said something explicit about this name, both answer it
	locally, and neither can leak it - so letting them run first costs nothing
	and leaves a site that legitimately serves `.local` able to say so, and an
	operator who put a name on a blocklist still seeing it counted as blocked.
	This table is the default for the names nobody configured.

	The DDR zone above is in the same place for the same reasons. Answering it
	ahead of the block lists would rest on the argument that nothing legitimately
	lists `resolver.arpa`; true, but not worth two orderings in one procedure - a
	reader should be able to learn where locally answered names go once. Both sit
	below the rewrites and the block lists and above
	the cache and the RD gate.

	Ahead of the cache, and of the RD gate below. Ahead of the cache because
	there is nothing there to find: these answers are never stored, and one a
	previous configuration forwarded and stored is never reached once a reload
	changes the setting. The order is what keeps that true rather than
	something to re-check if either of those facts ever stops holding. Ahead of
	the RD gate because RD=0 asks for what this server already knows without
	recursion, and this is precisely that: an answer from a table, with nowhere
	to forward to even if the client had asked for it.

	The query type reaches `special_use_zone` for the `DS` carve-outs: the `DS`
	at the apex of `home.arpa.` is forwarded even with `special_use.home_arpa`
	on, RFC 8375 section 4 item 4.B requiring the signed proof that the
	delegation has no DS - which lives in `arpa.` - to be fetched rather than
	invented, and each private reverse zone's apex `DS` likewise. They fall
	through to the forwarding path below like any other name, where their entry
	in `LOCALLY_SERVED_ZONES` keeps them off the chain walk.

	Counted in `stats.special_use`, and shown in the query log as `outcome=local
	detail=special-use` - except the private reverse zones, which log as
	`detail=private-reverse` and are not counted. That is a departure from `answer_chaos` and the DDR
	probe, which are answered from here too and counted nowhere: those two are an
	identity and a discovery probe, while a stopped `.onion` query is the
	one thing here an operator has a reason to watch, and the counter is the only
	way to see it without running the query log.
	*/
	if zone, kind := special_use_zone(st.s, st.q.name, st.q.type); kind != .None {
		out := answer_special_use(st.msg, st.q, zone, kind, st.allocator, st.limit)
		// A private reverse zone is not counted: every LAN PTR lands there, and
		// folded in it would drown the `.onion` and `localhost.` signal the
		// counter exists for. The query log still tells them apart.
		private_reverse := dns.name_at_or_below(zone, config.ARPA_ZONE) && zone != config.HOME_ARPA_ZONE
		if len(out) == 0 {
			// Nothing built is a failure, as for a rewrite, whichever zone.
			count_answer(&st.s.stats.failed)
			log_query(st.s, st.client, st.proto, st.q, .Failed, "special-use", st.started)
		} else if private_reverse {
			log_query(st.s, st.client, st.proto, st.q, .Local, "private-reverse", st.started)
		} else {
			sync.atomic_add(&st.s.stats.special_use, 1)
			log_query(st.s, st.client, st.proto, st.q, .Local, "special-use", st.started)
		}
		return answered(st, out, .Local, len(out) > 0)
	}
	return false
}

/*
Everything that answers without an upstream once the tables have had their turn:
a fresh cache hit, the RD=0 gate, a remembered refusal (a Bogus verdict or a
reply over the name budget), and the wait on an expired entry's refresh. Settles the cache keys and `validating` for the
stages after it.
*/
@(private)
answer_from_cache :: proc(st: ^Query_State) -> bool {
	// A client that sets CD is asking for the upstream's answer whatever we
	// think of it, so validation is skipped - and the answer is kept apart in
	// the cache so it cannot be served to a client that did want it checked.
	//
	// The locally-served zones are skipped too. Nothing on the public Internet
	// signs the RFC 6303 reverse trees for private, link-local and loopback
	// space, so their unsigned local answers have no chain to check and
	// validating one only turns a LAN PTR lookup into SERVFAIL. RFC 8375's
	// `home.arpa.` is delegated insecure and would validate on its own, but the
	// router that answers the zone swallows the `DS` query that proves it,
	// breaking the walk the same way. Both are served as insecure, which is what
	// `settle_header` records once `validating` is off - unless the operator
	// anchored the zone themselves, in which case that request to validate it
	// wins and the bypass stands down.
	//
	// `special_use_deferred` is the forward-side case of the same thing: a
	// `.onion` name an operator handed to a Tor-aware upstream with
	// `special_use.onion: false` comes back unsigned under a root that signs a
	// proof there is no `onion.` at all, which is Bogus to a validator and
	// SERVFAIL to the client. See `localzones.odin`.
	//
	// A zone with an `upstream.zones` route is the general case of the two
	// above, reached by configuration rather than by a table: the route says
	// this zone is answered by a local authority, whose unsigned data sits
	// under a signed public parent that delegates nothing to it. The same
	// anchor escape hatch applies, and for the same reason. See `routes.odin`.
	st.validating =
		live(st.s).validator != nil &&
		!st.msg.flags.cd &&
		st.q.class == .IN &&
		!served_locally(st.s, st.q.name) &&
		!special_use_deferred(st.s, st.q.name)

	// Under this generation's policy number, so an answer judged by rules a
	// reload has since replaced is never found here; see `Live.policy`.
	policy := live(st.s).policy
	/*
	In the request's arena rather than in `Query_State`, whose frame a query
	waiting on an upstream holds for the whole wait: the keys are the name and
	`cache.KEY_TAIL` bytes, so they cost what the name does and not a `cache.KEY_MAX`
	each of every parked query's stack (#614). One allocation for all of them.

	An arena that cannot give them is out of memory (`answered_dry`).
	*/
	size := cache.key_size(st.q.name)
	keys, keys_built := dns.alloc_slice([]u8, len(cache.Key_Kind) * size, st.allocator)
	if !keys_built {
		return answered_dry(st, "query")
	}
	st.key = question_key(st, keys, size, .Answer, policy)
	// Where a `Bogus` verdict for this question is remembered, if one was
	// reached. A key of its own so that the memory costs the answer under the
	// question's own key nothing; see `remember_bogus_verdict`.
	st.verdict_key = question_key(st, keys, size, .Bogus, policy)
	// And where a reply refused for running past the name budget is; see
	// `refuse_over_budget`.
	st.over_budget_key = question_key(st, keys, size, .Over_Budget, policy)

	/*
	Which rule sets an answer is matched against here, read once and used for
	both the cache lookup and the store below.

	Taken before the chain walk rather than after. A reload landing partway
	through leaves the answer stamped with the older number, which costs one more
	walk on the next hit; taking it afterwards would stamp an answer with the
	number of a rule set that arrived after it had been matched, and that entry
	would then never be looked at again.

	Not read at all unless both halves are on. The number exists to date a stored
	answer against the rule sets, so with nothing stored, or no rule sets to date
	it against, it is a second trip through the engine's lock on every query for a
	value nothing reads. With blocking off there are no rules to have matched an
	entry against, so the number would date nothing.
	*/
	st.generation = rules_generation(st.s)

	/*
	An expired entry that `serve_stale` kept, held back rather than served.

	RFC 8767 section 5 has a resolver try the refresh first and use expired data
	only once that attempt has failed, which is what the setting says it does:
	answer from an expired entry *if the upstream is down*. So a stale hit falls
	through to the forwarding path exactly as a miss would, and the entry comes
	out below only if that path cannot produce an answer at all.

	Held as the lookup's flags and no bytes: `lend_stale` copies the entry only
	where it is about to be served, since while the upstream is healthy a copy
	taken here is up to 64 KB per query that nothing reads.
	*/

	/*
	A fresh hit near its expiry also refreshes the entry behind the client, so
	the query after it does not wait for the upstream; see `start_prefetch`.

	Only for a query that recursion was asked for: an RD=0 one wants what this
	server already knows (RFC 1035 section 4.1.1), and a refresh on its behalf
	is the forwarding it did not ask for. Never from a refresh, which does not
	start another. And a prefetch does not read the entry at all - it is here to
	replace it, and a hit on it would serve the very bytes it came to renew.
	*/
	if !prefetching {
		wants_prefetch := !st.refresh && st.msg.flags.rd
		if stored, found := stored_answer(st.s, st.key, st.generation, st.allocator, prefetch = wants_prefetch, fit = st.limit); found {
			if !stored.stale {
				if stored.prefetch {
					start_prefetch(st.s, st.key, st.query, st.proto, st.client, st.limit, stored.serial)
				}
				return answered(st, serve_from_cache(st, stored))
			}
			st.stale_hit = stored
		}
	}

	/*
	RD=0 asks for whatever this server already knows, not for a fresh lookup -
	RFC 1035 section 4.1.1. A fresh cache hit above already answered that without
	going anywhere; reaching this point means answering it would mean forwarding
	to an upstream, which is the recursion the client did not ask for. Refused
	rather than silently dropped, matching the other policy refusals above -
	the allow-list is what keeps this from being a free reflection.

	An expired entry is refused too. RFC 8767 section 5: "If it finds no relevant
	unexpired data and the Recursion Desired flag is not set in the request, it
	should immediately return the response without consulting the cache for
	expired records." Section 4 lets expired data stand in only when it "is
	unable to be authoritatively refreshed", and this query never tries.

	No counter of its own, again matching the class, XFR and cookie refusals
	beside it: `Stats.refused` is `server.allow_from` turning away a datagram or
	connection before a query exists at all, and stretching it to cover this too
	would blur two different questions an operator asks of it - "is a network I
	never added reaching this port" against "are RD=0 probes arriving". The
	query log is where this one shows, as `outcome=refused detail=rd`, when
	`log.queries` is on.
	*/
	if !st.msg.flags.rd {
		out, built := dns.error_response(st.query, st.msg, .Refused, st.allocator, st.limit)
		log_query(st.s, st.client, st.proto, st.q, .Refused, "rd", st.started)
		return answered(st, out, .Refused, built)
	}

	if answer_remembered_refusal(st) {
		return true
	}

	/*
	And this is as far as a client waits on an expired entry's refresh.

	Everything below goes to an upstream, and how long that takes is not this
	client's to spend: `upstream.resolve` gives up only once it has waited two
	timeouts, which with the defaults is ten seconds against blackholed
	upstreams, while a glibc stub gives up at five (`RES_TIMEOUT`) and
	systemd-resolved sooner. Waited out in line, the answer the whole setting
	exists to produce would arrive after the client has already failed, and
	`serve_stale` would buy nothing in the one outage it is turned on for - an
	upstream that is unreachable rather than answering (issue #164).

	RFC 8767 section 5 asks for the other shape, and this is it: the refresh
	runs on a fiber of its own and the client waits for it with a deadline,
	`cache.stale_timeout`, after which the held bytes go out and the refresh
	carries on into the cache without it. `refresh.odin` is where the mechanism
	is set out, including why a query that finds a refresh already running for
	this key does not queue behind it.

	Placed here rather than at the cache lookup so that everything which can
	answer without an upstream has already had its turn: a fresh hit, the RD=0
	gate - which serves these same bytes for a different reason - and a
	remembered refusal, a Bogus verdict or a reply over the name budget. Each of
	those would otherwise have a refresh started for a query
	that was never going to forward.

	Nothing changes where the cache is not holding anything for this name, where
	`cache.stale_timeout` is zero - the escape hatch, which turns serving stale
	off - or where there is no loop to run the refresh on, which is a `Server`
	built as a literal (`can_detach`). The fall-through is the ordinary
	forwarding path, expired entry in hand: the client waits the upstream out
	and is served that entry only once that has failed.

	Those three are the only ways out of this block. Every other reason
	`start_refresh` declines - a refresh for this key already running, the
	ceiling reached, `max_pending` reached or the server shutting down - serves
	the expired bytes here and now, as does finding no place to wait on an
	upstream (`wait_on_upstream`). Each of them says the same thing, which is
	that this query is not the one to spend an upstream round trip on, and none
	of them leaves the entry unrefreshed for longer than the refresh that is
	already in flight or the load that is shedding them.
	*/
	if !st.refresh &&
	   st.stale_hit.stale &&
	   live(st.s).cfg.cache.stale_timeout > 0 &&
	   can_detach(st.s) {
		/*
		The wait for the refresh is a wait on an upstream like any other, and
		counted with them: the refreshes are a quarter of `max_pending` at most,
		but the clients waiting on them are a quarter more (issue #623). Without
		a place, the held bytes go out now, as when `start_refresh` declines -
		and like those declines it is not counted as shed: the client gets what
		it would have had with a refresh already running, and no upstream was
		going to be asked on its account.
		*/
		if !wait_on_upstream(st) {
			return answered(st, upstream_failed(st, "upstream-busy"))
		}
		defer stop_waiting(st)
		if r := start_refresh(st.s, st.key, st.query, st.proto, st.client, st.limit, st.started); r != nil {
			defer refresh_release(r)
			if out, refreshed, code, taken := refresh_take(r, live(st.s).cfg.cache.stale_timeout, st.allocator);
			   taken {
				st.ede = code
				return answered(st, out, refreshed, true)
			}
			/*
			A held copy whose signatures lapsed while the timer ran is no
			fallback (RFC 4034 section 3.1.5), and RFC 8767 section 5 serves
			stale data only where it "would satisfy the request" - so the
			answer is not settled yet, and the client waits the refresh out
			rather than being failed at the timer.
			*/
			if !stale_usable(st.stale_hit) {
				wait := question_span(st.s, st.q.name, st.q.type) - live(st.s).cfg.cache.stale_timeout
				if out, refreshed, code, taken := refresh_take(r, max(wait, 0), st.allocator); taken {
					st.ede = code
					return answered(st, out, refreshed, true)
				}
			}
		}
		return answered(st, upstream_failed(st))
	}
	return false
}

/*
Serve the refusal this question is remembered under, if there is one: the
verdict it was refused under, or a reply that ran past the name budget. `found`
false leaves the query to go on.

Asked after the fresh hit and the RD=0 gate in `answer_from_cache`, rather than
up with the answer lookup, and before the wait on an expired entry's refresh;
the position is the whole of what it means. Past it the query goes to an
upstream, which is the cost it exists to save: a live answer is served before it
is ever reached, and an RD=0 query - which makes no upstream call to save - is
refused by the RD gate whatever verdict is held.

That ordering also says what happens when a verdict and a fresh answer exist
at once: the answer wins, which is the right way round for a zone that has
been fixed and re-fetched by a request the verdict did not apply to.

A verdict is served only while this request would have reached one of its own.
`validating` is recomputed per query - a validator switched off by a reload,
a zone since given an `upstream.zones` route, an anchor taken away from one
that has one (`served_locally` reads an anchor as the operator asking for
that zone to be validated, so adding one turns validation on rather than
off) - and the entry carries no record of the rules it was refused under, so
serving it to a request that is not being validated would be a verdict
outliving the configuration that reached it.

An expired verdict is passed over rather than lent out as the stale fallback. A
verdict is not data to cover an outage with, which is the reading
`serve_stale` is given where the upstream fails: the client is told
SERVFAIL either way, and holding a minute-old refusal for a day to say it
would be the memory outliving the thing it remembered. `cache.deadline`
gives a verdict no stale window for that reason, so this asks a question the
cache has already answered - and asks it anyway rather than resting on it.

A reply refused for running past the name budget is served in the same place
for the same reason, and for any request: the refusal is about the bytes this
question brings back, which every reader of them refuses alike
(`refuse_over_budget`).
*/
@(private)
answer_remembered_refusal :: proc(st: ^Query_State) -> bool {
	if st.validating {
		if remembered, held := stored_verdict(st.s, st.verdict_key, st.allocator); held {
			return answered(st, serve_verdict(st.s, remembered, .Bogus, st.query, st.msg, st.q, st.proto, st.client, st.started))
		}
	}
	if remembered, held := stored_verdict(st.s, st.over_budget_key, st.allocator); held {
		return serve_over_budget(st, remembered)
	}
	return false
}

// The key `st`'s question is stored under as `kind`, built in `kind`'s `size`
// bytes of `keys`.
@(private)
question_key :: proc(st: ^Query_State, keys: []u8, size: int, kind: cache.Key_Kind, policy: u64) -> string {
	at := int(kind) * size
	return cache.make_key(keys[at:at + size], st.q.name, st.q.type, st.q.class, dns.edns_do(st.msg), st.msg.flags.cd, kind = kind, policy = policy)
}

/*
The query as it goes to the upstream, in `st.forwarded`. Answers only where it
cannot be built.

Built from the cache key rather than patched out of the client's message
(issue #423): the question, folded to the key's case, and whether this query
wants DO and CD - both forced on when validating. Nothing else of the client's
goes out but its key tags on a DNSKEY question, so two queries for one key reach
the upstream as one message bar the ID and those tags, and the upstream's answer,
or its failure, is about the question rather than about one client's spelling of
it. That is what the cache already assumes when it hands one client's answer to
another, and what lets a follower share its leader's outcome (`inflight.odin`),
which for a different set of key tags is a NOERROR or NXDOMAIN with the cache
on, and nothing with it off.

The key tags (RFC 8145 section 4.2.2): this server's own (`signalled_key_tags`)
and, beside them, the client's `edns-key-tag` lists, which section 4.2.2.1 asks
a validating server to forward and section 4.2.2.2 asks one that does not
validate to copy. `upstream_query` shapes them.

What is dropped: the client's other EDNS options - its cookie, a shared secret
with this server that an upstream would answer BADCOOKIE to (RFC 7873 section
5.2); its client-subnet option, which RFC 7871 section 7.5 forbids forwarding
without the per-network caching of section 7.3 that this server's key does not
have; its keepalive request, which RFC 7828 section 3.2.1 forbids on UDP and
which is about the client's own connection anyway - and every other option,
whose reply `normalise_client_opt` takes back out on the way to the client in
any case. Its header bits, which `settle_header` overwrites in the answer:
AD stays clear, as RFC 6840 section 5.7 reads it in a query as a request for an
AD bit this server never reads. Its extended-rcode byte, which RFC 6891
section 6.1.3 requires to be zero. Any record outside the question, and any
bytes past the last.

And its payload size, for this server's own: RFC 6891 section 6.2.5 makes the
field a statement by the sender, and the sender here is elodin. A client's 65000
would otherwise choose a fragmented reply arriving here, the precondition of
fragment poisoning, and a client's zero a TC=1 and a TCP retry for every answer
over 512 bytes. A client that asked without EDNS, or with a smaller figure, is
asked for with `UPSTREAM_UDP_SIZE` too, as Unbound and BIND do: the answer is
fitted to the client afterwards by `match_client_opt`, as a cached one is, so
asking for less only costs a TCP retry upstream.
*/
@(private)
shape_forwarded :: proc(st: ^Query_State) -> bool {
	client: []dns.EDNS_Option
	// The switch is also what keeps the option off an upstream that answers it
	// FORMERR, whose ever it is.
	if opt, has_opt := dns.find_opt(st.msg); has_opt && live(st.s).cfg.dnssec.trust_anchor_signaling {
		if rdata, is_opt := opt.data.(dns.Rdata_OPT); is_opt {
			client = rdata.options
		}
	}
	wire, built := upstream_query(
		st.q,
		// RFC 4035 section 3.2.1: a security-aware resolver "MUST set the DO bit
		// when sending requests, regardless of the state of the DO bit in the
		// initiating request", validating this one or not (CD, a route).
		live(st.s).validator != nil || dns.edns_do(st.msg),
		st.validating || st.msg.flags.cd,
		st.allocator,
		key_tags = signalled_key_tags(st.s, st.q.name, st.q.type),
		client_options = client,
	)
	if !built {
		// The question decoded, so its encoding failing is not a shape a client
		// can send; failing closed rather than forwarding its bytes as they stand.
		// A detached refresh reports `unanswered` instead, as in `judge_reply`.
		out, ok := dns.error_response(st.query, st.msg, .Serv_Fail, st.allocator, st.limit)
		if st.refresh {
			st.unanswered = true
		} else {
			count_answer(&st.s.stats.failed)
			log_query(st.s, st.client, st.proto, st.q, .Failed, "query", st.started)
		}
		return answered(st, out, .Failed, ok)
	}
	st.forwarded = wire
	return false
}

/*
A query this server sends upstream: `q`, RD set, a fresh transaction ID (RFC
5452 section 9.2), and one OPT record at `UPSTREAM_UDP_SIZE` carrying no option
but `edns-key-tag` ones - the upstream cookie and the padding are put on by
`src/upstream`. The name is folded to lower case as the cache key is, so the
bytes depend on the key and, for a DNSKEY question alone, the client's key tags;
the answer's question is put back in the client's case before it goes out
(`dns.copy_question_case`). Which `edns-key-tag` options go on is
`key_tag_options`' to say.
*/
@(private)
upstream_query :: proc(
	q: dns.Question,
	dnssec_ok, checking_disabled: bool,
	allocator: mem.Allocator,
	key_tags: []u16 = nil,
	// The client's EDNS options, of which only `edns-key-tag` ones are read.
	client_options: []dns.EDNS_Option = nil,
) -> (
	wire: []u8,
	ok: bool,
) {
	question := [1]dns.Question{q}
	folded, ferr := dns.name_fold(q.name, allocator)
	if ferr != nil {
		return nil, false
	}
	question[0].name = folded
	additional := [1]dns.Record{dns.make_opt(UPSTREAM_UDP_SIZE, dnssec_ok)}
	tags: [dnssec.MAX_KEY_TAGS * 2]u8
	options: [KEY_TAG_OPTIONS]dns.EDNS_Option
	if count := key_tag_options(q.type, key_tags, client_options, &tags, &options); count > 0 {
		additional[0].data = dns.Rdata_OPT{options = options[:count]}
	}
	m := dns.Message {
		id         = dns.random_id(),
		question   = question[:],
		additional = additional[:],
	}
	m.flags.rd = true
	m.flags.cd = checking_disabled
	encoded, _, err := dns.encode_message(m, allocator)
	if err != .None {
		return nil, false
	}
	return encoded, true
}

// The most `edns-key-tag` options `key_tag_options` writes: this server's list,
// and the client's, each holding a tag at least of their `dnssec.MAX_KEY_TAGS`.
@(private = "file")
KEY_TAG_OPTIONS :: 1 + dnssec.MAX_KEY_TAGS

/*
The `edns-key-tag` options (RFC 8145 section 4) a `type` question goes upstream
with, written to `options`, and how many: `key_tags` in one when there are any,
its bytes in `tags`, then, for a DNSKEY question, each of `client_options` that
is a list of one or more whole two-byte tags (section 4.1), not the same set as
`key_tags` and not one the client sent before, in an option of its own (section
4.2.2.1). Each list is cut to `dnssec.MAX_KEY_TAGS`, and the client's lists to
that many between them, the limit section 4.2.2.1 recommends. The client's
options are sliced, not copied.
*/
@(private = "file")
key_tag_options :: proc(
	type: dns.Type,
	key_tags: []u16,
	client_options: []dns.EDNS_Option,
	tags: ^[dnssec.MAX_KEY_TAGS * 2]u8,
	options: ^[KEY_TAG_OPTIONS]dns.EDNS_Option,
) -> (
	count: int,
) {
	own := key_tags[:min(len(key_tags), dnssec.MAX_KEY_TAGS)]
	if len(own) > 0 {
		for tag, i in own {
			dns.put_be16(tags[:], 2 * i, tag)
		}
		options[0] = {code = u16(dns.EDNS_Option_Code.Key_Tag), data = tags[:2 * len(own)]}
		count = 1
	}
	// Section 4.2: a client MUST NOT send the option on any other type.
	budget := dnssec.MAX_KEY_TAGS if type == .DNSKEY else 0
	for o in client_options {
		if budget == 0 {
			break
		}
		n := len(o.data) / 2
		if o.code != u16(dns.EDNS_Option_Code.Key_Tag) || n == 0 || len(o.data) % 2 != 0 || same_key_tags(o.data, own) {
			continue
		}
		if repeated(o.data, options[1 if len(own) > 0 else 0:count]) {
			continue
		}
		take := min(n, budget)
		options[count] = {code = o.code, data = o.data[:2 * take]}
		count += 1
		budget -= take
	}
	return count
}

// Whether `data` is the data of one of `taken`.
@(private = "file")
repeated :: proc(data: []u8, taken: []dns.EDNS_Option) -> bool {
	for o in taken {
		if slice.equal(o.data, data) {
			return true
		}
	}
	return false
}

// Whether `data`, an `edns-key-tag` option's two-byte tags, holds the tags of
// `own` and no others, in any order.
@(private = "file")
same_key_tags :: proc(data: []u8, own: []u16) -> bool {
	if len(data) != 2 * len(own) {
		return false
	}
	holds :: proc(data: []u8, tag: u16) -> bool {
		for i := 0; i < len(data); i += 2 {
			if dns.be16(data, i) == tag {
				return true
			}
		}
		return false
	}
	for i := 0; i < len(data); i += 2 {
		if !slice.contains(own, dns.be16(data, i)) {
			return false
		}
	}
	for tag in own {
		if !holds(data, tag) {
			return false
		}
	}
	return true
}

/*
Starts the question's upstream deadline and joins the flight for its key, which
either makes this query the leader, in `st.flight`, or hands it what the leader
landed with. See `inflight.odin`.
*/
@(private)
join_flight :: proc(st: ^Query_State) -> bool {
	/*
	One upstream exchange for every identical question in flight at once, which
	`inflight.odin` argues. Not for a detached refresh, which `refresh.odin`
	already runs one to a key.

	Here, where the outgoing message has taken its final shape, because what a
	follower may be handed turns on whether its message and the leader's are the
	same bytes.

	The question's upstream deadline starts here, at its first exchange - its
	own, or the leader's it waits on, which it is as much as the leader is - so
	a follower that forwards after the leader landed with nothing it could use
	asks with what that wait left of it, not with a fresh one. Every upstream
	call after this spends it (issue #439): the forward, both groups of a routed
	apex `DS`, and every lookup of the chain walk. Local, because nothing else
	forwards for this question: a rewrite alias's target is chased, and returns,
	before this point is reached, so its nested call starts its own. See
	`question_span`.
	*/
	st.span = question_span(st.s, st.q.name, st.q.type)
	st.deadline = time.tick_add(loop.tick_now(), st.span)
	if !st.refresh {
		ceiling := follower_ceiling(st.s)
		/*
		Round once more when the leader's stored verdict is gone by the time this
		follower reads it - evicted from a cache at its bounds, or expired - so the
		followers it leaves behind lead and follow the next exchange between
		them rather than each forwarding on its own (issue #428). Once only: a
		second leader's verdict gone as fast is a cache that holds nothing, and
		this query forwards as any miss would.
		*/
		for rejoined := false; ; rejoined = true {
			/*
			Going round, the deadline starts again, here before the join as the
			first one was: the leader it waited on did land with something it
			could use, which the cache then lost, and what that wait left may be
			nothing. Kept, a follower that leads the next exchange would ask
			nobody and hand its followers that failure, and one that follows
			would hold its patience against a leader that may have joined the
			first flight after it.
			*/
			if rejoined {
				st.deadline = time.tick_add(loop.tick_now(), st.span)
			}
			joined, counted := flight_join(st.s, st.key, &st.own_flight, st.pool == .Shared, ceiling)
			if joined == &st.own_flight {
				st.flight = joined
				st.flight.forwarded = st.forwarded
			} else if joined != nil {
				patience := flight_patience(st.deadline, st.span)
				landed_with, _, same := flight_follow(st.s, joined, patience, st.allocator, counted, st.forwarded)
				// A NOERROR or NXDOMAIN is shared as the cache shares it - so not with
				// the cache off, where nothing is shared between two messages - and any
				// other rcode may be about the leader's own bytes, unless they were these.
				if landed_with.answer != nil {
					rcode := dns.peek_rcode(landed_with.answer)
					if same || (live(st.s).cfg.cache.enabled && (rcode == .No_Error || rcode == .NX_Domain)) {
						shared := Cached_Answer {
							wire      = landed_with.answer,
							ede       = landed_with.ede,
							coalesced = true,
						}
						return answered(st, serve_from_cache(st, shared))
					}
				}
				/*
				The upstream gave the leader nothing after every attempt, and would
				give this query the same - its message is the same bytes - so the
				failure branch in `judge_reply`, without the wait.
				*/
				if landed_with.failed && same {
					sync.atomic_add(&st.s.stats.coalesced, 1)
					return answered(st, upstream_failed(st, "upstream-coalesced"))
				}
				/*
				The leader stored a verdict, which the cache now answers with: a
				cloaking refusal under the question's own key, which `serve_from_cache`
				refuses from the entry - against the rule sets as they stand after the
				wait, so a reload during it re-walks the chain - or a Bogus one, or
				a refusal over the name budget, under its own key. Evicted or
				expired already, and this query goes round to the table again,
				above - or, the second time, forwards on its own.
				*/
				#partial switch landed_with.stored {
				case .Cloak:
					stored, found := stored_answer(st.s, st.key, rules_generation(st.s), st.allocator, fit = st.limit)
					if found && stored.stale {
						// Expired already: the fallback for this query's own forward.
						st.stale_hit = stored
					} else if found {
						// Counted here only where the entry is refused or unreadable:
						// served, `serve_from_cache` counts it as the coalesced answer
						// its log line then says it is.
						stored.coalesced = true
						out, served, built := serve_from_cache(st, stored)
						if served != .Cached {
							sync.atomic_add(&st.s.stats.coalesced, 1)
						}
						return answered(st, out, served, built)
					}
				case .Bogus, .Over_Budget:
					// Not gated on `validating`: the leader reached this verdict for
					// the same key, and a reload that has since turned this query's
					// validation off is no reason to forward what was just refused.
					kind := cache.Key_Kind.Bogus if landed_with.stored == .Bogus else .Over_Budget
					key := st.verdict_key if kind == .Bogus else st.over_budget_key
					if remembered, found := stored_verdict(st.s, key, st.allocator); found {
						sync.atomic_add(&st.s.stats.coalesced, 1)
						if kind == .Over_Budget {
							return serve_over_budget(st, remembered)
						}
						return answered(st, serve_verdict(st.s, remembered, kind, st.query, st.msg, st.q, st.proto, st.client, st.started))
					}
				}
				if landed_with.stored != .None && !rejoined {
					continue
				}
			}
			break
		}
	}
	return false
}

/*
The exchange itself, down the zone's route, with the apex `DS` carve-out's
second and third exchanges. Leaves the reply in `st.resp`, or its failure in
`st.uerr`; never answers on its own.
*/
@(private)
exchange_upstream :: proc(st: ^Query_State) {
	/*
	Down the zone's own route when it has one, and to the default group when it
	does not. The client's question is the only thing that follows a route: the
	chain lookups the validator makes go to the default group whatever the name,
	which `validator_query` explains.

	The type goes with the name for one question the client asks that does not
	follow the route either - a `DS` at the route's own apex, which only the
	zone's parent can prove and which `route_group` sends there.
	*/
	asked := route_group(st.s, st.q.name, st.q.type)
	/*
	And the zone's own group beside it, which for that one question is not where
	the question just went.

	Both read once. `apex_ds_off_route` and `zone_route_group` each walk the whole
	route table, the skip below and the fallback under it both want the pair, and
	the answers cannot change between them - the request is pinned to one
	generation, and the route table is that generation's.

	`own` is only asked for when the carve-out fired: for every other question
	`route_group` has already returned the zone's own group, so the two are the
	same group and `own != asked` is false wherever it is tested below.
	*/
	apex_ds := apex_ds_off_route(st.s, st.q.name, st.q.type)
	own := zone_route_group(st.s, st.q.name) if apex_ds else asked
	/*
	Unless that group is parked, in which case the apex `DS` skips it.

	`group_reachable` argues it: a group whose every upstream sits in its failure
	cooldown still costs its budget of two timeouts before returning, so
	with the default five-second timeout an upstream that has gone away is ten
	seconds of waiting before the route is asked in its place. A validating stub
	gives up in two to five, so the deployment the carve-out protects - an
	internal authority behind a poor path out - would see the zone fail anyway,
	having waited on an upstream this server already knew was down. The route is
	where the question lands once the wait is over; this is only not waiting.

	The parent is then not asked at all, so nothing established what the public
	tree says about this delegation and the route's answer stands in for a fact
	nobody checked. `unproven_apex_ds` carries that down to the store, which is
	where it matters; the cooldown is ten seconds and a cache entry is minutes.

	Only when the route can actually answer in its place, which is the whole
	argument for skipping. A route group in its own cooldown has nothing to offer
	the question, and `resolve_sequential` gives a parked server one honest try in
	its second round - so skipping a parked parent for a parked route throws away
	the parent's own second-round attempt, which is the one that would have
	fetched the proof if the path out had come back inside the ten seconds, and
	guarantees the SERVFAIL it was trying to avert. With both parked the wait is
	spent either way; this only chooses not to spend it on a group whose answer is
	already covered.
	*/
	/*
	The parent's group when the memory below is what sent this question to the
	route, and nil in every other arrangement.

	Held because that arrangement is the one that passes over a group which is
	*not* parked. Three consecutive failures is what parks one, and the skip
	above waits for them; the memory stands on a single reply that settled
	nothing, which an upstream can produce while answering everything else
	perfectly well. So a route that then cannot answer has to be able to reach
	past it, and the group to reach for is this one. See the fallback below the
	exchange.
	*/
	memoised_parent: ^upstream.Group
	if apex_ds && own != asked && group_reachable(own) {
		/*
		Or when the parent's group was asked this same question inside the last
		cooldown and settled nothing, which is the other way this wait is known
		to be wasted before it is spent. `Apex_Memo` argues it: a group that is
		answering REFUSED to every `DS` never accrues a failure and so is never
		parked, and a group behind a blackholed uplink is unparked again every
		ten seconds however many times it has failed, so `group_reachable` alone
		leaves both of those paid for by every query. What the memory changes is
		which group is asked first, not what the client is told: the route
		answers either way, `unproven_apex_ds` keeps that answer out of the cache
		exactly as it does above, and where the route cannot answer at all the
		parent is asked after all.
		*/
		if !group_reachable(asked) {
			logx.debugf("query DS %s: the parent's group is parked, asking the route instead", st.q.name)
			asked = own
			st.unproven_apex_ds = true
		} else if apex_ds_memo_applies(st.s, st.q.name) {
			logx.debugf(
				"query DS %s: the parent's group settled nothing for this apex inside the last cooldown, asking the route instead",
				st.q.name,
			)
			memoised_parent = asked
			asked = own
			st.unproven_apex_ds = true
		}
	}
	// `parent_answers_apex_ds` over the parent's reply, read by the sweep that
	// fetched it.
	parent_proved, parent_settled: bool
	if apex_ds && own != asked {
		/*
		The parent's group is asked the way `validator_query` asks the lookups
		this server makes on its own account, and for the reason the reading
		below gives: for a question about a delegation only NOERROR and NXDOMAIN
		say anything, so a member that hands back SERVFAIL or REFUSED has not
		answered and the group's other members are asked before the route is.

		`resolve` alone would leave a group whose members disagree about the
		zone - one publishing the proof beside a CPE resolver that mangles every
		`DS` it meets - answering from whichever one it happens to reach: the
		parent's proof on one query and the route's own unsigned NODATA on the
		next, which is the cache flap `routes.odin` describes. The proof returns
		from the first exchange and none of the sweep runs, so `home.arpa.`'s
		NODATA costs no more than one exchange.

		The route's own exchange below stays on `resolve_readable`, as the
		ordinary path does: whatever it says is the client's answer, rcode and
		all, which is the ordinary reading of a client's question and the one
		this carve-out departs from only for the parent. What that procedure
		insists on is less than a verdict about the name: that the client can
		read the rcode it is given - see the guard below the exchanges - and
		that the rcode is not one of the two which say nothing about the name at
		all, SERVFAIL and REFUSED, where another member of the group is asked
		instead (issue #309) - as it is past a referral (issue #410).

		And past an answerable reply that is not the proof, which is
		`resolve_apex_ds_parent`'s business: a member's NXDOMAIN does not say
		the member beside it has no proof to give (issue #245).
		*/
		st.resp, st.winner, st.uerr, parent_proved, parent_settled = resolve_apex_ds_parent(asked, st.forwarded, st.q.name, st.spent, live(st.s).cfg.dnssec.max_nsec3_iterations, st.allocator, &st.deadline)
	} else {
		st.resp, st.winner, st.uerr = upstream.resolve_readable(asked, st.forwarded, st.allocator, &st.deadline)
	}
	/*
	And back on the route unless the parent answered the one thing the parent was
	asked for: that this delegation carries no DS.

	`parent_answers_apex_ds` is the test and `apex_ds_off_route` argues it. A
	NODATA is `home.arpa.`'s answer from `arpa.`, it is RFC 8375 section 4 item
	4.B's whole subject, and it is the only thing the parent can tell a
	validating client that the route cannot. An NXDOMAIN, a `DS` RRset, a NOERROR
	carrying something that is neither, a NODATA whose NSEC or NSEC3 shows a name
	the parent holds rather than delegates, an undecodable reply and no reply at
	all are each the route's to answer instead - a zone nothing public delegates,
	a signed zone whose internal view is another view, and an outage out there
	that must not take the chain out from under a zone that is answering
	perfectly well.

	A reply that says nothing about the name - SERVFAIL, REFUSED - is read the
	same way as no reply at all, which is where this parts company with how an
	ordinary client question is answered. `parent_answers_apex_ds` sets out why:
	the rcode of a question about a delegation says nothing about the delegation
	unless it is NOERROR or NXDOMAIN, so an upstream's ACL must not take an
	internal zone down with it. The parent's rcode is not passed on at all: where
	the route cannot be reached either, the query is a SERVFAIL - or an expired
	entry, where `serve_stale` kept one - rather than whatever the parent said,
	which is argued beside the second exchange below.

	Only when the two groups differ, as well. A route may list a zone and its
	parent together, and then `route_group` has already sent this question to the
	route's own group: asking it again puts the same question to the same servers
	for the same answer, and what came back is the route's own word rather than
	an outside claim about it. Pointer equality, so what it catches is one entry
	covering both - two entries naming the same servers are two `Group` values
	and this does not see through them, which costs that operator one wasted
	exchange and nothing else.

	`forwarded` is safe to send twice: `attach_cookie` builds each upstream's
	copy in its own buffer, so nothing about the first exchange is left in this
	one. The transaction ID is drawn again all the same, the second exchange
	being a new one on the wire, and the client's own ID goes back on below.
	*/
	if apex_ds && own != asked {
		/*
		`settled` is the second half of the same reading, and it decides only
		whether the route's answer is kept: see the store below.
		*/
		proved, settled := parent_proved, parent_settled
		/*
		And what it managed to say is remembered, for the next query rather than
		for this one. Settled or not is the whole of it - no answer is kept, and
		the memory only decides whether the next client's apex `DS` waits on this
		group again inside the cooldown. See `Apex_Memo`.
		*/
		remember_apex_ds_parent(st.s, st.q.name, st.uerr == .None, settled)
		if !proved {
			/*
			Two lines rather than one with both fields, because there is no
			rcode to name when nothing arrived: printing the zero value beside
			the error would read as the parent having answered NOERROR, which is
			the one thing this branch has established it did not.
			*/
			if st.uerr == .None {
				logx.debugf(
					"query DS %s: the parent's group answered %s%s rather than proving the delegation carries no DS, so the route is asked instead",
					st.q.name,
					rcode_text(dns.peek_rcode(st.resp)),
					" (a referral)" if logx.enabled(.Debug) && dns.peek_referral(st.resp) else "",
				)
			} else {
				logx.debugf(
					"query DS %s: the parent's group did not answer (%v), so the route is asked instead",
					st.q.name,
					st.uerr,
				)
			}
			dns.set_id_in_place(st.forwarded, dns.random_id())
			again, second, aerr := upstream.resolve_readable(own, st.forwarded, st.allocator, &st.deadline)
			/*
			And the route's answer is the only one that can be served from here.

			What the parent said is not the proof - that is how this branch was
			reached - so it is not an answer to the question that was asked, and
			handing it to the client for want of anything better is the failure
			the rule above refuses. For the headline deployment it would be a
			*signed* NXDOMAIN over a zone whose own authority may have answered a
			millisecond later, and the cache that does the damage is the client's
			rather than this server's: the client keeps that proof for the
			parent's negative TTL, and one implementing RFC 8020 reads it as
			covering every name under the apex. Suppressing our own store, which
			is the alternative to this branch, does not reach any of that.
			The store is withheld anyway in the other arrangement - the route
			did answer, and what it said stands in for a fact nobody
			established - but that is a question about the next client rather
			than about which reply this one gets.

			So the route's failure becomes the query's, and the error path below
			turns it into stale-if-there-is-any and SERVFAIL otherwise. SERVFAIL
			says what is true - the delegation could not be established - and no
			validator caches it as a proof of anything, so the zone comes back
			the moment its authority does.
			*/
			if aerr == .None {
				st.resp, st.winner, st.uerr = again, second, .None
				/*
				And whether that answer is one to keep turns on what the parent
				managed to say, not on the route having answered. See the store.
				*/
				st.unproven_apex_ds = !settled
			} else {
				logx.debugf(
					"query DS %s: the route %s (%v); the delegation is unestablished",
					st.q.name,
					"was not asked, the query's deadline having passed" if aerr == .Deadline else "did not answer either",
					aerr,
				)
				st.uerr = aerr
			}
		}
	}
	/*
	And the parent is asked after all when the route the memory chose could not
	answer at all.

	The memory is of a wait worth saving, not of a group worth giving up on:
	what wrote it is one reply that settled nothing, and an upstream that
	SERVFAILs a `DS` it does not like, or loses one datagram, is not an upstream
	that has stopped answering - three consecutive failures would be, and that
	is the parked-group skip above, which reaches past nothing because there is
	nothing left to reach. Here there is. Without this, one unsettled reply
	would turn the next ten seconds of a route's own outage into SERVFAIL for a
	zone whose parent had recovered and was holding the proof - which is issue
	#227's failure, arriving through the saving meant to prevent it.

	Where the route did not answer what the memory bet it would: a NODATA at the
	apex, the unsigned twin of the proof and the answer the parent's own silence
	would have left this client with. `parent_answers_apex_ds` is the test, read
	over the route's reply rather than the parent's, because the question it
	answers is the same one - is this the statement that the delegation carries
	no DS - and only the signatures beside it differ.

	Everything else fails it, and each for a reason that is the parent's to
	settle rather than the route's. A reply that never came. A SERVFAIL or a
	REFUSED, which `resolve_readable` hands back once no other member of the
	route's group could do better - the rcode is the client's answer, which is
	the ordinary reading of a client's question and the right one when the route
	was asked second, but an internal authority that is up and failing must not
	stand as the answer while the parent holds the proof. An NXDOMAIN, a `DS`
	RRset, a NOERROR somebody rewrote, a NODATA beside the zone's own apex NSEC -
	SOA set, the child speaking for the parent's side of the cut, which RFC 6840
	section 4.4 rules out: each is a statement about this delegation
	that the parent, not the route, is the authority for, and the memory must not
	be what decides that the route's version of it is the one the client gets.

	Where the parent still settles nothing, the route's reply stands exactly as
	it would have after the wait - this changes which group is asked first, and
	not how either one is read.

	And only the proof is taken from it, on the same terms the first exchange
	takes it: an NXDOMAIN or a rewritten rcode is a statement this client is no
	better for being handed - `apex_ds_off_route` argues each - and the route's
	own failure standing is what the query is, which the error path below turns
	into stale-if-there-is-any and SERVFAIL otherwise. What the parent managed
	to say is written down either way, so a parent that has come back stops
	being skipped from here on.

	A fresh transaction ID for the same reason the second exchange draws one:
	each exchange is a new one on the wire (RFC 5452 section 9.2).

	On what the route left of the question's deadline (issue #439), like every
	exchange after the first. A route that has gone silent without yet parking
	spends all of it on its two rounds, and the parent is not reached: that is
	two queries, since each charges the route twice, after which the route is
	parked, the memory is passed over by the `group_reachable(own)` above, and
	the parent is asked first with the whole deadline. Those two queries go
	unanswered rather than answered at four timeouts, twenty seconds, long after
	the stub has left.
	*/
	if memoised_parent != nil {
		route_proved, _ := parent_answers_apex_ds(st.resp, st.q.name, st.uerr == .None, st.spent, live(st.s).cfg.dnssec.max_nsec3_iterations, st.allocator)
		if !route_proved {
			dns.set_id_in_place(st.forwarded, dns.random_id())
			again, second, perr, proved, settled := resolve_apex_ds_parent(memoised_parent, st.forwarded, st.q.name, st.spent, live(st.s).cfg.dnssec.max_nsec3_iterations, st.allocator, &st.deadline)
			remember_apex_ds_parent(st.s, st.q.name, perr == .None, settled)
			/*
			And whether what is served from here is kept turns on what the parent
			managed to say, exactly as it does when the parent is asked first: the
			route's reply standing in for an NXDOMAIN or a `DS` RRset is standing in
			for a fact about the public tree, which holds until the public tree
			changes, and standing in for nothing established is what the store
			refuses. Read once for both replies, the proof being `settled` too.
			*/
			st.unproven_apex_ds = !settled
			if proved {
				logx.debugf(
					"query DS %s: the route had no answer, and the parent proved the delegation carries no DS after all",
					st.q.name,
				)
				st.resp, st.winner, st.uerr = again, second, .None
			}
		}
	}
}

/*
The reply turned down before anything reads it: a failure or a referral, which
the stale fallback covers, and an rcode or an OPT record the client cannot read.
Puts the client's ID back on what passes.
*/
@(private)
judge_reply :: proc(st: ^Query_State) -> bool {
	/*
	And a referral is no answer at all (issue #410): a member that does not
	recurse for the name said who else to ask, and a client handed that reads
	NOERROR over an empty answer as "the name has no such record". The group
	has already asked every other member it could (`upstream.resolve_readable`),
	so what is left is the question failing - stale if there is anything, and
	SERVFAIL otherwise - the way it fails when nobody answers. dnsmasq and
	Unbound refuse a referral from a forwarder the same way.

	Here rather than beside the rcode guard below, so the refresh path and the
	stale fallback read it as the outage it is. See `dns.peek_referral`.
	*/
	referral := st.uerr == .None && dns.peek_referral(st.resp)
	/*
	Except a referral past a CNAME whose target this server sends somewhere
	else. Routes `corp.` and `lab.corp.` to two authorities, and the first
	answers `www.corp. CNAME host.lab.corp.` beside `lab.corp. NS`: that is all
	it holds, and a client that follows the CNAME asks `host.lab.corp.` of the
	second, which answers. Whether a group other than the one that referred
	can answer the target is not known here, so the reply is handed on as the
	upstream sent it (issue #451); where the target comes back to that same group - one
	lame member of the default group, the shape the issue is about - the
	group has already said it cannot, and the refusal stands.
	*/
	if referral {
		if target, aliased := dns.peek_alias_target(st.resp); aliased {
			back := route_group(st.s, target, st.q.type)
			if !slice.contains(back.servers, st.winner) {
				logx.debugf(
					"query %s %s from %s: upstream %s referred past a CNAME to %s, which is asked elsewhere; handing it on",
					dns.type_name(st.q.type),
					st.q.name,
					st.client,
					answering_upstream(st.winner),
					target,
				)
				referral = false
			}
		}
	}
	if referral {
		logx.debugf(
			"query %s %s from %s: upstream %s answered with a referral rather than recursing",
			dns.type_name(st.q.type),
			st.q.name,
			st.client,
			answering_upstream(st.winner),
		)
	} else if st.uerr != .None {
		/*
		The only line that says why a query answered `outcome=failed
		detail=upstream`, which names no cause of its own. Once a window per
		kind of error, with the number held back: which name fails is the
		client's to choose. The client only on the `debug` line; see
		`logx.gated_warnf_from`.

		Not for a detached refresh, which no client is waiting on: taking the
		window there would leave a client's own failure of the same kind as a
		`held=` count. The upstream's own line for the kind says it failed.
		*/
		if st.refresh {
			logx.debugf("refresh of %s %s failed: %v", dns.type_name(st.q.type), dns.name_trim_root(st.q.name), st.uerr)
		} else {
			logx.gated_warnf_from(&query_failed_reported[st.uerr], st.client, "query %s %s failed: %v", dns.type_name(st.q.type), dns.name_trim_root(st.q.name), st.uerr)
		}
	}
	// Not by setting `uerr`: every value it has names a transport failure, and
	// `.Not_Resolved` is an upstream hostname that would not resolve.
	if st.uerr != .None || referral {
		if st.flight != nil {
			st.flight.failed = true
		}
		/*
		The condition `cache.serve_stale` was always documented by: the refresh
		was attempted, and there is nothing to answer with but what expired.

		Only a failure to get an answer at all counts - a referral, above, being
		none. An upstream that answered SERVFAIL answered, and a response this
		server refused to hand on - because it did not validate - was refused
		deliberately; serving expired data instead of either would be reaching
		past a verdict rather than covering an outage. RFC 8767 section 5 leaves
		both open; neither is decided here.
		*/
		if st.refresh {
			/*
			Unless this call is the detached refresh, which holds nothing and
			has no client of its own. The request that started it is holding the
			expired entry and serves it itself, so saying so is the whole of
			what is left to do here - and the counter and the query-log line go
			with the answer that client actually gets, rather than being made
			twice for one query. See `refresh.odin`.

			The SERVFAIL below is still built: a waiter that is still there
			reads `unanswered` before it reads these bytes, and one that has
			already timed out throws them away with the rest of the refresh.
			*/
			st.unanswered = true
			out, built := dns.error_response(st.query, st.msg, .Serv_Fail, st.allocator, st.limit)
			return answered(st, out, .Failed, built)
		}
		return answered(st, upstream_failed(st, "referral" if referral else "upstream"))
	}

	/*
	And an rcode the client cannot read is not handed to it. See
	`unreadable_rcode_refusal`, which is also where the reading is argued.

	Above `set_id_in_place` and everything under it, because a response refused
	here is not one this server hands on in any form - so the validator does not
	read it, the blocking walk does not, and the cache never sees it. It reads
	`resp` rather than either exchange's own result, so the parent's reply and
	the route's second one are both covered, and so is a reply that arrives
	through a path this procedure grows later.
	*/
	if out, detail, refused, built := unreadable_rcode_refusal(
		st.s,
		st.query,
		st.msg,
		st.q,
		st.resp,
		st.winner,
		st.client,
		st.limit,
		st.allocator,
	); refused {
		log_query(st.s, st.client, st.proto, st.q, .Failed, detail, st.started)
		return answered(st, out, .Failed, built)
	}

	/*
	And an OPT record this server cannot account for is not handed on either: one
	outside the additional section, a second one, one owned by a name other than
	the root, or one whose options do not parse (`dns.peek_opt_unreadable`).
	`match_client_opt` edits the record `find_opt_span` finds and no other, so
	handed on, any other copy reaches a client that asked without EDNS, or goes
	beside the one minted for a client that asked with it - which RFC 6891
	section 6.1.1 forbids both ways - and a misowned one reaches the client
	still owned by the wrong name, which section 6.1.2 forbids. Issues #353 and
	#301.

	`upstream.resolve_insisting` has already asked the rest of the group past it,
	so SERVFAIL is what is true here, for the reason the rcode refusal above
	gives. Once a window per upstream at warn: the shape is one an upstream, or
	anyone who can write into its replies, chooses.
	*/
	if dns.peek_opt_unreadable(st.resp) {
		from := answering_upstream(st.winner)
		logx.gated_warnf_from(
			&st.winner.stray_opt if st.winner != nil else &unreadable_opt_reported,
			st.client,
			"upstream %s answered %s %s with an OPT record outside the additional section, a second one, one not owned by the root, or options that do not parse; answering SERVFAIL",
			from,
			dns.type_name(st.q.type),
			dns.name_trim_root(st.q.name),
		)
		count_answer(&st.s.stats.failed)
		log_query(st.s, st.client, st.proto, st.q, .Failed, fmt.tprintf("opt:%s", from), st.started)
		out, built := upstream_refusal(st.query, st.msg, "upstream OPT record malformed", st.limit, st.allocator)
		return answered(st, out, .Failed, built)
	}

	// The answer carries the ID we forwarded with, which is not the client's and
	// on a DoH upstream is zero, and the question in the lower case it was asked
	// in (`upstream_query`). The client is waiting on its own of both.
	dns.set_id_in_place(st.resp, st.msg.id)
	dns.copy_question_case(st.resp, st.query)
	return false
}

/*
The question fails with no response where this server ran out of memory: a
SERVFAIL built in a dry arena can trap in the encoder (#620). Counted and
logged as `shape_forwarded` counts and logs its own failure, `reason` naming
the step. A detached refresh counts and logs nothing: it reports `unanswered`,
and the client holding the entry is counted for the answer it gets, as
`judge_reply` has it.
*/
@(private)
answered_dry :: proc(st: ^Query_State, reason: string) -> bool {
	if st.refresh {
		st.unanswered = true
	} else {
		count_answer(&st.s.stats.failed)
		log_query(st.s, st.client, st.proto, st.q, .Failed, reason, st.started)
	}
	return answered(st, nil, .Failed, false)
}

/*
DNSSEC validation of the reply, when this query is validating. Answers only to
refuse a Bogus or Indeterminate one. A reply this server asked for with DO and
did not validate goes to a client that left DO clear without its DNSSEC records
(RFC 4035 section 3.2.1), as `present_response` does for a validated one.
*/
@(private)
validate_reply :: proc(st: ^Query_State) -> bool {
	if st.validating {
		result := dnssec.validate(
			live(st.s).validator,
			st.q.name,
			st.q.type,
			st.resp,
			loop.now(),
			st.allocator,
			pool = st.pool,
			spent = st.spent,
			deadline = &st.deadline,
		)
		#partial switch result.status {
		case .Bogus, .Indeterminate:
			/*
			The fact the validator carried: this verdict *is* the shedding, not
			merely a question that had a walk turned away somewhere.

			`Result.shed` is set only where the status and the reason agree on
			that, so a question shed in one place and failed for another
			allowance - a verification budget, an NSEC3 count over the ceiling -
			is not read as load shedding and logged with words its own reason
			contradicts. `Bogus` outranks `Indeterminate` besides, so a response
			holding both a shed walk and a proved forgery comes back as the
			forgery, is counted as one and logged as one.

			Proved is the word doing the work, and it is worth spelling out
			because the sentence reads stronger than it is. A set whose every
			signature was tried and failed is proved forged and stays `Bogus`
			however much else in the question was shed. A set holding one
			signature this server never looked at - its signer's walk turned
			away - is not proved anything: that signature might have been the
			genuine one, so `validate_rrset` answers `Indeterminate` for it and
			the question follows. Refusing to accuse on evidence we declined to
			gather is the point, not a gap in it.
			*/
			shed := result.shed && result.status == .Indeterminate
			/*
			Everything but what this server gave up on for itself is counted as
			`bogus`: its own shedding, and a reading it refused for its memory or
			the request's decode budget (`counts_as_bogus`).

			The counter's two readings are folded together here -
			see the note in `validate_rrset` - on the argument that the ones
			folded in are upstream failures, which nobody chooses. Shedding is
			chosen: a flood decides how often it happens, so leaving it in would
			let an attacker drive a series operators read as "somebody is forging
			answers" at whatever rate they like. `failed` still moves, because
			the query did, and `elodin_dnssec_queries_shed_total` is the series
			that says how often this was us.
			*/
			if counts_as_bogus(result) {
				sync.atomic_add(&st.s.stats.bogus, 1)
			}
			count_answer(&st.s.stats.failed)
			from := answering_upstream(st.winner)
			report_bogus(st.q, st.client, result, from, shed)
			out, built := dnssec_failure_response(st.msg, result, st.allocator, st.limit)
			if remember_bogus_verdict(st.s, st.verdict_key, st.msg, result, st.unproven_apex_ds, st.spent, st.allocator) &&
			   st.flight != nil {
				st.flight.stored = .Bogus
			}
			log_query(st.s, st.client, st.proto, st.q, .Failed, fmt.tprintf("dnssec:%s", from), st.started)
			return answered(st, out, .Failed, built)
		case .Secure:
			sync.atomic_add(&st.s.stats.secure, 1)
			st.proven = true
		}
		presented, built := present_response(st.resp, st.msg, st.q.type, result, st.spent, st.allocator)
		if !built {
			return answered_dry(st, "dnssec")
		}
		st.resp = presented
		st.answer_ede = ceiling_ede(result)
		st.ede = st.answer_ede
	} else if live(st.s).validator != nil && !dns.edns_do(st.msg) {
		// Held to the signatures first (RFC 4034 section 3.1.5), as
		// `finish_answer` holds a copy that keeps them: past the strip there
		// is nothing left to read the expiry from.
		if left, signed := dns.signatures_lapse(st.resp, u32(time.time_to_unix(loop.now()))); signed {
			dns.cap_ttls(st.resp, left)
		}
		// At full size, as `present_response` strips: this copy is the one the
		// cache keeps.
		st.resp = strip_dnssec_records(st.resp, st.msg, st.q.type, st.spent, st.allocator)
	}
	return false
}

/*
Whether a failed validation goes in `stats.bogus`: everything but what this
server chose for itself. Its own shedding, which a flood decides the rate of,
and a reading it refused on its own account - the request's decode budget, which
an attacker answering the chain expensively spends, or its memory - are both
`Indeterminate` with nothing proved, and folded in they would let either drive a
series operators read as "somebody is forging answers".
*/
@(private)
counts_as_bogus :: proc(result: dnssec.Result) -> bool {
	if result.status != .Indeterminate {
		return true
	}
	return !result.shed && !reading_refused_verdict(result)
}

/*
Turns an upstream NXDOMAIN into NODATA, in place, where a rewrite answers at or
below the name denied: the question's name, or the end of its CNAME chain (RFC
6604 section 2.1). That name exists (RFC 1034 section 3.1), and a name error for
it would have an RFC 8020 cache deny the rewrite's names below it as well. The
SOA stays, so the answer is NODATA as RFC 2308 section 2.2 shapes it.

A signed denial is left alone: an NSEC or NSEC3 record proves a name error,
which a validator downstream would hold against a NOERROR, and a denial this
server proved Secure is one even where its proofs were stripped and AD
cleared. So is a reply
whose chain cannot be followed to its end, or that is longer than
`dns.MAX_ALIAS_REFERRAL_RECORDS`, the bound `peek_referral` walks chains to.
*/
@(private)
nodata_over_rewrite :: proc(st: ^Query_State) {
	resp := st.resp
	flags, _ := dns.peek_flags(resp)
	if len(resp) < dns.HEADER_SIZE || flags.rcode != u8(dns.Rcode.NX_Domain) || len(live(st.s).cfg.rewrites) == 0 {
		return
	}
	if st.proven {
		return
	}
	if int(dns.be16(resp, 6)) > dns.MAX_ALIAS_REFERRAL_RECORDS {
		return
	}
	m, err := dns.decode_message(resp, st.allocator, st.spent)
	if err != .None {
		return
	}
	for rec in m.authority {
		if rec.type == .NSEC || rec.type == .NSEC3 {
			return
		}
	}
	name := st.q.name
	if len(m.answer) > 0 {
		_, target, aliased, unreadable := dns.alias_chain(resp)
		if unreadable || !aliased {
			return
		}
		// A chain that ends there has no CNAME on from its target: one that
		// does is a loop `alias_chain` ran its steps out in.
		for rec in m.answer {
			if rec.type == .CNAME && dns.name_equal_fold(rec.name, target) {
				return
			}
		}
		name = target
	}
	if rewrite_at_or_below(st.s, name) {
		flags.rcode = u8(dns.Rcode.No_Error)
		dns.put_flags(resp, flags)
	}
}

/*
The last of the answer path: the TTL bounds, the over-budget refusal, the
rebinding and cloaking checks, the store and the flight's landing. Always
answers.
*/
@(private)
finish_answer :: proc(st: ^Query_State) {
	/*
	The TTLs bounded once, here, so the client's copy and the entry's are the
	same bytes.

	The ceiling runs whatever the cache is doing. A TTL with the top bit set is
	read as unsigned and capped (RFC 8767 section 4), not zeroed. Doing it in
	`cache.put` alone would leave the forwarded copy carrying the upstream's
	figure to the client that caused the fetch, and with `cache.enabled: false`
	would leave every answer carrying it.

	The ceiling is the cache's `max_ttl`, and `dns.TTL_CAP` when there is no
	cache (`ttl_ceiling`). An
	answer forwarded on a miss is the same answer the next client is handed out
	of the entry it just filled, so bounding one and not the other would make
	the client that caused the fetch the one client the setting never reaches.
	This is the reading dnsmasq's `--max-ttl` has always had: the maximum TTL
	handed out to clients.

	`min_ttl` deliberately stays where it is, on the copies `cache.get` serves.
	A ceiling can only shorten what a client is told, which is safe wherever it
	is applied; the floor lengthens it, and it is honest on the way out of the
	cache because the entry really is being held that long. Applied here it
	would stretch the TTL of an answer that may not be kept at all - the cache
	can be off, and `put` refuses plenty of what it is handed.

	Above the decode below, not below it, so that `decoded` is a reading of the
	bytes as they now stand. The cache derives an entry's lifetime and its
	`redirects` flag from that decode while storing `resp` itself; bounding the
	wire afterwards would leave the two disagreeing about the same answer, with
	the entry outliving what its own bytes tell a client.

	Before the rebinding refusal, not after it. Running after would spare a walk
	of the answers the refusal turns back, which are replaced wholesale, and cost
	a second whole decode of the answers it does not. The refusal reads the same
	message the cache reads, the cache's reading has to be of the bytes as they
	now stand - the paragraph above - and so the one decode that serves both can
	only sit below this. `rebind.odin` reads addresses and not TTLs, so nothing
	either of them decides depends on the order.

	Best-effort, and it does not refuse. `dns.cap_ttls` bounds every record it
	can read and stops at the first it cannot, which for the malformed messages
	that actually arrive means the answer section is bounded and the junk that
	follows it is not. Refusing the whole message instead - SERVFAIL, the way
	`fit_response` fails on the size ceiling - would turn junk in an authority or
	additional section into a dead name whose answer section is perfectly good,
	which is the fail-closed-on-the-wrong-evidence the chain walk below spells
	out at length and settles the same way.

	What the ceiling gives up by not refusing is one forwarded copy of a message
	this server could not fully walk, with whatever TTLs sat past the point the
	walk stopped. Nothing is stored: `cache.put` scans with `scan_ttl_offsets`,
	which refuses what this walk stopped short on, so no entry pins the figure
	and no later client is served it.
	*/
	/*
	And no longer than the signatures the answer carries (RFC 4034 section
	3.1.5): the copy forwarded here is the one a client holds, and a validated
	answer is already held to this by `present_response` while one nothing
	validated - CD, or validation off - is held to it only here.
	*/
	// `signatures_lapse` reads no bound at all for a message that carries none.
	signed_left, signed := dns.signatures_lapse(st.resp, u32(time.time_to_unix(loop.now())))
	dns.cap_ttls(st.resp, min(cache.ttl_ceiling(live(st.s).answers), signed_left))
	// Above the decode, so the cache stores what the client is sent.
	nodata_over_rewrite(st)

	/*
	Decoded once for the things below that read it: the over-budget refusal
	reads why the whole message did not decode, the rebinding check looks through
	the answer section for private addresses, the chain walk reads that same
	section, and the cache reads the whole message. Decoding for each
	of them separately would be two or three full passes over every forwarded
	response, which is the one part of this that every query pays for.

	Skipped when none of them will run.

	The answer-section fallback is attempted only for the two readers that can
	use one. With the cache the only reader, a message that would not decode in
	full is not stored, and a second attempt at it buys nothing.
	*/
	checking_rebind := rebind_reads_answer(st.s, st.q)
	walking := live(st.s).cfg.blocking.enabled && st.s.filters != nil
	decoded: Decoded_Answer
	if live(st.s).cfg.cache.enabled || walking || checking_rebind {
		decoded = decode_answer(st.resp, walking || checking_rebind, st.spent, st.allocator)
	}
	// Above every reader, wherever the refusal is remembered; see `refuse_over_budget`.
	if decoded.full_err == .Name_Budget && live(st.s).cfg.cache.enabled && !st.unproven_apex_ds && remember_over_budget(st) {
		refuse_over_budget(st)
		return
	}

	/*
	Before the cache, not after it: an answer stored first is one every later
	client is served without this running again. See `rebind.odin`, and
	`test_a_refused_answer_is_not_cached`, which is what says so.

	Below the decode rather than above it, which is the same position in the
	order - nothing between here and the refusal stores anything or changes what
	the guard reads.

	A private address is the upstream's answer, refused rather than stored, so it
	replaces the expired copy as an answer `cache.put` refuses does (issue
	#419). What `put` would not read as an answer keeps it: one the guard could
	not read, a private address under an NXDOMAIN, which contradicts itself, a
	truncated reply (RFC 2181 section 9), one whose signatures have lapsed
	(RFC 4034 section 3.1.5) and an answer section with nothing at the question
	name (`cache.concerns_question`).
	*/
	if checking_rebind && refuse_rebound(st, decoded, lapsed = signed && signed_left == 0) {
		return
	}

	/*
	What the walk needs is the answer section, and only that.

	Which is why the decode above keeps a reading that stops there. Holding the
	walk to the whole-message standard the cache needs would turn one malformed
	record in an authority or additional section - sections the walk never looks
	at - into SERVFAIL for a name whose answer section is clean, and only while
	blocking is on. That would not be the check failing closed, it would be the
	check refusing an answer it has no opinion about.

	`walking` is asked again on the fallback because the reading is also made for
	the rebinding check above, which has a rule of its own about when a half-read
	message is enough. Taking it unguarded here would hand the walk a fallback it
	never asked for, and with blocking off would put `block_cloaked_answer` on a
	path it does not run on.
	*/
	walkable := decoded.full || (walking && decoded.partial)
	walk_answer: []dns.Record
	if walkable {
		walk_answer = decoded.msg.answer
	}

	/*
	An answer the walk was going to look at and cannot read is refused.

	The other reading - hand it to the client, it is the upstream's answer and
	not ours to withhold over our own reading of it - is a fair argument about an
	answer nobody was going to inspect, and the wrong one about an answer that is
	about to be checked. An answer section that does not
	decode is not walked, and serving what could not be walked is the same
	fail-open the `Unwalkable` verdict exists to refuse, reachable by writing one
	CNAME with a bad compression pointer or an RDLENGTH that runs off the end.
	The cloaked chain rides out in that same section, which a lenient stub parses
	perfectly well. `serve_from_cache` already refuses the stored equivalent; the
	two paths have to agree or the check is only as strong as whichever one an
	attacker picks.

	An allow rule on the question is honoured here as it is inside the walk. This
	gate sits above `block_cloaked_answer`, where that rule is otherwise read, so
	without asking for it the one escape hatch the blocking section documents
	would be the one hatch that did not open: an operator told to allowlist the
	name would find it refused anyway, under a detail that says unreadable rather
	than blocked.

	Gated on the walk actually being due. With blocking off there is nothing this
	would have checked, and refusing then would be this server withholding an
	answer over a parse it had no use for, which is where the other reading
	above holds.

	The cost is an upstream whose *answer sections* this decoder rejects becoming
	unresolvable rather than merely unfiltered, for the names it does that on.
	Every rejection is a name or a length that ran outside the message, which a
	client has to reject too, so the answer was not going to be usable; and the
	failure says so in the query log rather than passing something through
	unchecked.
	*/
	if walking && !walkable && filter.engine_walk(st.s.filters, st.q.name, st.q.type) != .Nothing {
		/*
		No stale fallback, deliberately.

		The rule for that is set out where the upstream fails, above: expired
		data covers an outage, and only a failure to get an answer at all counts
		as one. This is not an outage. The upstream answered, and this server
		refused what it said - the same shape as the DNSSEC verdict in
		`validate_reply`, which returns without reaching for `stale_hit` for the
		same reason. Serving
		expired data over a refusal reaches past a verdict rather than covering
		anything, and it tells the operator the wrong story besides: `detail=stale`
		and a climbing `elodin_cache_stale_total` say the upstream is down while
		it is answering perfectly well.
		*/
		count_answer(&st.s.stats.failed)
		out, built := dns.error_response(st.query, st.msg, .Serv_Fail, st.allocator, st.limit)
		log_query(st.s, st.client, st.proto, st.q, .Failed, "answer-unreadable", st.started)
		answered(st, out, .Failed, built)
		return
	}

	/*
	The answer is stored anyway, with the refusal stamped on it.

	Leaving it out would rest on the reasoning that an answer this server will
	not hand out is not one to keep a copy of. What that misses is which case it
	applies to: a cloaked name that is *not* already cached - the ordinary one,
	and the one an attacker arranges - would then cost an upstream round trip on
	every single query, forever, because nothing about the refusal would be
	remembered. A name blocked on the question costs none at all. So the cheapest
	name to serve would become one of the most expensive, and the memoisation
	built for the hit path would stop short of the case that needs it most.

	Storing it does not open a hole: the entry carries the verdict, so the
	hit path serves the refusal from it rather than the bytes, and it is walked
	again as soon as a reload moves the generation past its stamp. The bytes are
	kept only so that later walk has something to walk.

	Behind validation, because an answer that will not be served at all is not one
	to spend a list lookup on - and the order cannot change a verdict, since
	everything this can decide is to withhold an answer the validator was willing
	to pass.
	*/
	/*
	Settled here, above everything that might store these bytes, rather than
	beside one of the stores.

	`validating` is decided for every request, from the request - its CD bit,
	its class, the zone it asks about - and not from the entry, so nothing
	otherwise ties the AD bit an entry carries to whether that entry was ever
	validated. A later request that does validate reads the stored bit as a
	verdict of ours and hands the upstream's claim to a client under our name.

	Next to the ordinary store it would not cover the second store, below it, for
	an answer refused as cloaked: that entry would go in carrying the upstream's
	bit, and a reload that cleared the name later would serve it with the bit
	intact. One statement above both is what stops a third store being written
	without it.
	*/
	if !st.validating {
		set_ad_bit(st.resp, false)
	}

	if walkable && refuse_cloaked_answer(st, walk_answer, decoded) {
		return
	}

	/*
	`unproven_apex_ds` is an answer on this path that is served and not stored,
	and it is the routed apex `DS` above: the route answered in the
	parent's place, and no statement about the delegation was ever got out of the
	parent's group - no reply, a SERVFAIL or a REFUSED, a NOERROR whose answer
	section holds something that is not a DS, a reply that would not decode, or a
	group already parked when the question arrived.

	Storing it would memoise the outage into the failure the carve-out exists to
	prevent. `home.arpa.` is the case: the router the route points at answers its
	own apex `DS` with an unsigned NODATA, which is exactly the broken chain issue
	#227 is about, and kept here it is served to every validating client below for
	the router's own SOA figure capped by `cache.negative_ttl` - up to five minutes
	by default - with `arpa.` answering perfectly well the
	whole time and the proof one query away. The cause was one lost exchange or a
	ten-second cooldown; the consequence must not outlive it.

	Only that reading of it. A parent that answered NXDOMAIN, or with a `DS`
	RRset, said something about the public tree that holds until the public tree
	changes, so the route's answer for those zones is the answer and is kept like
	any other - `parent_answers_apex_ds` is where the two are told apart. The
	proof itself is the parent's own answer and is stored like any other.

	The same rule as the `Unreadable` verdict above and as `cache.put`'s own
	refusal of transient failures: the next query asks again, and the one that
	reaches a parent willing to speak stores what it said.
	*/
	if live(st.s).cfg.cache.enabled && decoded.full && !st.unproven_apex_ds {
		// `supersedes`: an answer that cannot be kept still replaces the
		// expired copy (issue #419); see `cache.put`.
		cache.put(live(st.s).answers, st.key, st.resp, decoded.msg, st.generation, ede = st.answer_ede, supersedes = st.stale_hit.serial)
	}
	/*
	What was just stored, or would have been, handed over and landed before
	`settle_header` below writes into it - each follower settles its own copy,
	and decides for itself whether the rcode is one it may take.
	*/
	if st.flight != nil {
		st.flight.answer, st.flight.ede = st.resp, st.answer_ede
		flight_land(st.s, st.flight)
		st.flight = nil
	}

	count_answer(&st.s.stats.forwarded)
	/*
	Handed back as the upstream sent it, over the client's limit if that is what
	it is: the OPT record is the upstream's until `match_client_opt` has settled
	it, and shrinking the answer to this client's datagram before then packs it
	against room for options that are about to be stripped. `handle_query` fits
	it once the record is this server's own, which is the one shape the encoder's
	reservation is right about. See `match_client_opt`.
	*/
	settle_header(st.resp, st.msg, st.validating)
	log_query(st.s, st.client, st.proto, st.q, .Forwarded, answering_upstream(st.winner), st.started)
	answered(st, st.resp, .Forwarded, true)
}

/*
Refuse the answer the rebinding guard will not pass on, saying so, and forget
the expired copy it replaces where it is an answer `cache.put` would have read;
false where the guard passes it. `lapsed` is an answer whose signatures have
lapsed.
*/
@(private)
refuse_rebound :: proc(st: ^Query_State, decoded: Decoded_Answer, lapsed: bool) -> bool {
	out, detail, blocked := rebind_refusal(st.s, st.msg, st.q, decoded, st.limit, st.allocator)
	if !blocked {
		return false
	}
	if detail == REBIND_UNREAD {
		log_query(st.s, st.client, st.proto, st.q, .Failed, detail, st.started)
		return answered(st, out, .Failed, len(out) > 0)
	}
	if detail == REBIND_PRIVATE &&
	   decoded.full &&
	   !decoded.msg.flags.tc &&
	   !lapsed &&
	   dns.rcode_of(decoded.msg) == .No_Error &&
	   cache.concerns_question(decoded.msg) {
		cache.forget(live(st.s).answers, st.key, st.stale_hit.serial)
	}
	log_query(st.s, st.client, st.proto, st.q, .Blocked, detail, st.started)
	return answered(st, out, .Blocked, true)
}

/*
Refuse an answer whose CNAME chain the block lists stop, `walk_answer` being the
records walked, and store the verdict where it is worth keeping; false where the
chain is clear.
*/
@(private)
refuse_cloaked_answer :: proc(st: ^Query_State, walk_answer: []dns.Record, decoded: Decoded_Answer) -> bool {
	out, verdict := block_cloaked_answer(
		st.s,
		walk_answer,
		st.msg,
		st.q,
		st.proto,
		st.client,
		st.limit,
		st.started,
		st.allocator,
	)
	if verdict == .Clear {
		return false
	}
	/*
	`decoded.full`, not whether the answer was walkable (`finish_answer`'s
	`walkable`). The two part company for an answer whose sections past the
	answer would not parse: the walk runs on the partial reading, and
	`decoded.msg` is then the answer section alone rather than the whole
	message these bytes hold.

	Storing from that puts an entry in whose account of itself came from
	sections that were never read. `cache.put` takes the decode as the
	description of the wire beside it - what the rcode means, whether
	the answer redirects, how long any of it is good for - and a reading
	that stopped after the answer section has no authority section, so a
	denial arrives with no SOA in it and is turned away, while an answer
	is kept on a reading of half of it. Nothing further on notices the
	disagreement: `scan_ttl_offsets` is far more forgiving than the
	decoder - it follows no compression pointers and bounds no name - so
	it succeeds on the real wire and the entry goes in looking sound.
	Add the refusal this particular store stamps on it and that reading
	is replayed on every hit until it expires, against bytes that say
	something else.

	So it is not cached at all in that case, and the next query for the
	name asks the upstream again.
	*/
	/*
	`Unreadable` is not stored. The verdicts
	`cloak_verdict_worth_keeping` keeps are stable properties of an
	answer somebody built - a name is on a list, a chain is past
	`MAX_CHAIN_NAMES` - and they are worth remembering, which is the
	whole argument for storing a refusal at all: without it the cheapest
	name to refuse becomes the most expensive one to serve.

	A record this decoder could not parse is not that. It is as likely to
	be an upstream or a middlebox having a bad day as an attack, which is
	the same reasoning that gives it SERVFAIL rather than the operator's
	block response - and memoising it takes that reasoning back. Stored,
	one malformed CNAME pins the name to SERVFAIL for up to
	`cache.max_ttl`, a day by default, with the upstream never asked
	again; a list reload does not release it either, because the re-walk
	reads the same stored bytes and reaches the same verdict. The name
	stays broken until the entry expires, for a record the upstream may
	have stopped sending within the minute.

	So it goes unstored and the next query asks again, which is what the
	whole-message version of this - `answer-unreadable` in `finish_answer` -
	already does.

	`unproven_apex_ds` is read here as well as at `finish_answer`'s store, and
	for the reason given there: an apex `DS` the route answered in the
	parent's place, with nothing established about the delegation, is
	served and not kept. A verdict stamped on those bytes is a verdict
	about an answer nobody checked, and the entry carrying it would
	answer the next client without the parent ever being asked again -
	which is the one thing that reading is meant to prevent. One apex per
	routed zone is also not the case the memoisation of verdicts was
	written for.
	*/
	if live(st.s).cfg.cache.enabled &&
	   decoded.full &&
	   !st.unproven_apex_ds &&
	   cloak_verdict_worth_keeping(verdict) {
		// `supersedes`: an answer refused here still replaces the
		// expired copy (issue #419); see `cache.put`.
		kept := cache.put(
			live(st.s).answers,
			st.key,
			st.resp,
			decoded.msg,
			st.generation,
			u8(verdict),
			ede = st.answer_ede,
			supersedes = st.stale_hit.serial,
		)
		if st.flight != nil && kept {
			st.flight.stored = .Cloak
		}
	}
	return answered(st, out, cloak_outcome(verdict), len(out) > 0)
}

/*
Which rule sets an answer is matched against, read only where both halves are on
- see where `answer_from_cache` first takes it.
*/
@(private)
rules_generation :: proc(s: ^Server) -> u64 {
	if live(s).cfg.cache.enabled && live(s).cfg.blocking.enabled && s.filters != nil {
		return filter.engine_generation(s.filters)
	}
	return 0
}

// The entry under `key`, fresh or expired, as the answer path reads it.
@(private)
stored_answer :: proc(
	s: ^Server,
	key: string,
	generation: u64,
	allocator: mem.Allocator,
	// Whether this caller starts the refresh `stored.prefetch` hands it; see
	// `cache.get`.
	prefetch := false,
	// The stale fallback being read for serving, which the query's own lookup
	// already counted; see `lend_stale`.
	lending := false,
	// The most bytes the answer can go out in; see `cache.get`.
	fit := 0,
) -> (
	stored: Cached_Answer,
	found: bool,
) {
	if !live(s).cfg.cache.enabled {
		return
	}
	/*
	No bytes for an expired entry unless they are being lent, nor for one
	`serve_from_cache` refuses from its flags; see `cache.get`. A copy lacking
	them is refused there whatever `cloak_refusal_stands` says by then.
	*/
	wire, hit, got := cache.get(
		live(s).answers,
		key,
		allocator,
		checked_against = generation,
		probe = lending,
		prefetch = prefetch,
		copy_stale = lending,
		copy_refused = !cloak_refusal_stands(s),
		fit = fit,
	)
	if !got {
		return
	}
	stored = Cached_Answer {
		wire    = wire,
		key     = key,
		stale   = hit.stale,
		recheck = hit.recheck,
		refused = hit.refused,
		ede     = hit.ede,
		serial   = hit.serial,
		checked  = generation,
		prefetch = hit.prefetch,
		signed_until = hit.signed_until,
		wire_len = hit.wire_len,
	}
	return stored, true
}

/*
The expired entry `stale_hit` stands for, copied now that it is to be served.

Read again rather than kept from the lookup, so the copy is taken only by a
query that serves it. What comes back is the entry as it stands: refreshed in
the meantime, it is the fresh answer; evicted or past `cache.deadline`, there is
no fallback, as there would have been none at the lookup. Matched against the
rule sets as they stand now, since the wait can outlast a list reload.
*/
@(private)
lend_stale :: proc(s: ^Server, stale_hit: Cached_Answer, allocator: mem.Allocator, fit := 0) -> (lent: Cached_Answer, found: bool) {
	if !stale_hit.stale {
		return
	}
	return stored_answer(s, stale_hit.key, rules_generation(s), allocator, lending = true, fit = fit)
}

// A live refusal under `key` (`verdict_key` or `over_budget_key`), looked up as
// a `probe` - see `answer_remembered_refusal`.
@(private)
stored_verdict :: proc(
	s: ^Server,
	key: string,
	allocator: mem.Allocator,
) -> (
	remembered: Cached_Answer,
	found: bool,
) {
	if !live(s).cfg.cache.enabled {
		return
	}
	wire, hit, got := cache.get(live(s).answers, key, allocator, probe = true)
	if !got || hit.stale {
		return
	}
	return Cached_Answer{wire = wire, key = key, serial = hit.serial}, true
}

// Whether a held copy's signatures, if it carries any, still verify now.
@(private)
stale_usable :: proc(hit: Cached_Answer) -> bool {
	return hit.signed_until == 0 || hit.signed_until > loop.moment_now()
}

/*
Whether this query may wait on an upstream, taking a place among the queries that
are if it may. `stop_waiting` gives the place back.

The bound is `upstream_wait_ceiling`, and it is what keeps a dead upstream from
taking the whole of `server.max_pending` (issue #623). Each query held on one
holds its place in flight for the upstream's whole budget - ten seconds with the
defaults - so without it about forty misses a second against a blackholed
upstream fill a 1 GiB box's bound, and from then on the readers shed cache hits
with the misses, though no hit needed the upstream. With it, a reserved quarter
of `max_pending` is never waiting on an upstream: it turns over as fast as the
cache answers, so hits keep being admitted whatever the upstream is doing.

Every wait is counted - leading an exchange, following a leader, walking the
chain, waiting on an expired entry's refresh - because each holds a place in
flight as long as the others do, and leaving any one out lets a flood shaped to
it fill the reservation. Queries in a connection's own place are not:
`max_connections` bounds those, and `max_pending` does not count them.
*/
@(private)
wait_on_upstream :: proc(st: ^Query_State) -> bool {
	if st.pool != .Shared {
		return true
	}
	if !upstream_wait_begin(st.s, upstream_wait_ceiling(st.s)) {
		return false
	}
	st.waiting = true
	return true
}

// The end of what `wait_on_upstream` began, if it took a place.
@(private)
stop_waiting :: proc(st: ^Query_State) {
	if st.waiting {
		st.waiting = false
		upstream_wait_end(st.s)
	}
}

/*
The answer for a query `wait_on_upstream` turned away: what an upstream that
cannot be reached produces, without the wait - the expired entry where
`serve_stale` kept one, SERVFAIL otherwise - since that is what this server is
for the moment as far as the query is concerned. RFC 8767 section 5 asks for the
stale answer rather than the wait, and BIND answers SERVFAIL past its own
`fetches-per-server` and `fetches-per-zone` quotas the same way.

Answered rather than dropped as `max_pending` drops: the query has been read,
parsed and admitted by now, so the client's retry would only cost the same again,
and the SERVFAIL is no larger than the query it answers.

A detached refresh reports `unanswered` instead, as `judge_reply` has it do: the
client holding the expired entry serves it.
*/
@(private)
upstream_busy :: proc(st: ^Query_State) {
	sync.atomic_add(&st.s.stats.upstream_shed, 1)
	report_upstream_busy(st)
	if st.refresh {
		st.unanswered = true
		out, built := dns.error_response(st.query, st.msg, .Serv_Fail, st.allocator, st.limit)
		answered(st, out, .Failed, built)
		return
	}
	answered(st, upstream_failed(st, "upstream-busy"))
}

@(private)
upstream_busy_reported: bool

/*
Once per process at `warn`, naming the setting, and at `debug` after that, for
the reason `report_shed` gives: how many there are is the flood's to decide.
`elodin_queries_upstream_shed_total` goes on counting.
*/
@(private)
report_upstream_busy :: proc(st: ^Query_State) {
	say, first := report_once(&upstream_busy_reported, logx.enabled(.Debug))
	if !say {
		return
	}
	if !first {
		logx.debugf(
			"query %s %s from %s: not sent upstream, the queries waiting on upstreams are at their limit",
			dns.type_name(st.q.type),
			dns.name_trim_root(st.q.name),
			st.client,
		)
		return
	}
	logx.warnf(
		"query %s %s from %s: not sent upstream, %d queries are already waiting on upstreams - all of server.max_pending (%d) but the quarter kept for answers that need none - so it was answered from the expired entry or SERVFAIL. Counted as elodin_queries_upstream_shed_total; further ones are logged at debug level",
		dns.type_name(st.q.type),
		dns.name_trim_root(st.q.name),
		st.client,
		upstream_wait_ceiling(st.s),
		live(st.s).cfg.server.max_pending,
	)
}

/*
No answer from the upstream at all: the expired entry if one is held, SERVFAIL
if not. Shared by the exchange that failed, the followers of one and the client
whose `stale_timeout` ran out.

The expired entry is copied here, after the wait, which can outlast its first
RRSIG: `cache.get` tells the copy no more than its signatures have left and
`cache.deadline` drops it once they have lapsed, and the copy is read against
them once more on the way out (RFC 4034 section 3.1.5).
*/
@(private)
upstream_failed :: proc(
	st: ^Query_State,
	// The query-log detail, which says whether this query asked at all.
	detail := "upstream",
) -> (
	[]u8,
	Outcome,
	bool,
) {
	if lent, found := lend_stale(st.s, st.stale_hit, st.allocator, fit = st.limit); found && stale_usable(lent) {
		return serve_from_cache(st, lent)
	}
	count_answer(&st.s.stats.failed)
	out, built := dns.error_response(st.query, st.msg, .Serv_Fail, st.allocator, st.limit)
	log_query(st.s, st.client, st.proto, st.q, .Failed, detail, st.started)
	return out, .Failed, built
}

/*
The forwarded response, decoded once for everything on this path that reads it.

They do not all want the same reading. The over-budget refusal reads why the
whole message did not decode (`full_err`). The cache stores the whole message, and will not store one it could not read in full. The chain walk
and the rebinding check read the answer section, and refusing what they were
about to check over a malformed record in a section neither of them looks at
would take down a name that resolves today - so when the whole message will not
decode they are offered `decode_through_answer`'s reading instead, which stops
after the answer section and is the most of the message a stub reads anyway.

`msg` holds whichever reading was got, and the two flags say which it is. Both
false is a response this server cannot read at all; what to do about that is each
reader's own decision, and they differ - the cache declines to store it, the walk
answers SERVFAIL for a name it was going to check, the rebinding guard refuses it
as unreadable.

Both errors are kept because the rebinding guard reports the one that stopped it,
and which of the two that is depends on how far it got. See `rebind_readable`.
*/
@(private)
Decoded_Answer :: struct {
	// The reading, whole or answer-section-only. The zero message when neither
	// flag below is set.
	msg:         dns.Message,
	// The whole message read.
	full:        bool,
	// The answer section alone, read because the whole message would not.
	// Never set together with `full`.
	partial:     bool,
	// What stopped the whole-message decode, and what stopped the shorter one.
	// `.None` where the decode was not attempted.
	full_err:    dns.Decode_Error,
	partial_err: dns.Decode_Error,
}

/*
Read the response as far as this query's readers need it.

`answer_section` says whether anything is going to read the answer section on its
own, which is the chain walk and the rebinding check. It is what decides whether
the shorter decode is worth attempting: with the cache the only reader there is
nothing to fall back to, since an entry is built out of the whole message or not
made at all.

Both readings expand the same message into the same arena, and each gets
`dns.NAME_BUDGET` to itself, so the names are bounded at twice that. What the
arena holds is more: each reading also builds its own record array and its own
RDATA copies, which are outside the budget and do not need to be in it - a
record is at least eleven wire bytes, so both are already a fixed multiple of
the message. Measured, a 64 KB reply built to spend the budget costs 2,031,200
bytes across the pair, against the 8,550,616 one reading of it reached before
there was a budget at all.

That is this procedure's figure and not the request's, and the request has one
of its own: `spent` is `handle_query`'s counter against
`dns.REQUEST_DECODE_BUDGET`, which every reading the request makes charges -
these two, `fit_response`'s when the answer passes the client's limit, and the
validator's one per chain step, up to `dnssec.MAX_LOOKUPS_PER_QUERY` of them.
Without it a request of thirty-five readings reached 24 MB of names, or 37 MB of
`string` headers out of one TXT record, or 19 MB of record arrays, depending on
which end of the expansion the sender chose. That is issue #354, and the counter
covers every byte the decoder takes rather than the names alone, because the
readings are what was unbounded and they carry all three.

One budget in place of the pair's two was the other way to do it and costs more
than it saves: a reply large enough for the first reading to spend most of the
per-reading name budget would lose the shorter reading as well, which is
refusing an answer this server had no opinion about, and that is the thing the
shorter reading exists to stop. So both bounds are kept, and the request's is
several times the reading's rather than equal to it - see
`dns.REQUEST_DECODE_BUDGET`.

A reading that finds the request's budget already spent is refused before it
takes anything at all, which is what keeps the record arrays of the readings
after it out of the arena as well.
*/
@(private)
decode_answer :: proc(
	resp: []u8,
	answer_section: bool,
	spent: ^int,
	allocator: mem.Allocator,
) -> (
	out: Decoded_Answer,
) {
	whole, err := dns.decode_message(resp, allocator, spent)
	if err == .None {
		out.msg, out.full = whole, true
		return out
	}
	out.full_err = err
	if !answer_section {
		return out
	}
	answer, answer_err := dns.decode_through_answer(resp, allocator, spent)
	if answer_err == .None {
		out.msg, out.partial = answer, true
	} else {
		out.partial_err = answer_err
	}
	return out
}

/*
The configured name of the upstream that answered, for the log.

`upstream.resolve` names a winner whenever it reports success, so `?` is a
default that should not be reachable rather than a state with a meaning of its
own - both callers are past the point where the absence of an answer has already
been handled. It is here rather than inline because the two of them have to
agree: the same server has to appear under the same name whether its answer was
served or refused, or counting the refusals against the servings does not work.
*/
@(private)
answering_upstream :: proc(u: ^upstream.Upstream) -> string {
	return u.spec.name if u != nil else "?"
}

// For a reply no upstream can be named for, which the per-upstream gate cannot
// hold; see `upstream.Upstream.unreadable`.
@(private)
unreadable_rcode_reported: logx.Gate

// The line about an upstream OPT record `judge_reply` refuses, for a reply
// no upstream can be named for; see `upstream.Upstream.stray_opt`.
@(private)
unreadable_opt_reported: logx.Gate

/*
What to call an rcode in a line a person reads.

`%v` on an `Rcode` prints Odin's `BAD ENUM VALUE` placeholder for every composed
value the enum does not name, which is all but eight of the 4080 an OPT record
can carry (RFC 6891 section 6.1.3) - and the byte those upper bits come out of is
one an on-path attacker writes, so it would pick a value that renders as the
placeholder and leave both the operator's line and the client's extended error
saying nothing. The number is what is true when the name is not known, and
`RCODE<n>` is the shape RFC 3597 gave the same problem for types and classes -
nothing standardises it for an rcode, so this follows the neighbouring
convention rather than a rule.
*/
@(private)
rcode_text :: proc(rcode: dns.Rcode) -> string {
	if name, known := dns.rcode_name(rcode); known {
		return name
	}
	return fmt.tprintf("RCODE%d", u16(rcode))
}

/*
An upstream reply whose rcode the client cannot read, answered SERVFAIL instead.

`dns.peek_rcode` composes twelve bits where a stub reads four (RFC 6891 section
6.1.3), so an extended rcode arrives at the client as a different rcode - and
where its low nibble is zero, as a plausible one. BADVERS is 16: forwarded as it
stands it reads as NOERROR over an empty answer section, which is a NODATA, so a
client asking for a TLSA record or an MTA-STS TXT is told the name has no such
record rather than that its resolver could not find out. That is #271's harm - a
downgrade out of one rewritten byte - reached without touching DNSSEC. `validate`
refuses the same shape too, but with `dnssec.enabled: false` it is not running
and nothing else catches it.

The group has already been asked by the time this reads the reply:
`upstream.resolve_readable` sweeps past a member whose rcode a client cannot
read, so a reply that reaches here is one no server in the group could better.
SERVFAIL is then what is true - this server could not get an answer it is able
to pass on - and a client handed one retries or fails closed, which is the
reading the forged byte was trying to avoid.

Not answered from a stale entry, for the reason the upstream failure path gives:
this is an answer that arrived and is being refused deliberately, the same as one
that did not validate, rather than a refresh that could not be made.

Counted as a failed query, which is what it is, and the upstream is named: a
server answering BADVERS to EDNS version 0 is misconfigured or being interfered
with, and either way the operator has one server to look at. The query log
carries that on every occurrence as `outcome=failed detail=rcode:<upstream>`.

The line about it is at warn once a window and at debug between, like the
AD-bit prune. Those eight bits are two bytes an
on-path attacker can write into any reply it can reach - the same reading the
sweep in `upstream.resolve_insisting` is written on - so a per-query warn would
let one decide how much this server writes to disk, in exactly the
`dnssec.enabled: false` deployments where the validator's own warn is not
running either.

Which is only sound because something else goes on counting: `unreadable_rcode`
climbs on every one of these in the stats line, and
`elodin_upstream_unreadable_rcode_total{upstream}` climbs beside it against the
server that sent the reply - so both what is happening and which member of the
group is doing it stay visible between the warns. The
reasoning is `conn_refused`'s, and so is the shape. `upstream.record_failure` is
deliberately not called: see `upstream.note_unreadable_rcode`.

The client is told as much as it asked to be told: RFC 8914 extended error 0
with the rcode named, the way the rebinding guard and the validator explain
their own refusals. A client that queried without EDNS has nowhere to put one
and gets the bare SERVFAIL.
*/
@(private)
unreadable_rcode_refusal :: proc(
	s: ^Server,
	query: []u8,
	msg: dns.Message,
	q: dns.Question,
	resp: []u8,
	winner: ^upstream.Upstream,
	client: string,
	limit: int,
	allocator: mem.Allocator,
) -> (
	out: []u8,
	detail: string,
	refused: bool,
	// Whether there was anything to build a SERVFAIL from, which is the
	// caller's `ok`: one that could not be encoded is not sent at all, the same
	// as on the upstream failure path.
	built: bool,
) {
	rcode := dns.peek_rcode(resp)
	if u16(rcode) <= 0xf {
		return nil, "", false, false
	}
	from := answering_upstream(winner)
	name := dns.name_trim_root(q.name)
	shown := rcode_text(rcode)
	logx.gated_warnf_from(
		&winner.unreadable if winner != nil else &unreadable_rcode_reported,
		client,
		"upstream %s answered %s for %s %s, which a client would read as another rcode; answering SERVFAIL",
		from,
		shown,
		dns.type_name(q.type),
		name,
	)
	count_answer(&s.stats.failed)
	sync.atomic_add(&s.stats.unreadable_rcode, 1)
	// And against the server that sent it, which is the half of the question
	// the total cannot answer between the warns.
	upstream.note_unreadable_rcode(winner)

	out, built = upstream_refusal(query, msg, fmt.tprintf("upstream rcode %s", shown), limit, allocator)
	return out, fmt.tprintf("rcode:%s", from), true, built
}

/*
The SERVFAIL that refuses an upstream's reply, explained by RFC 8914 extended
error 0 carrying `why` where the client has an OPT record to read it from.
*/
@(private)
upstream_refusal :: proc(
	query: []u8,
	msg: dns.Message,
	why: string,
	limit: int,
	allocator: mem.Allocator,
) -> (
	out: []u8,
	built: bool,
) {
	refusal := dns.make_response(msg, .Serv_Fail, allocator)
	attach_extended_error(&refusal, dns.EDE_OTHER, why, allocator)
	/*
	`truncated` as well as the error, and neither is live: what this pair says is
	that a refusal is only worth sending whole.

	The error is what catches a refusal with no room for its question -
	`encode_message` gives that one `.Buffer_Too_Small` and builds nothing, since
	a reply the client cannot match to anything it asked is not a reply. The flag
	catches what is left, and after the section split there is exactly one thing:
	an OPT record carrying the top bits of an rcode that could not be re-added
	behind a cut (see `dns.w_readd_opt`). A record dropped for size alone is left
	out quietly, TC being about answer and authority data (RFC 2181 section
	9), so a refusal too tight for its OPT record comes back from here without
	the extended error in it - the same explanation the fallback below also
	lacks, arrived at without a wasted round trip.

	Which cannot happen to this one: SERVFAIL is four bits and writes nothing
	into that TTL. Both conditions are here for the refusal built with a composed
	rcode that is not - the fallback below is what that wants, and the flag is
	what would send it there.

	Unreachable on size either way: `response_limit` floors at 512 bytes and the
	largest refusal this builds is about 330 - a 255-byte name's question, an OPT
	record and the error text.
	*/
	if encoded, truncated, enc_err := dns.encode_message(refusal, allocator, limit);
	   enc_err == .None && !truncated {
		return encoded, true
	}
	/*
	The explanation did not fit, or the message would not build. The refusal is
	the part the client cannot do without, so it goes out without the reason -
	and through `error_response`, which has the header-only fallback for a
	message that will not encode at all. `dnssec_failure_response` answers
	nothing in this case; there is no reason to be the stricter of the two about
	a SERVFAIL.
	*/
	return dns.error_response(query, msg, .Serv_Fail, allocator, limit)
}

/*
FORMERR for a question about a meta-type (see `dns.is_meta_type`), explained by
RFC 8914 extended error 30. Without room for the explanation, or where the
message will not build, the FORMERR goes out bare through `error_response`.
*/
@(private)
meta_type_refusal :: proc(query: []u8, msg: dns.Message, limit: int, allocator: mem.Allocator) -> (out: []u8, built: bool) {
	refusal := dns.make_response(msg, .Form_Err, allocator)
	attach_extended_error(&refusal, dns.EDE_INVALID_QUERY_TYPE, "", allocator)
	if encoded, truncated, enc_err := dns.encode_message(refusal, allocator, limit); enc_err == .None && !truncated {
		return encoded, true
	}
	return dns.error_response(query, msg, .Form_Err, allocator, limit)
}

/*
A hit as the cache lookups found it.

Carried as one value because these fields travel together from `cache.get` to
whichever of the three places ends up serving them, and because what has to be
done with them - re-match the chain, then put the stamp back on the entry the
bytes came out of - needs all of them at once.
*/
@(private)
Cached_Answer :: struct {
	// The stored response, already copied into this request's arena. Nil for
	// an expired entry not yet lent and for a refusal that stands; see
	// `stored_answer`.
	wire:      []u8,
	// What the entry is stored under, and which entry it was, so the stamp goes
	// back on the answer that was looked at rather than on whatever has replaced
	// it since.
	key:       string,
	serial:    u64,
	stale:     bool,
	recheck:   bool,
	// What the last walk decided, as a `Cloak_Verdict`, when `recheck` says that
	// decision is current. Stored as the byte the cache keeps rather than the
	// enum, which is the caller's type and not the cache's.
	refused:   u8,
	// The rule sets the re-match is made against, and the number stamped on the
	// entry when it comes back clean.
	checked:   u64,
	// The extended error the entry is served with; see `cache.Entry.ede`.
	ede:       u16,
	// Not from the cache at all but the answer an identical query in flight
	// just forwarded; see `inflight.odin`.
	coalesced: bool,
	// This lookup is the one to refresh the entry before it expires.
	prefetch:  bool,
	// When the entry's first RRSIG expires, zero for one that carries none; see
	// `upstream_failed`. On `cache.Entry.signed_until`'s clock.
	signed_until: loop.Moment,
	// How long the stored answer is, which `wire` is shorter than where
	// `cache.get` cut it to fit; zero where it is not out of the cache.
	wire_len:     int,
}

/*
Write down that this question's answer did not validate.

A verdict is the one answer nobody ever stops asking for: a zone with a broken
signature refuses every query for it, and without this store each refusal is a
round trip to an upstream that is only ever going to hand back the same unusable
answer. Whoever is asking decides how many of those
there are, which makes a name somebody controls and deliberately breaks the
cheapest way there is to spend this server's upstream budget - and RFC 4035
section 4.7 allows precisely this store to close it. The lifetime is
`cache.BOGUS_TTL` rather than anything the answer carried; see there for why a
minute.

What is kept is the refusal and never the answer that failed, so there is
nothing in the cache for a later change of mind, a reload or a bug to serve as
data. Three things are not kept at all:

`Indeterminate`. The branch above handles it beside `Bogus` because both are
SERVFAIL to the client, but they are opposite statements: `Bogus` is an answer
that was checked and failed, while `Indeterminate` is this server saying it
could not finish looking - a DS or DNSKEY lookup that got no reply, a parent
that answered SERVFAIL, a walk that ran out of its per-request allowance
(`walk_reason` in `src/dnssec/validate.odin` lists them). Memoising that would
turn one lost datagram, or one request that ran out of budget under load, into a
minute of hard refusal for every client asking a name that is perfectly fine -
and the recovery would not be noticed until the entry expired. It is the same
transient this procedure declines to memoise at the `Unreadable` verdict and at
`unproven_apex_ds`, and it is why the budget case is dangerous rather than
merely wasteful: heavy load would convert itself into refusals.

A routed apex `DS` nothing proved, on the terms the two stores in
`finish_answer` give: an
answer that stood in for a statement the parent never made is not one to hand to
the next client with the parent still unasked.

And a refusal that would not encode, which is what the build below is checked
for - `cache.put` refuses a truncated one for the same reason.

Against the question and not against the server whose answer failed, which is
the one thing here that costs a working deployment something.

`report_bogus` says why the distinction is real: a verdict is a property of the
answer, so a group whose members disagree about a zone - one handing back data
that does not check out, the rest handing back data that does - fails the
queries that land on the broken member and answers the rest. Remembered by
name, the first query to land there refuses every query for that name until the
entry expires, and one member in N becomes a total failure for a minute instead
of an intermittent one.

Kept this way even so, because which member will answer is not known when the
memory is read. The lookup runs before anything is forwarded - that is the cost
it exists to save - and under `upstream.strategy: race` the winner is not
decided until the replies are in, so a memory scoped to a server could only be
consulted after the exchange it is there to avoid. It is also what a validating
resolver does: Unbound's `val-bogus-ttl` is keyed by the question. What bounds
it is the minute, and what points at the cause is the warn, which names the
upstream the refused answer came from.

Under a key of its own (`cache.make_key`'s `kind = .Bogus`), which is what lets this
be remembered at all without taking something away. An entry replaces what is
under its key, and what is under the question's own key here is the expired
answer `serve_stale` is holding for exactly the outage that may be starting - a
zone midway through a key rollover is the common cause of a verdict and the
moment RFC 8767's fallback is worth most. Both are wanted, and they answer
different minutes: the verdict is what the next one is answered with, and the
expired answer is what covers the upstream being down after it runs out.
Sharing the key would have made that a choice between refusing cheaply for a
minute and keeping a fallback for a day, and it is not one.

The copy that is kept is built here rather than taken from the client's: this
one carries the extended error whoever caused the fetch, and is built to no
client's datagram limit. `dns.make_response` attaches an OPT record only when
the query carried one, and `attach_extended_error` writes into that record or
nowhere - so storing the copy a client without EDNS was answered with would hand
every EDNS client that hit the entry a bare SERVFAIL with no EDE for the next
minute, decided by which client happened to miss first. `match_client_opt` takes
the record back out for a client that asked without EDNS, and `fit_response`
shrinks the message to whatever this one can receive, exactly as they do for any
other entry.
*/
@(private)
remember_bogus_verdict :: proc(
	s: ^Server,
	verdict_key: string,
	msg: dns.Message,
	result: dnssec.Result,
	unproven_apex_ds: bool,
	spent: ^int,
	allocator: mem.Allocator,
) -> (
	stored: bool,
) {
	if !live(s).cfg.cache.enabled || result.status != .Bogus || unproven_apex_ds {
		return
	}
	// On the stack, as in `answer_special_use`: the build below is its only
	// reader, and an allocation here is one a dry arena would trap indexing.
	opt: [1]dns.Record
	wire, built := dnssec_failure_response(asked_with_opt(msg, &opt), result, allocator, dns.MAX_MESSAGE)
	return built && keep_refusal(s, verdict_key, wire, spent, allocator)
}

/*
`msg` as the question a stored refusal is built for: with an OPT record, written
into `opt`, where it carries none, so the copy kept has somewhere to put its
extended error whichever client caused it. See `remember_bogus_verdict`.
*/
@(private)
asked_with_opt :: proc(msg: dns.Message, opt: ^[1]dns.Record) -> dns.Message {
	asked := msg
	if _, has := dns.find_opt(msg); !has {
		// The payload size is this server's to state and `advertise_udp_size`
		// writes its own over it on the way out, so what is in here only has to
		// be a number. DO is the client's, and the key already keeps the two
		// kinds of client apart.
		opt[0] = dns.make_opt(UPSTREAM_UDP_SIZE, dns.edns_do(msg))
		asked.additional = opt[:]
	}
	return asked
}

// `wire`, a SERVFAIL this server built, kept under `key` for `cache.BOGUS_TTL`.
// False where it would not decode or the cache would not keep it.
@(private)
keep_refusal :: proc(s: ^Server, key: string, wire: []u8, spent: ^int, allocator: mem.Allocator) -> bool {
	refusal, derr := dns.decode_message(wire, allocator, spent)
	if derr != .None {
		return false
	}
	return cache.put(live(s).answers, key, wire, refusal, bogus = true)
}

// The extended error text a reply refused by `refuse_over_budget` carries.
OVER_BUDGET_TEXT :: "upstream answer over the name budget"
// The query log's detail for one: the upstream that sent it follows, or `:cache`
// where the memory answered.
OVER_BUDGET_DETAIL :: "answer-over-budget"

/*
Refuse the upstream's reply because its names run past `dns.NAME_BUDGET`, and
remember the refusal under `over_budget_key` for `cache.BOGUS_TTL`.

A reply that reads only past the budget is not an answer this server can store,
so serving it would make every repeat of the question cost the upstream exchange
and the reading again. The budget is a property of the bytes, so every upstream
relaying the same records is refused alike, and the memory is keyed by the
question as `remember_bogus_verdict`'s is. RFC 2308 section 7.1 holds a cached
failure to five minutes at most; `BOGUS_TTL` is one. The validator reaches the
same verdict on the same bytes ("unparseable response"), Bogus and remembered as
one.

`finish_answer` calls this only once `remember_over_budget` has stored it: with
the cache off nothing is saved by refusing, an apex `DS` the route answered in
the parent's place (`unproven_apex_ds`) is never stored, and a refusal the cache
declines saves nothing either. There the readers decide, as for any reply.

The memory is the SERVFAIL, with RFC 8914 extended error 0, which is what the
client gets - except for a question the rebinding check reads, which gets that
check's NODATA for an answer it cannot read (`over_budget_nodata`).
*/
@(private)
refuse_over_budget :: proc(st: ^Query_State) {
	if rebind_reads_answer(st.s, st.q) {
		report_unreadable(st.q.name, .Name_Budget)
		over_budget_nodata(st)
		return
	}
	count_answer(&st.s.stats.failed)
	out, built := upstream_refusal(st.query, st.msg, OVER_BUDGET_TEXT, st.limit, st.allocator)
	log_query(st.s, st.client, st.proto, st.q, .Failed, fmt.tprintf("%s:%s", OVER_BUDGET_DETAIL, answering_upstream(st.winner)), st.started)
	answered(st, out, .Failed, built)
}

// Store the refusal `refuse_over_budget` answers with under `over_budget_key`, and
// mark the flight `.Over_Budget` for its followers. False where the cache declines it.
@(private)
remember_over_budget :: proc(st: ^Query_State) -> bool {
	opt: [1]dns.Record
	wire, built := upstream_refusal(st.query, asked_with_opt(st.msg, &opt), OVER_BUDGET_TEXT, dns.MAX_MESSAGE, st.allocator)
	if !built || !keep_refusal(st.s, st.over_budget_key, wire, st.spent, st.allocator) {
		return false
	}
	if st.flight != nil {
		st.flight.stored = .Over_Budget
	}
	return true
}

/*
The rebinding check's refusal of an answer it cannot read (`rebind_refusal`),
for a reply over the name budget. NODATA rather than the SERVFAIL the memory
holds: a stub that sees SERVFAIL asks its other server; see `rebind.odin`.
*/
@(private)
over_budget_nodata :: proc(st: ^Query_State) -> bool {
	out := rebind_unreadable_nodata(st.s, st.msg, st.q, st.limit, st.allocator)
	log_query(st.s, st.client, st.proto, st.q, .Blocked, REBIND_UNREADABLE, st.started)
	return answered(st, out, .Blocked, true)
}

// A repeat of a question whose reply is remembered as over the name budget.
@(private)
serve_over_budget :: proc(st: ^Query_State, remembered: Cached_Answer) -> bool {
	if rebind_reads_answer(st.s, st.q) {
		return over_budget_nodata(st)
	}
	return answered(st, serve_verdict(st.s, remembered, .Over_Budget, st.query, st.msg, st.q, st.proto, st.client, st.started))
}

/*
Hand back a refusal this server reached earlier: a `Bogus` verdict, or a reply
over the name budget, as `kind` says.

The stored bytes are the SERVFAIL the refusal was answered with, so serving them
again is the same two fixes a cached answer needs - the client's own transaction
ID, and the question in the case it asked in - and nothing else. No AD bit to
settle: `dns.make_response` builds a refusal with the bit clear and there is
nothing here that could have set it.

Counted and logged as the refusal it is rather than as a cache hit, because that
is what the client got. `bogus=` and `failed=` move exactly as they do on the
path that reached the verdict, so the counters go on saying how many queries were
refused for failing to validate rather than how many upstream exchanges it took
to refuse them - and the query log says `detail=dnssec:cache`, which is the same
`dnssec:` prefix an operator greps for with the upstream replaced by the truth
about this one: no server was asked. A refusal over the budget moves `failed=`
alone, as `refuse_over_budget` does, and logs `OVER_BUDGET_DETAIL` with `:cache`.
*/
@(private)
serve_verdict :: proc(
	s: ^Server,
	hit: Cached_Answer,
	kind: cache.Key_Kind,
	query: []u8,
	msg: dns.Message,
	q: dns.Question,
	proto: Protocol,
	client: string,
	started: time.Tick,
) -> (
	response: []u8,
	outcome: Outcome,
	ok: bool,
) {
	// Both are this client's refusal, replayed rather than reached, so a
	// prefetch that lands here counts in neither; see `prefetching`.
	if kind == .Bogus {
		count_answer(&s.stats.bogus)
	}
	count_answer(&s.stats.failed)
	/*
	Not counted as `cached`, and nothing to reconcile: the client was refused
	rather than answered, and the lookup that found these bytes was a `probe`,
	which the cache counts in neither direction. `note_withheld` is what the
	paths that take a *counted* hit and then decline to serve it use - the cloak
	refusal, the unreadable-entry drop - and it is not needed here because there
	is no hit on the books to account for.
	*/
	wire := hit.wire
	dns.set_id_in_place(wire, msg.id)
	dns.copy_question_case(wire, query)
	log_query(s, client, proto, q, .Failed, "dnssec:cache" if kind == .Bogus else OVER_BUDGET_DETAIL + ":cache", started)
	return wire, .Failed, true
}

/*
Hand a stored answer to the client that asked for it.

The fresh hit and the stale fallback are the same answer as far as everything
downstream is concerned - the same transaction ID to put back, the same question
case to restore, the same verdict to settle, the same limit to fit - and they go
through one procedure so that a step added for one of them cannot be missed for
the other. The two differ in what an operator is told: `hit.stale` is what the
query log reports as the detail, and what tells the cache that the copy it lent
out was used.

Counted as a cached query either way, because that is what happened: the client
was answered from this server's cache without an upstream producing the answer.
The upstream failure behind a stale answer is a debug line of its own and not a
failed query - the client got an answer. The exception is an entry the lists now
refuse, which never becomes a served answer at all and is counted as the block
it is.
*/
@(private)
serve_from_cache :: proc(
	// The question, its request's name counter - the entry is decoded again
	// here, see `dns.REQUEST_DECODE_BUDGET` - and `validating`, as settled by
	// `answer_from_cache`. The entry's extended error is handed back in `ede`.
	st: ^Query_State,
	hit: Cached_Answer,
) -> (
	response: []u8,
	outcome: Outcome,
	ok: bool,
) {
	/*
	An answer the lists have not been over since they last changed is matched
	again before it is served, and only then.

	Lists are reloaded under a running server and the answer cache is not touched
	by the swap, so an entry can outlive the reload that named something in its
	chain. The question side of the same rule set is matched on every query - it
	runs before the cache is consulted at all - so an entry left alone here would
	make one half of a rule take effect on the next query and the other half when
	the TTL ran out, up to `cache.max_ttl` later.

	What it must not cost is a decode per hit. `cache.get` answers that: an entry
	whose answer section goes nowhere never asks for this at all, and one that
	does asks only while the number it was stored under is behind the rule sets in
	force. `note_checked` then puts the number forward, so a chain is walked once
	per reload rather than once per hit - which is the whole of what this costs in
	the steady state, against the copy and the handful of TTL writes that serving
	a hit is meant to be.

	Clearing the cache on every rule rebuild instead would throw away every
	unrelated entry on every refresh interval, and buy a burst of upstream
	traffic each time to re-learn answers nothing was wrong with.

	An entry that is refused stays where it is, and its refusal is stamped on it
	along with the number. Nothing here can tell whether the next reload will put
	it back in service, and dropping it would cost an upstream query per client
	query until something did.

	Keeping it and *not* recording the verdict would be wrong in a way worth
	naming: an entry cannot be stamped as merely checked, because a stamp says
	"serve it", so the refusal would have to be re-derived from the bytes on
	every hit - a decode and a walk, on the hot path, at whatever rate a client
	cares to ask, for as long as the entry lives. That is the per-hit decode the
	stamp exists to avoid, spent on exactly the names an attacker is interested
	in. With the verdict recorded, a refused
	entry costs one walk per reload like any other.
	*/
	if !hit.recheck && (hit.wire == nil || cloak_refusal_stands(st.s)) {
		if verdict := Cloak_Verdict(hit.refused); verdict != .Clear {
			/*
			No target, because the entry does not carry one. The name that
			matched was a name in the stored answer's chain, and keeping a copy
			of it would mean the cache holding a string on the caller's behalf
			for the sake of one debug line. What the entry does carry is which
			of the two refusals it was, so the query log says the same thing for
			this hit as it said for the walk that decided it.
			*/
			cache.note_withheld(live(st.s).answers)
			out := refuse_cloaked(st.s, "", verdict, st.msg, st.q, st.proto, st.client, st.limit, st.started, st.allocator)
			return out, cloak_outcome(verdict), true
		}
	}
	if hit.recheck {
		// The entry decoded once already, on the way in, so this is the copy being
		// decoded rather than a question of whether it can be. That rests on the
		// two `decoded.full` guards at the stores above and not on anything
		// `cache.put` checks: `put` never decodes, it takes an already-decoded
		// message and trusts it to describe the bytes beside it. A third store
		// written without that guard would break this quietly.
		stored, derr := dns.decode_message(hit.wire, st.allocator, st.spent)
		if derr == .None {
			if out, verdict := block_cloaked_answer(
				st.s,
				stored.answer,
				st.msg,
				st.q,
				st.proto,
				st.client,
				st.limit,
				st.started,
				st.allocator,
			); verdict != .Clear {
				/*
				A verdict not worth keeping takes the entry with it. Stamping it
				would pin the name until the entry expired - the forwarding path
				declines to store one for that reason, and this path reaches the
				same verdict from bytes that are already stored, so the only way
				to decline it here is to drop them.

				An entry can arrive at this branch having gone in clean: stored
				while the question was allowlisted, or with a listed name at the
				same owner scanned before the malformed one. The rule changes,
				the re-walk reaches the record this decoder cannot read, and
				without this the answer is pinned to SERVFAIL from then on with
				the upstream never asked again.
				*/
				if cloak_verdict_worth_keeping(verdict) {
					cache.note_checked(live(st.s).answers, hit.key, hit.serial, hit.checked, u8(verdict))
				} else {
					cache.forget(live(st.s).answers, hit.key, hit.serial)
				}
				cache.note_withheld(live(st.s).answers)
				return out, cloak_outcome(verdict), len(out) > 0
			}
			// Inside the decode, not after it. An entry nothing could read has
			// not been looked at, and stamping it here would say it had - which
			// is the one way this mechanism could come to skip a walk it owed.
			// Unreachable as things stand, because both stores are guarded on
			// `decoded.full`, and not a thing to leave resting on that.
			cache.note_checked(live(st.s).answers, hit.key, hit.serial, hit.checked, u8(Cloak_Verdict.Clear))
		} else {
			/*
			The stored bytes would not decode, so the walk it is owed cannot be
			run at all - and an answer this server could not check is one it
			withholds, exactly as it withholds a chain that outran the budget.

			Serving it was the other way this could have gone and it is the same
			mistake `Unwalkable` exists to refuse: the check is not a thing to
			skip on the inputs that defeat it. Bytes that will not decode do not
			reach here as things stand - `cache.put` stores no message it could
			not read - which is the reason refusing costs nothing, not a reason
			to fall through.

			The entry is dropped rather than stamped. It cannot be walked on any
			later hit either, so leaving it would refuse this name for as long
			as it lived; dropping it sends the next query upstream for an answer
			that can be read.

			A reading this server refused on its own account - its memory, or
			the request's decode budget - says nothing about the bytes, so the
			entry stays: a later hit with room to read it walks it then. Dropped
			for that, a short spell of memory pressure would empty the cache of
			every chained answer it was asked for and send each one upstream.
			*/
			if !dns.reading_refused(derr) {
				cache.forget(live(st.s).answers, hit.key, hit.serial)
			}
			cache.note_withheld(live(st.s).answers)
			count_answer(&st.s.stats.failed)
			out, built := dns.error_response(st.query, st.msg, .Serv_Fail, st.allocator, st.limit)
			log_query(st.s, st.client, st.proto, st.q, .Failed, "cache-unreadable", st.started)
			return out, .Failed, built
		}
	}

	wire := hit.wire
	dns.set_id_in_place(wire, st.msg.id)
	dns.copy_question_case(wire, st.query)
	// The stored answer carries the verdict; whether this client gets to hear it
	// is a separate question.
	settle_header(wire, st.msg, st.validating)
	// And the extended error that goes with the verdict, under the same
	// condition: one reached while validating is not this request's to repeat.
	if st.validating {
		st.ede = hit.ede
	}
	if hit.stale {
		cache.note_stale_served(live(st.s).answers)
	}
	st.answer_len = hit.wire_len
	count_answer(&st.s.stats.cached)
	if hit.coalesced {
		sync.atomic_add(&st.s.stats.coalesced, 1)
	}
	// Cut toward this client's limit where the entry was stored for a client
	// with a larger buffer (`stored_answer`'s `fit`), and fitted by
	// `handle_query` once `match_client_opt` has settled the OPT record, for the
	// reason the forwarded path gives.
	detail := "stale" if hit.stale else "coalesced" if hit.coalesced else "cache"
	log_query(st.s, st.client, st.proto, st.q, .Cached, detail, st.started)
	return wire, .Cached, true
}

/*
Largest response the transport will carry.

UDP is bound by what the client advertised via EDNS0 and by
`server.max_udp_response`, whichever is smaller. The client's number is a
request, not a promise: it arrives on a datagram whose source is unverified, so
an attacker aiming answers at somebody else advertises the largest buffer it can
and that number is its amplification factor. The configured ceiling is what
bounds it.

The stream transports are bound only by the DNS framing. A connection was
established before the query arrived, so there is nothing to reflect and no
reason to make a client ask twice for an answer that fits.
*/
@(private)
response_limit :: proc(s: ^Server, msg: dns.Message, proto: Protocol) -> int {
	if proto == .UDP {
		// Floored by `udp_ceiling` rather than trusted to be in range: a zero
		// ceiling read straight through would truncate every answer to nothing.
		return min(int(dns.edns_udp_size(msg)), udp_ceiling(s))
	}
	return dns.MAX_MESSAGE
}

/*
Shrink an already-encoded response to fit `limit`.

Forwarded and cached answers may arrive already cut toward `limit` (`cache.get`'s
`fit`, `match_client_opt`), and are fitted here once the OPT record is settled,
judged by `cut_from` where they were cut. `limit` on UDP is
the smaller of the client's buffer and `server.max_udp_response` - a number no
upstream was ever told about. An answer over it is re-encoded here with the
truncation rules and the TC bit set.

Whatever comes back is no larger than `limit`, on every path including the ones
that fail. That is what the callers rely on: this is the last thing between an
answer and the wire.

Reached with the answer's OPT record already settled, which is the other half of
what makes the truncation honest: `encode_message` keeps room behind the cut for
the record the message carries when it is encoded, so anything that shortens that
record afterwards - the strip in `normalise_client_opt`, or the whole record for a
client that asked without EDNS - hands back room the cut had already spent, and
the records dropped for it are not put back. So a caller that means to change the
record changes it first and fits second. See `match_client_opt`, which is where
both happen, and issue #281.

`cut_from` is how long the answer was where `wire` is a cut of it
(`dns.cut_to_fit`), which is what is reported and judged against `limit`: a cut
that already fits is sent as it is, and is still a truncation.
*/
@(private)
fit_response :: proc(
	wire: []u8,
	limit: int,
	query: dns.Message,
	spent: ^int,
	allocator: mem.Allocator,
	cut_from := 0,
) -> []u8 {
	size := max(cut_from, len(wire))
	if size <= limit {
		return wire
	}
	report_udp_ceiling(size, limit, query)
	if len(wire) <= limit {
		return wire
	}
	// What is read follows `limit`, not the entry: issue #797, `dns.cut_to_fit`.
	cut, _ := dns.cut_to_fit(wire, limit, allocator, spent)
	if decoded, err := dns.decode_message(cut, allocator, spent); err == .None {
		if out, _, enc_err := dns.encode_message(decoded, allocator, limit); enc_err == .None {
			return out
		}
	}
	/*
	Nothing could be re-encoded, and what is in hand is over the limit.

	Sending it as it stands is the tempting answer - the bytes are a valid
	message, just a larger one than was asked for. On UDP that is the one outcome
	the limit exists to prevent: `limit` there is `server.max_udp_response`, which is an
	amplification factor, and an answer that reaches it by failing to re-encode
	is exactly as large as one that was allowed to. The ceiling has to hold on
	the paths that go wrong or it is not a ceiling.

	The re-encode is not reachable from a well-formed answer - a message that
	decoded re-encodes - but the decode is, because names have a budget. A reply
	whose records ahead of the cut spend `dns.NAME_BUDGET` arrives here well
	formed: nothing upstream of this refused it, because with blocking off and
	the cache on it is forwarded without the answer section ever being read on
	its own. It is answered TC with
	an empty answer section, which is the same answer one byte too large would
	get and costs the client a round trip rather than an answer. That is the
	trade a budget is: the reply has to be read to be cut down, and reading it is
	what was refused.

	`dns.REQUEST_DECODE_BUDGET` arrives here by the same road and gets the same
	answer: a request that has already taken what it may cannot read this reply
	either, whatever the reply itself costs. That is why the request's figure is
	several times the reading's - the readings before this one have to be able
	to spend theirs without taking the client's answer down to a retry.

	The client is told to ask again over TCP, where the address is proven and the
	whole answer fits - and where the decode is not attempted at all, since the
	bytes are already inside the limit. If even that cannot be built, nothing is
	sent: a client that waits out its timeout is a better failure than a datagram
	this server promised not to send.
	*/
	out, ok := dns.error_response(wire, query, .No_Error, allocator, limit)
	if !ok || len(out) < dns.HEADER_SIZE || len(out) > limit {
		return nil
	}
	flags, _ := dns.peek_flags(out)
	flags.tc = true
	dns.put_flags(out, flags)
	return out
}

/*
Say so, once, when `server.max_udp_response` is what cut an answer short.

A client that advertised a small buffer and got a truncated answer got what it
asked for, and nothing here is worth telling anybody. A client that asked for
more than the ceiling and was held to the ceiling is a different thing: the
answer is on its way back over TCP, one round trip slower, because of a number
in the configuration - and that number is only findable if something says which
one it is. So the message names the setting, the two sizes, and what the trade
is in both directions.

Once, at warn, and every time after at debug. The condition is per-answer, so a
resolver serving one large signed zone would otherwise print this for every
query about it, and a line repeated ten thousand times is one an operator
filters out rather than reads.
*/
@(private)
udp_ceiling_reported: bool

@(private)
report_udp_ceiling :: proc(size, limit: int, query: dns.Message) {
	// Not our ceiling: the client asked for no more than this, so the
	// truncation is the client's own arithmetic and not something to change.
	if limit >= int(dns.edns_udp_size(query)) {
		return
	}
	say, first := report_once(&udp_ceiling_reported, logx.enabled(.Debug))
	if !say {
		return
	}
	name := query.question[0].name if len(query.question) > 0 else "?"
	if !first {
		logx.debugf(
			"server.max_udp_response truncated a %d-byte answer for %s to %d bytes",
			size,
			name,
			limit,
		)
		return
	}
	logx.warnf(
		"a %d-byte answer for %s was truncated to %d bytes and the client told to retry over TCP: it asked for %d, and server.max_udp_response is %d",
		size,
		name,
		limit,
		int(dns.edns_udp_size(query)),
		limit,
	)
	logx.warnf(
		"to send it over UDP instead, raise server.max_udp_response in the configuration (up to %d); the cost is that a spoofed query can make this server send that much to an address it did not verify",
		config.MAX_UDP_RESPONSE,
	)
	logx.warnf("further truncations at this ceiling are logged at debug level")
}

@(private)
build_block_response :: proc(
	s: ^Server,
	query: dns.Message,
	q: dns.Question,
	allocator: mem.Allocator,
	limit: int,
	typed_only := false,
) -> []u8 {
	if out, ok := block_wire(s, query, q, allocator, limit, typed_only); ok {
		return out
	}
	return encode_block_response(s, query, q, allocator, limit, typed_only)
}

// The block answer as a message, through the general encoder. `block_wire`
// writes the same bytes faster wherever it can, and says where it cannot.
@(private)
encode_block_response :: proc(
	s: ^Server,
	query: dns.Message,
	q: dns.Question,
	allocator: mem.Allocator,
	limit: int,
	typed_only: bool,
) -> []u8 {
	blocking := &live(s).cfg.blocking
	ttl := blocking.block_ttl
	rcode := block_rcode(blocking.response, typed_only)
	// On the stack, as in `answer_special_use`: one record at most.
	answer_buf: [1]dns.Record
	answers := answer_buf[:0]
	if addr := block_address(blocking, q.type); addr != nil {
		rec := dns.Record{name = q.name, type = q.type, class = .IN, ttl = ttl}
		if q.type == .A {
			a: dns.Rdata_A
			copy(a.addr[:], addr)
			rec.data = a
		} else {
			a: dns.Rdata_AAAA
			copy(a.addr[:], addr)
			rec.data = a
		}
		answer_buf[0] = rec
		answers = answer_buf[:]
	}

	resp := dns.make_response(query, rcode, allocator)
	resp.answer = answers
	soa: [1]dns.Record
	if len(answers) == 0 && rcode != .Refused {
		// An SOA in the authority section tells resolvers how long to remember
		// this, which keeps blocked names from being re-asked every second.
		soa[0] = synth_soa(q.name, ttl)
		resp.authority = soa[:]
	}

	out, _, err := dns.encode_message(resp, allocator, limit)
	if err != .None {
		fallback, _ := dns.error_response(nil, query, rcode, allocator, limit)
		return fallback
	}
	return out
}

/*
A minimal SOA for a name we are answering for locally.

`apex` names the zone the record is to be owned by, for a caller that knows one:
the special-use table does, and the parent of `a.b.onion.` is `b.onion.`, which
nobody has ever been authoritative for. Empty falls back to the queried name's
parent, which is the best guess available to the blocking and rewrite paths -
they answer for names scattered through zones this server knows nothing about.
*/
@(private)
synth_soa :: proc(name: string, ttl: u32, apex := "") -> dns.Record {
	zone := apex
	if zone == "" {
		zone = dns.name_parent(name)
		if zone == "." {
			zone = name
		}
	}
	return synth_soa_for_zone(zone, ttl)
}

/*
The same, for a caller that knows the zone rather than a name inside it.

A value rather than a slice, so the caller holds it in an array of its own and
nothing is allocated: a negative answer that went out without its SOA could not
be cached (RFC 2308 section 3), and an allocation here is one that could fail.
*/
@(private)
synth_soa_for_zone :: proc(zone: string, ttl: u32) -> dns.Record {
	return dns.Record {
		name = zone,
		type = .SOA,
		class = .IN,
		ttl = ttl,
		data = dns.Rdata_SOA {
			ns = SYNTH_SOA_NS,
			mbox = SYNTH_SOA_MBOX,
			serial = SYNTH_SOA_SERIAL,
			refresh = SYNTH_SOA_REFRESH,
			retry = SYNTH_SOA_RETRY,
			expire = SYNTH_SOA_EXPIRE,
			minimum = ttl,
		},
	}
}

// The synthetic SOA's fixed fields, which `put_soa` writes as well.
@(private)
SYNTH_SOA_NS :: "localhost."
@(private)
SYNTH_SOA_MBOX :: "hostmaster.invalid."
@(private)
SYNTH_SOA_SERIAL :: 1
@(private)
SYNTH_SOA_REFRESH :: 3600
@(private)
SYNTH_SOA_RETRY :: 900
@(private)
SYNTH_SOA_EXPIRE :: 604800

/*
The longest chain of CNAME rewrites one answer carries. A loop ends sooner, at
the first name the chain has already passed through; this is the bound on a
long chain of distinct names, where a real one is two or three long. Unbound's
hard-coded restart limit was the same number until its `max-query-restarts`
made it 11 by default.
*/
MAX_REWRITE_CHASE :: 8

@(private)
apply_rewrite :: proc(
	s: ^Server,
	query: dns.Message,
	q: dns.Question,
	allocator: mem.Allocator,
	limit: int,
) -> (
	response: []u8,
	matched: bool,
	// The CNAME the answer consists of, when it is one, for the caller to
	// restart the lookup at. See `chase_rewrite_alias`.
	alias: Maybe(dns.Record),
) {
	// Which rule answers is `rewrite_rule_for`'s question; this builds its answer.
	i, found := rewrite_rule_for(live(s).cfg.rewrites, q.name, q.type)
	if !found {
		return nil, false, nil
	}
	rule := live(s).cfg.rewrites[i]
	if rule_blocks(rule) {
		return build_block_response(s, query, q, allocator, limit), true, nil
	}

	/*
	Reserved whole, so no append below can drop a record: a lost CNAME is an
	`answers[0]` past the end, and a lost address a NODATA. Matched with
	nothing built where it cannot be had, as where the encode below runs dry:
	not matched would send the operator's name on to the block lists and the
	upstreams.
	*/
	answers, answers_built := dns.alloc_list([dynamic]dns.Record, len(rule.answers), allocator)
	if !answers_built {
		return nil, true, nil
	}
	for a in rule.answers {
		// A CNAME answers every type; `chase_rewrite_alias` follows it.
		if !kind_answers(a.kind, q.type) {
			continue
		}
		rec := dns.Record{name = q.name, class = .IN, ttl = rule.ttl}
		switch a.kind {
		case .Block:
			continue
		case .A:
			rec.type, rec.data = .A, dns.Rdata_A{addr = a.v4}
		case .AAAA:
			rec.type, rec.data = .AAAA, dns.Rdata_AAAA{addr = a.v6}
		case .CNAME:
			rec.type, rec.data = .CNAME, dns.Rdata_Name{name = a.name}
		case .MX:
			rec.type, rec.data = .MX, dns.Rdata_MX{preference = a.preference, exchange = a.name}
		case .TXT:
			rec.type, rec.data = .TXT, dns.Rdata_TXT{strings = a.strings}
		case .SRV:
			rec.type, rec.data = .SRV, dns.Rdata_SRV{priority = a.priority, weight = a.weight, port = a.port, target = a.name}
		}
		append(&answers, rec)
	}

	/*
	No additional section, for the MX exchange or the SRV target.

	A zone's own server would put the target's address there and save the client
	a round trip, and this cannot: the target is a name in some other zone as
	often as not, and the only way to learn its address is to resolve it -
	upstream, from inside the procedure that exists to answer without going
	upstream. A client that needs the address asks for it, which is what every
	client already does when a real server declines to glue.
	*/

	resp := dns.make_response(query, .No_Error, allocator)
	resp.answer = answers[:]
	soa: [1]dns.Record
	if len(answers) == 0 {
		soa[0] = synth_soa(q.name, rule.ttl)
		resp.authority = soa[:]
	}
	out, _, err := dns.encode_message(resp, allocator, limit)
	if err != .None {
		return nil, err == .Out_Of_Memory, nil
	}
	if rule_holds_alias(rule) {
		alias = answers[0]
	}
	return out, true, alias
}

/*
The additional section a rewrite chase asks the target with: a DNSKEY
question's without the client's key tags, which are for the zone it asked about,
not the target's - RFC 8145 section 4.2: "A DNS client MUST NOT include Key
Tag(s) for keys that are not learned via either a trust anchor or DS records."
False where there is no memory to copy it.
*/
@(private)
chase_additional :: proc(q: dns.Question, additional: []dns.Record, allocator: mem.Allocator) -> ([]dns.Record, bool) {
	if q.type != .DNSKEY {
		return additional, true
	}
	return without_key_tags(additional, allocator)
}

// `additional` with every `edns-key-tag` option taken out of its OPT record,
// in a copy; false where `allocator` ran dry.
@(private = "file")
without_key_tags :: proc(additional: []dns.Record, allocator: mem.Allocator) -> (out: []dns.Record, ok: bool) {
	out = dns.alloc_slice([]dns.Record, len(additional), allocator) or_return
	copy(out, additional)
	for &rec in out {
		rdata := rec.data.(dns.Rdata_OPT) or_continue
		kept := dns.alloc_slice([]dns.EDNS_Option, len(rdata.options), allocator) or_return
		n := 0
		for o in rdata.options {
			if o.code != u16(dns.EDNS_Option_Code.Key_Tag) {
				kept[n] = o
				n += 1
			}
		}
		rec.data = dns.Rdata_OPT{options = kept[:n]}
	}
	return out, true
}

// The SERVFAIL `chase_rewrite_alias` answers where its allocator ran dry, or
// nothing where there is not room even for that. Counted failed unless the
// target's lookup already counted the query, so it is never a rewrite.
@(private)
chase_ran_dry :: proc(s: ^Server, msg: dns.Message, limit: int, allocator: mem.Allocator, counted: bool) -> ([]u8, bool) {
	if !counted {
		count_answer(&s.stats.failed)
	}
	out, _ := dns.error_response(nil, msg, .Serv_Fail, allocator, limit)
	return out, true
}

/*
The rest of the answer to a question a CNAME rewrite answered, from the name it
points at (issue #320).

RFC 1034 section 4.3.2 step 3.a has a server that meets an alias restart the
lookup at the canonical name and put what it finds there in the same answer,
and the stubs most programs link against depend on it: glibc's `getanswer_r`
and musl both give up on an A answer that holds nothing but a CNAME. So the
chain is walked through the rules for as long as they keep answering with an
alias, and the first name that is not one is answered as a question of its
own: out of its rule if it has one, and otherwise through `resolve_query` with
the client's flags - the block lists, the special-use names, the cache and the
upstreams all get their say on it, exactly as they would had the client asked
for it by name, which is what dnsmasq's `--cname` and AdGuard Home's rewrites
do too. Once, however long the chain: that is what keeps one query to one
upstream fetch, one decode of what comes back, and one count.

The chain alone is the answer where there is nothing more to find: a question
for the CNAME itself or for ANY, which the alias matches; a name the chain has
already passed through, which is a loop, or a chain `MAX_REWRITE_CHASE` long;
and a target that is refused, whether by this server - RD=0 for a name that is
no rule of ours, a block list answering `refused` - or by an upstream's ACL.
The refusal is about the target, and the aliases the client did ask about are
answerable. Anything else the target produces is the answer, rcode included
(RFC 6604 section 2.1: the rcode speaks for the last name in the chain), with
its authority section for the SOA a denial is cached by. Never AD: the aliases
are this server's own and unsigned.

No additional section, as `apply_rewrite` has none: the target's glue is the
upstream's reply to a question the client did not ask.
*/
@(private)
chase_rewrite_alias :: proc(
	// The request whose question `alias` answers; each link is looked up as it.
	st: ^Query_State,
	plain: []u8,
	alias: dns.Record,
) -> (
	response: []u8,
	// Whether the target's lookup counted this query under its own outcome, as
	// a question for the target by name would have been; the caller counts it
	// as rewritten only when not, so that one query is one answer in
	// `elodin_answers_total` however long the chain.
	counted: bool,
) {
	s, msg, limit, allocator := st.s, st.msg, st.limit, st.allocator
	q := msg.question[0]
	if q.type == .CNAME || q.type == .ANY {
		return plain, false
	}

	/*
	The chain and the question are indexed below. Where the allocator ran dry
	the answer is SERVFAIL rather than the plain alias: an alias alone is the
	not-found this procedure exists to prevent.
	*/
	chain, chain_built := dns.alloc_list([dynamic]dns.Record, 4, allocator)
	questions, questions_built := dns.alloc_slice([]dns.Question, 1, allocator)
	if !chain_built || !questions_built {
		return chase_ran_dry(s, msg, limit, allocator, false)
	}
	append(&chain, alias)
	next := msg
	next.question = questions
	additional, stripped := chase_additional(q, msg.additional, allocator)
	if !stripped {
		return chase_ran_dry(s, msg, limit, allocator, false)
	}
	next.additional = additional
	rest: dns.Message
	outcome := Outcome.Rewritten
	code: u16

	walk: for {
		target := chain[len(chain) - 1].data.(dns.Rdata_Name).name
		if len(chain) >= MAX_REWRITE_CHASE {
			break walk
		}
		// The first link is owned by the question's name, so this covers it.
		for rec in chain {
			if dns.name_equal_fold(target, rec.name) {
				break walk
			}
		}
		questions[0] = dns.Question{name = target, type = q.type, class = q.class}

		out, matched, more := apply_rewrite(s, next, questions[0], allocator, limit)
		if !matched {
			wire, _, enc := dns.encode_message(next, allocator)
			if enc == .Out_Of_Memory {
				return chase_ran_dry(s, msg, limit, allocator, false)
			}
			if enc != .None {
				break walk
			}
			r := resolve_query(
				s,
				wire,
				next,
				st.proto,
				st.client,
				limit,
				st.cookie,
				st.started,
				st.spent,
				allocator,
				pool = st.pool,
			)
			out, outcome, code = r.response, r.outcome, r.ede
			// A refusal counts nowhere in that family, the RD gate's included,
			// and nor does a special-use name, so the chain either leaves as the
			// answer is counted as the rewrite it is. A block list answering
			// `refused` is `.Blocked` and counted as blocked, alias alone or not.
			// A local answer that built nothing has counted itself failed.
			counted = outcome != .Refused && (outcome != .Local || !r.ok)
			// Unanswered leaves `out` nil, which the decode below turns into
			// SERVFAIL rather than the bare alias.
			if outcome == .Refused {
				break walk
			}
		} else if next_alias, is_alias := more.?; is_alias {
			// A link that did not land would be looked up again and again.
			if n, _ := append(&chain, next_alias); n != 1 {
				return chase_ran_dry(s, msg, limit, allocator, false)
			}
			continue walk
		}
		got, derr := dns.decode_message(out, allocator, st.spent)
		if derr != .None {
			// The target was answered and this server could not read the answer
			// back - the request's decode budget, in practice. SERVFAIL, not the
			// bare alias: that is the not-found this procedure exists to prevent.
			// Or a rule further down the chain built nothing. Counted failed
			// where the target's lookup did not count it, never as a rewrite.
			rest.flags.rcode = u8(dns.Rcode.Serv_Fail)
			if !counted {
				count_answer(&s.stats.failed)
				counted = true
			}
		} else if dns.Rcode(got.flags.rcode) != .Refused {
			rest = got
		}
		break walk
	}

	answers, answers_built := dns.alloc_slice([]dns.Record, len(chain) + len(rest.answer), allocator)
	if !answers_built {
		return chase_ran_dry(s, msg, limit, allocator, counted)
	}
	copy(answers, chain[:])
	copy(answers[len(chain):], rest.answer)
	resp := dns.make_response(msg, dns.Rcode(rest.flags.rcode), allocator)
	resp.answer = answers
	resp.authority = rest.authority
	resp.flags.tc = rest.flags.tc
	/*
	And the target's extended error, which the rebuild would otherwise drop
	(RFC 9276 section 3.2's code 27 among them). A forwarded or cached answer's
	OPT record is the upstream's, so only the code this server chose about it
	goes on - `attach_answer_ede` never sees a `.Rewritten` answer. Anything
	else built its OPT record here, and what it says is this server's own.
	*/
	if outcome == .Forwarded || outcome == .Cached {
		if code != 0 {
			attach_extended_error(&resp, code, "", allocator)
		}
	} else if own, has := dns.find_opt(rest); has && len(resp.additional) == 1 {
		resp.additional[0].data = own.data
	}
	wire, _, err := dns.encode_message(resp, allocator, limit)
	if err == .Out_Of_Memory {
		return chase_ran_dry(s, msg, limit, allocator, counted)
	}
	if err != .None {
		return plain, counted
	}
	return wire, counted
}

/*
The rule in `rules` that answers a `qtype` question for `name`, by the precedence
`apply_rewrite` serves and `ddr_addresses` reads the designated name's addresses
by. One walk, so the two cannot disagree about which rule a name has.

The rules are walked rather than the first match taken, because a rule that
only adds records to a name may have nothing to say about the type being
asked for - see the fall-through below, and `rule_claims_name`.

With

    - domain: mail.lan
      answers: ["MX 10 mx.lan"]
    - domain: "*.lan"
      answers: [192.168.1.10]

written in the order anybody writes it, specific before general, an `A`
query for `mail.lan` matches the MX rule and finds nothing of its own type;
stopping there would send it upstream with the wildcard below never consulted -
the internal name out of the building and a public answer coming back for it.
So the search resumes at the rule after the one that had nothing, and the
first rule with something to say is the one that answers.

What it does not do is gather records from several rules into one answer. The
first rule that answers is the whole of the answer; a name wanting an address
and an MX wants them in one rule, and that is the rule the operator writes.
*/
@(private)
rewrite_rule_for :: proc(rules: []config.Rewrite, name: string, qtype: dns.Type) -> (index: int, found: bool) {
	from := 0
	records_held := false
	for {
		i := find_rewrite_index(rules, name, from) or_return
		rule := rules[i]
		// `block` sinks the name whatever else the rule holds, so it answers
		// ahead of both of the skips below.
		if rule_blocks(rule) {
			return i, true
		}

		/*
		An alias cannot answer a name that some rule above it holds records for.

		The walk is what makes this reachable, and it is the same rule
		`answers_agree` enforces inside one rule (RFC 2181 section 10.1) meeting
		the case that spans two of them:

		    - domain: mail.lan
		      answers: ["MX 10 mx.lan"]
		    - domain: "*.lan"
		      answer: host.example.com

		An `A mail.lan` query walks past the MX rule and reaches the wildcard,
		and answering it with that CNAME would make `mail.lan` an alias and the
		holder of an MX at once - a client following the alias resolves the MX
		somewhere else and gets a different answer than this server just gave.
		By the time the walk has stepped past records, an alias is the one thing
		the rules below cannot say, so the rule is skipped whole: `answers_agree`
		has already established that a rule with a CNAME holds nothing else, so
		there is nothing else in it to lose.

		`block` is looked at first, above, and keeps its precedence: a rule that
		sinks the name is not making a claim about records at all.
		*/
		if records_held && rule_holds_alias(rule) {
			from = i + 1
			continue
		}

		/*
		A rule that only adds records to a name does not get to answer for the rest
		of it.

		Most rules say where a name points - an address, an alias, or the
		sink - so a rule matching at all means the name is this configuration's,
		and NODATA for a type it has no record of is the truthful answer: the name
		exists, here is everything there is. `MX`, `TXT` and `SRV` break that
		assumption, because the ordinary reason to write one is a name whose address
		is somebody else's business. `example.com` with two MX records and an SPF
		`TXT` is a real domain that resolves on the public Internet, and answering
		its `A` query NODATA out of this rule would take the website away from every
		client behind this server - with an SOA on it, so they would remember the
		denial for the rule's TTL.

		So a rule holding only these kinds is additive: the types it has are answered
		here and the rest are forwarded, which is what `--mx-host` and
		`--txt-record` do in dnsmasq, and what the operator meant by writing down one
		record rather than a name's whole existence. Add an address, an alias or
		`block` to the same rule and the old reading is back, deliberately: those are
		the answers that say the name is ours.

		`apply_rewrite` reporting no match is how the forwarding happens, so such a
		query is not counted as rewritten and not logged as one either. That is the honest
		accounting - nothing was rewritten - and it costs the operator the one signal
		that the rule was consulted at all. The alternative was a third outcome for
		the query log, which is a lot of machinery for a rule that did nothing.
		*/
		if !rule_answers_type(rule, qtype) && !rule_claims_name(rule) {
			from = i + 1
			if len(rule.answers) > 0 {
				records_held = true
			}
			continue
		}
		return i, true
	}
}

@(private)
rule_blocks :: proc(rule: config.Rewrite) -> bool {
	for a in rule.answers {
		if a.kind == .Block {
			return true
		}
	}
	return false
}

// Whether the rule has a record `apply_rewrite` would put in the answer to a
// `qtype` question.
@(private)
rule_answers_type :: proc(rule: config.Rewrite, qtype: dns.Type) -> bool {
	for a in rule.answers {
		if kind_answers(a.kind, qtype) {
			return true
		}
	}
	return false
}

/*
Whether an answer of `kind` goes into the answer to a `qtype` question: one of
that type, any for ANY, and a CNAME for every type. The one rule both
`apply_rewrite` building an answer and `rewrite_rule_for` choosing a rule go by.
*/
@(private)
kind_answers :: proc(kind: config.Rewrite_Kind, qtype: dns.Type) -> bool {
	switch kind {
	case .CNAME:
		return true
	case .Block:
		return false
	case .A:
		return qtype == .A || qtype == .ANY
	case .AAAA:
		return qtype == .AAAA || qtype == .ANY
	case .MX:
		return qtype == .MX || qtype == .ANY
	case .TXT:
		return qtype == .TXT || qtype == .ANY
	case .SRV:
		return qtype == .SRV || qtype == .ANY
	}
	return false
}

/*
Whether `rule` says where its name points, rather than only adding a record to
it.

An address, an alias and the sink are each an answer to "what is this name",
which is what earns a rule the right to say NODATA for the types it has no
record of. `MX`, `TXT` and `SRV` answer a different question about a name whose
own address is usually somebody else's to give, so a rule holding nothing but
those leaves the rest of the name alone. See `apply_rewrite`.
*/
@(private)
rule_claims_name :: proc(rule: config.Rewrite) -> bool {
	for a in rule.answers {
		switch a.kind {
		case .A, .AAAA, .CNAME, .Block:
			return true
		case .MX, .TXT, .SRV:
		}
	}
	return false
}

// Whether `rule` makes the name an alias. `answers_agree` in the loader keeps a
// CNAME from sharing a rule with any record, so this is a property of the whole
// rule rather than of one answer. See `apply_rewrite`.
@(private)
rule_holds_alias :: proc(rule: config.Rewrite) -> bool {
	for a in rule.answers {
		if a.kind == .CNAME {
			return true
		}
	}
	return false
}

/*
The first rule, from index `from` on, whose domain matches `name`: by index
rather than by what it says.

`reverse.odin` needs the identity: a rule only gets to supply the PTR for its
address if it is the rule that would answer its own name, and "the same domain"
is not enough to decide that - a duplicated `domain:` is two rules with one name
between them, and the second is reached only for a type the first has no answer
of. That goes through `rewrite_rule_for`, which answers by this loop, so the
precedence cannot be described twice and drift.
*/
@(private)
find_rewrite_index :: proc(
	rules: []config.Rewrite,
	name: string,
	from := 0,
) -> (
	index: int,
	found: bool,
) {
	for r, offset in rules[from:] {
		i := offset + from
		if r.wildcard {
			// "*.lan." matches any strictly deeper name, which is `dns.name_below`
			// exactly: the label-break guard that keeps "notlan." out of a rule
			// written for "lan.", and the case-insensitive comparison that DNS
			// requires, are both its business rather than this loop's.
			if dns.name_below(name, r.domain) {
				return i, true
			}
			continue
		}
		if dns.name_equal_fold(name, r.domain) {
			return i, true
		}
	}
	return 0, false
}

/*
The CHAOS-class TXT names monitoring tools ask a server about itself:
version.bind and version.server, hostname.bind and id.server. Answered as
`server.identity` says - see `config.Identity` - and logged `detail=chaos`
whichever way, a refusal included. False for any other query, which is left to
the class refusal after it.
*/
@(private)
answer_chaos :: proc(st: ^Query_State) -> bool {
	if st.q.type != .TXT && st.q.type != .ANY {
		return false
	}
	is_version: bool
	switch {
	case dns.name_equal_fold(st.q.name, "version.bind."), dns.name_equal_fold(st.q.name, "version.server."):
		is_version = true
	case dns.name_equal_fold(st.q.name, "hostname.bind."), dns.name_equal_fold(st.q.name, "id.server."):
	case:
		return false
	}

	cfg := &live(st.s).cfg.server
	text: string
	switch cfg.identity {
	case .Off:
		out, built := dns.error_response(st.query, st.msg, .Refused, st.allocator, st.limit)
		log_query(st.s, st.client, st.proto, st.q, .Refused, "chaos", st.started)
		return answered(st, out, .Refused, built)
	case .Text:
		text = cfg.identity_text
	case .Version:
		text = PRODUCT + " " + VERSION if is_version else PRODUCT
	}

	// On the stack, as in `answer_special_use`: the encode below is their only
	// reader.
	strs := [1]string{text}
	answers := [1]dns.Record{{name = st.q.name, type = .TXT, class = .CH, ttl = 0, data = dns.Rdata_TXT{strings = strs[:]}}}
	resp := dns.make_response(st.msg, .No_Error, st.allocator)
	resp.answer = answers[:]
	out, _, err := dns.encode_message(resp, st.allocator, st.limit)
	if err != .None {
		// Still answered where the allocator ran dry: the name is ours, and
		// falling through would answer it REFUSED, which says something untrue
		// about it. Any other error is the class refusal's to answer.
		if err != .Out_Of_Memory {
			return false
		}
		out = nil
	}
	// Nothing built is a failure, as for every local answer.
	if len(out) == 0 {
		count_answer(&st.s.stats.failed)
	}
	log_query(st.s, st.client, st.proto, st.q, .Local if len(out) > 0 else .Failed, "chaos", st.started)
	return answered(st, out, .Local, len(out) > 0)
}

/*
One line per query, once `log.queries` is on.

`detail` says where the outcome came from, and takes one of three shapes: the
name of the upstream that answered, on `outcome=forwarded`; a bare token naming
the guard that decided, on everything else - `list`, `rewrite`, `cache`,
`upstream`; or `reason:upstream` where a named server supplied an answer this
server then refused - `dnssec:`, `rcode:`, `opt:` and `answer-over-budget:`
(`OVER_BUDGET_DETAIL`). The reason stays in front
so that grepping the token still finds every one of them.
*/
@(private)
log_query :: proc(
	s: ^Server,
	client: string,
	proto: Protocol,
	q: dns.Question,
	outcome: Outcome,
	detail: string,
	started: time.Tick,
) {
	// A prefetch is not a query anybody sent; see `prefetching`.
	if !live(s).cfg.log.queries || prefetching {
		return
	}
	elapsed := loop.tick_since(started)
	/*
	The source address and the port it sent from are two fields, not one.

	`client` arrives as the listener wrote it, `host:port`, and the port is a
	different one on every datagram - so a line that carries the two joined is a
	line an operator has to take apart again before they can select on the source
	at all. Split here instead: `client` is what a filter matches on, and `port`
	stays beside it because on the stream transports it is what tells one
	connection from another.

	`split_port` reads the bracketed IPv6 form as well, and returns slices of
	`client` rather than copies, so this adds no allocation to the query path. A
	label it cannot read goes through whole under `client` with `port=0`: an
	address this server could not take apart is still the address it saw.
	*/
	host, port, split_ok := netx.split_port(client)
	if !split_ok {
		host, port = client, 0
	}
	/*
	Two of these are not this server's text, so both go through `quote`: a
	query name is bytes a client chose, and `detail` carries an upstream's name
	out of the configuration whenever one is named in it.

	Presentation form is not enough on its own. It escapes the control range,
	the space and the backslash, but `"` and `=` are printable and go through as
	they are - which are exactly the two bytes that would otherwise end the
	value early and let a name invent a field of its own.

	The rest are addresses, enum names and numbers.
	*/
	logx.eventf(
		.Info,
		"query",
		"client=%s port=%d proto=%s qtype=%s qname=%s outcome=%s detail=%s ms=%.1f",
		host,
		port,
		proto_name(proto),
		dns.type_name(q.type),
		logx.quote(dns.name_trim_root(q.name)),
		outcome_name(outcome),
		logx.quote(detail),
		time.duration_milliseconds(elapsed),
	)
}

@(private)
outcome_name :: proc(o: Outcome) -> string {
	switch o {
	case .Forwarded:
		return "forwarded"
	case .Cached:
		return "cached"
	case .Blocked:
		return "blocked"
	case .Rewritten:
		return "rewritten"
	case .Local:
		return "local"
	case .Failed:
		return "failed"
	case .Refused:
		return "refused"
	}
	return "unknown"
}

@(private)
proto_name :: proc(p: Protocol) -> string {
	switch p {
	case .UDP:
		return "udp"
	case .TCP:
		return "tcp"
	case .DoT:
		return "dot"
	case .DoH:
		return "doh"
	}
	return "?"
}

stats_of :: proc(s: ^Server) -> Stats {
	return Stats {
		queries = sync.atomic_load(&s.stats.queries),
		blocked = sync.atomic_load(&s.stats.blocked),
		cached = sync.atomic_load(&s.stats.cached),
		forwarded = sync.atomic_load(&s.stats.forwarded),
		failed = sync.atomic_load(&s.stats.failed),
		rewritten = sync.atomic_load(&s.stats.rewritten),
		dropped = sync.atomic_load(&s.stats.dropped),
		refused = sync.atomic_load(&s.stats.refused),
		conn_refused = sync.atomic_load(&s.stats.conn_refused),
		conn_failed = sync.atomic_load(&s.stats.conn_failed),
		accept_backoff = sync.atomic_load(&s.stats.accept_backoff),
		handshakes = sync.atomic_load(&s.stats.handshakes),
		secure = sync.atomic_load(&s.stats.secure),
		bogus = sync.atomic_load(&s.stats.bogus),
		rebind = sync.atomic_load(&s.stats.rebind),
		special_use = sync.atomic_load(&s.stats.special_use),
		unreadable_rcode = sync.atomic_load(&s.stats.unreadable_rcode),
		coalesced = sync.atomic_load(&s.stats.coalesced),
		upstream_shed = sync.atomic_load(&s.stats.upstream_shed),
	}
}
