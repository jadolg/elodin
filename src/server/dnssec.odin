package server

import "core:mem"
import "core:strings"
import "core:time"
import "elodin:dns"
import "elodin:dnssec"
import "elodin:logx"
import "elodin:quote"
import "elodin:upstream"

/*
DNSSEC validation, from the resolver's side.

Two things change once validation is on. Queries go upstream with DO and CD set,
because the validator needs the signatures and wants to reach its own verdict
rather than inherit the upstream's. And the answer is no longer handed back
untouched: a bogus one becomes SERVFAIL, a good one may gain the AD bit, and a
client that never asked for DNSSEC records has them taken back out.
*/

// Extended DNS error codes, RFC 8914. Sent only to clients that use EDNS0,
// which is the only place there is to put them.
//
// Section 4.1, "Other", for `unreadable_rcode_refusal`: the error does not match
// any of the pre-defined codes, so the EXTRA-TEXT is what carries it. There is
// no code for "the responder's rcode is not one a client can be handed", and
// inventing a nearer-sounding one - a network error, an unreachable authority -
// would say something untrue about an upstream that answered.
@(private)
EDE_OTHER :: 0
EDE_DNSSEC_BOGUS :: 6
EDE_SIGNATURE_EXPIRED :: 7
EDE_SIGNATURE_NOT_YET_VALID :: 8
// Code 15, "Blocked", for the rebinding guard: the answer was withheld for an
// internal security policy of the resolver's, which is exactly what that is. 17
// ("Filtered") is the one for filtering the client itself asked for, and nobody
// asked for this.
EDE_BLOCKED :: 15
EDE_NO_REACHABLE_AUTHORITY :: 22
EDE_UNSUPPORTED_NSEC3_ITERATIONS :: 27
// Code 30, "Invalid Query Type" (RFC 9824 section 3.5): a question for a type
// that ought not appear in a query.
EDE_INVALID_QUERY_TYPE :: 30

/*
Build the validator and wire it to the upstream group.

Returns false when a configured trust anchor cannot be read, which is worth
refusing to start over: an anchor nobody can parse is an anchor nobody is
validating against.
*/
start_validator :: proc(s: ^Server, l: ^Live) -> bool {
	if !l.cfg.dnssec.enabled {
		return true
	}

	/*
	Before anything is validated, and before the line below reports what we are
	validating against: this asks the linked libcrypto which algorithms it will
	actually run, and it is where an operator on a host whose crypto policy
	rules one out finds that out - as a warning at start-up, rather than as a
	zone that is insecure here and secure everywhere else.
	*/
	dnssec.probe_algorithms()

	anchors: []dnssec.Trust_Anchor
	if len(l.cfg.dnssec.trust_anchors) > 0 {
		parsed := make([dynamic]dnssec.Trust_Anchor, 0, len(l.cfg.dnssec.trust_anchors))
		for line in l.cfg.dnssec.trust_anchors {
			anchor, ok := dnssec.parse_trust_anchor(line)
			if !ok {
				logx.errorf("dnssec: cannot read trust anchor %q", quote.Quoted(line))
				// The ones before it parsed, and this is where they stop being
				// anybody's: the server is refusing to start, so `stop_validator`
				// never runs to release them.
				for done in parsed {
					dnssec.destroy_trust_anchor(done)
				}
				delete(parsed)
				return false
			}
			append(&parsed, anchor)
		}
		anchors = parsed[:]
		l.anchors = anchors

		// An operator who anchors a zone below the root is asking for that zone
		// to be validated, so the locally-served bypass must step aside for a
		// name it covers. The root anchor is not one of these: it covers every
		// name yet cannot validate the AS112 zones the bypass exists for, which
		// is the whole reason the bypass is there.
		zones := make([dynamic]string, 0, len(parsed))
		for anchor in parsed {
			if anchor.zone != "." {
				append(&zones, anchor.zone)
			}
		}
		l.anchor_zones = zones[:]
	}

	/*
	And refused to start on, for the reason an anchor that will not parse is: an
	anchor naming an algorithm the library will not run anchors nothing, so the
	zone it covers is an insecure delegation the moment it is asked about.

	A chain starts at the closest anchor above the name (`zone_trust`), so each
	anchored zone is asked this. The root is where every chain outside the
	operator's own anchored zones starts, and gets its own two messages.

	The two ways of failing that fail differently, which is why they are told
	apart below. An anchor for the root whose algorithm the library will not run
	leaves `fetch_keys` with nothing checkable, so the root is insecure and
	every answer goes out unvalidated: no AD bit anywhere and no SERVFAIL
	either, which is the failure a validating resolver exists to not have. No
	root anchor at all leaves `zone_keys` with nothing to match, which is
	`Indeterminate` and SERVFAILs every name outside the anchored zones instead.
	Neither is a server worth starting; an operator who does want unvalidated
	answers has `dnssec.enabled: false` to ask for them with.
	*/
	in_use := anchors if len(anchors) > 0 else dnssec.root_anchors()
	if !dnssec.usable_anchor(in_use, ".") {
		if dnssec.anchors_the_root(in_use) {
			logx.errorf("dnssec: no trust anchor for the root names an algorithm and digest this build can check")
			logx.errorf("dnssec: no name outside the anchored zones would be validated; check the host crypto policy, or set dnssec.enabled: false")
		} else {
			logx.errorf("dnssec: no trust anchor covers the root, which is where every chain outside the anchored zones starts")
			logx.errorf("dnssec: every name outside the anchored zones would fail to validate; anchor `.` as well, or set dnssec.enabled: false")
		}
		// The validator is still nil, and `destroy_validator` takes that; what
		// this is here for is the anchors parsed above, which the refusal to
		// start would otherwise leave behind.
		stop_validator(l)
		return false
	}
	if zone, found := dnssec.unfollowable_anchor_zone(in_use); found {
		logx.errorf("dnssec: no trust anchor for %s names an algorithm and digest this build can check", zone)
		logx.errorf("dnssec: %s would be served unvalidated; check the host crypto policy, or remove its anchors", zone)
		stop_validator(l)
		return false
	}

	/*
	A number that leaves no reservation is the bound switched off, and #356 with
	it: the walks are what hold the queries in flight, so allowing as many walks
	as there may be queries in flight allows a client to hold all of them.

	Only for a figure somebody wrote. With a bound of one or two the derivation
	has nowhere to reserve from and returns one, and a server warning about the
	number it chose for itself is a warning nobody can act on or silence.

	Said rather than refused or held down, which is this file's rule for a
	configured number everywhere else: an operator who names a figure gets it. A
	resolver that will not start, or one quietly running at a number nobody
	chose, is worse than one that says what it is doing.
	*/
	if !l.cfg.server.sizing.derived_chain_walks && l.cfg.dnssec.max_chain_walks >= l.cfg.server.max_pending {
		logx.warnf(
			"dnssec: max_chain_walks %d leaves none of the %d queries server.max_pending allows in flight reserved, so a flood of fresh names can hold them all; see issue #356",
			l.cfg.dnssec.max_chain_walks,
			l.cfg.server.max_pending,
		)
	}
	// The same for the connections, and said the same way: a bound that allows as
	// many walks as there may be connections is that bound switched off.
	if !l.cfg.server.sizing.derived_connection_walks &&
	   l.cfg.dnssec.max_connection_walks >= l.cfg.server.max_connections {
		logx.warnf(
			"dnssec: max_connection_walks %d leaves none of the %d connections reserved, so a flood of fresh names can hold them all; see issue #356",
			l.cfg.dnssec.max_connection_walks,
			l.cfg.server.max_connections,
		)
	}

	/*
	The memory the figure implies, said once at startup for anyone who raised it.

	Only upward. A number below the default buys less memory and more chain
	walks, which the setting's own documentation covers and an operator setting
	it has already chosen; one above it buys memory on a machine this server
	cannot see the size of, and `MAX_CACHED_ZONE_BYTES` is not a figure anybody
	is going to work out from docs/dnssec.md while editing a config file.

	Said rather than refused or held down, which is this file's rule for a
	configured number everywhere else - see the warning above. There is no
	ceiling that is right for every machine, so refusing one would be this
	server inventing a limit on the operator's own memory, and a resolver that
	will not start is worse than one that says what it is doing.
	*/
	if l.cfg.dnssec.max_cached_zones > dnssec.DEFAULT_MAX_CACHED_ZONES {
		logx.warnf(
			"dnssec: max_cached_zones %d lets the zone cache reach about %d MB of keys, against %d MB at the default of %d",
			l.cfg.dnssec.max_cached_zones,
			(l.cfg.dnssec.max_cached_zones * dnssec.MAX_CACHED_ZONE_BYTES) / (1024 * 1024),
			(dnssec.DEFAULT_MAX_CACHED_ZONES * dnssec.MAX_CACHED_ZONE_BYTES) / (1024 * 1024),
			dnssec.DEFAULT_MAX_CACHED_ZONES,
		)
	}

	l.validator = dnssec.make_validator(
		validator_query,
		s,
		dnssec.Options {
			anchors = anchors,
			max_nsec3_iterations = l.cfg.dnssec.max_nsec3_iterations,
			max_chain_walks = l.cfg.dnssec.max_chain_walks,
			max_connection_walks = l.cfg.dnssec.max_connection_walks,
			// The one dial on how much memory validation may hold. Zero here
			// takes the validator's own default, as everywhere else.
			max_cached_zones     = l.cfg.dnssec.max_cached_zones,
			anchor_keys_cached   = key_tag_signal,
		},
	)
	// The bound is named here because it is the number an operator watching
	// `elodin_dnssec_queries_shed_total` rise is being told to raise, and
	// `config.derive_chain_walks` usually picked it rather than the file. Read
	// back off the validator rather than off the configuration: a validator
	// built from a configuration that never went through `config.load_string` -
	// which is every one the tests assemble by hand - substitutes its own
	// default, and a log line naming a number nothing is using is worse than no
	// line at all.
	logx.infof(
		"dnssec: validating against %d trust anchor(s), at most %d chain walks upstream at once for queries in flight and %d for queries on connections",
		len(anchors) if len(anchors) > 0 else len(dnssec.root_anchors()),
		dnssec.chain_walk_limit(l.validator, .Shared),
		dnssec.chain_walk_limit(l.validator, .Connection),
	)
	return true
}

/*
Tear the validator down, and release the anchors it was validating against.

The anchors are not the validator's to free - it borrows the slice, and an
unconfigured one borrows `dnssec.root_anchors`, which is static - so
`destroy_validator` leaves them alone and this is where the ones
`start_validator` parsed go. Nothing here runs for the built-in anchors, which
never filled `l.anchors` in the first place.
*/
stop_validator :: proc(l: ^Live) {
	dnssec.destroy_validator(l.validator)
	l.validator = nil

	for anchor in l.anchors {
		dnssec.destroy_trust_anchor(anchor)
	}
	delete(l.anchors)
	l.anchors = nil
	// Only the slice: the strings in it are the anchors' own `zone` fields,
	// released just above.
	delete(l.anchor_zones)
	l.anchor_zones = nil
}

// Drop cached zone keys whose lifetime has run out.
sweep_validator :: proc(s: ^Server) -> int {
	return dnssec.sweep(live(s).validator)
}

/*
Fetch a DS or DNSKEY set for the validator.

Runs on the fiber that is already answering a client, so it borrows that
request's arena and waits on the same upstream group, parked while it does.

It is still a query held in flight for a round trip, and a chain walk makes one
of these per label of a name the client chose. What stops a client choosing how
many queries are held that way is `dnssec.max_chain_walks`, which
`config.derive_chain_walks` sets to everything but a reserved quarter of
`server.max_pending`: that quarter cannot be inside a walk, so it turns over in a
round trip rather than in thirty of them, whatever a flood is doing. Free of the
walk and of every other upstream wait too, which `upstream_wait_ceiling` bounds
to the same figure rather than this. A walk past the bound reads the caches and
gives up where it would have called this, which the client sees as the SERVFAIL
an unreachable authority produces.

Not only the flood's own names, and the difference is worth knowing before
setting the number: a walk needs a DS lookup at every label below the deepest
zone it has cached, and it cannot call a zone unsigned without one either - so
while every slot is held, what still answers is what the caches hold, and every
other cold name is SERVFAIL, signed or not.

A query in a connection's own place is held to `dnssec.max_connection_walks`
instead, a share of `server.max_connections`, so a flood on one population cannot
spend the other's walks. See `Validator.walks`, `dnssec.Walk_Pool` and issue #356.
*/
@(private)
validator_query :: proc(
	ctx: rawptr,
	name: string,
	type: dns.Type,
	allocator: mem.Allocator,
	// The client question's, so the walk's lookups share its one budget.
	deadline: ^time.Tick,
) -> (
	wire: []u8,
	ok: bool,
) {
	s := cast(^Server)ctx

	tags := signalled_key_tags(s, name, type)
	asked, built := upstream_query({name = name, type = type, class = .IN}, true, true, allocator, key_tags = tags)
	if !built {
		return nil, false
	}
	/*
	`resolve_answerable` rather than `resolve`: this is a lookup the server
	makes on its own account, and a SERVFAIL from the first upstream to reply
	is not an answer about the delegation - it is one server declining to say.
	Another in the group may know, and if none do the reply still comes back
	for `zone_step` to read the rcode off and call the chain unavailable.

	`s.group` for a name outside the operator's anchored zones, whatever the type:
	there the walk is the public tree's, and a route points at a local authority
	that answers questions about its own zone out of its own data. A router
	authoritative for `home.arpa.` answers `home.arpa. DS` with an unsigned
	NODATA rather than forwarding to `arpa.`, where the signed proof that the
	delegation carries no DS is the only copy there is. That answer breaks the
	chain instead of completing it - the failure of issue #194, rebuilt by a
	different road. See `routes.odin`.

	`route_group` inside an anchored zone (issue #226). The walk starts at the
	anchor there, so every lookup it makes is about that zone's own data - its
	keys, and the DS of a cut below it - and the public tree has none of it for a
	zone signed internally. The route's authority does, and `route_group` still
	sends a `DS` at a nested route's apex to whoever answers its parent.
	*/
	group := route_group(s, name, type) if covered_by_local_anchor(s, name) else live(s).group
	response, _, uerr := upstream.resolve_answerable(group, asked, allocator, deadline)
	if uerr != .None {
		report_chain_fetch_failed(type, name, uerr)
		return nil, false
	}
	/*
	And a referral, which `resolve_answerable` hands back where no member did
	better, fetched nothing either (issue #410). Read as a reply, a `DS` one has
	neither the DS nor a signed denial of it and a `DNSKEY` one no keys, and the
	walk would call the chain forged - Bogus - rather than unavailable.
	*/
	if dns.peek_referral(response) {
		report_chain_fetch_failed(type, name, .None)
		return nil, false
	}
	/*
	And a reply whose OPT record this server cannot account for (issue #353),
	which `resolve_answerable` also hands back where no member did better. A
	client is refused it in `resolve_query`; the walk is not handed it either.
	*/
	if dns.peek_opt_unreadable(response) {
		logx.gated_warnf(
			&chain_fetch_opt_reported,
			"dnssec: %s %s could not be fetched: the group answered with a malformed OPT record",
			dns.type_name(type),
			dns.name_trim_root(name),
		)
		return nil, false
	}
	/*
	And an error rcode, which `resolve_answerable` also hands back where no
	member did better. The walk reads it itself and calls the chain unavailable,
	so it is returned as it is; this line is the only place that says which
	lookup it was and what the group answered.
	*/
	if rcode := dns.peek_rcode(response); rcode != .No_Error && rcode != .NX_Domain {
		logx.gated_warnf(
			&chain_fetch_rcode_reported,
			"dnssec: %s %s could not be fetched: the group answered %s",
			dns.type_name(type),
			dns.name_trim_root(name),
			rcode_text(rcode),
		)
	}
	return response, true
}

/*
The key tags RFC 8145 signals on a lookup of `name`'s `type`: the trust anchors'
for `name`, on a DNSKEY lookup for an anchored zone while
`dnssec.trust_anchor_signaling` is on (sections 4.2 and 5.2, which say a
validating resolver SHOULD send them there and SHOULD NOT for other zones).
Empty otherwise.
*/
@(private)
signalled_key_tags :: proc(s: ^Server, name: string, type: dns.Type) -> []u16 {
	l := live(s)
	if type != .DNSKEY || !l.cfg.dnssec.trust_anchor_signaling || l.validator == nil {
		return nil
	}
	return dnssec.anchor_key_tags(l.validator, name, context.temp_allocator)
}

/*
`dnssec.Options.anchor_keys_cached`: the Key Tag query RFC 8145 5.2 asks for,
while `dnssec.trust_anchor_signaling` is on. Sent once the anchor's keys are
established, not after every DNSKEY lookup: keys that could not be had or did
not validate are not cached, so every walk fetches them again, and a Key Tag
query each would double what a failing or broken upstream is sent.
*/
@(private)
key_tag_signal :: proc(ctx: rawptr, zone: string, tags: []u16) {
	s := cast(^Server)ctx
	if live(s).cfg.dnssec.trust_anchor_signaling && len(tags) > 0 {
		send_key_tag_query(s, zone, tags)
	}
}

// A Key Tag query waiting to be sent; see `send_key_tag_query`.
@(private)
Key_Tag_Query :: struct {
	server: ^Server,
	zone:   string,
	tags:   []u16,
}

/*
RFC 8145 5.2: the Key Tag query (`_ta-<tags>.<zone>`, NULL) that a DNSKEY
lookup for a trust anchor's zone SHOULD be accompanied by, asked of the group
that lookup asks; see `key_tag_signal` for when. Sent on a fiber of its own, counted among `server.max_pending`
and the upstream waits like a prefetch, so the walk that set it off does not wait
on it; its answer is the zone operators' to count and is dropped. Not sent when
either count is full, or when the name would not fit
(`dnssec.key_tag_query_name`).
*/
@(private)
send_key_tag_query :: proc(s: ^Server, zone: string, tags: []u16) {
	// Held for the job's whole wait, so Key Tag queries cannot fill the quarter
	// of `max_pending` kept back from upstream waits (`upstream_wait_ceiling`).
	if !upstream_wait_begin(s, upstream_wait_ceiling(s)) {
		return
	}
	q := new(Key_Tag_Query)
	if q == nil {
		upstream_wait_end(s)
		return
	}
	zone_err: mem.Allocator_Error
	tags_built: bool
	q.server = s
	q.zone, zone_err = strings.clone(zone)
	q.tags, tags_built = dns.alloc_slice([]u16, len(tags), context.allocator)
	if zone_err != nil || !tags_built {
		key_tag_query_free(q)
		upstream_wait_end(s)
		return
	}
	copy(q.tags, tags)
	if submit_query(s, key_tag_query_job, q, live(s).cfg.server.max_pending) != .Accepted {
		key_tag_query_free(q)
		upstream_wait_end(s)
	}
}

@(private)
key_tag_query_free :: proc(q: ^Key_Tag_Query) {
	delete(q.zone)
	delete(q.tags)
	free(q)
}

@(private)
key_tag_query_job :: proc(data: rawptr) {
	q := cast(^Key_Tag_Query)data
	s := q.server
	// Last of all, as in `refresh_job`.
	defer query_done(s)
	defer upstream_wait_end(s)
	pin_scope(s)
	defer key_tag_query_free(q)
	qname, named := dnssec.key_tag_query_name(q.zone, q.tags, context.temp_allocator)
	if !named {
		return
	}
	asked, built := upstream_query({name = qname, type = .NULL, class = .IN}, false, false, context.temp_allocator)
	if !built {
		return
	}
	// The group the DNSKEY lookup it goes with asked; see `validator_query`.
	group := route_group(s, q.zone, .DNSKEY) if covered_by_local_anchor(s, q.zone) else live(s).group
	_, _, _ = upstream.resolve_answerable(group, asked, context.temp_allocator)
}

/*
Say that a lookup the chain walk needed could not be made.

The cause of an `Indeterminate` verdict whose lookup could not be made, and the
only place it is written down: the verdict that
follows names a step ("chain of trust unavailable") and not the upstream error
behind it, so without this line at `warn` the client's SERVFAIL has no
explanation anywhere once the incident is over.

Once a window per kind of error, with the number held back, because a name the
group cannot reach is the client's to ask for as often as it likes - and one
kind of failure must not take the window of another. `.None` is the referral,
which fetched nothing without being an error.
*/
@(private)
chain_fetch_failed_reported: [upstream.Error]logx.Gate

// The same for a lookup the group answered with an error rcode.
@(private)
chain_fetch_rcode_reported: logx.Gate

// The line for a chain lookup answered with a malformed OPT record; a window of
// its own, so that it neither takes nor is taken by the rcode line's.
@(private)
chain_fetch_opt_reported: logx.Gate

@(private)
report_chain_fetch_failed :: proc(type: dns.Type, name: string, uerr: upstream.Error) {
	g := &chain_fetch_failed_reported[uerr]
	shown := dns.name_trim_root(name)
	if uerr == .None {
		logx.gated_warnf(g, "dnssec: %s %s could not be fetched: the group answered with a referral", dns.type_name(type), shown)
	} else {
		logx.gated_warnf(g, "dnssec: %s %s could not be fetched: %v", dns.type_name(type), shown, uerr)
	}
}

// Opens once a window for an answer that lost its AD bit to a failed rebuild; see below.
@(private)
prune_failure_reported: logx.Gate

/*
A flag of its own for the verdict this server reached about itself.

A shed walk is an `Indeterminate`, so it could share `indeterminate_reported` -
and the two are provoked by different things at different rates. A shed is the
one verdict whose rate a client chooses: under a flood it is every query, so
sharing would have the first shed spend the `warn` that a genuinely unreachable
parent needed, or the reverse. They are also the two an operator would act on
differently, which is the test for whether a flag is worth splitting.

Its line says what no other line here can: which setting was reached, and where
the count lives. See `report_bogus`.
*/
@(private)
chain_walk_shed_reported: bool

/*
Turn a validated upstream answer into the one the client gets.

An answer this server is about to vouch for is first cut down to the records it
actually checked. The verdict covers the RRsets the validator looked at, and a
response carries whatever else its sender chose to put in the authority and
additional sections - so passing those on under an AD bit would lend our name to
a delegation, or an address, that nothing here examined (RFC 4035 section
3.2.3). `dnssec.strip_unauthenticated` has the whole argument for taking them
out rather than trying to check them - and for the one part of it that is
checked instead, the address hints beside an HTTPS, SVCB, SRV or MX answer.

A client that set DO asked for the signatures and keeps every record that
survived the prune above. One that did not has the DNSSEC records taken back
out, because RFC 4035 says not to send them unasked and because they would
otherwise push ordinary answers past the point where they need a retry over TCP.
*/
@(private)
present_response :: proc(
	wire: []u8,
	query: dns.Message,
	qtype: dns.Type,
	result: dnssec.Result,
	// The request's reading counter: both rebuilds below read this response
	// again, into the same arena. See `dns.REQUEST_DECODE_BUDGET`.
	spent: ^int,
	allocator: mem.Allocator,
) -> (
	out: []u8,
	// False where the prune ran out of memory: nothing to send, and nothing
	// to cache, rather than the answer without AD for the life of the entry.
	ok: bool,
) #optional_ok {
	out = wire
	secure := result.status == .Secure
	if secure {
		/*
		Rebuilt at full size, as below: this is what goes into the cache.

		A response that cannot be rebuilt keeps its records and loses the bit
		instead. The alternative - serving the message as it stands with AD set
		- is the thing this call exists to prevent, and refusing the answer
		outright would let a message we merely failed to re-encode take down a
		name that validated perfectly well.
		*/
		dry: bool
		pruned, pruned_ok := dnssec.strip_unauthenticated(out, result, allocator, spent = spent, refused = &dry)
		if dry {
			return nil, false
		}
		if pruned_ok {
			out = pruned
		} else {
			/*
			Said out loud, because everything else about this is silent. The
			answer validated - `Stats.secure` has already counted it - and the
			client is about to get it without the bit that says so, which from
			the outside is indistinguishable from a zone that is not signed. The
			copy stored in the cache is the AD-less one too, so every later
			client for that name loses it as well, for the life of the entry.

			Reachable rather than theoretical: `encode_message` refuses raw RDATA
			of a compressible type that still holds a compression pointer, which
			is what `decode_raw_rdata` leaves behind when it could not expand
			one, so an MX or an NS this decoder could not fully read takes the
			bit down with it.
			*/
			/*
			Once a window at warn, then at debug, through a `logx.Gate`. The condition
			is per-answer and remotely reachable, so a name that trips it every
			time would otherwise let whoever queries it decide how much this
			server writes to disk.
			*/
			name := dns.name_trim_root(query.question[0].name if len(query.question) > 0 else "?")
			logx.gated_warnf(
				&prune_failure_reported,
				"dnssec: %s %s validated but could not be rebuilt without its unauthenticated records; answering without the AD bit",
				dns.type_name(qtype),
				name,
			)
			secure = false
			/*
			Still held to the signatures, though: the records verified, so RFC
			4035 section 5.3.3 binds their TTLs whether or not AD goes out, and
			this copy is the one the cache keeps. Capped as one message, at the
			least any of the sets allows, since the sets cannot be told apart
			without the rebuild that just failed. In place, as `set_ad_bit`
			below already writes these bytes.
			*/
			dns.cap_ttls(out, dnssec.ttl_ceiling(result))
		}
	}
	if !dns.edns_do(query) {
		/*
		Rebuilt at full size rather than at this client's limit. What comes back
		here is what goes into the cache, and a copy trimmed to one client's UDP
		buffer would then be all any later client could be given. Shrinking to
		fit is `fit_response`'s job, once per client.
		*/
		out = strip_dnssec_records(out, query, qtype, spent, allocator, dns.MAX_MESSAGE)
	}
	/*
	AD records the verdict, not the audience. This message may end up in the
	cache and be served to clients that asked different questions about DNSSEC,
	so the bit is set from what was established and narrowed per client by
	`apply_ad_policy` on the way out.
	*/
	set_ad_bit(out, secure)
	/*
	CD went out on our own query and comes back echoed. Left alone it would tell
	the client that checking had been disabled, which is the opposite of what
	happened, so it is put back the way the client wrote it (RFC 4035 section
	3.2.2). Validation only runs when the client left it clear, so that is what
	it goes back to.
	*/
	set_cd_bit(out, query.flags.cd)
	return out, true
}

/*
Settle the header bits that are this server's to state: AA, RA, RD, Z, CD and AD.

Every answer goes through here, whether it came from the cache or from an
upstream a moment ago. Where we validated, `apply_ad_policy` narrows the stored
verdict to what this client asked about. Where we did not - DNSSEC switched off,
the client set CD, a class we do not validate - there is no verdict at all, and
whatever the upstream put in that bit is its claim rather than ours. Forwarding
it would lend our name to an assertion nothing here checked, which RFC 4035
section 3.2.2 asks a resolver never to do; on a plain UDP upstream, or one
reached over a connection nobody authenticated, that claim is anyone's to make.

CD is settled here too, for the same reason and on the same every-answer path:
it is the client's bit to have echoed (RFC 4035 section 3.2.2), not the
upstream's. An upstream's copy echoes the question this server put, which
carries CD when we validate - and some upstreams echo nothing at all: OpenDNS
clears CD on every answer. The validated path puts the client's bit back in
`present_response`, but an answer to a CD query is never validated and so never
passed through there, and a cached one carries whatever the query that filled
the entry was answered with.

RD, RA and AA are this server's to state as well, not the upstream's (RFC 1035
section 4.1.1). RD "is copied into the response" - from this client's query, not
from the one that filled the cache entry. RA says recursion is available here,
which it is whatever an authoritative-only upstream answered with. AA says the
responder is an authority for the name, which a forwarder never is. And the one
bit still reserved as Z "must be zero in all queries and responses", whatever an
upstream sent. Unbound and BIND build their own header for forwarded and cached
data the same way, and `dns.make_response` sets these bits so for every answer
built here.
*/
@(private)
settle_header :: proc(wire: []u8, query: dns.Message, validated: bool) {
	if len(wire) < dns.HEADER_SIZE {
		return
	}
	wire[2] &~= 0x04 | 0x01
	if query.flags.rd {
		wire[2] |= 0x01
	}
	wire[3] = (wire[3] | 0x80) &~ 0x40
	set_cd_bit(wire, query.flags.cd)
	if validated {
		apply_ad_policy(wire, query)
		return
	}
	set_ad_bit(wire, false)
}

/*
Take the AD bit back off for a client that never asked about authentication.

RFC 6840 section 5.8: the bit is an answer to a question, and a client that set
neither DO nor AD did not ask it. Applied to cache hits as much as to fresh
answers, so which client happened to warm an entry cannot change what a later
one is told.
*/
@(private)
apply_ad_policy :: proc(wire: []u8, query: dns.Message) {
	if dns.edns_do(query) || query.flags.ad {
		return
	}
	set_ad_bit(wire, false)
}

@(private)
set_ad_bit :: proc(wire: []u8, value: bool) {
	if len(wire) < dns.HEADER_SIZE {
		return
	}
	if value {
		wire[3] |= 0x20
	} else {
		wire[3] &~= 0x20
	}
}

@(private)
set_cd_bit :: proc(wire: []u8, value: bool) {
	if len(wire) < dns.HEADER_SIZE {
		return
	}
	if value {
		wire[3] |= 0x10
	} else {
		wire[3] &~= 0x10
	}
}

@(private)
strip_dnssec_records :: proc(
	wire: []u8,
	query: dns.Message,
	qtype: dns.Type,
	spent: ^int,
	allocator: mem.Allocator,
	limit: int,
) -> []u8 {
	msg, err := dns.decode_message(wire, allocator, spent)
	if err != .None {
		return wire
	}
	// Read before the OPT record goes, since the top bits of the rcode live in it.
	rcode := dns.rcode_of(msg)

	/*
	Each list reserved whole, and the answer as it arrived where one cannot be:
	a record lost to a failed append would turn the answer into a NODATA, and a
	lost OPT record would state a different rcode (RFC 6891 section 6.1.3).
	*/
	answer, answer_built := without_dnssec(msg.answer, qtype, allocator)
	authority, authority_built := without_dnssec(msg.authority, qtype, allocator)
	additional, additional_built := without_dnssec(msg.additional, qtype, allocator)
	if !answer_built || !authority_built || !additional_built {
		return wire
	}
	msg.answer, msg.authority = answer, authority

	if _, had := dns.find_opt(query); had {
		with_opt, with_opt_built := dns.alloc_list([dynamic]dns.Record, len(additional) + 1, allocator)
		if !with_opt_built {
			return wire
		}
		append(&with_opt, ..additional)
		append(&with_opt, dns.make_opt(dns.edns_udp_size(query), false, u8(u16(rcode) >> 4)))
		additional = with_opt[:]
	}
	msg.additional = additional

	out, _, enc := dns.encode_message(msg, allocator, limit)
	if enc != .None {
		return wire
	}
	return out
}

@(private)
without_dnssec :: proc(records: []dns.Record, qtype: dns.Type, allocator: mem.Allocator) -> (kept: []dns.Record, ok: bool) {
	out := dns.alloc_list([dynamic]dns.Record, len(records), allocator) or_return
	for rec in records {
		if rec.type == .OPT {
			continue
		}
		#partial switch rec.type {
		case .RRSIG, .NSEC, .NSEC3, .NSEC3PARAM:
			// Unless of course that is what was asked for.
			if rec.type != qtype && qtype != .ANY {
				continue
			}
		}
		append(&out, rec)
	}
	return out[:], true
}

/*
Say that an answer did not validate, at most once a window.

Both lines name the upstream the refused answer came from.

A verdict here is a property of the answer and not of the name, so the same
question put to a different server can validate perfectly. A group whose members
disagree about a zone - one that cannot reach it at all, one handing out a denial
that proves nothing - is then a server that fails some queries for that name and
answers the rest, and every other field on these two lines is identical across
both. Without the upstream there is nothing in the log to tell them apart and the
next step is a packet capture; with it, the counts per server say which one to
stop asking.

Through a `logx.Gate` rather than a line per refusal. Which question is asked is
the client's to choose, so a line per refusal is a line per query for anyone who
cares to ask for a name whose zone is broken - and at the rate `ratelimit` allows
one source, that is gigabytes a day of identical warnings, dropped by journald's
per-unit limit along with every legitimate line or filling the disk where
`log.file` is set. The first refusal is a `warn` at once and one more is let
through each window, saying how many it passed over (`held=`); the rest are
`debug`, and `bogus=` in the stats line carries the count.

A window rather than once per process, so a zone that breaks hours after the
first refusal still reaches `warn`, with `result.detail` naming the zone and the
step of its chain that failed. The client is on the `debug` line only: a `warn`
a minute naming it would keep a record of who asked whether or not
`log.queries` is on. The memory this server keeps of the verdict
(`cache.BOGUS_TTL`) bounds the upstream traffic behind them; this bounds what
they write down.

One gate per zone rather than one for every zone, or a zone that stays broken
and busy takes every window and one that breaks later, asked for once a minute,
is never heard: the case the window is here for. A fixed table, so the bound is
`ZONE_GATES` lines a window whatever names are asked, keyed on the zone the
detail names, or on the name's parent where there is no detail - which is the
zone for most names, and the same slot for every name a flood invents one label
under it. Best effort, not a guarantee: two zones can share a slot, an apex
question keys on its parent, and a flood that spreads over many parents can hold
all sixteen - what it cannot do is write more than sixteen lines a window.
*/
@(private)
ZONE_GATES :: 16

@(private)
bogus_reported: [ZONE_GATES]logx.Gate

@(private)
zone_gate :: proc(table: ^[ZONE_GATES]logx.Gate, q: dns.Question, result: dnssec.Result) -> ^logx.Gate {
	zone := dns.name_parent(q.name)
	if i := strings.index(result.detail, ": "); i >= 0 {
		zone = result.detail[:i]
	}
	/*
	FNV-1a over the name with ASCII folded, which is DNS's case rule, a byte at a
	time: a flood picks the names, so nothing here allocates per refusal, and the
	detail's zone has no length bound a buffer for `dns.fold_into` could be sized
	to.
	*/
	key := dns.name_trim_root(zone)
	h := u32(0x811c9dc5)
	for i in 0 ..< len(key) {
		h = (h ~ u32(dns.fold_byte(key[i]))) * 0x01000193
	}
	return &table[h % ZONE_GATES]
}

/*
A table of its own for the verdict that is not one, keyed the same way.

`Indeterminate` reaches this procedure beside `Bogus` because both are SERVFAIL
to the client, and it is the cheap one to provoke: a lost DNSKEY datagram or a
walk that ran out of its allowance under load produces it, and unlike a `Bogus`
verdict nothing remembers it, so it stays cheap. Sharing the Bogus table, a
stream of such transients would keep taking the windows, and a zone that really
is broken would be debug lines for as long as they lasted - which is the
guarantee this is here to make, lost to the failure mode least worth hearing
about. Per zone for the reason the Bogus table is: one zone whose authority is
unreachable must not keep a second from `warn`.
*/
@(private)
indeterminate_reported: [ZONE_GATES]logx.Gate

@(private)
report_bogus :: proc(q: dns.Question, client: string, result: dnssec.Result, from: string, shed := false) {
	if shed {
		report_shed_walk(q, client)
		return
	}
	gate := zone_gate(&bogus_reported if result.status == .Bogus else &indeterminate_reported, q, result)
	/*
	A reading this server refused on its own account - its memory, or the
	request's decode budget - is about this server, as a shed is: the line
	says so and leaves the upstream out, which answered and is not at fault.
	*/
	if reading_refused_verdict(result) {
		logx.gated_warnf_from(
			gate,
			client,
			"dnssec: %s %s was not validated: %s, so this server stopped reading the chain of trust; not the upstream's doing",
			dns.type_name(q.type),
			dns.name_trim_root(q.name),
			result.reason,
		)
		return
	}
	// The detail as arguments rather than formatted in here, so a refusal the
	// gate sends to a disabled `debug` formats nothing.
	logx.gated_warnf_from(
		gate,
		client,
		"dnssec: %s %s did not validate: %v (%s%s%s); answer came from %s",
		dns.type_name(q.type),
		dns.name_trim_root(q.name),
		result.status,
		result.reason,
		": " if result.detail != "" else "",
		result.detail,
		from,
	)
}

// Whether a verdict says only that this server would not read the chain: the
// request's decode budget or its memory, which `dnssec` reports as one reason.
@(private)
reading_refused_verdict :: proc(result: dnssec.Result) -> bool {
	return result.status == .Indeterminate && result.reason == dnssec.READING_OVER_BUDGET
}

/*
The one verdict here that is about this server rather than about the answer,
so the line says so and names the setting - and leaves the upstream out of
it, since blaming a server that answered perfectly well for a lookup this
one declined to make would send an operator to the wrong place entirely.

Still once per process, unlike the two above, and deliberately: a shed is
provoked by a flood and the figure for it, `elodin_dnssec_queries_shed_total`,
is one a flood cannot make an operator miss - unlike a Bogus verdict, whose
cause only the log holds. A line per window would only be the flood's to write.
*/
@(private)
report_shed_walk :: proc(q: dns.Question, client: string) {
	say, first := report_once(&chain_walk_shed_reported, logx.enabled(.Debug))
	if !say {
		return
	}
	if !first {
		logx.debugf(
			"dnssec: %s %s from %s was not validated: chain walks are at their limit",
			dns.type_name(q.type),
			dns.name_trim_root(q.name),
			client,
		)
		return
	}
	logx.warnf(
		"dnssec: %s %s from %s was not validated: this server was already walking as many chains of trust as dnssec.max_chain_walks and dnssec.max_connection_walks allow, so it stopped looking. Counted as elodin_dnssec_queries_shed_total; further ones are logged at debug level",
		dns.type_name(q.type),
		dns.name_trim_root(q.name),
		client,
	)
}

/*
The answer for a question whose response did not check out.

SERVFAIL is the only correct reply: an answer that cannot be authenticated must
not reach the client, and there is nothing else to send. The extended error says
which reason it was, so the difference between a forged answer, an unreachable
parent zone and a zone asking for more hashing than this server does is visible
from the client side.

The third has a code of its own (RFC 8914 section 4.28) and is worth using:
"no reachable authority" over a zone whose NSEC3 iteration count is past the
ceiling sends whoever is debugging it to look at connectivity, which is the one
thing that is fine.

So does a forgery verdict resting on signatures outside their validity period
(sections 4.8 and 4.9): that is usually this server's clock rather than the
zone, and "DNSSEC bogus" points the other way. See `dnssec.Lapsed`.
*/
@(private)
dnssec_failure_response :: proc(
	query: dns.Message,
	result: dnssec.Result,
	allocator: mem.Allocator,
	limit: int,
) -> (
	out: []u8,
	ok: bool,
) {
	code := u16(EDE_NO_REACHABLE_AUTHORITY)
	switch {
	case result.status == .Bogus && result.lapsed.window == .Expired:
		code = u16(EDE_SIGNATURE_EXPIRED)
	case result.status == .Bogus && result.lapsed.window == .Not_Yet_Valid:
		code = u16(EDE_SIGNATURE_NOT_YET_VALID)
	case result.status == .Bogus:
		code = u16(EDE_DNSSEC_BOGUS)
	case result.reason == dnssec.NSEC3_OVER_CEILING:
		code = u16(EDE_UNSUPPORTED_NSEC3_ITERATIONS)
	}
	/*
	The reason goes out as RFC 8914 extra text, except this one.

	Every other reason here describes the answer or the zone, which is what the
	client asked about. `WALKS_IN_FLIGHT` describes how busy this server is
	right now, and that is a different thing to hand out: it is state one client
	can read about every other client's traffic. An attacker running a slow
	probe for any cold name beside their flood would be told exactly when the
	slots saturate, which turns tuning the flood from guesswork into a closed
	loop.

	The code is unchanged - 22, the same an unreachable authority gets, which is
	the truth here - and the operator loses nothing: the reason is in the log
	line and the count is in `elodin_dnssec_queries_shed_total`. A client is
	told the answer could not be established, which is all it can act on.
	*/
	text := result.reason
	if result.reason == dnssec.WALKS_IN_FLIGHT {
		text = ""
	}
	resp := dns.make_response(query, .Serv_Fail, allocator)
	attach_extended_error(&resp, code, text, allocator)

	encoded, _, err := dns.encode_message(resp, allocator, limit)
	if err != .None {
		return nil, false
	}
	return encoded, true
}

/*
The extended error an answer that is served goes out with, or zero.

One reason has one: a denial served insecure because every NSEC3 record in it
asks for more hashing than `dnssec.max_nsec3_iterations` allows. RFC 9276
section 3.2 asks a resolver answering insecure or SERVFAIL over such a record to
say so with code 27, and the SERVFAIL half is `dnssec_failure_response`. Without
it the answer is indistinguishable from one out of an unsigned zone, and whoever
is wondering why a signed zone lost its AD bit has nothing to go on.
*/
@(private)
ceiling_ede :: proc(result: dnssec.Result) -> u16 {
	if result.status == .Insecure && result.reason == dnssec.NSEC3_OVER_CEILING {
		return u16(EDE_UNSUPPORTED_NSEC3_ITERATIONS)
	}
	return 0
}

/*
Write `code` into the answer's OPT record, for a client that sent one.

Only on an answer served as it arrived. Everything else is built here and
carries whatever error it was built with - a SERVFAIL its verdict's, a block its
own - and `normalise_client_opt` has already emptied the record of a forwarded
or cached answer, so what goes in is the only option in it that says anything
about the answer. No extra text: the code says it, and a cache hit has no
validator's reason to hand back.

An answer the option would push past `limit` goes without it, as a keepalive
does: the answer is the thing the client asked for.
*/
@(private)
attach_answer_ede :: proc(
	wire: []u8,
	query: dns.Message,
	outcome: Outcome,
	code: u16,
	limit: int,
	advertise: u16,
	spent: ^int,
	allocator: mem.Allocator,
) -> []u8 {
	if code == 0 || (outcome != .Forwarded && outcome != .Cached) || !dns.edns_present(query) {
		return wire
	}
	value := [2]u8{u8(code >> 8), u8(code)}
	out, ok := dns.ensure_edns_option(wire, .Ext_Error, value[:], advertise, allocator, spent)
	if !ok || len(out) > limit {
		return wire
	}
	return out
}

@(private)
attach_extended_error :: proc(resp: ^dns.Message, code: u16, text: string, allocator: mem.Allocator) {
	for &rec in resp.additional {
		if rec.type != .OPT {
			continue
		}
		/*
		Left without the error where the allocator ran dry: an extended error
		is diagnostic information only (RFC 8914 section 6), and the rcode it
		explains is in the header and the record's TTL already.
		*/
		payload, payload_built := dns.alloc_slice([]u8, 2 + len(text), allocator)
		options, options_built := dns.alloc_slice([]dns.EDNS_Option, 1, allocator)
		if !payload_built || !options_built {
			return
		}
		payload[0] = u8(code >> 8)
		payload[1] = u8(code)
		copy(payload[2:], transmute([]u8)text)

		options[0] = dns.EDNS_Option {
			code = u16(dns.EDNS_Option_Code.Ext_Error),
			data = payload,
		}
		rec.data = dns.Rdata_OPT{options = options}
		return
	}
}
