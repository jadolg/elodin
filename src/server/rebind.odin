package server

import "core:encoding/endian"
import "core:mem"
import "core:net"
import "elodin:config"
import "elodin:dns"
import "elodin:logx"
import "elodin:netx"

/*
Refusing an upstream answer that points a public name at a private address.

A page loaded from `rebind.attacker.example` is same-origin with whatever that
name resolves to, for as long as it resolves to it. So the attacker publishes the
name with a one-second TTL, lets the browser fetch the page, and then answers the
next lookup with 192.168.1.1 - and the page is now permitted, by the browser's
own rules, to read the router's admin interface. Nothing was compromised: the
same-origin policy is keyed on a name, the attacker owns the name, and the
attacker also decides what it means. The victim's browser is the proxy and the
victim's LAN is the vantage point.

The browser cannot see this happening; it asked a resolver and believed the
answer. The resolver can. That is the whole argument for the check being here,
and it is why every comparable product has one: dnsmasq's `--stop-dns-rebind`,
Unbound's `private-address`, AdGuard Home's rebinding protection.

It matters more for this program than for a resolver in general, because the
deployment it is written for is the one the attack is aimed at - a box on a LAN
that every device points at, sharing an address space with the router, the
printer and the NAS. 169.254.169.254 is worth naming on its own: it is the cloud
instance metadata endpoint, it answers unauthenticated to anything that can send
it a request, and what it hands back is credentials.

What is refused

An answer becomes NODATA - NOERROR with an empty answer section, an SOA in the
authority section so the client remembers it, and RFC 8914 extended error 15
saying why. Two decisions in that, both of which had a plausible alternative.

SERVFAIL was the alternative rcode, and it is what "this answer is not
trustworthy" usually means. It is wrong here for a reason specific to what
follows it: a stub resolver configured with two servers treats SERVFAIL as this
server having failed and asks the other one, which on a home network is the
router - and the router answers 192.168.1.1 quite happily. The refusal would
route the attack around itself. NODATA is an answer, so the stub stops. This is
the same reasoning that has blocklist hits answer NXDOMAIN rather than REFUSED.

Filtering the offending record out of the answer was the alternative shape, and
it is what Unbound's `private-address` does. Two things are wrong with it. A
mixed answer - one public address and one private - would be served with the
private one removed, which means the guard has to be exhaustive over every way an
address can be written into a response, now and after the next RR type is added;
a check that fails closed on the whole message is one decision made once. And a
filtered answer is an answer no authority ever gave, handed to the client under
this server's name with nothing to say a record is missing.

The refusal is not cached. `resolve_query` calls this before `cache.put`, which
is the ordering that matters - without it the first client's private answer is
stored and every later client is served it without the check ever running again -
but the synthesised NODATA is not stored either. What this saw was one answer,
not a property of the name, and an upstream that returns something sensible a
second later should be believed. The client's own negative caching is bounded by
the SOA's TTL, which is `blocking.block_ttl`: the same question ("how long should
a client hold on to an answer we made up instead of the real one") already had a
number, and inventing a second one to set differently would be inventing a
difference.

What is checked

The answer section, for A and AAAA records, and the `ipv4hint`/`ipv6hint`
parameters of SVCB and HTTPS records - which are addresses a browser connects to
without ever asking for the A record, so leaving them out would be a guard with a
documented way round it.

Only when the question is one whose answer a client turns into a connection: A,
AAAA, ANY, SVCB, HTTPS. That is not a security judgement about the other types so
much as what the skip is for - the check has to decode the response, and decoding
every MX and TXT answer a second time to look for address records that a stub
would discard is work on the forwarding path for nothing. A browser cannot be
made to issue any other type.

The additional section is left alone, except beside an SVCB or HTTPS answer.
Addresses there are ordinarily glue for names other than the one asked about: a
stub does not resolve a hostname out of them, and this server stores and serves
the response as a whole under the question's key, so there is no way to retrieve
one on its own. SVCB is the exception in the specification rather than here - RFC
9460 section 5 has the resolver put A and AAAA for the ServiceMode TargetName in
the additional section precisely so that the client does not have to ask for
them, so a client following it connects to what it finds there. That is the same
"address a browser reaches without ever asking for the A record" the hints are
covered for, arriving by the other door, and without this an `HTTPS 1 target.`
with no hints at all would be the way through.

An answer this server cannot decode is refused, not forwarded, for the five
question types above. Forwarding it would be the way round the whole guard, at
a cost to the attacker of one byte: they own the authoritative server, so they
emit a truthful answer section carrying 192.168.1.1 and an ARCOUNT of 100 with
nothing behind it, the count check in `decode_message` rejects the message, and
the bytes would reach the client verbatim - where glibc's `getanswer`, which
only ever walks the answer section, hands the browser the address.

It is not enough that such a message is also one the validator cannot validate
and the cache declines to store. The second half is true and useless: the client
is served either way. The first does not hold either. `validating` is false
whenever `dnssec.enabled` is off - which is a supported configuration and the
one recommended for an upstream that cannot return DNSSEC records - or the
client sets CD; and an attacker's own zone is unsigned in any case, so
validation reaches Insecure and serves it. A mitigation an attacker switches off
by not signing their zone is not one.

So it fails closed, and only exactly here: with the guard on, for the questions
the guard covers, when the part of the message a client acts on cannot be read.
An undecodable MX or TXT answer is forwarded.

That last clause is narrower than "when the decode fails", and the difference
matters in both directions. `decode_message` refuses a message for a malformed
record anywhere in it, authority and additional sections included, and a stub
reads neither - so refusing on those two would take down a name that resolves
today over bytes nothing acts on. `rebind_readable` therefore falls back to the
answer section alone, which is what has to be readable, and keeps the whole-
message requirement for the one case where the rest is acted on: an answer
carrying SVCB or HTTPS, whose additional section a client following RFC 9460
section 5 connects to. The ARCOUNT bypass above is refused by either decode -
the count check is in the prologue both share - so nothing is given back to the
attacker; see `rebind_readable`.

What it still costs is a name whose upstream emits an answer section this decoder
rejects becoming NODATA for A and AAAA where it would otherwise be forwarded - an answer
that is already not cacheable, not re-encodable and not validatable, so the
marginal loss is small and the fuzz corpus in `testdata/fuzz-corpus/dns` is what
keeps the set small. Widening it to every question type would be a different
change with a much larger blast radius, and is not this one.

What is exempt

`rewrites` need no exemption and have none: a rewritten name is answered out of
the configuration by `apply_rewrite`, several hundred lines before anything is
forwarded, so `nas.home` pointing at 192.168.1.50 never reaches an upstream and
never reaches this. Worth stating because it is the first thing an operator
worries about, and because it is a property of where the two checks sit rather
than of anything either of them does - a rewrite moved after the forwarding path
would quietly acquire the problem.

A CNAME rewrite is the one way a rewrite reaches this. Its target is looked up
as a question of its own (`chase_rewrite_alias`), and a target that is no rule
of ours is forwarded like any other name and checked like one - against
`rebind.allow_domains` by the target's name, since that is the question asked.

What does need an exemption is split horizon: a site whose upstream is its own
internal server, resolving `nas.corp.example` to an RFC 1918 address through the
public name space. `rebind.allow_domains` is the list of zones that may do it,
matched on the question rather than on the record's owner name - see the field.
`rebind.allow_loopback` is the other one, and is dnsmasq's
`--rebind-localhost-ok`.

A zone with an `upstream.zones` route is exempt without appearing in either
list. The route says the zone is answered by a local authority, and answering
with local addresses is what a local authority does, so the fact is already in
the configuration and asking for it twice would only leave the second half to be
forgotten. `allow_domains` covers what a route cannot: the site whose default
upstream is the internal server, where there is no per-zone route to read the
fact off.

`localhost.` is exempt without being configured, and only as far as loopback.
RFC 6761 section 6.3 makes 127.0.0.1 and ::1 the only answers that name may
have, so a loopback answer for it is legitimate by definition rather than by
anybody's policy - which is a different kind of exemption from the two above and
is why it is not a setting. Scoped to loopback rather than waved through
wholesale, because nothing forwards `.localhost` on purpose and an upstream that
answered `evil.localhost` with 192.168.1.1 would be doing something RFC 6761 does
not permit either; the exemption is for the addresses the RFC allows, not for the
name.

Answering the name here instead - which is what RFC 6761 asks a resolver to do,
and would mean it never reached the forwarding path at all - is a separate change
and a separate issue. This does not wait on it: two guards whose correctness
depends on which of them merged first is the coupling that turns into a live bug
when one lands and the other is still in review.

Whether this can be on by default is decided by these exemptions existing, and
the argument for the default it has is in `Rebind_Config`.
*/

// SvcParamKeys 4 and 6, RFC 9460 sections 7.3 and 7.4. Everything else in the
// parameter list is a port, an ALPN or a public key, none of which name a host.
@(private)
SVCB_IPV4HINT :: 4
@(private)
SVCB_IPV6HINT :: 6

/*
Whether this query's answer has to be read before it can be passed on.

The cheap half of the refusal below, asked by `resolve_query` before it decodes
anything: everything here is settled from the question and the configuration,
without looking at a single byte of the answer.

Split out so that the decode it gates can be the one the cache and the chain walk
do anyway. The guard reads the answer section of the same `dns.Message` those
two read instead of making a second pass over the same bytes for itself, which
is issue #188.

The five types are the ones an address reaches a client through:
`first_private_answer` takes addresses out of A, AAAA and the `ipv4hint` and
`ipv6hint` of SVCB and HTTPS, and ANY can carry any of them. Nothing in an MX, a
TXT or an SOA is something a browser connects to.

A zone with an `upstream.zones` route is exempt without being listed, which is
the second half of what a route means. Split horizon is the named reason this
guard defaults off, and a route is the operator stating in the configuration
that this zone is answered by a local authority - which answers with local
addresses, that being the whole of its job. Making them write the same zone into
`rebind.allow_domains` as well would hand them a second thing to configure
before the first one worked, and the symptom of forgetting is every internal
name coming back NODATA.

`allow_domains` keeps its own reason to exist: it covers the site whose *default*
upstream is internal, which is the arrangement operators reach for when there is
no route to reach for instead.
*/
@(private)
rebind_reads_answer :: proc(s: ^Server, q: dns.Question) -> bool {
	if !live(s).cfg.rebind.enabled {
		return false
	}
	#partial switch q.type {
	case .A, .AAAA, .ANY, .SVCB, .HTTPS:
	case:
		return false
	}
	return !rebind_exempt(live(s).cfg.rebind.allow_domains, q.name) && !is_zone_routed(s, q.name)
}

// The detail of a rebinding check this server could not read for itself.
REBIND_UNREAD :: "answer-unread"
// The detail of an answer refused because it could not be read, and so not checked.
REBIND_UNREADABLE :: "unreadable"
// The detail of an answer refused for naming a private address.
REBIND_PRIVATE :: "rebind"

/*
The answer to send instead, when the upstream's answer cannot be passed on.

`refused` false means there was nothing to object to and the caller carries on
with the response it has.

Reached only when `rebind_reads_answer` above said yes, which is the precondition
for everything here. That is where `rebind.enabled` is read - one bool per query
being the whole cost of this feature on a server that does not want it - and it
is also where the exemptions are, so a caller that skipped it would be running
the check on a name the operator said to leave alone.

`detail` is what the query log records beside `outcome=blocked`, and separates
the two reasons: `rebind` for an answer that named a private address, and
`unreadable` for one that could not be decoded and therefore could not be
checked. Both are this guard withholding an answer and both move the same
counter - they should each be zero in production, and a second counter for a
number that never moves is a number nobody reads - but they point an operator at
completely different things, so the log has to be able to say which.

A reading this server refused on its own account - its memory, or the request's
decode budget (`dns.reading_refused`) - is neither. It says nothing about the
answer, so it is SERVFAIL rather than a NODATA a client caches, and the detail
is `REBIND_UNREAD`: counted failed here, and logged failed by the caller.
*/
@(private)
rebind_refusal :: proc(
	s: ^Server,
	query: dns.Message,
	q: dns.Question,
	decoded: Decoded_Answer,
	limit: int,
	allocator: mem.Allocator,
) -> (
	out: []u8,
	detail: string,
	refused: bool,
) {
	msg, readable, err := rebind_readable(decoded)
	if !readable && dns.reading_refused(err) {
		count_answer(&s.stats.failed)
		out, _ = dns.error_response(nil, query, .Serv_Fail, allocator, limit)
		return out, REBIND_UNREAD, true
	}
	if !readable {
		report_unreadable(q.name, err)
		return rebind_unreadable_nodata(s, query, q, limit, allocator), REBIND_UNREADABLE, true
	}

	// Decided once, from the question, rather than read out of the configuration
	// beside each address: `localhost.` earns the same latitude the setting
	// grants, and one verdict per query is what keeps the two from drifting into
	// meaning different things about the same address.
	loopback_ok := live(s).cfg.rebind.allow_loopback || dns.name_at_or_below(q.name, config.LOCALHOST_ZONE)

	addr, v6, found := first_private_answer(msg, loopback_ok)
	if !found {
		return nil, "", false
	}

	count_answer(&s.stats.rebind)
	report_rebind(q.name, addr, v6, allocator)
	return rebind_nodata(s, query, q, limit, allocator), REBIND_PRIVATE, true
}

// The NODATA for an answer this guard cannot read, counted as its refusal.
@(private)
rebind_unreadable_nodata :: proc(s: ^Server, query: dns.Message, q: dns.Question, limit: int, allocator: mem.Allocator) -> []u8 {
	count_answer(&s.stats.rebind)
	return rebind_nodata(s, query, q, limit, allocator)
}

/*
The response, read as far as this guard has to read it.

`readable` false is the fail-closed case: bytes that cannot be checked are not
passed on, and `err` is what stopped the read. What is decided here is how much
of a message has to be readable before the answer counts as checkable, and it is
the answer section - plus the additional section when the answer carries an SVCB
or HTTPS record.

Both readings come from `decode_answer`, which made them for every reader on
this path at once. The whole message is what the checks want. When it did not
decode, the question is which part of it failed. A stub reads the answer section
and nothing else - glibc's `getanswer` never walks past it - so an answer section
that reads cleanly beside an authority or additional section that does not is one
this server can still check and still pass on. Refusing it would take a name down
over a part of the message nothing acts on, and that name resolves today.
`Decoded_Answer.partial` is that same decode stopped after the answer section,
and it is what the CNAME walk in `resolve_query` falls back to as well, for the
same reason.

None of which reopens the bypass the fail-closed rule was written for. That one
is an ARCOUNT claiming records that are not in the message, and the count check
that rejects it - eleven bytes needed per record, five per question, against the
bytes actually there - is in `decode_sections`' prologue, ahead of the branch
that stops at the answer section. Both decoders refuse it. What gets past the
prologue and fails later is a count that overruns by a record or two, and there
the answer section is read and checked as in any other message: a private
address in it is still found and the answer still refused. What the attacker
buys with the malformed tail is a decode that stops early, not an address that
goes unlooked-at.

The exception is an answer carrying SVCB or HTTPS. RFC 9460 section 5 has the
client take addresses for the target out of the additional section - see
`first_private_answer` - so there the part that did not read is a part that is
acted on, and the message is refused.

A record the decoder kept as `Rdata_Raw` is the other way a message can be
unreadable without saying so. `decode_record` does not fail on RDATA it cannot
parse; it keeps the bytes verbatim and reports success, which is right for a
forwarder and wrong for a check that reads the union tag to find addresses. An A
whose RDLENGTH disagrees or an SVCB whose TargetName this decoder refuses would
arrive as a blob, match none of the address cases, and be forwarded unexamined
with whatever a more forgiving client parses out of it - `ipv4hint` bytes sitting
untouched behind a target name only this decoder objects to. So a raw record
whose *type* is one of the four this guard reads addresses out of is unreadable,
by the same rule as the message: not checkable, not passed on. Every other type
is raw all the time by design and is none of this guard's business.
*/
@(private)
rebind_readable :: proc(decoded: Decoded_Answer) -> (msg: dns.Message, readable: bool, err: dns.Decode_Error) {
	if !decoded.full {
		// Neither reading came back, so there is nothing to look at. `err` is
		// what stopped the shorter of the two, which is the one that got
		// furthest into the part this guard cares about - falling back to what
		// stopped the whole-message decode for the case where the shorter one
		// was never attempted. That is a caller asking for a reading this guard
		// cannot use, which `rebind_reads_answer` is there to prevent; the
		// fallback is so that the day one gets past it the operator is told a
		// decode error rather than `None`, which reads as no error at all.
		if !decoded.partial {
			if decoded.partial_err != .None {
				return {}, false, decoded.partial_err
			}
			return {}, false, decoded.full_err
		}
		// The unread section is one the client acts on, so this is the refusal
		// the whole-message decode was already making.
		if answer_has_service(decoded.msg) {
			return {}, false, decoded.full_err
		}
	}
	if answer_has_raw_address(decoded.msg) {
		return {}, false, .Bad_Rdata
	}
	return decoded.msg, true, .None
}

/*
Whether the answer section carries an SVCB or HTTPS record.

On `rec.type` rather than on the union tag, because one caller is asking the
question about a message whose records may not have decoded.
*/
@(private)
answer_has_service :: proc(msg: dns.Message) -> bool {
	for rec in msg.answer {
		#partial switch rec.type {
		case .SVCB, .HTTPS:
			return true
		}
	}
	return false
}

/*
Whether the answer section carries an address record the decoder could not read.

The four types are the ones `first_private_answer` takes addresses from. A record
of one of those types that arrived as `Rdata_Raw` is one this guard would skip
in silence.
*/
@(private)
answer_has_raw_address :: proc(msg: dns.Message) -> bool {
	for rec in msg.answer {
		#partial switch rec.type {
		case .A, .AAAA, .SVCB, .HTTPS:
			if _, raw := rec.data.(dns.Rdata_Raw); raw {
				return true
			}
		}
	}
	return false
}

/*
NOERROR, no answer section, an SOA to say how long to remember it and an extended
error to say why.

One procedure for both reasons, so that a client cannot tell from the response
which of them it was. Not that it is secret - the query log says, and the whole
point of the extended error is that the reason travels - but the two differ only
in what an operator is told, and building them separately is how they would come
to differ in what a client is told as well.
*/
@(private)
rebind_nodata :: proc(
	s: ^Server,
	query: dns.Message,
	q: dns.Question,
	limit: int,
	allocator: mem.Allocator,
) -> []u8 {
	out_msg := dns.make_response(query, .No_Error, allocator)
	soa := [1]dns.Record{synth_soa(q.name, live(s).cfg.blocking.block_ttl)}
	out_msg.authority = soa[:]
	attach_extended_error(&out_msg, dns.EDE_BLOCKED, "rebind", allocator)

	encoded, _, enc_err := dns.encode_message(out_msg, allocator, limit)
	if enc_err != .None {
		/*
		Whatever happens, not the upstream's bytes. An answer that could not be
		encoded falls back to the header alone, or to no answer where the
		allocator ran dry: a client that gets an empty NOERROR, or nothing, has
		lost a name; a client that gets the answer this procedure just decided
		to withhold has lost rather more than that.
		*/
		fallback, _ := dns.error_response(nil, query, .No_Error, allocator, limit)
		return fallback
	}
	return encoded
}

/*
Whether the question sits inside a zone the operator said may answer privately.

At or below, so `home.example` in the list covers `home.example` itself and
everything under it, which is what `--rebind-domain-ok=/home.example/` means in
dnsmasq and what an operator writing a zone name expects.
*/
@(private)
rebind_exempt :: proc(domains: []string, name: string) -> bool {
	for domain in domains {
		if dns.name_at_or_below(name, domain) {
			return true
		}
	}
	return false
}

/*
The first address in the answer that is inside private space.

First rather than all of them: one is enough to refuse the whole message, and
what the caller does with it is name it in the log, so the rest would be a list
nobody reads.

The additional section joins the search only when the answer carried an SVCB or
HTTPS record, which is the one shape in which an address there is something a
client acts on - RFC 9460 section 5. Scoped to the answer's contents rather than
to the question type, because that is the condition that actually holds: an ANY
query returning an HTTPS record is in it, and an A query whose upstream attached
unrelated NS glue is not.
*/
@(private)
first_private_answer :: proc(msg: dns.Message, loopback_ok: bool) -> (addr: [16]u8, v6: bool, found: bool) {
	service_answer := false
	for rec in msg.answer {
		switch data in rec.data {
		case dns.Rdata_A, dns.Rdata_AAAA:
			if a, is6, hit := private_address_record(rec.data, loopback_ok); hit {
				return a, is6, true
			}
		case dns.Rdata_SVCB:
			service_answer = true
			if a, is6, hit := private_svcb_hint(data.params, loopback_ok); hit {
				return a, is6, true
			}
		case dns.Rdata_Name, dns.Rdata_SOA, dns.Rdata_MX, dns.Rdata_TXT, dns.Rdata_SRV, dns.Rdata_CAA, dns.Rdata_OPT, dns.Rdata_Raw:
		// Nothing in any of these is an address a client connects to. A CNAME
		// in the chain is followed to a record above rather than being an
		// answer of its own; blocking a CNAME *target* by name is a separate
		// question and a separate setting.
		case:
		// No data at all, which is a record type the decoder produced nothing
		// for. Nothing to read an address out of.
		}
	}

	if !service_answer {
		return {}, false, false
	}
	for rec in msg.additional {
		if a, is6, hit := private_address_record(rec.data, loopback_ok); hit {
			return a, is6, true
		}
	}
	return {}, false, false
}

// The address an A or AAAA record carries, as `rebind_private` reads one, and
// whether it is private; false for every other type.
@(private)
private_address_record :: proc(data: dns.Record_Data, loopback_ok: bool) -> (addr: [16]u8, v6: bool, found: bool) {
	#partial switch d in data {
	case dns.Rdata_A:
		addr[0], addr[1], addr[2], addr[3] = d.addr[0], d.addr[1], d.addr[2], d.addr[3]
	case dns.Rdata_AAAA:
		addr, v6 = d.addr, true
	case:
		return {}, false, false
	}
	return addr, v6, rebind_private(addr, v6, loopback_ok)
}

/*
Whether `addr` is somewhere this question's answer should not point.

`loopback_ok` is applied here rather than by leaving loopback out of the table,
so that the address is still recognised as private everywhere else and the
latitude means one thing: "and serve it anyway". Both tables are consulted
through the same unwrapped bytes, so an exemption cannot miss an address the
refusal caught.
*/
@(private)
rebind_private :: proc(addr: [16]u8, v6: bool, loopback_ok: bool) -> bool {
	bytes, family := config.unwrap_embedded_v4(addr, v6)
	if !config.address_in(config.PRIVATE_NETWORKS, bytes, family) {
		return false
	}
	if loopback_ok && config.address_in(config.LOOPBACK_NETWORKS, bytes, family) {
		return false
	}
	return true
}

/*
The first private address hinted at by an SVCB or HTTPS record.

`params` is the SvcParams list as it arrived: a sequence of a two-byte key, a
two-byte length and that many bytes of value, in ascending key order (RFC 9460
section 2.2). Walked rather than parsed into anything, because two of the keys
matter and the rest are of no interest here.

A length that runs past the end stops the walk instead of being clamped, which
fails open for whatever came after it. Named rather than left to be discovered:
guessing at where the next parameter begins would mean reading a key out of the
middle of somebody else's value, and refusing the answer outright would mean an
SVCB record this walker disagrees with taking a name down - a young RR type where
the disagreement is as likely to be ours. What makes it safe to fail open is that
the attacker needs the *client* to act on the hint, and a client parsing the same
RDATA by the same lengths reaches the same truncation and has nothing to act on.
A client that reads past a declared length has a bug this could not have fixed.
*/
@(private)
private_svcb_hint :: proc(params: []u8, loopback_ok: bool) -> (addr: [16]u8, v6: bool, found: bool) {
	i := 0
	for i + 4 <= len(params) {
		key := int(endian.unchecked_get_u16be(params[i:]))
		size := int(endian.unchecked_get_u16be(params[i + 2:]))
		i += 4
		if i + size > len(params) {
			return {}, false, false
		}
		value := params[i:i + size]
		i += size

		switch key {
		case SVCB_IPV4HINT:
			for off := 0; off + 4 <= len(value); off += 4 {
				a: [16]u8
				copy(a[:], value[off:off + 4])
				if rebind_private(a, false, loopback_ok) {
					return a, false, true
				}
			}
		case SVCB_IPV6HINT:
			for off := 0; off + 16 <= len(value); off += 16 {
				a: [16]u8
				copy(a[:], value[off:off + 16])
				if rebind_private(a, true, loopback_ok) {
					return a, true, true
				}
			}
		}
	}
	return {}, false, false
}

/*
Say so, once loudly and then quietly.

The first refusal since start is a `warn` naming the name, the address and both
settings that would allow it, because the operator this line is for is the one
whose internal name has just stopped resolving and who has no other way to find
out why - NODATA looks exactly like a name that does not exist. Every one after
it is `debug`, and `rebind=` in the stats line carries the count, for the reason
the connection-limit and UDP-ceiling messages do the same: whoever is triggering
this decides how often it happens, and a line per query would let them decide how
much this server writes to disk.

Which is the same trade in both directions. An operator with a broken split
horizon sees the warning once, at start, when every internal name is failing. An
operator under an actual attack sees one warning and a counter that climbs, which
is what a graph is for.

Through `report_once` rather than the atomic on its own, so that the address is
rendered only when a line is going to carry it. Both callers of this are floods -
an attack, or a split horizon in which every query refuses - and `logx` throws a
debug line away at a level check that `rebind_address_text` has already allocated
and formatted for by then. That is the same reason `report_refusal` goes through
it, and the same arithmetic: work per refused query, decided by whoever is
sending them.
*/
@(private)
rebind_reported: bool

@(private)
report_rebind :: proc(name: string, addr: [16]u8, v6: bool, allocator: mem.Allocator) {
	say, first := report_once(&rebind_reported, logx.enabled(.Debug))
	if !say {
		return
	}
	text := rebind_address_text(addr, v6, allocator)
	if !first {
		logx.debugf("refused an answer for %s carrying the private address %s", dns.name_trim_root(name), text)
		return
	}
	logx.warnf(
		"refused an answer for %s carrying the private address %s: a public name resolving into private space is how a DNS rebinding attack reaches a service on this network, so the client was told NODATA",
		dns.name_trim_root(name),
		text,
	)
	logx.warnf(
		"if that name is served locally on purpose, route its zone to the server that answers it with upstream.zones, or add the zone to rebind.allow_domains (or set rebind.allow_loopback for 127.0.0.0/8 and ::1, or rebind.enabled to false); refusals are counted as rebind= in the stats line, and further ones are logged at debug level",
	)
}

/*
Say, once a window, that an answer was withheld because it could not be read.

A different diagnosis from the one above and so a gate of its own: an operator
who saw the private-address warning first would otherwise never be told that this
is happening at all. What it points at is not a network to exempt but an upstream
emitting something this decoder rejects - or somebody trying the one way there
was around the guard - so the line names the decode error rather than a setting,
and does not suggest `allow_domains`, which would not help.
*/
@(private)
unreadable_reported: logx.Gate

@(private)
report_unreadable :: proc(name: string, err: dns.Decode_Error) {
	loud, held := logx.gate_pass_now(&unreadable_reported)
	if !loud {
		logx.debugf("refused an unreadable answer for %s: %v", dns.name_trim_root(name), err)
		return
	}
	logx.warnf_held(
		held,
		"refused an answer for %s that could not be decoded (%v): with rebinding protection on, an answer this server cannot read is one it cannot check, so it is not passed on",
		dns.name_trim_root(name),
		err,
	)
	logx.warnf(
		"this is an upstream sending something the decoder rejects, or an attempt to slip a private address past the check; it applies to A, AAAA, ANY, SVCB and HTTPS questions only, and rebind.enabled turns it off with the rest of the guard",
	)
}

// The address as an operator would write it, so that the log line can be
// searched for. `core:net` does the v6 compression, which is not worth a second
// implementation for a message nobody reads twice.
@(private)
rebind_address_text :: proc(addr: [16]u8, v6: bool, allocator: mem.Allocator) -> string {
	if !v6 {
		return net.address_to_string(net.IP4_Address{addr[0], addr[1], addr[2], addr[3]}, allocator)
	}
	return net.address_to_string(netx.ip6_from_bytes(addr), allocator)
}
