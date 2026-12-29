package upstream

import "core:net"
import "core:mem"
import "core:strings"
import "core:sync"
import "core:time"
import "elodin:dns"
import "elodin:logx"
import "elodin:loop"
import "elodin:netx"
import "elodin:quote"

/*
Hostname resolution that does not go through the system resolver.

On a machine where elodin is the system resolver, asking libc to resolve an
upstream's hostname during startup would come straight back to a server that is
not listening yet. Bootstrap addresses are queried directly over plain UDP
instead, and results are cached for the answer's TTL (`bootstrap_ttl`), at most
BOOTSTRAP_MAX_ENTRIES names at once.
*/

// The longest an answer is kept, whatever its TTL.
@(private)
BOOTSTRAP_TTL :: 1 * time.Hour

/*
The shortest: a TTL of zero or one would send every exchange on an upstream
named by it to the bootstrap servers first.
*/
BOOTSTRAP_MIN_TTL :: 10 * time.Second

@(private)
BOOTSTRAP_TIMEOUT :: 3 * time.Second

/*
At most this many hostnames cached at once. The sweep holds the map to what was
resolved within `BOOTSTRAP_TTL`, but a short `blocking.refresh` fetches many
times an hour, and each redirect is a name the list host chooses. A name
resolved while the map is full is answered and not kept: an upstream holds its
own address until the TTL, and a list is fetched again a refresh later.
*/
@(private)
BOOTSTRAP_MAX_ENTRIES :: 256

@(private)
Bootstrap_Entry :: struct {
	address: net.Address,
	// A `loop.Moment`; see `loop.Moment` for why.
	expires: loop.Moment,
}

@(private)
bootstrap_cache: struct {
	mu:      sync.Mutex,
	entries: map[string]Bootstrap_Entry,
}

/*
How long a bootstrap answer is held: its record's TTL (RFC 1035 section 3.2.1),
read as RFC 8767 section 4 asks (`dns.sane_ttl`), within `BOOTSTRAP_MIN_TTL` and
`BOOTSTRAP_TTL`.
*/
@(private)
bootstrap_ttl :: proc(ttl: u32) -> time.Duration {
	return clamp(time.Duration(dns.sane_ttl(ttl)) * time.Second, BOOTSTRAP_MIN_TTL, BOOTSTRAP_TTL)
}

/*
Resolve `hostname` using `servers` (plain "IP" or "IP:port" strings).

A and AAAA are tried in that order; the first usable address wins. A refresh
passes the address it holds as `keep`: its family is asked for first, and the
other only when the name has none of it any more, so one failed lookup does not
move a member to the other family; while the answer still gives `keep`, it is
the address returned. `ttl` is how much longer the address may
be used (`bootstrap_ttl`), zero for an IP literal, which never needs asking
again. `Not_Resolved` where no server gave one, and
`Out_Of_Memory` where this server could not build a query or read an answer,
which says nothing about the bootstrap servers.
*/
@(private)
bootstrap_resolve :: proc(
	servers: []string,
	hostname: string,
	/*
	The exchange's, when an upstream's own hostname is being resolved on its
	way to being asked: each server gets its share of what is left, each query
	no more than `BOOTSTRAP_TIMEOUT` of it, and none starts once nothing is
	(issue #449).
	Zero, as at startup and for list downloads, is no deadline.
	*/
	deadline := time.Tick{},
	keep: net.Address = nil,
) -> (
	addr: net.Address,
	ttl: time.Duration,
	err: Error,
) {
	if literal := netx.parse_address(hostname); literal != nil {
		return literal, 0, .None
	}

	// Keyed by the canonical name, which is the name asked: `Hop.example` and
	// `hop.example.` are one entry, not two of `BOOTSTRAP_MAX_ENTRIES`.
	key, canonical := dns.name_canonical(hostname, context.temp_allocator)
	if !canonical {
		return nil, 0, .Out_Of_Memory
	}
	if cached, left, found := bootstrap_cached(key, keep); found {
		return cached, left, .None
	}

	if len(servers) == 0 {
		return nil, 0, .Not_Resolved
	}

	for server, i in servers {
		share_end, live := bootstrap_share_end(deadline, len(servers) - i)
		if !live {
			return nil, 0, .Not_Resolved
		}
		addr, ttl, err = bootstrap_ask(server, hostname, keep, deadline, share_end)
		if err == .Out_Of_Memory {
			return nil, 0, err
		}
		if err == .None {
			bootstrap_store(key, addr, ttl)
			return
		}
	}
	return nil, 0, .Not_Resolved
}

/*
The cached address for the canonical name `key` and how much longer it may be
used, if one is held and still within its TTL. An entry that gives another
address than `keep` may be one of several the name has, so it is not `found`:
the bootstrap servers say whether `keep` is still one.
*/
@(private)
bootstrap_cached :: proc(key: string, keep: net.Address) -> (addr: net.Address, ttl: time.Duration, found: bool) {
	sync.mutex_lock(&bootstrap_cache.mu)
	defer sync.mutex_unlock(&bootstrap_cache.mu)
	entry, held := bootstrap_cache.entries[key]
	if !held || (keep != nil && !netx.addresses_equal(entry.address, keep)) {
		return nil, 0, false
	}
	left := -loop.moment_since(entry.expires)
	if left <= 0 {
		return nil, 0, false
	}
	return entry.address, max(left, BOOTSTRAP_MIN_TTL), true
}

/*
When the next of `servers_left` servers must be done by: an equal share of what
is left of `deadline`, so a dead first server cannot spend the lot and leave the
rest of the list unasked; the last server gets all that is left. `live` is false
once nothing is. A zero `deadline` is none, and so is the share.
*/
@(private)
bootstrap_share_end :: proc(deadline: time.Tick, servers_left: int) -> (share_end: time.Tick, live: bool) {
	if deadline == {} {
		return {}, true
	}
	now := loop.tick_now()
	left := time.tick_diff(now, deadline)
	if left <= 0 {
		return {}, false
	}
	return time.tick_add(now, left / time.Duration(servers_left)), true
}

/*
Ask one bootstrap server for `hostname`'s address, within `share_end`.

A and AAAA spend the share between them, rather than each being held to half of
it: a live server answers A with the whole share to do it in, and one that has
only AAAA for the name answers A at once and leaves AAAA the rest. A refresh asks
the family it holds (`keep`) first, and the other only when the name has none of
that one any more: a failure to answer is not a reason to change family.
`Not_Resolved` where the server gave nothing usable.
*/
@(private)
bootstrap_ask :: proc(
	server, hostname: string,
	keep: net.Address,
	deadline, share_end: time.Tick,
) -> (
	addr: net.Address,
	ttl: time.Duration,
	err: Error,
) {
	qtypes := []dns.Type{.A, .AAAA}
	if _, v6 := keep.(net.IP6_Address); v6 {
		qtypes = []dns.Type{.AAAA, .A}
	}
	gone := true
	for qtype, q in qtypes {
		if keep != nil && q > 0 && !gone {
			break
		}
		query_end, live := bootstrap_query_end(deadline, share_end)
		if !live {
			break
		}
		result, held, empty, qerr := bootstrap_query(server, hostname, qtype, query_end, keep)
		if qerr == .Out_Of_Memory {
			return nil, 0, qerr
		}
		if qerr != .None {
			gone = empty
			continue
		}
		return result, held, .None
	}
	return nil, 0, .Not_Resolved
}

/*
One bootstrap query's deadline: `BOOTSTRAP_TIMEOUT` from now, cut to the
server's `share_end` when there is a `deadline`. `live` is false once the share
is spent. Handed down as a deadline, not as what is left of it: one worked out
again inside the query would run past the share by the time between the two
readings of the clock.
*/
@(private)
bootstrap_query_end :: proc(deadline, share_end: time.Tick) -> (query_end: time.Tick, live: bool) {
	now := loop.tick_now()
	query_end = time.tick_add(now, BOOTSTRAP_TIMEOUT)
	if deadline == {} {
		return query_end, true
	}
	if time.tick_diff(now, share_end) <= 0 {
		return {}, false
	}
	if time.tick_diff(share_end, query_end) > 0 {
		query_end = share_end
	}
	return query_end, true
}

/*
Hold `address` for `hostname`'s canonical `key` for `held`. A new key sweeps
out the expired entries first, so the map holds only what is still within its
TTL (#530), and is not stored once the map is full: the hostnames are not only
the configured upstreams', since every redirect a blocklist download follows is
resolved here, under names the list host picks.
*/
@(private)
bootstrap_store :: proc(key: string, address: net.Address, held: time.Duration) {
	entry := Bootstrap_Entry {
		address = address,
		expires = loop.moment_add(loop.moment_now(), held),
	}
	sync.mutex_lock(&bootstrap_cache.mu)
	defer sync.mutex_unlock(&bootstrap_cache.mu)
	if bootstrap_cache.entries == nil {
		// Takes nothing until the first insert.
		bootstrap_cache.entries = make(map[string]Bootstrap_Entry)
	}
	// Storing under a key the map already holds keeps the key it has, so
	// cloning unconditionally would orphan a string every time an expired
	// entry is refreshed.
	if key in bootstrap_cache.entries {
		bootstrap_cache.entries[key] = entry
		return
	}
	bootstrap_prune()
	if len(bootstrap_cache.entries) >= BOOTSTRAP_MAX_ENTRIES {
		return
	}
	// A key that could not be copied would be stored as "", which no lookup
	// asks for, and hold an entry until it expired.
	if owned, cerr := strings.clone(key, bootstrap_cache.entries.allocator); cerr == nil {
		bootstrap_cache.entries[owned] = entry
	}
}

/*
Drop every hostname resolved so far, so the next lookup asks the bootstrap
servers configured now.

For a configuration reload that changes which upstreams are asked: the answer
cache is emptied for that, and an address an earlier bootstrap gave for an
upstream's hostname is the same kind of answer.
*/
bootstrap_forget :: proc() {
	sync.mutex_lock(&bootstrap_cache.mu)
	defer sync.mutex_unlock(&bootstrap_cache.mu)
	bootstrap_clear()
}

// Release the cache, at shutdown, once nothing can resolve through it.
bootstrap_destroy :: proc() {
	sync.mutex_lock(&bootstrap_cache.mu)
	defer sync.mutex_unlock(&bootstrap_cache.mu)
	bootstrap_clear()
	delete(bootstrap_cache.entries)
	bootstrap_cache.entries = nil
}

// Remove every entry. Under `mu`.
@(private)
bootstrap_clear :: proc() {
	for key in bootstrap_cache.entries {
		delete(key, bootstrap_cache.entries.allocator)
	}
	clear(&bootstrap_cache.entries)
}

/*
Remove the expired entries. Under `mu`. Keys are freed with the map's allocator,
which is the one they were cloned with, whichever thread asks.
*/
@(private)
bootstrap_prune :: proc() {
	for key, entry in bootstrap_cache.entries {
		if loop.moment_since(entry.expires) >= 0 {
			delete_key(&bootstrap_cache.entries, key)
			delete(key, bootstrap_cache.entries.allocator)
		}
	}
}

// Resolve a host that may already be an IP literal, for the HTTP fetcher.
@(private)
resolve_address :: proc(host: string, bootstrap: []string) -> (addr: net.Address, ok: bool) {
	// An IP literal is returned as it stands, by `bootstrap_resolve` first.
	if resolved, _, err := bootstrap_resolve(bootstrap, host); err == .None {
		return resolved, true
	}
	// Nothing configured to bootstrap with, or nothing the bootstrap servers
	// answered: fall back to the system resolver, which is fine for a
	// blocklist download once the server is already up.
	ip4, ip6, err := netx.resolve(host)
	if err != nil {
		return nil, false
	}
	if ip4.address != nil {
		return ip4.address, true
	}
	if ip6.address != nil {
		return ip6.address, true
	}
	return nil, false
}

@(private)
bootstrap_query :: proc(
	server: string,
	hostname: string,
	qtype: dns.Type,
	// When the query gives up, sent or not.
	deadline: time.Tick,
	// Returned in preference to the first listed while the answer still gives it.
	keep: net.Address = nil,
) -> (
	addr: net.Address,
	// How long the address may be held (`bootstrap_ttl`).
	ttl: time.Duration,
	// With `Not_Resolved`: the server answered, NOERROR, with no address of
	// the type asked, so the name has none of that family, rather than the
	// server failing to say.
	empty: bool,
	err: Error,
) {
	endpoint, parsed := netx.parse_endpoint(server)
	if !parsed {
		logx.warnf("bootstrap resolver %q is not an IP address", quote.Quoted(server))
		return nil, 0, false, .Not_Resolved
	}
	if endpoint.port == 0 {
		endpoint.port = dns.DEFAULT_PORT
	}

	wire, name, werr := bootstrap_wire(hostname, qtype)
	if werr != .None {
		return nil, 0, false, werr
	}
	// Taken before the query is sent, as `exchange_udp` takes its own.
	buf, built := dns.alloc_slice([]u8, dns.MAX_EDNS_UDP_SIZE, context.temp_allocator)
	if !built {
		return nil, 0, false, .Out_Of_Memory
	}

	socket, opened := open_udp(endpoint)
	if !opened {
		return nil, 0, false, .Not_Resolved
	}
	defer net.close(socket)

	if _, send_err := udp_send_until(socket, wire, deadline); send_err != nil {
		return nil, 0, false, .Not_Resolved
	}

	n := bootstrap_receive(socket, buf, wire, endpoint, deadline)
	if n == 0 {
		return nil, 0, false, .Not_Resolved
	}
	msg, dec_err := dns.decode_message(buf[:n], context.temp_allocator)
	if dec_err == .Out_Of_Memory {
		return nil, 0, false, .Out_Of_Memory
	}
	if dec_err != .None {
		return nil, 0, false, .Not_Resolved
	}
	return bootstrap_answer(msg, name, qtype, keep)
}

/*
The length of the first datagram in `buf` that answers `wire` from `endpoint`
before `deadline`; 0 when none does.

Same checks the main exchange path applies in `exchange_udp`: the datagram
has to come from the server that was asked and answer the question that was
sent. The ID on its own is 16 bits an off-path attacker can guess inside the
receive window, and what it would land in is cached for up to BOOTSTRAP_TTL and
consulted for blocklist hosts as well as upstream addresses.

A datagram that fails them is dropped and the wait resumes, so a forgery
arriving first does not deny the real answer the rest of the window.
*/
@(private)
bootstrap_receive :: proc(socket: net.UDP_Socket, buf, wire: []u8, endpoint: net.Endpoint, deadline: time.Tick) -> int {
	// As in `exchange_udp`: datagrams passed over back to back never park, and
	// `loop.recv_udp_until` yields between them.
	for time.tick_diff(loop.tick_now(), deadline) > 0 {
		n, remote, recv_err := udp_recv_until(socket, buf, deadline)
		/*
		An ICMP error on the connected socket (see `open_udp`) is waited past,
		as Unbound does with every one: forgeable by whoever guesses the source
		port, and unlike `exchange_udp` this has no TCP path to check it on, so
		taking it would let an off-path sender skip this server, or with one
		per server leave the upstream unresolved. Reported once, so the next
		read waits again; a bootstrap server whose port is closed costs this
		server's share of the timeout.
		*/
		if recv_err == .Would_Block {
			return 0
		}
		if recv_err != nil || n < dns.HEADER_SIZE || !came_from(remote, endpoint) || !response_matches(wire, buf[:n]) {
			continue
		}
		return n
	}
	return 0
}

// The query `bootstrap_query` sends for `hostname`'s `qtype`, and the name it
// asks in canonical form, all in the temp arena.
@(private)
bootstrap_wire :: proc(hostname: string, qtype: dns.Type) -> (wire: []u8, name: string, err: Error) {
	canonical: bool
	name, canonical = dns.name_canonical(hostname, context.temp_allocator)
	if !canonical {
		return nil, "", .Out_Of_Memory
	}
	query := dns.Message {
		// From the entropy source rather than from the clock: the low bits of a
		// timestamp carry only as much unpredictability as the platform's clock
		// resolution puts there, and what this query's answer decides - the
		// address every later query to this upstream is sent to, up to
		// BOOTSTRAP_TTL - is worth more than that.
		id       = dns.random_id(),
		question = []dns.Question{{name = name, type = qtype, class = .IN}},
	}
	query.flags.rd = true

	enc_err: dns.Encode_Error
	wire, _, enc_err = dns.encode_message(query, context.temp_allocator)
	if enc_err == .Out_Of_Memory {
		return nil, "", .Out_Of_Memory
	}
	if enc_err != .None {
		return nil, "", .Not_Resolved
	}
	return wire, name, .None
}

/*
What a bootstrap server's accepted answer `msg` to `name`'s `qtype` gives:
the address, how long it holds, and, with `Not_Resolved`, whether the answer
says the name has none of that family.
*/
@(private)
bootstrap_answer :: proc(msg: dns.Message, name: string, qtype: dns.Type, keep: net.Address) -> (addr: net.Address, ttl: time.Duration, empty: bool, err: Error) {
	/*
	`keep` while the answer gives it, so a server that rotates the order
	of an RRset, or gives a different part of it each time, does not look
	like a move on every refresh; else the first address of the type asked,
	so instances spread over the RRset as the server orders it. Owned by
	the name asked or by a CNAME followed from it; a record off that chain
	is not about this name. Held for the shortest TTL on the chain: it is
	only as good as its first record to expire.
	*/
	first: []u8
	kept := false
	keep_raw, keep_v6 := netx.address_bytes(keep)
	keep_len := 16 if keep_v6 else 4 if keep != nil else 0
	owner, shortest := chain_owner(msg, name)
	// What would make an answer with no address on the chain less than
	// "the name has none of this type": a CNAME left unfollowed, or an
	// address of the type under some other owner.
	unsure := false
	for &rec in msg.answer {
		if rec.type == .CNAME && dns.name_equal_fold(rec.name, owner) {
			unsure = true
		}
		if !dns.name_equal_fold(rec.name, owner) {
			if (rec.type == .A && qtype == .A) || (rec.type == .AAAA && qtype == .AAAA) {
				unsure = true
			}
			continue
		}
		raw: []u8
		#partial switch &d in rec.data {
		case dns.Rdata_A:
			if qtype == .A {
				raw = d.addr[:]
			}
		case dns.Rdata_AAAA:
			if qtype == .AAAA {
				raw = d.addr[:]
			}
		}
		if raw == nil {
			continue
		}
		shortest = min(shortest, dns.sane_ttl(rec.ttl))
		if len(raw) == keep_len && mem.compare(raw, keep_raw[:keep_len]) == 0 {
			kept = true
		}
		if first == nil {
			first = raw
		}
	}
	if kept {
		return keep, bootstrap_ttl(shortest), false, .None
	}
	switch len(first) {
	case 4:
		return net.IP4_Address{first[0], first[1], first[2], first[3]}, bootstrap_ttl(shortest), false, .None
	case 16:
		return netx.ip6_from_bytes((^[16]u8)(raw_data(first))^), bootstrap_ttl(shortest), false, .None
	}
	// A truncated reply says nothing about what the name lacks.
	return nil, 0, dns.rcode_of(msg) == .No_Error && !msg.flags.tc && !unsure, .Not_Resolved
}

// The name `name`'s CNAME chain in `msg` ends at, and the shortest TTL on the
// way. The chain first, in whatever order its CNAMEs came, one hop per record
// at most so a loop ends.
@(private)
chain_owner :: proc(msg: dns.Message, name: string) -> (owner: string, shortest: u32) {
	owner = name
	shortest = dns.TTL_MAX
	for _ in msg.answer {
		next, found := "", false
		for &rec in msg.answer {
			if d, is_name := rec.data.(dns.Rdata_Name); is_name && rec.type == .CNAME && dns.name_equal_fold(rec.name, owner) {
				next, found = d.name, true
				shortest = min(shortest, dns.sane_ttl(rec.ttl))
				break
			}
		}
		if !found {
			break
		}
		owner = next
	}
	return
}

/*
Split an http(s) URL into the pieces the fetcher needs. `path` is the request
target, query and all, in origin-form. The scheme is
compared without regard to ASCII case (RFC 3986 3.1), and comes back lowercase.
*/
@(private)
split_http_url :: proc(url: string) -> (scheme, host, path: string, port: int, host_only: string, ok: bool) {
	raw_scheme, h, p, url_ok := netx.split_url(url)
	s: string
	switch {
	case !url_ok:
		return "", "", "", 0, "", false
	case dns.name_equal_fold(raw_scheme, "http"):
		s = "http"
	case dns.name_equal_fold(raw_scheme, "https"):
		s = "https"
	case:
		return "", "", "", 0, "", false
	}
	// Held to a host alone as the list url was at load: a redirect to
	// `http://dns.example::80/` is no name to look up, nor is `http:///`.
	name, explicit_port, split_ok := netx.split_port(h)
	if !split_ok || !netx.is_host(name) {
		return "", "", "", 0, "", false
	}
	resolved_port := explicit_port
	if resolved_port == 0 {
		resolved_port = 443 if s == "https" else 80
	}
	return s, h, netx.origin_form(p), resolved_port, name, true
}
