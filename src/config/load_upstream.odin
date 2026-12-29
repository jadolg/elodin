package config

// The `upstream` section: its servers, and the routes under `upstream.zones`.

import "core:fmt"
import "core:strings"
import "elodin:dns"
import "elodin:quote"
import "elodin:dnssec"
import "elodin:h2"
import "elodin:netx"
import "elodin:yaml"

/*
A bootstrap list: each entry an IP address with an optional port, which is all
`bootstrap_query` can ask. A name there is a resolver it would need a resolver
to find.
*/
@(private)
load_bootstrap :: proc(l: ^Loader, b: ^yaml.Node, path: string) -> []string {
	list, ok := yaml.as_string_list(b, l.allocator)
	if !ok {
		errorf(l, "%s: expected a list of addresses", path)
		return nil
	}
	for entry in list {
		if _, entry_ok := netx.parse_endpoint(entry); !entry_ok {
			errorf(l, "%s: %q is not an IP address", path, quote.Quoted(entry))
		}
	}
	return list
}

// `strategy`, wherever it appears: once for `upstream` itself and once for every
// route under `upstream.zones`, which chooses between its own servers the same
// way the default group chooses between its.
@(private)
load_strategy :: proc(l: ^Loader, n: ^yaml.Node, dst: ^Strategy, path: string) {
	s: string
	if !opt_string(l, n, "strategy", &s, path) {
		return
	}
	switch dns.name_fold(s, context.temp_allocator) {
	case "failover", "first":
		dst^ = .Failover
	case "round_robin", "round-robin", "rr":
		dst^ = .Round_Robin
	case "race", "fastest", "prefer_first_answer":
		dst^ = .Race
	case:
		errorf(l, "%s.strategy: unknown strategy %q (want failover, round_robin or race)", path, quote.Quoted(s))
	}
}

@(private)
load_upstream :: proc(l: ^Loader, cfg: ^Config) {
	n := yaml.get(l.root, "upstream")
	if n == nil {
		return
	}
	check_keys(
		l,
		n,
		"upstream",
		"strategy",
		"timeout",
		"attempts",
		"max_idle",
		"idle_timeout",
		"bootstrap",
		"servers",
		"zones",
	)
	load_group_fields(l, n, &cfg.upstream, "upstream")
	// The section's bootstrap also serves list downloads, so it is never unread.
	_, kept, _ := load_servers(l, n, &cfg.upstream, "upstream")
	l.servers_refused = !kept
	load_upstream_zones(l, cfg, n)
}

/*
The fields `upstream` and every `upstream.zones` entry share: how a group picks
between its servers, how long it waits, and how it reuses connections. A field
the node leaves out keeps what `dst` held.
*/
@(private)
load_group_fields :: proc(l: ^Loader, n: ^yaml.Node, dst: ^Upstream_Config, path: string) {
	load_strategy(l, n, &dst.strategy, path)
	opt_upstream_timeout(l, n, &dst.timeout, path)
	opt_int(l, n, "attempts", &dst.attempts, path)
	opt_int(l, n, "max_idle", &dst.max_idle, path)
	opt_duration(l, n, "idle_timeout", &dst.idle_timeout, path)
	if b := yaml.get(n, "bootstrap"); !yaml.is_null(b) {
		dst.bootstrap = load_bootstrap(l, b, fmt.tprintf("%s.bootstrap", path))
	}
}

/*
A group's `servers`, each with the group's bootstrap as its default. Left out or
empty, `dst.servers` keeps what it held. `listed` is false when the key holds
something other than a list: as in `load_block_lists`, `items` answers nil for
one server written without its "-", which would be reported as no server at
all. `kept` is false too when it lists servers and every one is refused: each is
reported here, and a group with none left is not worth a second line. `asking`
counts the kept servers that would ask the group's bootstrap: a name to look up,
and no `bootstrap` of their own.
*/
@(private)
load_servers :: proc(l: ^Loader, n: ^yaml.Node, dst: ^Upstream_Config, path: string) -> (listed, kept: bool, asking: int) {
	if s := yaml.get(n, "servers"); !yaml.is_null(s) && s.kind != .Sequence {
		errorf(l, "%s.servers: expected a list of servers, with a \"-\" in front of each one", path)
		return false, false, 0
	}
	if servers := yaml.items(yaml.get(n, "servers")); len(servers) > 0 {
		out := make([dynamic]Upstream_Spec, 0, len(servers), l.allocator)
		for sn, i in servers {
			spec, ok := load_upstream_spec(l, sn, fmt.tprintf("%s.servers[%d]", path, i), dst.bootstrap)
			if ok {
				append(&out, spec)
				if netx.parse_address(spec.address) == nil && (sn.kind != .Mapping || yaml.is_null(yaml.get(sn, "bootstrap"))) {
					asking += 1
				}
			}
		}
		dst.servers = out[:]
		return true, len(out) > 0, asking
	}
	return true, true, 0
}

/*
Read `upstream.zones`: the per-domain routes.

Each entry is a whole upstream configuration in its own right - its own
servers, and its own strategy, timeout, attempts and connection reuse - so it
begins as a copy of the defaults read above and overrides whatever it names.
`bootstrap` is inherited along with the rest: a route that names a DoT server
by hostname needs one exactly as the default group does, and an operator who
wrote one at the top of the section meant it for the file.

Two fields are dropped from that copy rather than inherited. `servers` is the
one thing a route has to state for itself, and inheriting it would turn a route
that forgot to name any into one silently pointing at the public upstream -
which is the leak the route was written to stop. `zones` is dropped because
routes do not nest; a `zones` key inside a route is refused below rather than
read and ignored.

Read after `servers` so the section can be written in either order and mean the
same thing, and so a route inherits the timeout an operator set beside it
rather than the built-in default.
*/
@(private)
load_upstream_zones :: proc(l: ^Loader, cfg: ^Config, n: ^yaml.Node) {
	zn := yaml.get(n, "zones")
	if yaml.is_null(zn) {
		return
	}
	// On the node's own kind rather than on whether `items` came back empty: an
	// explicit `zones: []` is a list with nothing in it, which is a file saying
	// there are no routes, and a mapping written where a list belongs is a
	// mistake. The two must not produce the same answer.
	if zn.kind != .Sequence {
		errorf(l, "upstream.zones: expected a list of routes, each with domains and servers")
		return
	}
	entries := yaml.items(zn)

	routes := make([dynamic]Zone_Route, 0, len(entries), l.allocator)
	/*
	Which route claimed a domain first. Two routes naming the same zone is not
	a longest-match question - they are the same length - so the answer would
	be whichever the file happened to list first, and the other would sit there
	looking configured while nothing ever reached it. Refused by name instead.
	*/
	claimed := make(map[string]int, l.allocator)
	defer delete(claimed)

	for entry, i in entries {
		path := fmt.tprintf("upstream.zones[%d]", i)
		if !is_route_shaped(l, entry, path) {
			continue
		}

		route: Zone_Route
		route.upstream = cfg.upstream
		route.upstream.servers = nil
		route.upstream.zones = nil

		load_group_fields(l, entry, &route.upstream, path)
		route.domains = load_route_domains(l, entry, path, i, &claimed)
		// A route whose `servers` is not a list is refused outright rather than
		// appended to be reported by `validate` as a route with no servers. One
		// whose every server is refused is kept, so `validate` still reports
		// the route's other mistakes, but not that it has no servers.
		listed, kept, asking := load_servers(l, entry, &route.upstream, path)
		if !listed {
			continue
		}
		// A route's own bootstrap only seeds its servers': with none to ask it,
		// it would load and be ignored (#908).
		if kept && asking == 0 && !yaml.is_null(yaml.get(entry, "bootstrap")) {
			errorf(l, "%s.bootstrap: %s", path, ROUTE_BOOTSTRAP_UNASKED)
		}
		if !kept {
			append(&l.routes_refused, len(routes))
		}
		append(&routes, route)
	}
	cfg.upstream.zones = routes[:]
}

/*
Whether the `upstream.zones` entry `entry`, at `path`, is a mapping with no
`zones` of its own; false where it is refused, which is said. Its unknown keys
are reported either way.
*/
@(private)
is_route_shaped :: proc(l: ^Loader, entry: ^yaml.Node, path: string) -> bool {
	if entry == nil || entry.kind != .Mapping {
		errorf(l, "%s: expected a mapping with domains and servers", path)
		return false
	}
	// `zones` is listed so that it gets its own refusal below rather than
	// "unknown key", and checked first so the rest of the entry's typos are
	// reported in the same run.
	check_keys(
		l,
		entry,
		path,
		"zones",
		"strategy",
		"timeout",
		"attempts",
		"max_idle",
		"idle_timeout",
		"bootstrap",
		"domains",
		"servers",
	)
	// Present at all, not merely non-empty: `zones:` with nothing after it is
	// listed above, so reading past it here would accept a key nobody reads.
	if yaml.get(entry, "zones") != nil {
		errorf(l, "%s.zones: routes do not nest; write another entry in upstream.zones instead", path)
		return false
	}
	return true
}

/*
One entry of a zone list, canonicalised and held to the three refusals.

`rebind.allow_domains` and every `upstream.zones[].domains` take a list of the
same thing - a plain zone name, covering itself and everything below it - and
refuse the same three ways of writing one that matches nothing a client can ask
for. An operator arrives with `*.corp.example` from the `rewrites` section, or
`.corp.example` from `no_proxy`, or with the root; kept as written, each would
sit in the file looking like a remedy while nothing about the deployment changed.

The failures the two lists are guarding are different - there an exemption that
never fires and every internal name still answering NODATA, here a zone that
goes on being resolved by the public upstream - and the root is the one refusal
whose wording has to say which, so it comes in as `root_reason`. The other two
name only the entry and what to write instead, which is the same sentence
either way. `path` is the list without its index: `rebind.allow_domains`, or
`upstream.zones[0].domains`.
*/
@(private)
canonical_zone_entry :: proc(
	l: ^Loader,
	written: string,
	path: string,
	index: int,
	root_reason: string,
) -> (
	domain: string,
	ok: bool,
) {
	domain = canonical_domain(l, written, fmt.tprintf("%s[%d]: %q", path, index, quote.Quoted(written))) or_return

	/*
	The `rewrites` section does take a `*.` prefix, so an operator who has
	written one there writes one here too, and `canonical_domain` keeps the
	star. Neither of these lists has a use for one - an entry already covers
	everything below itself - so `*.corp.example.` would sit in it matching
	nothing any client can ask for, with no line anywhere saying why.

	`zone` is what the entry meant; a bare `*` leaves nothing of it and is the
	root, which the next check refuses for what it is.
	*/
	wildcard := strings.has_prefix(domain, "*.")
	zone := domain
	if wildcard {
		zone = domain[2:]
		if zone == "" {
			zone = "."
		}
	}

	// The root is always the whole setting written in a way nothing about the
	// file admits to, and there is always a plainer way to say that; what it is
	// differs per list, so the caller says.
	if zone == "." {
		errorf(l, "%s[%d]: %q %s", path, index, quote.Quoted(written), root_reason)
		return "", false
	}
	/*
	Named rather than quietly stripped: `*.corp.example` means "below" in the
	section that does take it and these lists mean "at or below", so obeying it
	would widen what was written past what it says.
	*/
	if wildcard {
		errorf(
			l,
			"%s[%d]: %q takes no wildcard; write %q, which already covers everything below it",
			path,
			index,
			quote.Quoted(written),
			quote.Quoted(strings.trim_suffix(zone, ".")),
		)
		return "", false
	}
	/*
	An empty label - a leading dot, or two of them in a row - is the other way to
	write an entry that matches nothing, and `.corp.example` is a form operators
	arrive with because `no_proxy` takes it and means by it what these lists
	write plain.
	*/
	if strings.has_prefix(zone, ".") || strings.contains(zone, "..") {
		errorf(
			l,
			"%s[%d]: %q has an empty label; write the zone as a plain name, such as corp.example",
			path,
			index,
			quote.Quoted(written),
		)
		return "", false
	}
	return domain, true
}

/*
The `domains` of one route, canonicalised and checked.

The three refusals are `canonical_zone_entry`'s, shared with
`rebind.allow_domains`; the fourth is this list's own, since two routes claiming
one zone is not a question the other list can be asked.
*/
@(private)
load_route_domains :: proc(
	l: ^Loader,
	entry: ^yaml.Node,
	path: string,
	index: int,
	claimed: ^map[string]int,
) -> []string {
	d := yaml.get(entry, "domains")
	list, ok := yaml.as_string_list(d, l.allocator)
	if yaml.is_null(d) || (ok && len(list) == 0) {
		errorf(l, "%s.domains: a route has to say which names it takes, such as [corp.example]", path)
		return nil
	}
	if !ok {
		errorf(l, "%s.domains: expected a list of domains, such as [corp.example]", path)
		return nil
	}

	// The root would route every name there is, which is `upstream.servers`
	// written in a way nothing about the file makes obvious - and it would take
	// the DNSSEC bypass and the rebinding exemption a route implies with it,
	// across the whole name space.
	ROOT :: "routes every name; put those servers in upstream.servers if that is what you mean"

	domains_path := fmt.tprintf("%s.domains", path)
	out, made := dns.alloc_slice([]string, len(list), l.allocator)
	if !made {
		return nil
	}
	kept := 0
	for written, j in list {
		domain, good := canonical_zone_entry(l, written, domains_path, j, ROOT)
		if !good || !claim_zone(l, claimed, domain, index, written, domains_path, j) {
			continue
		}
		out[kept] = domain
		kept += 1
	}
	return out[:kept]
}

/*
Record in `claimed` that `domain` is routed by `upstream.zones[index]`; false
where an earlier entry, or an earlier domain of this one, claimed it already,
which is said against `written` at `domains_path[j]`.
*/
@(private)
claim_zone :: proc(
	l: ^Loader,
	claimed: ^map[string]int,
	domain: string,
	index: int,
	written, domains_path: string,
	j: int,
) -> bool {
	first, seen := claimed[domain]
	if !seen {
		claimed[domain] = index
		return true
	}
	// Two spellings of one zone in one route - `corp.example` and
	// `CORP.example.` - is the same refusal, but "already routed by
	// upstream.zones[0]" read while looking at upstream.zones[0] names
	// the entry as its own culprit, which sends an operator looking for
	// a second route that is not there.
	if first == index {
		errorf(
			l,
			"%s[%d]: %q is already listed in this route; one zone goes in one place",
			domains_path,
			j,
			quote.Quoted(written),
		)
	} else {
		errorf(
			l,
			"%s[%d]: %q is already routed by upstream.zones[%d]; one zone goes to one place",
			domains_path,
			j,
			quote.Quoted(written),
			first,
		)
	}
	return false
}

/*
A route into a zone the special-use table already answers never fires.

`special_use_zone` runs in `resolve_query` before anything is forwarded, so a
name inside an enabled entry is answered from the table and the route below it
is never consulted. Written together they are the exact mistake the rest of this
section is shaped against: a route sitting in the file looking like a remedy
while the names it claims go on being answered somewhere else - and the one that
costs the most is `home.arpa`, since an operator who turned the key on to stop
the leak and then added the route to send the names to their router keeps the
key's NXDOMAIN and never sees the router.

Refused by name, the way `special_use.local` without `special_use.enabled` is,
rather than left to be discovered from the outside.

`resolver.arpa.` is the same refusal with no key attached, and so is checked
first and outside the guard below. See `server.is_resolver_arpa`.
*/
@(private)
check_route_reachable :: proc(l: ^Loader, cfg: ^Config, route: Zone_Route) {
	/*
	The DDR zone, which no configuration can bring within reach of a route.

	`is_resolver_arpa` runs in `resolve_query` ahead of the special-use table
	and ahead of everything that forwards, and no key turns it off - RFC 9462
	has the resolver answer for its own designation rather than fetch somebody
	else's. So a route here is the same trap as one under an enabled key, minus
	the key: there is nothing to turn off, and nothing to say about the route
	but that it will never fire.
	*/
	for domain in route.domains {
		if dns.name_at_or_below(domain, RESOLVER_ARPA) {
			errorf(
				l,
				"upstream.zones: the route for %s would never be used: this server answers resolver.arpa. itself, for DDR (RFC 9462), before a query is forwarded",
				domain,
			)
		}
	}

	if !cfg.special_use.enabled {
		return
	}
	for domain in route.domains {
		for entry in special_use_zones(cfg.special_use) {
			if !entry.on || !dns.name_at_or_below(domain, entry.zone) {
				continue
			}
			errorf(
				l,
				"upstream.zones: the route for %s would never be used: %s, before a query is forwarded; turn that key off to route the zone instead",
				domain,
				entry.reason,
			)
		}
	}
}

/*
Whether every name a route claims is already covered by a trust anchor.

A route serves its zone insecure by default, and that is the first of the two
things `--check` says a route gives up - but `covered_by_local_anchor` in the
server stands the bypass down for a name an anchor covers, so a site that signed
its own zone and anchored it gives up no validation at all by routing it. Saying
otherwise would be the warning being wrong at exactly the configuration that was
most careful, which is worse than not printing it.

Every domain rather than any: the warning is one line about the whole route, and
a route claiming an anchored zone alongside an unanchored one still serves the
second insecure.

The root anchor does not count, which is `start_validator` leaving it out of
`anchor_zones`: it covers every name and can validate none of the zones the
bypass exists for. Neither does an anchor that will not parse - `validate`
refuses the file over one of those, so no operator ever sees what this answered
for such a file.

Read by `main` for the `--check` line and the startup and reload warnings, so
the parse is scratch: the anchors it builds are thrown at the temporary
allocator rather than freed one by one, the caller's own line being built there
too.
*/
route_is_anchored :: proc(cfg: ^Config, route: Zone_Route) -> bool {
	if !cfg.dnssec.enabled || len(cfg.dnssec.trust_anchors) == 0 || len(route.domains) == 0 {
		return false
	}
	// Parsed once for every domain of the route.
	zones := make([dynamic]string, 0, len(cfg.dnssec.trust_anchors), context.temp_allocator)
	for line in cfg.dnssec.trust_anchors {
		if anchor, ok := dnssec.parse_trust_anchor(line, context.temp_allocator); ok && anchor.zone != "." {
			append(&zones, anchor.zone)
		}
	}
	for domain in route.domains {
		covered := false
		for zone in zones {
			// Both sides canonical: `canonical_domain` made the route's, and
			// `parse_trust_anchor` runs the anchor's through
			// `dns.name_canonical`.
			if dns.name_at_or_below(domain, zone) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

@(private)
load_upstream_spec :: proc(
	l: ^Loader,
	n: ^yaml.Node,
	path: string,
	default_bootstrap: []string,
) -> (
	spec: Upstream_Spec,
	ok: bool,
) {
	spec.verify = true
	spec.bootstrap = default_bootstrap

	// A bare string entry is shorthand: "1.1.1.1", "tls://1.1.1.1:853#name",
	// "https://dns.google/dns-query".
	if n != nil && n.kind == .Scalar {
		s, sok := yaml.as_string(n)
		if !sok {
			errorf(l, "%s: expected a server definition", path)
			return {}, false
		}
		return parse_upstream_shorthand(l, s, path, default_bootstrap)
	}
	if !check_keys(l, n, path, "name", "address", "hostname", "url", "port", "verify", "bootstrap", "type") {
		return {}, false
	}

	if !load_upstream_fields(l, n, path, &spec) || !load_upstream_kind(l, n, path, &spec) || !check_kind_keys(l, n, path, spec.kind) {
		return {}, false
	}

	// The address is a lookup when it is a name, on every kind, and the
	// certificate name too when a DoT upstream gives no hostname.
	if !h2.authority_is_valid(spec.address) {
		errorf(l, "%s.address: %s", path, HOST_RULE)
		return {}, false
	}
	// On every kind: a port written into the address would be dropped for the
	// default one, or, on https, the address taken for a name to look up.
	if spec.address != "" && !netx.is_host(spec.address) {
		errorf(l, "%s.address: %q is not an address or a name alone%s", path, quote.Quoted(spec.address), address_hint(spec.address))
		return {}, false
	}
	if !(fill_https_spec(l, &spec, path) if spec.kind == .HTTPS else fill_plain_spec(l, &spec, path)) {
		return {}, false
	}
	if !check_spec_hostname(l, spec, path) || !check_verify_has_a_name(l, spec, path) {
		return {}, false
	}
	// An IP address is dialled as written, so nothing asks the bootstrap servers.
	if !yaml.is_null(yaml.get(n, "bootstrap")) && netx.parse_address(spec.address) != nil {
		errorf(l, "%s.bootstrap: %s", path, BOOTSTRAP_NEEDS_A_NAME)
		return {}, false
	}
	if spec.name == "" {
		spec.name = describe_upstream(spec, l.allocator)
	}
	return spec, true
}

/*
Refuse a key the server's kind never reads, which `check_keys` cannot: the list
it holds a server to is every kind's. A `url` on anything but https, and a
certificate name or `verify` where there is no certificate, would otherwise load
and be ignored (#908).
*/
@(private)
check_kind_keys :: proc(l: ^Loader, n: ^yaml.Node, path: string, kind: Upstream_Kind) -> (ok := true) {
	Only :: struct {
		key:    string,
		kinds:  bit_set[Upstream_Kind],
		reason: string,
	}
	for only in ([]Only {
			{"url", {.HTTPS}, URL_NEEDS_HTTPS},
			{"hostname", {.TLS, .HTTPS}, NAME_NEEDS_TLS},
			{"verify", {.TLS, .HTTPS}, VERIFY_NEEDS_TLS},
		}) {
		if kind not_in only.kinds && !yaml.is_null(yaml.get(n, only.key)) {
			errorf(l, "%s.%s: %s", path, only.key, only.reason)
			ok = false
		}
	}
	return
}

// The reasons a key is refused where nothing reads it.
@(private)
URL_NEEDS_HTTPS :: "only an https upstream has a url; set 'type: https', or remove it"
@(private)
NAME_NEEDS_TLS :: "only a tls or https upstream has a certificate name to check"
@(private)
VERIFY_NEEDS_TLS :: "only a tls or https upstream has a certificate to verify"
@(private)
BOOTSTRAP_NEEDS_A_NAME :: "the address dialled (address, or an https url's host) is an IP, so there is no name for bootstrap to look up"
@(private)
ROUTE_BOOTSTRAP_UNASKED :: "no server of this route asks it: each is an IP address or has its own bootstrap"
@(private)
SHORTHAND_NAME_NEEDS_TLS :: "a '#name' is the certificate name of a tls:// server; write tls://, or drop it"

// The keys of a server in the map form; false where one is refused, so the
// server is refused once rather than again for what that key left unset.
@(private)
load_upstream_fields :: proc(l: ^Loader, n: ^yaml.Node, path: string, spec: ^Upstream_Spec) -> bool {
	reported := len(l.errors)
	opt_string(l, n, "name", &spec.name, path)
	spec.named = spec.name != ""
	opt_string(l, n, "address", &spec.address, path)
	opt_string(l, n, "hostname", &spec.hostname, path)
	opt_string(l, n, "url", &spec.url, path)
	opt_int(l, n, "port", &spec.port, path)
	// 0 is the scheme's default, filled in below.
	if spec.port < 0 || spec.port > int(max(u16)) {
		errorf(l, "%s.port: must be between 1 and %d, or 0 for the default", path, max(u16))
		return false
	}
	opt_bool(l, n, "verify", &spec.verify, path)
	if b := yaml.get(n, "bootstrap"); !yaml.is_null(b) {
		spec.bootstrap = load_bootstrap(l, b, fmt.tprintf("%s.bootstrap", path))
	}
	return len(l.errors) == reported
}

// The certificate name and SNI: a port there is a name no certificate has.
@(private)
check_spec_hostname :: proc(l: ^Loader, spec: Upstream_Spec, path: string) -> bool {
	if spec.hostname != "" && !netx.is_host(spec.hostname) {
		hint := address_hint(spec.hostname)
		// On https, `port:` is only where to dial; the authority's port is the url's.
		if spec.kind == .HTTPS && netx.has_port(spec.hostname) {
			hint = "; a port goes in the url"
		}
		errorf(l, "%s.hostname: %q is not a name alone%s", path, quote.Quoted(spec.hostname), hint)
		return false
	}
	return true
}

// `type`, or the kind `url` implies; false where `type` names none.
@(private)
load_upstream_kind :: proc(l: ^Loader, n: ^yaml.Node, path: string, spec: ^Upstream_Spec) -> bool {
	kind_str: string
	if opt_string(l, n, "type", &kind_str, path) {
		switch dns.name_fold(kind_str, context.temp_allocator) {
		case "udp", "plain", "dns":
			spec.kind = .UDP
		case "tcp":
			spec.kind = .TCP
		case "tls", "dot", "dns-over-tls":
			spec.kind = .TLS
		case "https", "doh", "dns-over-https":
			spec.kind = .HTTPS
		case:
			errorf(l, "%s.type: unknown type %q (want udp, tcp, tls or https)", path, quote.Quoted(kind_str))
			return false
		}
	} else if spec.url != "" {
		spec.kind = .HTTPS
	} else {
		spec.kind = .UDP
	}
	return true
}

// An https upstream: its url, and the hostname, address and port it implies.
@(private)
fill_https_spec :: proc(l: ^Loader, spec: ^Upstream_Spec, path: string) -> bool {
	if spec.url == "" {
		errorf(l, "%s: an https upstream needs a url", path)
		return false
	}
	scheme, host, url_path, split_ok := netx.split_url(spec.url)
	if !split_ok || !dns.name_equal_fold(scheme, "https") {
		errorf(l, "%s.url: expected an https:// url", path)
		return false
	}
	if !url_is_valid(spec.url) || !h2.authority_is_valid(spec.hostname) {
		errorf(l, "%s: %s", path, UPSTREAM_URL_RULE)
		return false
	}
	// `url_is_valid` has checked the port.
	host_only, url_port, _ := netx.split_port(host)
	if spec.hostname == "" {
		spec.hostname = host_only
	}
	if spec.address == "" {
		spec.address = host_only
	}
	if spec.port == 0 {
		spec.port = url_port if url_port != 0 else dns.DOH_DEFAULT_PORT
	}
	spec.path = netx.origin_form(url_path, l.allocator)
	return true
}

// A udp, tcp or tls upstream: its address, and the port and hostname it implies.
@(private)
fill_plain_spec :: proc(l: ^Loader, spec: ^Upstream_Spec, path: string) -> bool {
	if spec.address == "" {
		errorf(l, "%s: missing address", path)
		return false
	}
	// As the shorthand's `#name` is: an NBSP on the end is a certificate name
	// no server has.
	if !h2.authority_is_valid(spec.hostname) {
		errorf(l, "%s.hostname: %s", path, HOST_RULE)
		return false
	}
	if spec.port == 0 {
		spec.port = dns.DOT_DEFAULT_PORT if spec.kind == .TLS else dns.DEFAULT_PORT
	}
	if spec.hostname == "" && netx.parse_address(spec.address) == nil {
		spec.hostname = spec.address
	}
	return true
}

/*
An upstream that verifies certificates has to say which name to verify.

Checking a certificate is checking the chain *and* the name; with no name it is
the chain alone, which accepts anything a trusted CA has ever signed for anyone.
An address written as an IP literal leaves nothing to fall back on, so this is
refused at load rather than at the first query — an operator who meant to pin a
name gets told, and one who meant not to check says so with `verify: false`.
*/
@(private)
check_verify_has_a_name :: proc(l: ^Loader, spec: Upstream_Spec, path: string) -> bool {
	if spec.kind != .TLS && spec.kind != .HTTPS {
		return true
	}
	if !spec.verify || spec.hostname != "" {
		return true
	}
	errorf(
		l,
		"%s: verify is on but there is no hostname to check the certificate against; " +
		"add '#name' after the address, set 'hostname:', or set 'verify: false'",
		path,
	)
	return false
}

// "1.1.1.1", "8.8.8.8:53", "tcp://9.9.9.9", "tls://1.1.1.1:853#cloudflare-dns.com",
// "https://dns.google/dns-query".
@(private)
parse_upstream_shorthand :: proc(
	l: ^Loader,
	raw: string,
	path: string,
	default_bootstrap: []string,
) -> (
	spec: Upstream_Spec,
	ok: bool,
) {
	spec.verify = true
	spec.bootstrap = default_bootstrap
	// ASCII whitespace only: `trim_space` also eats Unicode spaces such as NBSP,
	// silently rewriting what the operator wrote; the check below refuses it
	// instead (#438).
	s := strings.trim(raw, ASCII_SPACE)

	if has_scheme(s, "https://") {
		spec.kind = .HTTPS
		spec.url = s
		// Before `fill_https_spec`, so a url that will not split is refused
		// for the rule it breaks rather than as no https:// url.
		if !url_is_valid(s) {
			errorf(l, "%s: %s", path, UPSTREAM_URL_RULE)
			return {}, false
		}
		if !fill_https_spec(l, &spec, path) {
			return {}, false
		}
	} else if !parse_plain_shorthand(l, raw, s, path, &spec) || !check_verify_has_a_name(l, spec, path) {
		return {}, false
	}
	spec.name = describe_upstream(spec, l.allocator)
	return spec, true
}

/*
The udp, tcp or tls shorthand `s`, which is `raw` trimmed, into `spec`: its
scheme, `#hostname`, address and port. False where it does not parse, or holds a
`#hostname` on a scheme with no certificate; either is said against `raw`.
*/
@(private)
parse_plain_shorthand :: proc(l: ^Loader, raw, s: string, path: string, spec: ^Upstream_Spec) -> bool {
	s := s
	spec.kind = .UDP
	Scheme :: struct {
		prefix: string,
		kind:   Upstream_Kind,
	}
	for sch in ([]Scheme{{"udp://", .UDP}, {"tcp://", .TCP}, {"tls://", .TLS}}) {
		if has_scheme(s, sch.prefix) {
			spec.kind = sch.kind
			s = s[len(sch.prefix):]
			break
		}
	}

	// A trailing #hostname pins the certificate name for DoT.
	if idx := strings.index_byte(s, '#'); idx >= 0 {
		if spec.kind != .TLS {
			errorf(l, "%s: %q: %s", path, quote.Quoted(raw), SHORTHAND_NAME_NEEDS_TLS)
			return false
		}
		spec.hostname = s[idx + 1:]
		s = s[:idx]
	}

	host, port, split_ok := netx.split_port(s)
	// A host each, as the map spelling's `address:` and `hostname:` are: an NBSP
	// after `#name`, say, is a certificate name no server has, and is refused
	// rather than trimmed away; so is a port after it.
	if !split_ok || !h2.authority_is_valid(s) || !netx.is_host(host) || !h2.authority_is_valid(spec.hostname) || (spec.hostname != "" && !netx.is_host(spec.hostname)) {
		errorf(l, "%s: cannot parse %q", path, quote.Quoted(raw))
		return false
	}
	spec.address = host
	spec.port = port
	return fill_plain_spec(l, spec, path)
}

describe_upstream :: proc(spec: Upstream_Spec, allocator := context.allocator) -> string {
	scheme: string
	switch spec.kind {
	case .UDP:
		scheme = "udp"
	case .TCP:
		scheme = "tcp"
	case .TLS:
		scheme = "tls"
	case .HTTPS:
		return strings.clone(url_name(spec.url), allocator)
	}
	return fmt.aprintf("%s://%s:%d", scheme, spec.address, spec.port, allocator = allocator)
}

/*
Printable ASCII and no space, the rule the readers hold a request target to
(`h2.target_is_valid`): an https upstream's url and hostname go into the request
line and `Host` of every query sent to it, so a CR LF there is a field of the
config's making in each one, and a space or a byte outside ASCII a request line
the upstream reads some other way (#438).
*/
@(private)
UPSTREAM_URL_RULE :: "the url of an https upstream must be visible ASCII, its host present, with no userinfo and any port 0 to 65535 in digits, and its hostname a host alone, with no userinfo, path, query or fragment"

// `h2.authority_is_valid`, which an upstream's address and hostname are held to.
@(private)
HOST_RULE :: "must be visible ASCII with no userinfo, path, query or fragment"
