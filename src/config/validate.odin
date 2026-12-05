package config

// What the loaded configuration is held to once every section is read.

import "core:fmt"
import "core:os"
import "core:slice"
import "core:strings"
import "elodin:quote"
import "elodin:dnssec"
import "elodin:netx"

@(private)
validate :: proc(l: ^Loader, cfg: ^Config) {
	// Not where every server written was refused: each is reported already, and
	// a second line saying there are none adds nothing (as for a route below).
	if len(cfg.upstream.servers) == 0 && !l.servers_refused {
		errorf(l, "upstream.servers: at least one upstream server is required")
	}
	validate_listeners(l, cfg)
	validate_metrics(l, cfg)
	check_bootstrap(l, cfg.upstream.servers)
	check_default_upstream_names(l, cfg)
	check_list_cache_names(l, cfg)
	validate_routes(l, cfg)
	validate_cache(l, cfg)
	validate_udp_readers(l, cfg)
	validate_rate_limit(l, cfg)
	validate_server_limits(l, cfg)
	validate_dnssec(l, cfg)
	validate_cookies(l, cfg)
	validate_special_use(l, cfg)
}

@(private)
validate_listeners :: proc(l: ^Loader, cfg: ^Config) {
	if !cfg.listeners.udp.enabled && !stream_listeners_enabled(cfg.listeners) {
		errorf(l, "listeners: every listener is disabled, so nothing would be served")
	}

	check_tls(l, cfg.listeners.dot, "dot")
	check_tls(l, cfg.listeners.doh, "doh")

	if cfg.listeners.doh.enabled {
		check_http_path(l, cfg.listeners.doh.path, "listeners.doh.path")
	}
	// The profile endpoint shares the DoH listener, so it has to be a path of its
	// own: absolute, and not the one that answers queries — a request cannot be
	// both a DNS message and a download of the profile that points at it.
	if cfg.listeners.doh.enabled && cfg.listeners.doh.mobileconfig_path != "" {
		check_http_path(l, cfg.listeners.doh.mobileconfig_path, "listeners.doh.mobileconfig_path")
		if cfg.listeners.doh.mobileconfig_path == cfg.listeners.doh.path {
			errorf(l, "listeners.doh.mobileconfig_path: must not be the same as listeners.doh.path")
		}
	}

	check_ddr(l, cfg)
}

@(private)
check_tls :: proc(l: ^Loader, ln: Listener, name: string) {
	if !ln.enabled {
		return
	}
	if ln.cert_file == "" || ln.key_file == "" {
		errorf(l, "listeners.%s: cert_file and key_file are required", name)
		return
	}
	if !l.tls_files {
		return
	}
	if !os.exists(ln.cert_file) {
		errorf(l, "listeners.%s.cert_file: %q does not exist", name, quote.Quoted(ln.cert_file))
	}
	if !os.exists(ln.key_file) {
		errorf(l, "listeners.%s.key_file: %q does not exist", name, quote.Quoted(ln.key_file))
	}
}

@(private)
validate_metrics :: proc(l: ^Loader, cfg: ^Config) {
	if cfg.metrics.enabled {
		check_http_path(l, cfg.metrics.path, "metrics.path")
		// Port 0 binds and works, on whichever port the kernel picked - which
		// nothing can be told to scrape. Refused here rather than left as an
		// endpoint that comes up and is never reached.
		if cfg.metrics.port < 1 || cfg.metrics.port > int(max(u16)) {
			errorf(l, "metrics.port: must be between 1 and %d", max(u16))
		}
		if netx.parse_address(cfg.metrics.address) == nil {
			errorf(l, "metrics.address: %q is not an IP address%s", quote.Quoted(cfg.metrics.address), address_hint(cfg.metrics.address))
		}
	}
}

@(private)
check_bootstrap :: proc(l: ^Loader, specs: []Upstream_Spec) {
	for spec in specs {
		needs_resolution := spec.hostname != "" && netx.parse_address(spec.address) == nil
		if needs_resolution && len(spec.bootstrap) == 0 {
			errorf(
				l,
				"upstream server %q uses hostname %q but no bootstrap resolver is configured",
				quote.Quoted(spec.name),
				quote.Quoted(spec.hostname),
			)
		}
	}
}

/*
Each route held to what the default group is held to: servers it can
actually reach, and an attempt count that lets it try.

A route with no usable server is worse than no route at all. The name it
claims would fall through to nothing - `make_group` refuses an empty group -
so it has to be caught here, where the file can be pointed at, rather than
at startup where it reads as "no usable upstream servers" about a resolver
whose default upstream is fine.
*/
/*
Named by their zone rather than by their index. An entry the loader refused
outright - a route that is not a mapping, or one with a `zones` key of its
own - is never appended, so the position of a route in this slice is not its
position in the file once anything ahead of it has gone wrong, and an index
that points at the wrong route is worse than no index at all.
*/
@(private)
validate_routes :: proc(l: ^Loader, cfg: ^Config) {
	for route, i in cfg.upstream.zones {
		if len(route.domains) == 0 {
			// Already reported by the loader, which refused every domain it was
			// given; a second line saying the route is empty adds nothing.
			continue
		}
		if len(route.upstream.servers) == 0 && !slice.contains(l.routes_refused[:], i) {
			errorf(l, "upstream.zones: the route for %s needs at least one server", route.domains[0])
		}
		// Only where the route is the one that said so. `attempts` is inherited,
		// so `upstream.attempts: 0` would otherwise name every route in the file
		// for a number none of them wrote, beside the one line about the key
		// that did - and an operator fixing the routes would find the error
		// still there.
		if route.upstream.attempts < 1 && cfg.upstream.attempts >= 1 {
			errorf(l, "upstream.zones: the route for %s needs attempts of at least 1", route.domains[0])
		}
		check_bootstrap(l, route.upstream.servers)
		check_route_reachable(l, cfg, route)
	}
}

@(private)
validate_cache :: proc(l: ^Loader, cfg: ^Config) {
	// Only when there is a cache to size. A setting left over in a file that
	// switched caching off should not be what stops the server starting.
	if cfg.cache.enabled {
		if cfg.cache.max_entries < 1 {
			errorf(l, "cache.max_entries must be at least 1")
		}
		// A cache too small to hold one maximal answer would refuse every large
		// one while still answering, which is a cache that has quietly stopped
		// working on the records that most want caching.
		if cfg.cache.max_bytes < MIN_CACHE_BYTES {
			errorf(l, "cache.max_bytes must be at least %d bytes", MIN_CACHE_BYTES)
		}
	}
	if cfg.cache.max_ttl < cfg.cache.min_ttl {
		errorf(l, "cache.max_ttl must not be smaller than cache.min_ttl")
	}
	// Zero is the escape hatch - no client response timer, wait the upstream
	// out - so it is not an error. Negative is not a longer wait and not a
	// shorter one; it is a mistake worth reporting rather than a third reading.
	if cfg.cache.stale_timeout < 0 {
		errorf(l, "cache.stale_timeout must not be negative; 0 waits for the upstream instead")
	}
}

/*
The UDP readers, refused rather than clamped, for the reason
`max_udp_response` is: the number decides how much traffic this server can
hear at all, so a file naming one it will not get is a file whose author
should be told rather than quietly given something else. Checked whether or
not UDP is enabled - a mistyped figure under a listener that is off is still
a mistake, and one that would surface only when somebody turned the listener
on.
*/
@(private)
validate_udp_readers :: proc(l: ^Loader, cfg: ^Config) {
	if cfg.listeners.udp.readers < 0 {
		errorf(l, "listeners.udp.readers must not be negative")
	}
	if cfg.listeners.udp.readers > MAX_UDP_READERS {
		errorf(
			l,
			"listeners.udp.readers must be at most %d (it is %d); 0 derives one per usable CPU, to %d",
			MAX_UDP_READERS,
			cfg.listeners.udp.readers,
			MAX_DERIVED_UDP_READERS,
		)
	}
	if cfg.listeners.udp.receive_buffer < MIN_UDP_RECEIVE_BUFFER ||
	   cfg.listeners.udp.receive_buffer > MAX_UDP_RECEIVE_BUFFER {
		errorf(
			l,
			"listeners.udp.receive_buffer must be between %d and %d bytes (it is %d); %d is the default",
			MIN_UDP_RECEIVE_BUFFER,
			MAX_UDP_RECEIVE_BUFFER,
			cfg.listeners.udp.receive_buffer,
			DEFAULT_UDP_RECEIVE_BUFFER,
		)
	}
}

@(private)
validate_rate_limit :: proc(l: ^Loader, cfg: ^Config) {
	if cfg.server.rate_limit.enabled {
		if cfg.server.rate_limit.responses_per_second < 1 {
			errorf(l, "server.rate_limit.responses_per_second must be at least 1")
		}
		if cfg.server.rate_limit.slip < 0 {
			errorf(l, "server.rate_limit.slip must not be negative")
		}
		/*
		The denomination, when written, is held to bounds of its own; unset,
		`derive_sizes` resolves it to `server.max_udp_response`. Below
		`MIN_RESPONSE_SIZE_ESTIMATE` every answer this server can send costs more
		than a token, which is `responses_per_second` made into a byte budget with
		a multiplier nobody stated; above `MAX_UDP_RESPONSE` there is no datagram
		large enough for the figure to reach, so it is a key that does nothing.

		Refused rather than clamped, for the reason `max_udp_response` is: this is
		what the budget is counted in, and a server that quietly counted in
		something else would be one whose bound is not the one its file states.
		*/
		estimate := cfg.server.rate_limit.response_size_estimate
		if estimate != 0 && (estimate < MIN_RESPONSE_SIZE_ESTIMATE || estimate > MAX_UDP_RESPONSE) {
			errorf(
				l,
				"server.rate_limit.response_size_estimate must be between %d and %d bytes (it is %d); left out it is server.max_udp_response, which charges one token per answer",
				MIN_RESPONSE_SIZE_ESTIMATE,
				MAX_UDP_RESPONSE,
				cfg.server.rate_limit.response_size_estimate,
			)
		}
		// The overrides' own figures, held to the same rules as the defaults
		// they replace.
		for o in cfg.server.rate_limit.overrides {
			if o.responses_per_second < 1 {
				// Rendered where it is said, so a file whose entries are all fine
				// renders nothing: the common case is every entry valid.
				label := format_prefix(o.prefix, context.temp_allocator)
				errorf(l, "server.rate_limit.overrides: %s: responses_per_second must be at least 1", label)
			}
		}
	} else if len(cfg.server.rate_limit.overrides) > 0 {
		/*
		Overrides with the limiter off are refused rather than ignored.

		Every one of them is an operator saying what a named network's budget
		should be, and with `enabled: false` there is no budget at all - so
		accepting the pair silently would be this server agreeing to a
		configuration it does not implement. The two readings ("I meant to turn
		it on" and "these are notes for later") are far enough apart to be worth
		asking about.
		*/
		errorf(
			l,
			"server.rate_limit.overrides names %d network(s), but server.rate_limit.enabled is false, so there are no budgets to override",
			len(cfg.server.rate_limit.overrides),
		)
	}
}

@(private)
validate_server_limits :: proc(l: ^Loader, cfg: ^Config) {
	if cfg.server.max_pending < 0 {
		errorf(l, "server.max_pending must not be negative")
	}
	// Refused rather than clamped: this number is an amplification factor, and
	// a resolver that quietly served 4096 to somebody who wrote 8192 would be
	// one whose ceiling is not what its file says.
	if cfg.server.max_udp_response < MIN_UDP_RESPONSE || cfg.server.max_udp_response > MAX_UDP_RESPONSE {
		errorf(
			l,
			"server.max_udp_response must be between %d and %d bytes (it is %d); %d is the default",
			MIN_UDP_RESPONSE,
			MAX_UDP_RESPONSE,
			cfg.server.max_udp_response,
			DEFAULT_MAX_UDP_RESPONSE,
		)
	}
	/*
	The table itself, refused rather than clamped.

	`conn_manager_init` reads anything below one as one connection, so a server
	configured with zero would serve a single client and say "at most 0 at once"
	on the startup line and in `elodin_connections_max` - a figure that describes
	neither the file nor the running server. It is also the number the
	share below is derived from and reported against, so a nonsense table makes
	a nonsense share: at or below zero the derivation and the clamp both land on
	one, which then reads as "any one client prefix may hold all of them".
	*/
	if cfg.server.max_connections < 1 {
		errorf(
			l,
			"server.max_connections must be at least 1 (it is %d); %d is the default",
			cfg.server.max_connections,
			DEFAULT_MAX_CONNECTIONS,
		)
	}
	if cfg.server.max_connections_per_prefix < 0 {
		errorf(l, "server.max_connections_per_prefix must not be negative")
	}
	// A group on its own would read as a privilege drop that was configured,
	// and nothing at all is what it would do.
	if cfg.server.group != "" && cfg.server.user == "" {
		errorf(l, "server.group is set without server.user, so no privileges would be dropped")
	}
	if cfg.upstream.attempts < 1 {
		errorf(l, "upstream.attempts must be at least 1")
	}
}

@(private)
validate_dnssec :: proc(l: ^Loader, cfg: ^Config) {
	if cfg.dnssec.max_nsec3_iterations < 0 {
		errorf(l, "dnssec.max_nsec3_iterations must not be negative")
	}
	// Zero derives it from `server.max_pending`. Negative is not "no limit" - the
	// limit is a denial-of-service guard - so it is a mistake worth reporting
	// rather than reading as one more way of asking for the default.
	if cfg.dnssec.max_chain_walks < 0 {
		errorf(l, "dnssec.max_chain_walks must not be negative; 0 derives it from server.max_pending")
	}
	if cfg.dnssec.max_connection_walks < 0 {
		errorf(
			l,
			"dnssec.max_connection_walks must not be negative; 0 derives it from server.max_connections",
		)
	}
	// And the same for the cache bound: zero is the default, negative is not a
	// cache without a bound but a number nobody meant.
	if cfg.dnssec.max_cached_zones < 0 {
		errorf(l, "dnssec.max_cached_zones must not be negative; 0 uses the built-in default")
	}
	check_trust_anchors(l, cfg)
}

@(private)
check_trust_anchors :: proc(l: ^Loader, cfg: ^Config) {
	// Parsed here rather than at startup so `--check` reports a bad anchor
	// instead of a resolver that comes up refusing every name. Scratch: only
	// the verdict is kept, and `start_validator` parses them again.
	parsed_anchors := make([dynamic]dnssec.Trust_Anchor, 0, len(cfg.dnssec.trust_anchors), context.temp_allocator)
	all_anchors_read := true
	for anchor, i in cfg.dnssec.trust_anchors {
		read, ok := dnssec.parse_trust_anchor(anchor, context.temp_allocator)
		if !ok {
			errorf(l, "dnssec.trust_anchors[%d]: %q is not a DS record", i, quote.Quoted(anchor))
			all_anchors_read = false
			continue
		}
		// The first field is the owner, a name a chain walk meets as its
		// A-label, or in the bare form the key tag the parser read as digits.
		rest := anchor
		owner, has_owner := strings.fields_iterator(&rest)
		if has_owner && !ascii_only(l, owner, fmt.tprintf("dnssec.trust_anchors[%d]: %q", i, quote.Quoted(anchor))) {
			all_anchors_read = false
			continue
		}
		append(&parsed_anchors, read)
	}
	/*
	And the same reasoning one step further: a set that anchors everything
	except the root anchors nothing outside its own zones. A chain starts at the
	closest anchor above the name, so a validator handed only `corp.example.`
	validates that zone and has no way in to any other name, which fails.
	`start_validator` refuses to come up on that, and this is what keeps
	`--check` from calling it valid first.

	Only the structural half is asked here. Whether the root anchor names an
	algorithm the linked libcrypto will actually run is a question about the
	host, and `probe_algorithms` has not run when a configuration is read -
	`--check` on one machine would otherwise answer for another.

	And only where validation is on. With `enabled: false` these anchors are
	read by nothing - `start_validator` returns before it looks at them - so a
	set that would anchor nothing anchors nothing that was going to happen, and
	refusing the file over it would stop a resolver that had been working from
	loading at all. `route_is_anchored` makes the same allowance.

	Not asked at all when a line above failed to parse. A root anchor with a
	typo in its digest is absent from the set this reads, so the answer would be
	"you did not anchor the root" to an operator looking at the line where they
	did - a second error that sends them somewhere the first one already told
	them not to go.
	*/
	if all_anchors_read &&
	   cfg.dnssec.enabled &&
	   len(cfg.dnssec.trust_anchors) > 0 &&
	   !dnssec.anchors_the_root(parsed_anchors[:]) {
		errorf(l, "dnssec.trust_anchors covers no root anchor, so no name outside its zones could be validated; anchor \".\" as well")
	}
}

@(private)
validate_cookies :: proc(l: ^Loader, cfg: ^Config) {
	// As for `check_trust_anchors`: a secret that will not parse should fail `--check`, not
	// leave a machine handing out cookies its neighbours reject. Read with the
	// parser the server itself uses, so the two cannot disagree.
	scratch: [COOKIE_SECRET_LEN]u8
	if cfg.cookies.secret != "" && !parse_cookie_secret(cfg.cookies.secret, &scratch) {
		errorf(l, "cookies.secret must be %d hexadecimal characters", COOKIE_SECRET_LEN * 2)
	}
	if cfg.cookies.previous_secret != "" && !parse_cookie_secret(cfg.cookies.previous_secret, &scratch) {
		errorf(l, "cookies.previous_secret must be %d hexadecimal characters", COOKIE_SECRET_LEN * 2)
	}
	// Without `secret` the secret issued under is drawn and rolls over, and a
	// fixed key beside it would be accepted for ever (RFC 7873 section 7.1).
	if cfg.cookies.previous_secret != "" && cfg.cookies.secret == "" {
		errorf(l, "cookies.previous_secret needs cookies.secret: it is the other half of changing a shared secret")
	}
	/*
	`require` is enforced against cookies this server issues, and it issues none
	with `enabled` off - so the pair is a setting that quietly does nothing.

	Worth an error rather than a warning: it is turned on while an attack is
	under way, and finding out then that it was never in force is the wrong time.
	*/
	if cfg.cookies.require && !cfg.cookies.enabled {
		errorf(l, "cookies.require needs cookies.enabled: there are no cookies to demand with it off")
	}
}

@(private)
validate_special_use :: proc(l: ^Loader, cfg: ^Config) {
	/*
	Same shape of mistake: `local`, `test` and `home_arpa` add names to a table
	that is not consulted at all with `special_use.enabled` off, so the pair
	reads as a leak that was stopped and is not.

	`home_arpa` is the one where that reading does the most damage, since
	stopping a leak is the whole of what it is for: an operator who wrote it
	down under `enabled: false` believes their home network's names are staying
	on the network, and they are being forwarded.

	`onion` is in the same position and cannot be caught here. It defaults on,
	so `enabled: false` with it left alone is not a contradiction anybody wrote
	- it is the ordinary way to turn the table off, and erroring on it would
	make that unsayable.
	*/
	if !cfg.special_use.enabled {
		if cfg.special_use.local {
			errorf(l, "special_use.local needs special_use.enabled: nothing consults the table with it off")
		}
		if cfg.special_use.test {
			errorf(l, "special_use.test needs special_use.enabled: nothing consults the table with it off")
		}
		if cfg.special_use.home_arpa {
			errorf(
				l,
				"special_use.home_arpa needs special_use.enabled: nothing consults the table with it off, so home.arpa is still forwarded",
			)
		}
	}
}
