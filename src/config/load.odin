package config

import "base:runtime"
import "core:fmt"
import "core:mem"
import "core:os"
import "core:strings"
import "core:time"
import "core:unicode/utf8"
import "elodin:cache"
import "elodin:dns"
import "elodin:quote"
import "elodin:h2"
import "elodin:netx"
import "elodin:yaml"

Load_Error :: struct {
	messages: []string,
}

@(private)
Loader :: struct {
	root:      ^yaml.Node,
	errors:    [dynamic]string,
	allocator: mem.Allocator,
	// See `load_file`'s `tls_files`.
	tls_files:       bool,
	// `upstream.servers` named servers, and every one was refused and reported.
	servers_refused: bool,
	// The same, for these indexes into `upstream.zones`.
	routes_refused:  [dynamic]int,
}

@(private)
errorf :: proc(l: ^Loader, format: string, args: ..any) {
	append(&l.errors, fmt.aprintf(format, ..args, allocator = l.allocator))
}

load_file :: proc(
	path: string,
	allocator := context.allocator,
	/*
	Whether the DoT and DoH certificate and key have to exist - the one check
	here that reads the filesystem. Off for a SIGHUP reload, which keeps the
	listeners it started with and reads their certificates on its own: run as the
	account privileges were dropped to, the check could refuse every reload over
	a file only root can see, which the listeners were never going to reopen.
	*/
	tls_files := true,
) -> (
	cfg: Config,
	err: Maybe(Load_Error),
) {
	data, read_err := os.read_entire_file(path, allocator)
	// The file read, and `allocator` refused the room to hold it.
	if _, refused := read_err.(runtime.Allocator_Error); refused {
		return {}, Load_Error{out_of_memory[:]}
	}
	if read_err != nil {
		msgs, made := dns.alloc_slice([]string, 1, allocator)
		if !made {
			return {}, Load_Error{out_of_memory[:]}
		}
		// Watched, as `aprintf` hands back what it had written by a refusal: a
		// message cut short, or none.
		dry := false
		watch := dns.Dry_Watch{allocator, &dry}
		msgs[0] = fmt.aprintf("cannot read config file %q: %v", quote.Quoted(path), read_err, allocator = dns.dry_watch_allocator(&watch))
		if dry {
			return {}, Load_Error{out_of_memory[:]}
		}
		return {}, Load_Error{msgs}
	}
	return load_string(string(data), allocator, tls_files)
}

// What a load is refused with where its allocator, or the temp allocator, refused a request.
@(rodata)
out_of_memory := [1]string{"there is no memory to read the configuration"}

/*
The configuration in `src`, allocated from `allocator`, or every reason it is
refused. Refused with `out_of_memory` alone where `allocator` or the temp
allocator refuses any request the load makes: a refused append or map insert
drops its entry without a word, and a configuration built short is one missing
a server, a list or a check.
*/
load_string :: proc(src: string, allocator := context.allocator, tls_files := true) -> (cfg: Config, err: Maybe(Load_Error)) {
	heap := dns.kept_watch(allocator)
	if heap == nil {
		return {}, Load_Error{out_of_memory[:]}
	}
	temp := dns.Dry_Watch{context.temp_allocator, &heap.dry}
	context.temp_allocator = dns.dry_watch_allocator(&temp)
	cfg, err = load_watched(src, dns.dry_watch_allocator(&heap.watch), tls_files)
	if heap.dry {
		return {}, Load_Error{out_of_memory[:]}
	}
	return cfg, err
}

@(private)
load_watched :: proc(src: string, allocator: mem.Allocator, tls_files: bool) -> (cfg: Config, err: Maybe(Load_Error)) {
	root, perr := yaml.parse(src, allocator)
	if e, has := perr.?; has {
		msgs, made := dns.alloc_slice([]string, 1, allocator)
		if !made {
			// The watch saw it, and `load_string` says so.
			return {}, nil
		}
		msgs[0] = fmt.aprintf("line %d: %s", e.line, e.msg, allocator = allocator)
		return {}, Load_Error{msgs}
	}

	l := Loader {
		root           = root,
		errors         = make([dynamic]string, 0, 4, allocator),
		allocator      = allocator,
		tls_files      = tls_files,
		routes_refused = make([dynamic]int, allocator),
	}
	cfg = default_config()

	check_keys(
		&l,
		root,
		"",
		"log",
		"server",
		"listeners",
		"upstream",
		"cache",
		"blocking",
		"dnssec",
		"cookies",
		"ddr",
		"rebind",
		"special_use",
		"metrics",
		"rewrites",
	)
	load_sections(&l, &cfg)
	validate(&l, &cfg)
	derive_sizes(&cfg)

	if len(l.errors) > 0 {
		return cfg, Load_Error{l.errors[:]}
	}
	delete(l.errors)
	return cfg, nil
}

// Every top-level section, read into `cfg` in the order `load_watched` lists them.
@(private)
load_sections :: proc(l: ^Loader, cfg: ^Config) {
	load_log(l, cfg)
	load_server(l, cfg)
	load_listeners(l, cfg)
	load_upstream(l, cfg)
	load_cache(l, cfg)
	load_blocking(l, cfg)
	load_dnssec(l, cfg)
	load_cookies(l, cfg)
	load_ddr(l, cfg)
	load_rebind(l, cfg)
	load_special_use(l, cfg)
	load_metrics(l, cfg)
	load_rewrites(l, cfg)
}

/*
Refuse every key of `n` that the caller does not read.

The loader asks for the keys it knows by name, so without this a misspelt one -
`rebind.enable`, `responses_per_second` written singular - passes `--check`
and leaves the default in force, which for a security setting is the opposite
of what was written. dnsmasq, Unbound and BIND all refuse to start over one.

`known` is the whole list the caller reads from this mapping, and has to stay
that: a key read and not listed is refused, and a key listed and not read is
accepted and ignored, which is the bug this exists to close.

A value or a list where the mapping belongs is refused as well: it has no keys
to check, and every `opt_*` reads nothing from it, so `rebind: true` would
otherwise leave rebind protection off without a word. Empty (`rebind:`) is
still the section left at its defaults. That refusal answers false, so a list
entry in the wrong shape can be skipped rather than also reported as missing
every key it was meant to hold.
*/
@(private)
check_keys :: proc(l: ^Loader, n: ^yaml.Node, path: string, known: ..string) -> bool {
	if !yaml.is_null(n) && n.kind != .Mapping {
		errorf(l, "%s: expected a mapping of settings, not a single value or a list", "the file" if path == "" else path)
		return false
	}
	keys: for k in yaml.keys(n) {
		for want in known {
			if k == want {
				continue keys
			}
		}
		if path == "" {
			errorf(l, "%s: unknown key", k)
		} else {
			errorf(l, "%s.%s: unknown key", path, k)
		}
	}
	return true
}

/*
Whether `dst` was set: false for a key left out or null (bare, `~` or `null`;
a quoted "" is a string), which keeps the default, and false with an error for a
list or a mapping. A key read as one word from a fixed set goes through here
too, so `type: [tls]` is refused rather than taken for no `type` at all.
*/
@(private)
opt_string :: proc(l: ^Loader, n: ^yaml.Node, key: string, dst: ^string, path: string) -> bool {
	child := yaml.get(n, key)
	if yaml.is_null(child) {
		return false
	}
	v, ok := yaml.as_string(child)
	if !ok {
		errorf(l, "%s.%s: expected a string", path, key)
		return false
	}
	dst^ = v
	return true
}

// A list of strings, refused as "a list of `what`" when it is anything else.
@(private)
opt_string_list :: proc(l: ^Loader, n: ^yaml.Node, key: string, dst: ^[]string, path: string, what: string) {
	child := yaml.get(n, key)
	if yaml.is_null(child) {
		return
	}
	if list, ok := yaml.as_string_list(child, l.allocator); ok {
		dst^ = list
	} else {
		errorf(l, "%s.%s: expected a list of %s", path, key, what)
	}
}

@(private)
opt_bool :: proc(l: ^Loader, n: ^yaml.Node, key: string, dst: ^bool, path: string) {
	child := yaml.get(n, key)
	if yaml.is_null(child) {
		return
	}
	if v, ok := yaml.as_bool(child); ok {
		dst^ = v
	} else if text, scalar := yaml.as_string(child); scalar {
		// Named, and with why where it is a form that read as a boolean to
		// YAML 1.1 and to earlier versions of this reader.
		_, bool_text := yaml.core_bool(text)
		errorf(l, "%s.%s: expected true or false, not %q%s", path, key, quote.Quoted(text), yaml_1_1_hint(child, text, bool_text, yaml.yaml_1_1_bool(text)))
	} else {
		errorf(l, "%s.%s: expected true or false", path, key)
	}
}

/*
Why the scalar `child`, written `text`, is refused, where the reason is that
YAML 1.2 types it as a string: `core_form` is whether it would read as the type
plain, so quoting or a block scalar is why; `yaml_1_1_form` whether it is a
YAML 1.1 boolean or integer; failing both, whether it is a spelling earlier
versions of this reader took (`0X35`, `tRUE`).
*/
@(private)
yaml_1_1_hint :: proc(child: ^yaml.Node, text: string, core_form, yaml_1_1_form: bool) -> string {
	if child.quoted {
		return " (quoted or a block scalar, so a string in YAML 1.2)" if core_form else ""
	}
	switch {
	case yaml_1_1_form:
		return " (a YAML 1.1 form, a string in YAML 1.2)"
	case earlier_form(text):
		return " (read by earlier versions of elodin, a string in YAML 1.2)"
	}
	return ""
}

// Whether `text` is a spelling the reader before YAML 1.2's core schema took
// as an integer or a boolean, past YAML 1.1's own: an upper-case base prefix,
// or a boolean in another case.
@(private)
earlier_form :: proc(text: string) -> bool {
	t := strings.trim_left(text, "+-")
	if strings.has_prefix(t, "0X") || strings.has_prefix(t, "0O") || strings.has_prefix(t, "0B") {
		return true
	}
	folded := dns.name_fold(text, context.temp_allocator)
	switch folded {
	case "true", "false", "yes", "no", "on", "off", "y", "n":
		return true
	}
	return false
}

@(private)
opt_int :: proc(l: ^Loader, n: ^yaml.Node, key: string, dst: ^int, path: string) {
	child := yaml.get(n, key)
	if yaml.is_null(child) {
		return
	}
	if v, ok := yaml.as_int(child); ok {
		dst^ = int(v)
	} else if text, scalar := yaml.as_string(child); scalar {
		// Named for the same reason as `opt_bool`.
		_, int_text := yaml.core_int(text)
		errorf(l, "%s.%s: expected an integer, not %q%s", path, key, quote.Quoted(text), yaml_1_1_hint(child, text, int_text, yaml.yaml_1_1_int(text)))
	} else {
		errorf(l, "%s.%s: expected an integer", path, key)
	}
}

/*
A TTL, which RFC 2181 section 8 makes 0 to 2^31-1 seconds: a receiver that
follows it treats one with the top bit set as zero, so a figure past it is not
the long TTL it was written as but none at all.
*/
MAX_TTL :: 1 << 31 - 1

@(private)
opt_ttl :: proc(l: ^Loader, n: ^yaml.Node, key: string, dst: ^u32, path: string) {
	child := yaml.get(n, key)
	if yaml.is_null(child) {
		return
	}
	// A YAML 1.2 integer of seconds ("0x12c" included), or a duration
	// such as "5m" that comes to whole seconds: a fraction has no TTL to be, and
	// cut off it sends "500ms" as 0.
	secs, ok := yaml.as_int(child)
	// A quoted TTL is text, as a duration is, and is read as the integer it
	// spells: `"0x12c"` and `"+300"` as well as `"300"`.
	if text, scalar := yaml.as_string(child); !ok && scalar && child.quoted {
		secs, ok = yaml.core_int(text)
	}
	if !ok {
		d: time.Duration
		d, ok = yaml.as_duration(child)
		ok = ok && d % time.Second == 0
		secs = i64(d / time.Second)
	}
	if !ok || secs < 0 || secs > MAX_TTL {
		// A TTL may be a duration, quoted or not, so quoting is never why.
		if text, scalar := yaml.as_string(child); scalar {
			errorf(l, "%s.%s: expected a TTL of whole seconds from 0 to %d, or a duration such as 5m (RFC 2181 section 8), not %q%s", path, key, MAX_TTL, quote.Quoted(text), yaml_1_1_hint(child, text, false, yaml.yaml_1_1_int(text)))
		} else {
			errorf(l, "%s.%s: expected a TTL of whole seconds from 0 to %d, or a duration such as 5m (RFC 2181 section 8)", path, key, MAX_TTL)
		}
		return
	}
	dst^ = u32(secs)
}

@(private)
opt_bytes :: proc(l: ^Loader, n: ^yaml.Node, key: string, dst: ^int, path: string) {
	child := yaml.get(n, key)
	if yaml.is_null(child) {
		return
	}
	// Accept both a plain count of bytes and a suffixed size such as "64MiB".
	v, ok := yaml.as_bytes(child)
	if !ok {
		errorf(l, "%s.%s: expected a size such as 64MiB, or a number of bytes", path, key)
		return
	}
	if v > i64(max(int)) {
		errorf(l, "%s.%s: size out of range", path, key)
		return
	}
	dst^ = int(v)
}

/*
An upstream `timeout`, which has to be a wait the server can keep.

It is what one exchange with one server is given and a query's budget is two of
them, so zero is not "no limit": the query has run out before it starts and every
one answers SERVFAIL (#499). A millisecond is the smallest wait the sockets and
`poll` underneath can express. blocky resets a non-positive `upstreams.timeout` to
its default and AdGuard Home a zero `upstream_timeout`; refused here instead, as
every other figure this file cannot honour is, so the server says what it will
not do rather than quietly doing something else.

The ceiling is the same refusal from the other end: two of a timeout past about
1.28 million hours overflow into a budget already spent, and every query fails at
once. A day is far above any upstream worth waiting on and far below that edge.
*/
MAX_UPSTREAM_TIMEOUT :: 24 * time.Hour

// The most `server.client_timeout` may be: far above any idle period worth
// holding, and far below the wrap of a deadline added to the clock. See
// `load_server`.
MAX_CLIENT_TIMEOUT :: 24 * time.Hour

@(private)
opt_upstream_timeout :: proc(l: ^Loader, n: ^yaml.Node, dst: ^time.Duration, path: string) {
	// Only a figure this node writes and that parsed: a route that writes none
	// has the top level's, which was checked there, and one that does not parse
	// has been reported already.
	if opt_duration(l, n, "timeout", dst, path) && (dst^ < time.Millisecond || dst^ > MAX_UPSTREAM_TIMEOUT) {
		errorf(
			l,
			"%s.timeout must be from 1ms to %dh: it is how long one exchange waits, a query gets two of it, and no wait outside that range is one the server can keep",
			path,
			int(MAX_UPSTREAM_TIMEOUT / time.Hour),
		)
	}
}

// Whether `key` was written and parsed, in which case `dst` holds it.
@(private)
opt_duration :: proc(l: ^Loader, n: ^yaml.Node, key: string, dst: ^time.Duration, path: string) -> bool {
	child := yaml.get(n, key)
	if yaml.is_null(child) {
		return false
	}
	v, ok := yaml.as_duration(child)
	if !ok {
		errorf(l, "%s.%s: expected a duration such as 30s, 5m or 24h", path, key)
		return false
	}
	dst^ = v
	return true
}

@(private)
load_log :: proc(l: ^Loader, cfg: ^Config) {
	n := yaml.get(l.root, "log")
	if n == nil {
		return
	}
	check_keys(l, n, "log", "level", "queries", "file")
	if s: string; opt_string(l, n, "level", &s, "log") {
		switch dns.name_fold(s, context.temp_allocator) {
		case "debug":
			cfg.log.level = .Debug
		case "info":
			cfg.log.level = .Info
		case "warn", "warning":
			cfg.log.level = .Warn
		case "error":
			cfg.log.level = .Error
		case:
			errorf(l, "log.level: unknown level %q (want debug, info, warn or error)", quote.Quoted(s))
		}
	}
	opt_bool(l, n, "queries", &cfg.log.queries, "log")
	opt_string(l, n, "file", &cfg.log.file, "log")
}

// What to add to an address refused for not standing alone: where its port
// goes, or that a literal goes without its brackets.
@(private)
address_hint :: proc(s: string) -> string {
	if netx.has_port(s) {
		return "; a port goes in port:"
	}
	if _, _, ok := netx.split_port(s); ok && strings.has_prefix(s, "[") {
		return "; write it without brackets"
	}
	return ""
}

@(private)
load_cache :: proc(l: ^Loader, cfg: ^Config) {
	n := yaml.get(l.root, "cache")
	if n == nil {
		return
	}
	check_keys(
		l,
		n,
		"cache",
		"enabled",
		"max_entries",
		"max_bytes",
		"min_ttl",
		"max_ttl",
		"negative_ttl",
		"serve_stale",
		"stale_timeout",
		"prefetch",
		"prefetch_min_ttl",
	)
	opt_bool(l, n, "enabled", &cfg.cache.enabled, "cache")
	opt_int(l, n, "max_entries", &cfg.cache.max_entries, "cache")
	opt_bytes(l, n, "max_bytes", &cfg.cache.max_bytes, "cache")
	opt_ttl(l, n, "min_ttl", &cfg.cache.min_ttl, "cache")
	opt_ttl(l, n, "max_ttl", &cfg.cache.max_ttl, "cache")
	opt_ttl(l, n, "negative_ttl", &cfg.cache.negative_ttl, "cache")
	opt_bool(l, n, "serve_stale", &cfg.cache.serve_stale, "cache")
	opt_duration(l, n, "stale_timeout", &cfg.cache.stale_timeout, "cache")
	opt_bool(l, n, "prefetch", &cfg.cache.prefetch, "cache")
	opt_ttl(l, n, "prefetch_min_ttl", &cfg.cache.prefetch_min_ttl, "cache")
	/*
	No entry lives longer than `max_ttl`, so a threshold above it switches
	prefetching off while the file says it is on. Only a threshold the file
	wrote: the default is below any `max_ttl` worth setting, and a file from
	before this key existed that caps entries under it has nothing here to be
	wrong about - its entries are all short, and short ones are left to expire.
	Zero `max_ttl` is the cache's own ceiling of a day (`cache.DEFAULT_MAX_TTL`),
	which a threshold can be above too.
	*/
	ceiling := cfg.cache.max_ttl if cfg.cache.max_ttl > 0 else cache.DEFAULT_MAX_TTL
	if cfg.cache.enabled &&
	   cfg.cache.prefetch &&
	   !yaml.is_null(yaml.get(n, "prefetch_min_ttl")) &&
	   cfg.cache.prefetch_min_ttl > ceiling {
		errorf(
			l,
			"cache.prefetch_min_ttl must not be larger than cache.max_ttl (%d seconds); set cache.prefetch: false to turn prefetching off",
			ceiling,
		)
	}
}

@(private)
load_dnssec :: proc(l: ^Loader, cfg: ^Config) {
	n := yaml.get(l.root, "dnssec")
	if n == nil {
		return
	}
	check_keys(
		l,
		n,
		"dnssec",
		"enabled",
		"max_nsec3_iterations",
		"max_chain_walks",
		"max_connection_walks",
		"max_cached_zones",
		"trust_anchors",
		"trust_anchor_signaling",
	)
	opt_bool(l, n, "enabled", &cfg.dnssec.enabled, "dnssec")
	opt_int(l, n, "max_nsec3_iterations", &cfg.dnssec.max_nsec3_iterations, "dnssec")
	opt_int(l, n, "max_chain_walks", &cfg.dnssec.max_chain_walks, "dnssec")
	opt_int(l, n, "max_connection_walks", &cfg.dnssec.max_connection_walks, "dnssec")
	opt_int(l, n, "max_cached_zones", &cfg.dnssec.max_cached_zones, "dnssec")
	opt_bool(l, n, "trust_anchor_signaling", &cfg.dnssec.trust_anchor_signaling, "dnssec")

	opt_string_list(l, n, "trust_anchors", &cfg.dnssec.trust_anchors, "dnssec", "DS records")
}

@(private)
load_cookies :: proc(l: ^Loader, cfg: ^Config) {
	n := yaml.get(l.root, "cookies")
	if n == nil {
		return
	}
	check_keys(l, n, "cookies", "enabled", "require", "upstream", "secret", "previous_secret")
	opt_bool(l, n, "enabled", &cfg.cookies.enabled, "cookies")
	opt_bool(l, n, "require", &cfg.cookies.require, "cookies")
	opt_bool(l, n, "upstream", &cfg.cookies.upstream, "cookies")
	opt_string(l, n, "secret", &cfg.cookies.secret, "cookies")
	opt_string(l, n, "previous_secret", &cfg.cookies.previous_secret, "cookies")
}

/*
Read the `rebind` section.

`allow_domains` is canonicalised here, with the same procedure `rewrites` uses,
so the resolver compares two names that were written the same way. An operator
who put a trailing dot on one and not the other gets the same behaviour from
both, which is the sort of difference that is otherwise only found by the name
that would not resolve.
*/
@(private)
load_rebind :: proc(l: ^Loader, cfg: ^Config) {
	n := yaml.get(l.root, "rebind")
	if n == nil {
		return
	}
	check_keys(l, n, "rebind", "enabled", "allow_loopback", "allow_domains")
	opt_bool(l, n, "enabled", &cfg.rebind.enabled, "rebind")
	opt_bool(l, n, "allow_loopback", &cfg.rebind.allow_loopback, "rebind")

	if d := yaml.get(n, "allow_domains"); !yaml.is_null(d) {
		list, ok := yaml.as_string_list(d, l.allocator)
		if !ok {
			errorf(l, "rebind.allow_domains: expected a list of domains, such as [home.example]")
			return
		}
		/*
		The root would exempt every name there is, which is `rebind.enabled:
		false` written in a way nothing about the file makes obvious. Refused
		rather than obeyed, on the same reasoning that `allow_from:` with no
		value is refused: the two readings are a setting and its opposite.
		*/
		ROOT :: "exempts every name; set rebind.enabled to false if that is what you mean"

		out, made := dns.alloc_slice([]string, len(list), l.allocator)
		if !made {
			return
		}
		kept := 0
		for entry, i in list {
			// The wildcard and empty-label refusals with it, shared with
			// `upstream.zones[].domains`, which takes the same shape of list
			// against the same mistakes. See `canonical_zone_entry`.
			domain, good := canonical_zone_entry(l, entry, "rebind.allow_domains", i, ROOT)
			if !good {
				continue
			}
			out[kept] = domain
			kept += 1
		}
		cfg.rebind.allow_domains = out[:kept]
	}
}

@(private)
load_special_use :: proc(l: ^Loader, cfg: ^Config) {
	n := yaml.get(l.root, "special_use")
	if n == nil {
		return
	}
	check_keys(l, n, "special_use", "enabled", "onion", "local", "test", "home_arpa", "private_reverse")
	opt_bool(l, n, "enabled", &cfg.special_use.enabled, "special_use")
	opt_bool(l, n, "onion", &cfg.special_use.onion, "special_use")
	opt_bool(l, n, "local", &cfg.special_use.local, "special_use")
	opt_bool(l, n, "test", &cfg.special_use.test, "special_use")
	opt_bool(l, n, "home_arpa", &cfg.special_use.home_arpa, "special_use")
	opt_bool(l, n, "private_reverse", &cfg.special_use.private_reverse, "special_use")
}

@(private)
load_metrics :: proc(l: ^Loader, cfg: ^Config) {
	n := yaml.get(l.root, "metrics")
	if n == nil {
		return
	}
	check_keys(l, n, "metrics", "enabled", "address", "port", "path")
	opt_bool(l, n, "enabled", &cfg.metrics.enabled, "metrics")
	opt_string(l, n, "address", &cfg.metrics.address, "metrics")
	opt_int(l, n, "port", &cfg.metrics.port, "metrics")
	opt_string(l, n, "path", &cfg.metrics.path, "metrics")
}

// Whether `name` is one the wire can carry: 63 bytes to a label, 255 to the
// whole of it, no empty labels, and every escape a real escape. `dns` owns all
// four rules, so it is asked rather than copied.
@(private)
name_fits_the_wire :: proc(l: ^Loader, name: string, what: string) -> bool {
	// A name is at most 255 bytes encoded, so nothing longer fits in here and
	// nothing shorter needs more.
	buf: [dns.MAX_NAME_WIRE + 1]u8
	if _, err := dns.encode_name(name, buf[:]); err != .None {
		errorf(l, "%s cannot be put on the wire: %v", what, err)
		return false
	}
	return true
}

// The whitespace a configured name or answer is trimmed of: ASCII only.
@(private)
ASCII_SPACE :: " \t\n\v\f\r"

// What a name holding a character no international name holds is told to do.
@(private)
DELETE_HINT :: "no international name holds it, so delete it"

/*
`dns.name_canonical` past the surrounding ASCII space: the spelling the resolver
compares against. A character outside ASCII anywhere is refused under `what`,
named: a client asks for an international name as its A-label (RFC 5891
section 5), so a U-label never matches, and a no-break or zero-width space or
a BOM pasted at an edge misses the same way (#438, #661). A name of raw octets
is written in `\DDD` escapes, the spelling a query is compared in.
*/
@(private)
canonical_domain :: proc(l: ^Loader, s, what: string) -> (domain: string, ok: bool) {
	trimmed := strings.trim(s, ASCII_SPACE)
	if !ascii_only(l, trimmed, what) {
		return "", false
	}
	return dns.name_canonical(trimmed, l.allocator), true
}

// Whether `s` is ASCII throughout. The first character outside it is refused
// under `what`, named, with what to write instead; a byte that is not UTF-8 is
// named U+FFFD.
@(private)
ascii_only :: proc(l: ^Loader, s, what: string) -> bool {
	for r, i in s {
		if r >= utf8.RUNE_SELF {
			before := rune(s[i - 1]) if i > 0 else '.'
			hint := dns.IDN_HINT if dns.idn_holds(r, before) else DELETE_HINT
			errorf(l, "%s holds U+%04X, which is outside ASCII; %s", what, u32(r), hint)
			return false
		}
	}
	return true
}

/*
The figures a file may leave to the machine or to another figure, filled in
after `validate` has checked what the file wrote. It always measures the machine
into `sizing.machine` and sets `heavy_decodes` from it, fills each zero the file
wrote or left, gives every rate-limit override whose `slip` is -1 the top-level
`slip`, and clamps the per-prefix share. No check in `validate` reads any of
these, so running after it changes no verdict. It runs whether or not the load
failed.
*/
@(private)
derive_sizes :: proc(cfg: ^Config) {
	/*
	What this machine has, measured once whether or not anything below is left
	to it: the heavy decode slots are derived from its memory every time, since
	they are not a key a file can set.

	Done at load rather than at startup so that `--check` and the run that
	follows it agree by construction, and so an operator can see on the machine
	itself what the file leaves unsaid.
	*/
	cfg.server.sizing.machine = probe_machine()
	cfg.server.heavy_decodes = derive_heavy_decodes(cfg.server.sizing.machine)
	// Derived whether or not UDP is on, since the readers' count is the event
	// loops' count and every listener runs on them.
	if cfg.listeners.udp.readers == 0 {
		cfg.listeners.udp.readers = derive_udp_readers(cfg.server.sizing.machine)
		cfg.server.sizing.derived_udp_readers = true
	}
	if cfg.server.rate_limit.enabled {
		// Unset, the denomination is `server.max_udp_response`, the largest
		// datagram this server will send, so every answer costs exactly one
		// token.
		if cfg.server.rate_limit.response_size_estimate == 0 {
			cfg.server.rate_limit.response_size_estimate = cfg.server.max_udp_response
		}
		/*
		The inherited `slip`, filled in here rather than in the loader because
		the top-level figures are only final once the whole `rate_limit` map has
		been read: an entry written above `slip:` in the same file would
		otherwise inherit the value from before it was parsed.

		Anything below zero is the loader's own marker for an entry that said
		nothing: a negative figure an operator wrote is refused beside the line
		it was written on.
		*/
		for &o in cfg.server.rate_limit.overrides {
			if o.slip < 0 {
				o.slip = cfg.server.rate_limit.slip
			}
		}
	}
	cfg.server.sizing.derived_max_pending = cfg.server.max_pending == 0
	cfg.server.sizing.derived_chain_walks = cfg.dnssec.max_chain_walks == 0
	cfg.server.sizing.derived_connection_walks = cfg.dnssec.max_connection_walks == 0
	derive_in_flight(cfg, cfg.server.sizing.machine)
	/*
	One client's share of the connection table, worked out at load for the
	reason `max_pending` is: `--check` and the run that follows it then agree by
	construction, and a figure nobody wrote in the file is one an operator can
	still read off the server.

	Half of the table, and never more than the table. Half is what leaves the
	other half for everybody else, which is the whole property the cap exists
	for. At or above `max_connections` there is no cap left to apply - the total
	is reached first, from wherever the connections came - and storing that as
	the table's own size is what makes it inert without `conn_spawn` needing a
	special case for it. The `max(..., 1)` guards keep the arithmetic sane for a
	table `validate` has already refused: the load fails, but this runs all the
	same and the figures it leaves have to mean something.
	*/
	if cfg.server.max_connections_per_prefix == 0 {
		cfg.server.max_connections_per_prefix = max(cfg.server.max_connections / 2, 1)
		cfg.server.sizing.derived_per_prefix = true
	}
	cfg.server.max_connections_per_prefix = min(
		cfg.server.max_connections_per_prefix,
		max(cfg.server.max_connections, 1),
	)
}

/*
Fill in, from `m`, each in-flight bound `cfg.server.sizing` marks as derived:
`server.max_pending`, then the two chain-walk bounds. At load for the reason the
machine is measured then: `--check` and the run that follows it have to agree,
and an operator told to raise a number has to be able to see what it currently
is. A reload calls it again with the machine the process started on.
*/
derive_in_flight :: proc(cfg: ^Config, m: Machine) {
	if cfg.server.sizing.derived_max_pending {
		cfg.server.max_pending = derive_max_pending(m)
	}
	// After the figure it is a share of. See `derive_chain_walks`.
	if cfg.server.sizing.derived_chain_walks {
		cfg.dnssec.max_chain_walks = derive_chain_walks(cfg.server.max_pending)
	}
	// The connections answer their queries outside `max_pending`, so their bound
	// comes from `max_connections`. See `Dnssec_Config.max_connection_walks`.
	if cfg.server.sizing.derived_connection_walks {
		cfg.dnssec.max_connection_walks = derive_chain_walks(cfg.server.max_connections)
	}
}

@(private)
HTTP_PATH_RULE :: "must be visible ASCII with no '?' or '#'"

// An endpoint's path as `key` wrote it: absolute, and one a request can reach.
@(private)
check_http_path :: proc(l: ^Loader, path, key: string) {
	if !strings.has_prefix(path, "/") {
		errorf(l, "%s: must start with '/'", key)
	} else if !http_path_is_valid(path) {
		errorf(l, "%s: %s", key, HTTP_PATH_RULE)
	}
}

/*
Whether a request can reach `path` at all. It is compared with the target's path
exactly, and the HTTP readers split the target at `?`, a client never sends a
fragment, and a request whose target holds a space, a control or a byte outside
ASCII is refused before it is routed (RFC 9112 3.2, #438). A path outside that
is an endpoint that comes up and answers nothing.
*/
@(private)
http_path_is_valid :: proc(path: string) -> bool {
	return h2.target_is_valid(path) && strings.index_any(path, "?#") < 0
}

// A url is a target, and its host is the `Host` and `:authority` it is sent with,
// and what the fetcher splits with `netx.split_port` before every download.
@(private)
url_is_valid :: proc(url: string) -> bool {
	_, host, _, url_ok := netx.split_url(url)
	host_only, _, split_ok := netx.split_port(host)
	return url_ok && h2.target_is_valid(url) && h2.authority_is_valid(host) && split_ok && netx.is_host(host_only)
}

// RFC 3986 3.1: a scheme is compared without regard to case, `HTTPS://` as `https://`.
@(private)
has_scheme :: proc(s, prefix: string) -> bool {
	return len(s) >= len(prefix) && dns.name_equal_fold(s[:len(prefix)], prefix)
}
