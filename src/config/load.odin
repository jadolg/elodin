package config

import "core:fmt"
import "core:mem"
import "core:net"
import "core:os"
import "core:slice"
import "core:strings"
import "core:time"
import "core:unicode"
import "core:unicode/utf8"
import "elodin:cache"
import "elodin:dns"
import "elodin:quote"
import "elodin:sandbox"
import "elodin:dnssec"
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
	if read_err != nil {
		msgs := make([]string, 1, allocator)
		msgs[0] = fmt.aprintf("cannot read config file %q: %v", quote.Quoted(path), read_err, allocator = allocator)
		return {}, Load_Error{msgs}
	}
	return load_string(string(data), allocator, tls_files)
}

load_string :: proc(src: string, allocator := context.allocator, tls_files := true) -> (cfg: Config, err: Maybe(Load_Error)) {
	root, perr := yaml.parse(src, allocator)
	if e, has := perr.?; has {
		msgs := make([]string, 1, allocator)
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
	load_log(&l, &cfg)
	load_server(&l, &cfg)
	load_listeners(&l, &cfg)
	load_upstream(&l, &cfg)
	load_cache(&l, &cfg)
	load_blocking(&l, &cfg)
	load_dnssec(&l, &cfg)
	load_cookies(&l, &cfg)
	load_ddr(&l, &cfg)
	load_rebind(&l, &cfg)
	load_special_use(&l, &cfg)
	load_metrics(&l, &cfg)
	load_rewrites(&l, &cfg)
	validate(&l, &cfg)
	derive_sizes(&cfg)

	if len(l.errors) > 0 {
		return cfg, Load_Error{l.errors[:]}
	}
	delete(l.errors)
	return cfg, nil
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
	// A quoted TTL is text, as a duration is, and was read as its integer
	// before: `"0x12c"` and `"+300"` as well as `"300"`.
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

The ceiling is the same refusal from the other end. A dial hands `poll` the
timeout in milliseconds as a C int, which wraps past about 596h into a negative
that `dial_tcp_timeout` floors to one millisecond, and two of a timeout past
about 1.28 million hours overflow into a budget already spent - either way every
query fails at once. A day is far above any upstream worth waiting on and far
below either edge.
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
		switch dns.name_fold(s, l.allocator) {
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

@(private)
load_server :: proc(l: ^Loader, cfg: ^Config) {
	n := yaml.get(l.root, "server")
	if n == nil {
		return
	}
	check_keys(
		l,
		n,
		"server",
		"max_connections",
		"max_connections_per_prefix",
		"max_pending",
		"max_udp_response",
		"client_timeout",
		"pin_loops",
		"user",
		"group",
		"sandbox",
		"allow_from",
		"identity",
		"rate_limit",
	)
	opt_int(l, n, "max_connections", &cfg.server.max_connections, "server")
	opt_int(l, n, "max_connections_per_prefix", &cfg.server.max_connections_per_prefix, "server")
	opt_int(l, n, "max_pending", &cfg.server.max_pending, "server")
	opt_bool(l, n, "pin_loops", &cfg.server.pin_loops, "server")
	// A size, so "1232" and "1232B" and "4KiB" all read, the same as the cache
	// sizes do.
	opt_bytes(l, n, "max_udp_response", &cfg.server.max_udp_response, "server")
	// How long an idle client connection is held. RFC 7766 section 6.2.3 wants
	// it "on the order of seconds" and section 6.1.2 says why: an idle period
	// with no end is the TCP denial of service it describes. Zero there is
	// closing at once, not never, while SO_RCVTIMEO reads zero as no timeout, as
	// it does anything under a microsecond once truncated to a timeval. So the
	// floor is `upstream.timeout`'s, the least the sockets and `poll` express.
	// The ceiling is the other edge: a message's deadline is `tick_add(now,
	// client_timeout)`, which wraps for a figure near the largest duration into
	// one already past, and every TCP and DoT message is then refused.
	if opt_duration(l, n, "client_timeout", &cfg.server.client_timeout, "server") &&
	   (cfg.server.client_timeout < time.Millisecond || cfg.server.client_timeout > MAX_CLIENT_TIMEOUT) {
		errorf(
			l,
			"server.client_timeout must be from 1ms to %dh: it is how long an idle client connection is held",
			int(MAX_CLIENT_TIMEOUT / time.Hour),
		)
	}
	opt_string(l, n, "user", &cfg.server.user, "server")
	opt_string(l, n, "group", &cfg.server.group, "server")
	if s: string; opt_string(l, n, "sandbox", &s, "server") {
		folded := dns.name_fold(s, l.allocator)
		known := false
		for name, mode in sandbox.MODE_NAMES {
			if folded == name {
				cfg.server.sandbox, known = mode, true
			}
		}
		if !known {
			names := sandbox.MODE_NAMES
			errorf(l, "server.sandbox: unknown mode %q (want %s, %s or %s)", quote.Quoted(s), names[.Off], names[.Basic], names[.Strict])
		}
	}
	load_allow_from(l, n, cfg)
	load_identity(l, n, cfg)

	if rl := yaml.get(n, "rate_limit"); rl != nil {
		check_keys(
			l,
			rl,
			"server.rate_limit",
			"enabled",
			"responses_per_second",
			"response_size_estimate",
			"slip",
			"overrides",
		)
		opt_bool(l, rl, "enabled", &cfg.server.rate_limit.enabled, "server.rate_limit")
		opt_int(l, rl, "responses_per_second", &cfg.server.rate_limit.responses_per_second, "server.rate_limit")
		// A size, like `max_udp_response` it is denominated against, so "1232"
		// and "1KiB" both read.
		opt_bytes(
			l,
			rl,
			"response_size_estimate",
			&cfg.server.rate_limit.response_size_estimate,
			"server.rate_limit",
		)
		/*
		0 is the loader's own marker for a key nobody wrote, which `derive_sizes`
		turns into `server.max_udp_response`. A file that writes it means
		something by it, and what it would get is that same resolution: the key
		doing nothing, silently, which is the one shape this setting is reported
		in two other places to avoid. So it is refused like any other figure out
		of bounds - `responses_per_second: 0` already is - and here rather than
		in `validate`, since by then the two are the same value.

		Read back out of the node rather than off the field, because the field
		is 0 for two different files: the one that wrote a zero and the one that
		wrote something `opt_bytes` could not parse. The second has already been
		refused in its own words a line above, and a second message saying "it
		is 0" about a file that says `abc` would be the loader describing a
		value nobody wrote.

		Only with the limiter on, like every other figure in this map: `validate`
		leaves `responses_per_second` and `slip` unchecked when
		`rate_limit.enabled` is false, and a key that cannot do anything either
		way is not worth refusing a start over.
		*/
		if written := yaml.get(rl, "response_size_estimate");
		   cfg.server.rate_limit.enabled && !yaml.is_null(written) {
			if v, ok := yaml.as_bytes(written); ok && v == 0 {
				errorf(
					l,
					"server.rate_limit.response_size_estimate must be between %d and %d bytes (it is 0); leave the key out for one token per answer, which is what 0 would quietly do",
					MIN_RESPONSE_SIZE_ESTIMATE,
					MAX_UDP_RESPONSE,
				)
			}
		}
		opt_int(l, rl, "slip", &cfg.server.rate_limit.slip, "server.rate_limit")
		load_rate_limit_overrides(l, rl, cfg)
	}
}

/*
The most specific network a rate-limit override may name, by family.

The budgets are accounted per /24 and per /64, so an entry finer than that could
only ever be applied to the whole prefix containing it. See
`Rate_Limit_Override`.
*/
@(private)
OVERRIDE_MAX_BITS_V4 :: 24

@(private)
OVERRIDE_MAX_BITS_V6 :: 64

/*
What one entry looks like, and what the whole setting looks like, for the errors
that say it has the wrong shape.

Passed as an *argument* rather than written into the format string, because
`errorf` is a `printf` and Odin's `fmt` reads `{` as the start of a brace-style
directive: `such as [{prefix: ...}]` in the format renders as
`such as [%!(MISSING ARGUMENT)%!(MISSING CLOSE BRACE)refix: ...}]`, which is the
message an operator gets for the commonest way to write this setting wrong. An
argument is never rescanned for directives, so the braces reach the reader.

The list form is built out of the entry form rather than written twice, so the
two examples cannot come to disagree about what an entry is.
*/
@(private)
OVERRIDE_EXAMPLE :: "{prefix: 198.51.100.0/24, responses_per_second: 5000}"

@(private)
OVERRIDES_EXAMPLE :: "[" + OVERRIDE_EXAMPLE + "]"

/*
Read `server.rate_limit.overrides` into the networks it names.

Parsed at load, with the parser `allow_from` uses, so a network that will not
parse fails `--check` rather than coming up as a server quietly applying the
default to a prefix the operator thought they had configured. The figures are
checked here too: the loader is the only thing that sees an entry beside the line
it was written on, and a limiter built out of a bad figure has nothing left to
complain with.

An entry that names no `slip` carries -1 out of here, and `derive_sizes` fills it in
from the top-level figure once that is known to be final. Reading it during this
pass would inherit whatever had been parsed so far, which depends on the order
the keys happen to appear in the file.
*/
@(private)
load_rate_limit_overrides :: proc(l: ^Loader, rl: ^yaml.Node, cfg: ^Config) {
	child := yaml.get(rl, "overrides")
	if child == nil {
		return
	}
	if yaml.is_null(child) {
		errorf(
			l,
			"server.rate_limit.overrides: expected a list of networks with figures of their own, such as %s; it has no value",
			OVERRIDES_EXAMPLE,
		)
		return
	}
	/*
	On the node's own kind rather than on whether `items` came back empty, for
	the reason `load_upstream_zones` says it there: `overrides: []` is a list
	with nothing in it, which is a file saying no network has figures of its
	own, and a mapping written where a list belongs is a mistake. `items`
	answers nil to both, so without this the commonest way to write this
	setting wrong - the entries indented under `overrides:` with no `-` in
	front of them - would pass `--check`, start clean, name no network in the
	log and put every prefix back on the default.
	*/
	if child.kind != .Sequence {
		errorf(
			l,
			"server.rate_limit.overrides: expected a list of networks with figures of their own, such as %s; each entry needs a \"-\" in front of it",
			OVERRIDES_EXAMPLE,
		)
		return
	}
	entries := yaml.items(child)
	if len(entries) == 0 {
		return
	}
	if len(entries) > MAX_RATE_LIMIT_OVERRIDES {
		errorf(
			l,
			"server.rate_limit.overrides names %d networks, which is more than the %d the limiter can account for; this setting is for the handful of prefixes whose meaning of \"a client\" differs from the rest",
			len(entries),
			MAX_RATE_LIMIT_OVERRIDES,
		)
		return
	}
	out := make([dynamic]Rate_Limit_Override, 0, len(entries), l.allocator)

	for e, i in entries {
		path := fmt.tprintf("server.rate_limit.overrides[%d]", i)
		if o, ok := load_rate_limit_override(l, e, path, out[:]); ok {
			append(&out, o)
		}
	}
	cfg.server.rate_limit.overrides = out[:]
}

/*
One entry of `server.rate_limit.overrides`, held to the `earlier` ones; false
where it is refused, which is said.
*/
@(private)
load_rate_limit_override :: proc(
	l: ^Loader,
	e: ^yaml.Node,
	path: string,
	earlier: []Rate_Limit_Override,
) -> (
	Rate_Limit_Override,
	bool,
) {
	/*
	An entry that is not a mapping is said to be that, rather than reported
	as a missing key.

	`- 198.51.100.0/24` - the network on its own, which is what
	`allow_from`'s entries look like and so the shorthand somebody reaches
	for here - is a scalar, and `yaml.get` answers nil for every key of a
	scalar. Read through the "missing prefix" branch below it becomes "this
	entry does not name a network", said to an operator looking straight at
	the network they wrote. What is actually missing is the figures, and the
	shape that carries them.
	*/
	if e == nil || e.kind != .Mapping {
		errorf(
			l,
			"%s: expected a network and the figures it gets, such as %s; a network on its own does not say what it is being given",
			path,
			OVERRIDE_EXAMPLE,
		)
		return {}, false
	}
	check_keys(l, e, path, "prefix", "responses_per_second", "slip")
	p, pok := override_prefix(l, e, path, earlier)
	if !pok {
		return {}, false
	}
	/*
	`slip` of -1 is "the entry did not say", which `derive_sizes` fills in; 0 is a
	value `slip` can be given on purpose, so it cannot stand for absence.

	`responses_per_second` starts at 1 rather than 0 so that a figure
	`opt_int` could not read leaves a value `validate` has nothing to say
	about. Left at 0 it would draw a second error - "must be at least 1" -
	beside the "expected an integer" the operator actually needs, telling
	them their figure was too small when what they wrote was not a number.
	Every path that reaches `append` below has either read a figure or
	reported why it could not.
	*/
	o := Rate_Limit_Override {
		prefix               = p,
		responses_per_second = 1,
		slip                 = -1,
	}
	/*
	Absent is asked of the node rather than read off the parsed figure: an
	entry that wrote `responses_per_second: 0` said something, and telling
	it the key is missing would send an operator looking for a line that is
	already there. A figure that was written is left for `validate`, which
	holds it to the same "at least 1" the default is held to.
	*/
	if yaml.is_null(yaml.get(e, "responses_per_second")) {
		errorf(
			l,
			"%s: missing responses_per_second; an entry with no figure of its own is the default, which is what leaving the network out already means",
			path,
		)
		return {}, false
	}
	opt_int(l, e, "responses_per_second", &o.responses_per_second, path)
	/*
	Same question for `slip`, and for a sharper reason: -1 is this loader's
	marker for silence, so an operator who writes `slip: -1` would otherwise
	be handed the inherited figure without a word - while `slip: -1` at the
	top level is refused. Asking the node keeps the two answers the same.
	*/
	if !yaml.is_null(yaml.get(e, "slip")) {
		o.slip = 0
		opt_int(l, e, "slip", &o.slip, path)
		if o.slip < 0 {
			errorf(l, "%s: slip must not be negative", path)
			return {}, false
		}
	}
	return o, true
}

// The network an override entry names, held to the accounting and to the `earlier` entries.
@(private)
override_prefix :: proc(l: ^Loader, e: ^yaml.Node, path: string, earlier: []Rate_Limit_Override) -> (Prefix, bool) {
	text := ""
	/*
	`opt_string` has already said its piece when the key is there and is
	not a string, so "missing" is not also said: an operator told a line is
	absent goes looking for one that is in the file, which is the mistake
	the `responses_per_second` check below goes out of its way to avoid.
	Counted rather than asked of the node, because `prefix: ""` is a key
	that parsed and named nothing, and that one does need saying.
	*/
	said := len(l.errors)
	opt_string(l, e, "prefix", &text, path)
	if len(l.errors) > said {
		return {}, false
	}
	if text == "" {
		errorf(l, "%s: missing prefix, which is the network this entry is about", path)
		return {}, false
	}
	p, pok := parse_prefix(text)
	if !pok {
		errorf(l, "%s: %q is not a network in CIDR form such as 198.51.100.0/24 or 2001:db8::/32", path, quote.Quoted(text))
		return {}, false
	}
	/*
	Finer than the accounting is refused rather than quietly widened.

	Every address in a /24 shares one bucket, so a /28 entry could only be
	applied to the /24 around it - sixteen times the network the operator
	named. The error says what to write instead, because the correction is
	mechanical and the mistake is an easy one to make: somebody thinking
	about one client reaches for /32.
	*/
	limit := u8(OVERRIDE_MAX_BITS_V6) if p.v6 else u8(OVERRIDE_MAX_BITS_V4)
	if p.bits > limit {
		errorf(
			l,
			"%s: %q is finer than the /%d these budgets are accounted per, so it could only ever be applied to the whole /%d around it; name that network instead",
			path,
			quote.Quoted(text),
			limit,
			limit,
		)
		return {}, false
	}
	/*
	The same network twice is refused. `prefix_match` takes the most specific
	entry, so two of equal length would leave the figure decided by the order
	they happen to be written in - which is the one thing that procedure's
	contract promises does not decide anything.
	*/
	duplicate := false
	for existing in earlier {
		if existing.prefix == p {
			errorf(l, "%s: %q already has figures of its own from an earlier entry", path, quote.Quoted(text))
			duplicate = true
			break
		}
	}
	if duplicate {
		return {}, false
	}
	return p, true
}

/*
Read `server.identity`: bare `version`, bare `off`, or a quoted text. Null, as
for every optional scalar, leaves the default.

A text is quoted so that one reading "off" or "version" can be written, as
BIND's `version` statement tells `none` from `"none"`. A bare word that is
neither mode, in any case, is refused rather than taken as a text or as
whatever YAML would read it as: a misspelt `of` would otherwise be answered to
every client, and a stray `n` would withhold what the operator meant to show.
The text is printable ASCII, so that it reads the same in a TXT answer, a log
line and a terminal, and fits one <character-string> (RFC 1035 3.3).
*/
@(private)
load_identity :: proc(l: ^Loader, n: ^yaml.Node, cfg: ^Config) {
	child := yaml.get(n, "identity")
	if yaml.is_null(child) {
		return
	}
	if child.kind != .Scalar {
		errorf(l, "server.identity: expected %s, %s, or a quoted text", IDENTITY_VERSION, IDENTITY_OFF)
		return
	}
	if !child.quoted {
		if child.scalar == IDENTITY_VERSION {
			cfg.server.identity = .Version
			return
		}
		if child.scalar == IDENTITY_OFF {
			cfg.server.identity = .Off
			return
		}
		errorf(
			l,
			"server.identity: %q is neither %s nor %s; quote it to answer with it as text",
			quote.Quoted(child.scalar),
			IDENTITY_VERSION,
			IDENTITY_OFF,
		)
		return
	}
	text := child.scalar
	if len(text) == 0 || len(text) > dns.MAX_CHARACTER_STRING {
		errorf(l, "server.identity: a text is 1 to %d bytes; write %s to answer with nothing", dns.MAX_CHARACTER_STRING, IDENTITY_OFF)
		return
	}
	for c in transmute([]u8)text {
		if c < ' ' || c > '~' {
			errorf(l, "server.identity: a text is printable ASCII, and this one holds byte 0x%02x", c)
			return
		}
	}
	cfg.server.identity = .Text
	cfg.server.identity_text = text
}

/*
Read `server.allow_from` into the prefixes it names.

Parsed at load rather than at startup, and with the parser the listeners
themselves use, so a network that will not parse fails `--check` instead of
coming up as a resolver that refuses every client. An entry that is absent
leaves the default list alone; an entry that is present and empty is an
operator asking for a public resolver, which is a different thing and is taken
as one.
*/
@(private)
load_allow_from :: proc(l: ^Loader, n: ^yaml.Node, cfg: ^Config) {
	child := yaml.get(n, "allow_from")
	if child == nil {
		return
	}
	/*
	Present with nothing after it is refused rather than guessed at.

	`allow_from:` on its own reads as null, and the two things it could have
	meant - "serve everybody" and "I started writing this and stopped" - are the
	shipped default and its exact opposite. `[]` says the first unambiguously
	and is two characters away, so there is nothing to be gained by picking one
	on the operator's behalf and an open resolver to be lost by picking wrong.
	*/
	if yaml.is_null(child) {
		errorf(
			l,
			"server.allow_from: expected a list of networks such as [192.168.0.0/16], or [] for no restriction at all; it has no value",
		)
		return
	}
	list, ok := yaml.as_string_list(child, l.allocator)
	if !ok {
		errorf(l, "server.allow_from: expected a list of networks in CIDR form, such as [192.168.0.0/16]")
		return
	}

	out := make([]Prefix, len(list), l.allocator)
	kept := 0
	for entry, i in list {
		p, pok := parse_prefix(entry)
		if !pok {
			errorf(
				l,
				"server.allow_from[%d]: %q is not a network in CIDR form such as 192.168.0.0/16 or ::1/128",
				i,
				quote.Quoted(entry),
			)
			continue
		}
		out[kept] = p
		kept += 1
	}
	cfg.server.allow_from = out[:kept]
}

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
load_listener :: proc(l: ^Loader, parent: ^yaml.Node, key: string, dst: ^Listener, needs_tls: bool) {
	n := yaml.get(parent, key)
	if n == nil {
		return
	}
	path := fmt.tprintf("listeners.%s", key)
	switch key {
	case "udp":
		check_keys(l, n, path, "enabled", "address", "port", "readers", "receive_buffer")
	case "tcp":
		check_keys(l, n, path, "enabled", "address", "port")
	case "dot":
		check_keys(l, n, path, "enabled", "address", "port", "cert_file", "key_file")
	case "doh":
		check_keys(l, n, path, "enabled", "address", "port", "cert_file", "key_file", "path", "mobileconfig_path")
	}
	opt_bool(l, n, "enabled", &dst.enabled, path)
	opt_string(l, n, "address", &dst.address, path)
	opt_int(l, n, "port", &dst.port, path)
	// Only one that binds, as its certificate is only checked then.
	if dst.enabled && netx.parse_address(dst.address) == nil {
		errorf(l, "%s.address: %q is not an IP address%s", path, quote.Quoted(dst.address), address_hint(dst.address))
	}
	// Port 0 binds whichever port the kernel picks, which no client can be told:
	// refused on a listener that binds, as it is on the metrics endpoint.
	if dst.port < 0 || dst.port > 65535 || (dst.enabled && dst.port == 0) {
		errorf(l, "%s.port: must be between 1 and 65535", path)
	}
	if needs_tls {
		opt_string(l, n, "cert_file", &dst.cert_file, path)
		opt_string(l, n, "key_file", &dst.key_file, path)
	}
	if key == "udp" {
		opt_int(l, n, "readers", &dst.readers, path)
		// A size, so "1MiB" and "1048576" both read, the same as the cache
		// sizes and `server.max_udp_response` do.
		opt_bytes(l, n, "receive_buffer", &dst.receive_buffer, path)
	}
	if key == "doh" {
		opt_string(l, n, "path", &dst.path, path)
		opt_string(l, n, "mobileconfig_path", &dst.mobileconfig_path, path)
	}
}

@(private)
load_listeners :: proc(l: ^Loader, cfg: ^Config) {
	n := yaml.get(l.root, "listeners")
	if n == nil {
		return
	}
	check_keys(l, n, "listeners", "udp", "tcp", "dot", "doh")
	load_listener(l, n, "udp", &cfg.listeners.udp, false)
	load_listener(l, n, "tcp", &cfg.listeners.tcp, false)
	load_listener(l, n, "dot", &cfg.listeners.dot, true)
	load_listener(l, n, "doh", &cfg.listeners.doh, true)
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
	switch dns.name_fold(s, l.allocator) {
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
	_, kept := load_servers(l, n, &cfg.upstream, "upstream")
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
reported here, and a group with none left is not worth a second line.
*/
@(private)
load_servers :: proc(l: ^Loader, n: ^yaml.Node, dst: ^Upstream_Config, path: string) -> (listed, kept: bool) {
	if s := yaml.get(n, "servers"); !yaml.is_null(s) && s.kind != .Sequence {
		errorf(l, "%s.servers: expected a list of servers, with a \"-\" in front of each one", path)
		return false, false
	}
	if servers := yaml.items(yaml.get(n, "servers")); len(servers) > 0 {
		out := make([dynamic]Upstream_Spec, 0, len(servers), l.allocator)
		for sn, i in servers {
			spec, ok := load_upstream_spec(l, sn, fmt.tprintf("%s.servers[%d]", path, i), dst.bootstrap)
			if ok {
				append(&out, spec)
			}
		}
		dst.servers = out[:]
		return true, len(out) > 0
	}
	return true, true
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
		if entry == nil || entry.kind != .Mapping {
			errorf(l, "%s: expected a mapping with domains and servers", path)
			continue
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
		listed, kept := load_servers(l, entry, &route.upstream, path)
		if !listed {
			continue
		}
		if !kept {
			append(&l.routes_refused, len(routes))
		}
		append(&routes, route)
	}
	cfg.upstream.zones = routes[:]
}

/*
One entry of a zone list, canonicalised and held to the three refusals.

`rebind.allow_domains` and every `upstream.zones[].domains` take a list of the
same thing - a plain zone name, covering itself and everything below it - and
refuse the same three ways of writing one that matches nothing a client can ask
for. An operator arrives with `*.corp.example` from the `rewrites` section, or
`.corp.example` from `no_proxy`, or with the root; kept as written, each would
sit in the file looking like the fix while nothing about the deployment changed.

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
	`rewrites` further down does take a `*.` prefix, so an operator who has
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
	if yaml.is_null(d) {
		errorf(l, "%s.domains: a route has to say which names it takes, such as [corp.example]", path)
		return nil
	}
	list, ok := yaml.as_string_list(d, l.allocator)
	if !ok {
		errorf(l, "%s.domains: expected a list of domains, such as [corp.example]", path)
		return nil
	}
	if len(list) == 0 {
		errorf(l, "%s.domains: a route has to say which names it takes, such as [corp.example]", path)
		return nil
	}

	// The root would route every name there is, which is `upstream.servers`
	// written in a way nothing about the file makes obvious - and it would take
	// the DNSSEC bypass and the rebinding exemption a route implies with it,
	// across the whole name space.
	ROOT :: "routes every name; put those servers in upstream.servers if that is what you mean"

	domains_path := fmt.tprintf("%s.domains", path)
	out := make([]string, len(list), l.allocator)
	kept := 0
	for written, j in list {
		domain, good := canonical_zone_entry(l, written, domains_path, j, ROOT)
		if !good {
			continue
		}
		if first, seen := claimed[domain]; seen {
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
			continue
		}
		claimed[domain] = index

		out[kept] = domain
		kept += 1
	}
	return out[:kept]
}

/*
A route into a zone the special-use table already answers never fires.

`special_use_zone` runs in `resolve_query` before anything is forwarded, so a
name inside an enabled entry is answered from the table and the route below it
is never consulted. Written together they are the exact mistake the rest of this
section is shaped against: a route sitting in the file looking like the fix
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
		if dns.name_at_or_below(domain, "resolver.arpa.") {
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

	if !load_upstream_fields(l, n, path, &spec) || !load_upstream_kind(l, n, path, &spec) {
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
	if spec.name == "" {
		spec.name = describe_upstream(spec, l.allocator)
	}
	return spec, true
}

// The keys of a server in the map form; false where `port` is out of range.
@(private)
load_upstream_fields :: proc(l: ^Loader, n: ^yaml.Node, path: string, spec: ^Upstream_Spec) -> bool {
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
	return true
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
		switch dns.name_fold(kind_str, l.allocator) {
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
		spec.port = url_port if url_port != 0 else 443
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
		spec.port = 853 if spec.kind == .TLS else 53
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
		if !url_is_valid(s) {
			errorf(l, "%s: %s", path, UPSTREAM_URL_RULE)
			return {}, false
		}
		// `url_is_valid` has split it.
		_, host, url_path, _ := netx.split_url(s)
		host_only, url_port, _ := netx.split_port(host)
		spec.address = host_only
		spec.hostname = host_only
		spec.port = url_port if url_port != 0 else 443
		spec.path = netx.origin_form(url_path, l.allocator)
		spec.name = describe_upstream(spec, l.allocator)
		return spec, true
	}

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
		spec.hostname = s[idx + 1:]
		s = s[:idx]
	}

	host, port, split_ok := netx.split_port(s)
	// A host each, as the map spelling's `address:` and `hostname:` are: an NBSP
	// after `#name`, say, is a certificate name no server has, and is refused
	// rather than trimmed away; so is a port after it.
	if !split_ok || !h2.authority_is_valid(s) || !netx.is_host(host) || !h2.authority_is_valid(spec.hostname) || (spec.hostname != "" && !netx.is_host(spec.hostname)) {
		errorf(l, "%s: cannot parse %q", path, quote.Quoted(raw))
		return {}, false
	}
	spec.address = host
	spec.port = port if port != 0 else (853 if spec.kind == .TLS else 53)
	if spec.hostname == "" && netx.parse_address(host) == nil {
		spec.hostname = host
	}
	if !check_verify_has_a_name(l, spec, path) {
		return {}, false
	}
	spec.name = describe_upstream(spec, l.allocator)
	return spec, true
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
parse_v4 :: proc(l: ^Loader, s: string, path: string, dst: ^[4]u8) {
	addr := netx.parse_address(s)
	if v4, is_v4 := addr.(net.IP4_Address); is_v4 {
		dst^ = cast([4]u8)v4
		return
	}
	errorf(l, "%s: %q is not an IPv4 address", path, quote.Quoted(s))
}

@(private)
parse_v6 :: proc(l: ^Loader, s: string, path: string, dst: ^[16]u8) {
	if bytes, is_v6 := netx.address_bytes(netx.parse_address(s)); is_v6 {
		dst^ = bytes
		return
	}
	errorf(l, "%s: %q is not an IPv6 address", path, quote.Quoted(s))
}

@(private)
load_block_lists :: proc(l: ^Loader, n: ^yaml.Node, path: string) -> []Block_List {
	// `items` answers nil for a single value or a mapping, which would read
	// `lists: https://...` as no lists at all.
	if !yaml.is_null(n) && n.kind != .Sequence {
		errorf(l, "%s: expected a list, with a \"-\" in front of each entry", path)
		return nil
	}
	entries := yaml.items(n)
	if len(entries) == 0 {
		return nil
	}
	out := make([dynamic]Block_List, 0, len(entries), l.allocator)
	for e, i in entries {
		bl := Block_List {
			enabled = true,
		}
		if e == nil || e.kind == .Scalar {
			s, is_text := yaml.as_string(e)
			// A bare `-` or `- ""` names nothing to read, and would otherwise be
			// counted as a list by `--check` and load no rules at startup.
			if !is_text || s == "" {
				errorf(l, "%s[%d]: needs either a url or a file", path, i)
				continue
			}
			if is_http_url(s) {
				if !url_is_valid(s) {
					errorf(l, "%s[%d]: %s", path, i, LIST_URL_RULE)
					continue
				}
				bl.url = s
				bl.name = url_name(s)
			} else {
				bl.file = s
				bl.name = s
			}
			append(&out, bl)
			continue
		}
		item_path := fmt.tprintf("%s[%d]", path, i)
		if !check_keys(l, e, item_path, "name", "url", "file", "enabled", "format") {
			continue
		}
		opt_string(l, e, "name", &bl.name, item_path)
		bl.named = bl.name != ""
		opt_string(l, e, "url", &bl.url, item_path)
		opt_string(l, e, "file", &bl.file, item_path)
		opt_bool(l, e, "enabled", &bl.enabled, item_path)
		if f: string; opt_string(l, e, "format", &f, item_path) {
			switch dns.name_fold(f, l.allocator) {
			case "auto":
				bl.format = .Auto
			case "hosts":
				bl.format = .Hosts
			case "domains", "domain", "plain":
				bl.format = .Domains
			case "adblock", "abp":
				bl.format = .Adblock
			case:
				errorf(l, "%s.format: unknown format %q (want auto, hosts, domains or adblock)", item_path, quote.Quoted(f))
			}
		}
		if bl.url == "" && bl.file == "" {
			errorf(l, "%s: needs either a url or a file", item_path)
			continue
		}
		// A file is `file:`, so a url is a list host's: http or https.
		if bl.url != "" && (!url_is_valid(bl.url) || !is_http_url(bl.url)) {
			errorf(l, "%s.url: %s", item_path, LIST_URL_RULE)
			continue
		}
		if bl.name == "" {
			bl.name = url_name(bl.url) if bl.url != "" else bl.file
		}
		append(&out, bl)
	}
	return out[:]
}

@(private)
load_blocking :: proc(l: ^Loader, cfg: ^Config) {
	n := yaml.get(l.root, "blocking")
	if n == nil {
		return
	}
	check_keys(
		l,
		n,
		"blocking",
		"enabled",
		"block_ttl",
		"refresh",
		"cache_dir",
		"response",
		"custom_ipv4",
		"custom_ipv6",
		"lists",
		"allowlists",
		"rules",
		"allow",
	)
	opt_bool(l, n, "enabled", &cfg.blocking.enabled, "blocking")
	opt_ttl(l, n, "block_ttl", &cfg.blocking.block_ttl, "blocking")
	opt_duration(l, n, "refresh", &cfg.blocking.refresh, "blocking")
	opt_string(l, n, "cache_dir", &cfg.blocking.cache_dir, "blocking")

	response: string
	has_response := opt_string(l, n, "response", &response, "blocking")
	// `null` names a mode as well as YAML's empty value: written bare, it is the
	// mode, which `opt_string` reads as the key left out.
	if r := yaml.get(n, "response"); !has_response && r != nil && r.kind == .Scalar && r.scalar != "" && r.scalar != "~" {
		response, has_response = r.scalar, true
	}
	if has_response {
		switch dns.name_fold(response, l.allocator) {
		case "nxdomain", "nx_domain":
			cfg.blocking.response = .NX_Domain
		case "nodata", "no_data", "empty":
			cfg.blocking.response = .No_Data
		case "zeroip", "zero_ip", "null":
			cfg.blocking.response = .Zero_IP
		case "custom", "custom_ip":
			cfg.blocking.response = .Custom_IP
		case "refused":
			cfg.blocking.response = .Refused
		case:
			errorf(l, "blocking.response: unknown mode %q (want nxdomain, nodata, zeroip, custom or refused)", quote.Quoted(response))
		}
	}
	if s: string; opt_string(l, n, "custom_ipv4", &s, "blocking") {
		parse_v4(l, s, "blocking.custom_ipv4", &cfg.blocking.custom_ipv4)
	}
	if s: string; opt_string(l, n, "custom_ipv6", &s, "blocking") {
		parse_v6(l, s, "blocking.custom_ipv6", &cfg.blocking.custom_ipv6)
	}

	cfg.blocking.lists = load_block_lists(l, yaml.get(n, "lists"), "blocking.lists")
	cfg.blocking.allow_lists = load_block_lists(l, yaml.get(n, "allowlists"), "blocking.allowlists")

	opt_string_list(l, n, "rules", &cfg.blocking.rules, "blocking", "rules")
	opt_string_list(l, n, "allow", &cfg.blocking.allow_rules, "blocking", "rules")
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

@(private)
load_ddr :: proc(l: ^Loader, cfg: ^Config) {
	n := yaml.get(l.root, "ddr")
	if n == nil {
		return
	}
	check_keys(l, n, "ddr", "name")
	written: string
	opt_string(l, n, "name", &written, "ddr")
	// Refused as written: a hostname holds no space or control anywhere, so
	// `canonical_domain` has nothing left to trim, and refuses what is outside
	// ASCII.
	for c in transmute([]u8)written {
		if c <= ' ' || c == 0x7f {
			errorf(l, "ddr.name: %q must be a hostname, the one the certificate of the DoT or DoH listener covers", quote.Quoted(written))
			return
		}
	}
	if written != "" {
		if name, ok := canonical_domain(l, written, fmt.tprintf("ddr.name: %q", quote.Quoted(written))); ok {
			cfg.ddr.name = name
		}
	}
}

/*
What `ddr.name` must be to stand as a designation.

A hostname, because it is the SVCB TargetName a client resolves and the name it
holds the encrypted listener's certificate to; an address is neither. Not the
root nor anything in `resolver.arpa`, which RFC 9462 section 4 says a TargetName
MUST NOT be. And something to designate: a name with no DoT or DoH listener
enabled would be answered NODATA all the same, from a file that looks as if it
said otherwise.

Whether the certificate covers the name is checked where the certificate is
read - `--check` and the listeners - since the loader does not open it.
*/
@(private)
check_ddr :: proc(l: ^Loader, cfg: ^Config) {
	name := cfg.ddr.name
	if name == "" {
		return
	}
	bare := strings.trim_suffix(name, ".")
	if bare == "" || dns.name_at_or_below(name, "resolver.arpa.") {
		errorf(l, "ddr.name: %q cannot be designated: RFC 9462 section 4 forbids the root and resolver.arpa as the target", quote.Quoted(name))
		return
	}
	if !is_ldh_hostname(bare) {
		errorf(l, "ddr.name: %q must be a hostname, the one the certificate of the DoT or DoH listener covers", quote.Quoted(name))
		return
	}
	if !name_fits_the_wire(l, name, "ddr.name") {
		return
	}
	if !cfg.listeners.dot.enabled && !cfg.listeners.doh.enabled {
		errorf(l, "ddr.name: nothing to designate: neither listeners.dot nor listeners.doh is enabled")
	}
	/*
	The `dohpath` is the DoH path with `{?dns}` after it (RFC 9461 section 5),
	and a URI template takes a literal only outside the characters RFC 6570
	section 2.1 reserves for its own syntax, and a `%` only as a pct-encoding.
	*/
	if cfg.listeners.doh.enabled && !uri_template_literal(cfg.listeners.doh.path) {
		errorf(
			l,
			"ddr.name: listeners.doh.path %q cannot be written as a dohpath (RFC 9461 section 5): it holds a character a URI template does not take as written",
			quote.Quoted(cfg.listeners.doh.path),
		)
	}
}

// Letters, digits and hyphens in labels of 1 to 63 bytes, none starting or
// ending with a hyphen (RFC 1123 section 2.1), and not numeric at the end.
@(private)
is_ldh_hostname :: proc(s: string) -> bool {
	if netx.is_numeric_name(s) {
		return false
	}
	for label in strings.split(s, ".", context.temp_allocator) {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label) - 1] == '-' {
			return false
		}
		for c in transmute([]u8)label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// Whether `s` is all literals of an RFC 6570 URI template (section 2.1).
@(private)
uri_template_literal :: proc(s: string) -> bool {
	for i := 0; i < len(s); i += 1 {
		switch s[i] {
		case 0 ..= ' ', 0x7f ..= 0xff, '"', '\'', '<', '>', '\\', '^', '`', '{', '|', '}':
			return false
		case '%':
			if i + 2 >= len(s) {
				return false
			}
			_, hi := netx.hex_digit(s[i + 1])
			_, lo := netx.hex_digit(s[i + 2])
			if !hi || !lo {
				return false
			}
			i += 2
		}
	}
	return true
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

		out := make([]string, len(list), l.allocator)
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

@(private)
load_rewrites :: proc(l: ^Loader, cfg: ^Config) {
	rn := yaml.get(l.root, "rewrites")
	// As in `load_block_lists`: one rule written without its "-" is a mapping,
	// and `items` would read it as no rules at all.
	if !yaml.is_null(rn) && rn.kind != .Sequence {
		errorf(l, "rewrites: expected a list of rules, with a \"-\" in front of each one")
		return
	}
	entries := yaml.items(rn)
	if len(entries) == 0 {
		return
	}
	out := make([dynamic]Rewrite, 0, len(entries), l.allocator)

	rules: for e, i in entries {
		path := fmt.tprintf("rewrites[%d]", i)
		rw := Rewrite {
			ttl = 300,
			ptr = true,
		}
		if !check_keys(l, e, path, "domain", "ttl", "ptr", "answer", "answers") {
			continue
		}
		written := ""
		opt_string(l, e, "domain", &written, path)
		// Trimmed before the `*.` is looked for, so " *.lan" is the wildcard it
		// reads as, and a domain of spaces alone is no domain rather than the root.
		domain := strings.trim(written, ASCII_SPACE)
		if domain == "" {
			errorf(l, "%s: missing domain", path)
			continue
		}
		opt_ttl(l, e, "ttl", &rw.ttl, path)
		opt_bool(l, e, "ptr", &rw.ptr, path)

		if strings.has_prefix(domain, "*.") {
			rw.wildcard = true
			domain = domain[2:]
		}
		/*
		The name the rule is for, held to the same limits as the names in its
		answers.

		A rule is matched against the question name off the wire, which a
		decoder has already held to those limits - so a domain with a 64-byte
		label in it is a rule no query can ever equal, sitting in a
		configuration that `--check` passed and quietly matching nothing. Same
		outcome the answer-side check exists to prevent, and the same one line
		to prevent it.
		*/
		domain_ok: bool
		rw.domain, domain_ok = canonical_domain(l, domain, fmt.tprintf("%s.domain: %q", path, quote.Quoted(written)))
		if !domain_ok || !name_fits_the_wire(l, rw.domain, fmt.tprintf("%s.domain", path)) {
			continue
		}
		// `*.` is every name below the root, which is every name: one rule over
		// the whole name space, refused as `upstream.zones` refuses the root.
		if rw.wildcard && rw.domain == "." {
			errorf(l, "%s.domain: \"*.\" rewrites every name; write the zone the rule is for, such as *.lan", path)
			continue
		}

		/*
		Whichever of the two spellings the rule used is the one its errors are
		reported against: being pointed at `answers[0]` by a file that says
		`answer:` is being pointed at a key that is not there.

		Both at once is refused rather than resolved. `answer:` would win and
		`answers:` would be dropped in silence, and since a rule can hold several
		records the obvious way to add an MX to a rule that already has an address
		is to write the second key underneath the first - which would throw the MX
		away and pass `--check` while doing it.
		*/
		answers_node := yaml.get(e, "answer")
		key := "answer"
		if answers_node == nil {
			answers_node = yaml.get(e, "answers")
			key = "answers"
		} else if yaml.get(e, "answers") != nil {
			errorf(
				l,
				"%s: has both `answer` and `answers`; put every record under one of them",
				path,
			)
			continue
		}
		raw, ok := yaml.as_string_list(answers_node, l.allocator)
		if !ok || len(raw) == 0 {
			errorf(l, "%s: missing answer", path)
			continue
		}
		// A single value written as a scalar has no index to name, while a list
		// does however long it is.
		listed := len(yaml.items(answers_node)) > 0

		answers := make([dynamic]Rewrite_Answer, 0, len(raw), l.allocator)
		for a, ai in raw {
			apath := fmt.tprintf("%s.%s", path, key)
			if listed {
				apath = fmt.tprintf("%s.%s[%d]", path, key, ai)
			}
			ans, parsed := parse_rewrite_answer(l, a, apath)
			if !parsed {
				// The whole rule goes, the way every other failure in here
				// treats one. A rule kept without the answer it lost would
				// rest on these errors being fatal to `load_string`, and a
				// rule with an empty `answers` reads to the server as a
				// record-only rule with nothing to say, which it would step
				// over in silence.
				continue rules
			}
			append(&answers, ans)
		}
		apath := fmt.tprintf("%s.%s", path, key)
		if !answers_agree(l, answers[:], apath) {
			continue rules
		}
		if !answers_fit_a_message(l, answers[:], apath) {
			continue rules
		}
		rw.answers = answers[:]
		append(&out, rw)
	}
	cfg.rewrites = out[:]
}

/*
Whether one rule's answers can all be true of the same name at once.

A CNAME says that this name is another name, so nothing else may sit beside it:
RFC 2181 section 10.1 states the rule and RFC 1034 section 3.6.2 is where it
comes from, and a resolver that meets a CNAME with an MX or a TXT at the same
owner has met a malformed answer - some stubs take the first record and some
refuse the lot. One CNAME per name for the same reason: two aliases for one name
is not a thing a name can be.

With record kinds beyond an address, an alias and the sink, a mixed list is the
natural thing to write, so the check sits beside them. `block` is exempt because it is not a record: it says to answer as
though the name were on a list, which `apply_rewrite` does before it looks at
anything else in the rule.
*/
@(private)
answers_agree :: proc(l: ^Loader, answers: []Rewrite_Answer, path: string) -> bool {
	aliases := 0
	records := 0
	for a in answers {
		switch a.kind {
		case .CNAME:
			aliases += 1
		case .A, .AAAA, .MX, .TXT, .SRV:
			records += 1
		case .Block:
		}
	}
	if aliases > 1 {
		errorf(l, "%s: a name can have only one CNAME", path)
		return false
	}
	if aliases == 1 && records > 0 {
		errorf(
			l,
			"%s: a CNAME cannot sit beside other records at the same name (RFC 2181 section 10.1) - it already answers every type, so put the other records on the name it points at",
			path,
		)
		return false
	}
	return true
}

/*
Whether every record a rule holds can be sent in one message.

The per-record limits in `parse_txt_strings` are not the whole of it: a rule
answers with all of its records of the queried type at once, so a rule can be
made of records that each fit and together do not. The encoder does not report
that either - it fills the message, sets the truncated flag and leaves the rest
out - and the ceiling it is filling to is 65535 whether the query arrived over
UDP or TCP, so there is no larger transport for the client to retry on. The
answer is simply short, for as long as the rule stands.

The estimate is deliberately pessimistic. The owner name is the name the client
asked for, which is not known here, so every record is charged the longest one
there can be (255 bytes) plus its ten-byte header; in a real message that name
is written once and pointed at thereafter. A rule that this refuses is a rule
with hundreds of records at one name, which is not an answer any client can use.
*/
@(private)
answers_fit_a_message :: proc(l: ^Loader, answers: []Rewrite_Answer, path: string) -> bool {
	total := 0
	for a in answers {
		rdata := 0
		switch a.kind {
		case .A:
			rdata = 4
		case .AAAA:
			rdata = 16
		case .CNAME, .SRV, .MX:
			// The name, plus a length octet for its first label and the root's
			// zero, and the fixed fields of an MX or an SRV in front of it.
			rdata = len(a.name) + 2 + 6
		case .TXT:
			for s in a.strings {
				rdata += 1 + len(s)
			}
		case .Block:
		}
		total += 255 + 10 + rdata
	}
	if total > MAX_RECORD_RDATA {
		errorf(
			l,
			"%s: these %d records come to about %d bytes, and one answer may be at most %d",
			path,
			len(answers),
			total,
			MAX_RECORD_RDATA,
		)
		return false
	}
	return true
}

/*
One entry of `answer:` / `answers:`, in either of the two forms.

The short form is what most rules are: a bare address is an A or a AAAA, a bare
name is a CNAME, and `block` is the name sunk as though a list had named it. A
value this cannot make sense of is a CNAME to whatever was written, which is
how a typo is read here.

The long form is a type token and then that type's RDATA, spelled the way a zone
file spells it:

    "A 192.168.1.50"
    "MX 10 mail.example.com"
    "SRV 0 5 5060 sip.example.com"
    'TXT "v=spf1 -all"'

Zone-file syntax rather than a shape of this file's own because the fields are
not this file's to name: an operator reaching for `MX` knows a preference comes
first from RFC 1035, and one reaching for `SRV` knows priority, weight and port
from RFC 2782, and every document they will consult while writing the rule -
their registrar's, their mail provider's, the RFC - prints it in that order. A
`{preference: 10, exchange: ...}` mapping would be this file asking to be
learned separately in order to say the same thing.

The type token has to be followed by something, which is what keeps the two
forms from colliding. `answer: mx` is a CNAME to the host called `mx`, because a
host really can be called that and a bare token cannot be an MX record - it
carries no preference and no exchange. Only `MX <something>` is read as a type.

An answer this cannot parse is an error rather than a fallback. That is the
difference the type token buys and the reason it is worth having: `MX ten
mail.example.com` is a mistake with one reading, and `--check` says so with the
rule and the field named, where the short form has no choice but to accept
whatever it is given.
*/
@(private)
parse_rewrite_answer :: proc(
	l: ^Loader,
	text: string,
	path: string,
) -> (
	ans: Rewrite_Answer,
	ok: bool,
) {
	trimmed := strings.trim(text, ASCII_SPACE)
	if trimmed == "" {
		errorf(l, "%s: empty answer", path)
		return {}, false
	}
	// Case-folded like the type tokens below, and for the same reason: `Block`
	// read as a name is a CNAME to the host `block`, which is the opposite of
	// what the word was written to ask for. ASCII only, as names fold: "ſrv"
	// is no SRV.
	if dns.name_equal_fold(trimmed, "block") || dns.name_equal_fold(trimmed, "deny") {
		return Rewrite_Answer{kind = .Block}, true
	}

	head, rest, typed := split_first_field(trimmed)
	if typed {
		switch {
		case dns.name_equal_fold(head, "a"):
			addr, is4 := netx.parse_address(rest).(net.IP4_Address)
			if !is4 {
				errorf(l, "%s: A needs an IPv4 address, got %q", path, quote.Quoted(rest))
				return {}, false
			}
			return Rewrite_Answer{kind = .A, v4 = cast([4]u8)addr}, true

		case dns.name_equal_fold(head, "aaaa"):
			addr, is6 := netx.parse_address(rest).(net.IP6_Address)
			if !is6 {
				errorf(l, "%s: AAAA needs an IPv6 address, got %q", path, quote.Quoted(rest))
				return {}, false
			}
			return v6_rewrite_answer(addr), true

		case dns.name_equal_fold(head, "cname"):
			name := rdata_name(l, rest, path, "CNAME") or_return
			return Rewrite_Answer{kind = .CNAME, name = name}, true

		case dns.name_equal_fold(head, "mx"):
			return parse_mx_answer(l, rest, path)

		case dns.name_equal_fold(head, "srv"):
			return parse_srv_answer(l, rest, path)

		case dns.name_equal_fold(head, "txt"):
			strs := parse_txt_strings(l, rest, path) or_return
			return Rewrite_Answer{kind = .TXT, strings = strs}, true
		}

		/*
		Several fields and no type this understands, which is a mistake with no
		second reading.

		The short form below would take it: `PTR nas.home` becomes a CNAME to
		the name `ptr nas.home`, which `encode_name` will put on the wire
		without complaint - it checks lengths, not characters - so every client
		asking for that name is handed an alias to a label with a space in it,
		whatever type it asked for. The type token promises that an answer naming
		a type and getting it wrong is an error, and this is the shape that has
		to keep the promise.

		Every multi-field answer is caught, not only the RR types this does not
		implement, because a typo is the same mistake as an unsupported type and
		has the same non-reading. No legal short form has ever had a space in it:
		an address does not, `block` does not, and a name that really contains
		one would have to spell it `\032` to mean anything. TXT is the single
		answer whose text may hold spaces, and it says so first.
		*/
		errorf(
			l,
			"%s: %q is not an answer this understands - name a record type first (A, AAAA, CNAME, MX, TXT, SRV), or write one address, one name, or `block`",
			path,
			quote.Quoted(trimmed),
		)
		return {}, false
	}

	// The short form, unchanged: an address is what it looks like, and anything
	// else is a name to point at.
	switch v in netx.parse_address(trimmed) {
	case net.IP4_Address:
		return Rewrite_Answer{kind = .A, v4 = cast([4]u8)v}, true
	case net.IP6_Address:
		return v6_rewrite_answer(v), true
	}
	name := rdata_name(l, trimmed, path, "an answer") or_return
	return Rewrite_Answer{kind = .CNAME, name = name}, true
}

/*
`MX <preference> <exchange>`, RFC 1035 section 3.3.9.

RFC 7505's "null MX" - `MX 0 .` - is a legal and useful thing to write here: it
is how a domain says it accepts no mail at all, and `canonical_domain` holds the
root as ".", which the encoder writes as the single zero byte the RFC asks for.
*/
@(private)
parse_mx_answer :: proc(l: ^Loader, rest, path: string) -> (ans: Rewrite_Answer, ok: bool) {
	fields: [2]string
	if rdata_fields(rest, fields[:]) != 2 {
		errorf(l, "%s: MX takes a preference and a host, as \"MX 10 mail.example.com\"", path)
		return {}, false
	}
	pref, pref_ok := parse_rdata_u16(fields[0])
	if !pref_ok {
		errorf(l, "%s: MX preference %q is not a number from 0 to 65535", path, quote.Quoted(fields[0]))
		return {}, false
	}
	name := rdata_name(l, fields[1], path, "MX") or_return
	return Rewrite_Answer{kind = .MX, preference = pref, name = name}, true
}

/*
`SRV <priority> <weight> <port> <target>`, RFC 2782.

A target of "." is that RFC's way of saying the service is decidedly not
available at this domain, and goes through for the same reason the null MX does.
*/
@(private)
parse_srv_answer :: proc(l: ^Loader, rest, path: string) -> (ans: Rewrite_Answer, ok: bool) {
	fields: [4]string
	if rdata_fields(rest, fields[:]) != 4 {
		errorf(
			l,
			"%s: SRV takes a priority, weight, port and target, as \"SRV 0 5 5060 sip.example.com\"",
			path,
		)
		return {}, false
	}
	names := [3]string{"priority", "weight", "port"}
	numbers: [3]u16
	for i in 0 ..< 3 {
		v, v_ok := parse_rdata_u16(fields[i])
		if !v_ok {
			errorf(l, "%s: SRV %s %q is not a number from 0 to 65535", path, names[i], quote.Quoted(fields[i]))
			return {}, false
		}
		numbers[i] = v
	}
	name := rdata_name(l, fields[3], path, "SRV") or_return
	return Rewrite_Answer {
			kind = .SRV,
			priority = numbers[0],
			weight = numbers[1],
			port = numbers[2],
			name = name,
		},
		true
}

/*
The <character-string>s of a TXT record, quoted as a zone file quotes them.

Unquoted, the whole of the rest is one string, which is what makes the common
case short: `TXT hello` needs no ceremony to say one word. Quoted, it is a
sequence - `TXT "part one" "part two"` - because that is what a TXT record
actually is (RFC 1035 section 3.3.14) and what a long DKIM key has to be written
as. Inside the quotes `\"` is a quote and `\\` a backslash; any other backslash
stands for the character after it, which is the zone-file rule minus the `\DDD`
decimal escapes, and those are left out because nothing an operator pastes from
a provider's console contains one.

255 bytes is the limit on each string, from the length octet that precedes it,
and going over is an error here rather than a truncation later: a DKIM key
silently cut in half is a mail domain that fails to verify with nothing in the
logs to say why. Splitting it for the operator was the alternative, and it would
change what the record says - concatenation is the client's business, and where
the pieces join is the client's business too.
*/
@(private)
parse_txt_strings :: proc(l: ^Loader, rest, path: string) -> (out: []string, ok: bool) {
	if rest == "" {
		errorf(l, "%s: TXT needs some text, as 'TXT \"v=spf1 -all\"'", path)
		return nil, false
	}
	strs := make([dynamic]string, 0, 1, l.allocator)

	if rest[0] != '"' {
		if len(rest) > 255 {
			errorf(l, "%s: TXT string is %d bytes, and each may be at most 255", path, len(rest))
			return nil, false
		}
		append(&strs, strings.clone(rest, l.allocator))
		return strs[:], true
	}

	i := 0
	for i < len(rest) {
		// Whitespace between strings, and nothing else may sit there.
		if rest[i] == ' ' || rest[i] == '\t' {
			i += 1
			continue
		}
		if rest[i] != '"' {
			errorf(l, "%s: TXT has %q outside a quoted string", path, quote.Quoted(rest[i:]))
			return nil, false
		}
		i += 1

		b := strings.builder_make(l.allocator)
		closed := false
		for i < len(rest) {
			c := rest[i]
			if c == '"' {
				i += 1
				closed = true
				break
			}
			if c == '\\' && i + 1 < len(rest) {
				i += 1
				c = rest[i]
			}
			strings.write_byte(&b, c)
			i += 1
		}
		if !closed {
			errorf(l, "%s: TXT has a quoted string that is never closed", path)
			return nil, false
		}
		s := strings.to_string(b)
		if len(s) > 255 {
			errorf(l, "%s: TXT string is %d bytes, and each may be at most 255", path, len(s))
			return nil, false
		}
		append(&strs, s)
	}

	/*
	And the record has to leave room for the message it will be sent in.

	It takes 256 strings to reach even the 16-bit RDLENGTH, so nobody types
	this - but the failure if they did is worse than the one every other check
	here prevents. `encode_message` does not report a record that will not fit:
	it sets the truncated flag and leaves the record out (see `encode.odin`), so
	the client gets TC=1 and an empty answer, retries over TCP where the ceiling
	is the same 65535, and gets the same empty answer for as long as the rule
	stands.

	MAX_RECORD_RDATA is what always fits: 65535 for the whole message, less the
	12-byte header, less a question of the longest name there can be (255 + 4),
	less this record's own header at the same worst-case name (255 + 10). Name
	compression makes that pessimistic by up to a few hundred bytes, which is
	the right direction to be wrong in for a limit nothing legitimate
	approaches.
	*/
	total := 0
	for s in strs {
		total += 1 + len(s)
	}
	if total > MAX_RECORD_RDATA {
		errorf(
			l,
			"%s: TXT record is %d bytes, and one record may be at most %d",
			path,
			total,
			MAX_RECORD_RDATA,
		)
		return nil, false
	}
	return strs[:], true
}

// See `parse_txt_strings`: the largest RDATA that always leaves room for the
// header, the question and the record's own header in a 65535-byte message.
@(private)
MAX_RECORD_RDATA :: dns.MAX_MESSAGE - 12 - (255 + 4) - (255 + 10)

// The bytes of an IPv6 literal, in the order the wire wants them.
@(private)
v6_rewrite_answer :: proc(v: net.IP6_Address) -> (ans: Rewrite_Answer) {
	ans.kind = .AAAA
	ans.v6, _ = netx.address_bytes(v)
	return ans
}

/*
A domain name out of an RDATA field, checked for being one.

A field with a space in it is two fields that were meant to be one, and the
message says which record was being written rather than leaving the operator to
find it.

The second check is that the wire can carry it, and it is here because of what
happens when it cannot: `encode_message` fails on the record, `apply_rewrite`
gives up and returns no answer, and the query carries on down the pipeline to
the upstream. So a label of 64 bytes, or a name over 255, turns a rule that
`--check` passed into a rule that silently does nothing - and worse than
nothing, since the internal name it was written for now leaves the building and
the public answer comes back. `encode_name` is asked here, at load time, so the
name that cannot be sent is a startup error instead.
*/
@(private)
rdata_name :: proc(l: ^Loader, text, path, type: string) -> (name: string, ok: bool) {
	trimmed := strings.trim(text, ASCII_SPACE)
	// A space inside, outside ASCII too, splits two fields meant to be one; one
	// at an edge is `canonical_domain`'s to refuse.
	if trimmed == "" || strings.index_proc(strings.trim_space(trimmed), unicode.is_space) >= 0 {
		errorf(l, "%s: %s needs one host name, got %q", path, type, quote.Quoted(text))
		return "", false
	}
	// A host, though a colon or a bracket is legal in a name: an address, a
	// port, brackets or an all-digit last label make it an address or an
	// endpoint mistyped. The short form never gets here with an address.
	if netx.parse_address(trimmed) != nil {
		// MX and SRV are said letter by letter, so take "an".
		article := "an" if type == "MX" || type == "SRV" else "a"
		errorf(l, "%s: %s host %q is an address, and %s %s points at a name", path, type, quote.Quoted(trimmed), article, type)
		return "", false
	}
	if netx.has_port(trimmed) {
		errorf(l, "%s: %s host %q has a port, and a host has none", path, type, quote.Quoted(trimmed))
		return "", false
	}
	if strings.contains_any(trimmed, "[]") {
		errorf(l, "%s: %s host %q has brackets; an address goes without them", path, type, quote.Quoted(trimmed))
		return "", false
	}
	if netx.is_numeric_name(trimmed) {
		errorf(l, "%s: %s host %q ends in a number, so it is no name, and it is no IPv4 address either", path, type, quote.Quoted(trimmed))
		return "", false
	}
	what := fmt.tprintf("%s: %s host %q", path, type, quote.Quoted(trimmed))
	canonical := canonical_domain(l, trimmed, what) or_return
	if !name_fits_the_wire(l, canonical, what) {
		return "", false
	}
	return canonical, true
}

// Whether `name` is one the wire can carry: 63 bytes to a label, 255 to the
// whole of it, no empty labels, and every escape a real escape. `dns` owns all
// four rules, so it is asked rather than copied.
@(private)
name_fits_the_wire :: proc(l: ^Loader, name: string, what: string) -> bool {
	// A name is at most 255 bytes encoded, so nothing longer fits in here and
	// nothing shorter needs more.
	buf: [256]u8
	if _, err := dns.encode_name(name, buf[:]); err != .None {
		errorf(l, "%s cannot be put on the wire: %v", what, err)
		return false
	}
	return true
}

/*
Splits `s` at the first run of spaces or tabs.

`ok` is false when there is no split to make, which the caller reads as "this is
one token and so cannot be a type followed by its RDATA".
*/
@(private)
split_first_field :: proc(s: string) -> (head, rest: string, ok: bool) {
	i := strings.index_any(s, " \t")
	if i < 0 {
		return s, "", false
	}
	return s[:i], strings.trim(s[i:], ASCII_SPACE), true
}

/*
Fills `out` with the whitespace-separated fields of `s` and reports how many
there were, `len(out) + 1` standing for "more than that".

Every caller wants an exact count, so the overflow value only has to be wrong in
a way that fails the comparison, and stopping at that point keeps a rule with a
hundred trailing words from being walked to the end.
*/
@(private)
rdata_fields :: proc(s: string, out: []string) -> int {
	n := 0
	rest := strings.trim(s, ASCII_SPACE)
	for rest != "" {
		field := rest
		if i := strings.index_any(rest, " \t"); i >= 0 {
			field = rest[:i]
			rest = strings.trim(rest[i:], ASCII_SPACE)
		} else {
			rest = ""
		}
		if n == len(out) {
			return n + 1
		}
		out[n] = field
		n += 1
	}
	return n
}

/*
A decimal number that fits in the 16 bits an MX preference or an SRV field has.

Deliberately stricter than `strconv`: this is a configuration file, and `0x1f`,
`+5`, `1_000` and a leading space are all shapes that would be accepted
somewhere and mean something else here. A number is digits.

Leading zeros are digits too. `MX 000010` is ten however it is padded, and in
range. The bound is on what the digits come to rather than on how many there
are, which also stops a thousand of them from being counted before being
rejected.

The reverse-name parser in `server/reverse.odin` refuses a padded octet on purpose, and the
two are not in disagreement: `050` there is a second spelling of a *name*, and
one address answering to two names is a thing worth refusing. A preference is a
number, and a number has one value.
*/
@(private)
parse_rdata_u16 :: proc(s: string) -> (v: u16, ok: bool) {
	n := netx.parse_decimal(s, 65535) or_return
	return u16(n), true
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
		if cfg.metrics.port < 1 || cfg.metrics.port > 65535 {
			errorf(l, "metrics.port: must be between 1 and 65535")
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

/*
The figures a file may leave to the machine or to another figure, filled in
after `validate` has checked what the file wrote. Each fills a zero the file
wrote or left, or clamps the per-prefix share, and no check in `validate` reads
one, so running after it changes no verdict. It runs whether or not the load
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
	if cfg.server.max_pending == 0 {
		cfg.server.max_pending = derive_max_pending(cfg.server.sizing.machine)
		cfg.server.sizing.derived_max_pending = true
	}
	/*
	The chain-walk bound, after the figure it is a share of, at load for the
	reason above: `--check` and the run that follows it have to agree, and an
	operator told to raise a number has to be able to see what it currently is.
	See `derive_chain_walks`.
	*/
	if cfg.dnssec.max_chain_walks == 0 {
		cfg.dnssec.max_chain_walks = derive_chain_walks(cfg.server.max_pending)
		cfg.server.sizing.derived_chain_walks = true
	}
	// The connections answer their queries outside `max_pending`, so their bound
	// comes from `max_connections`. See `Dnssec_Config.max_connection_walks`.
	if cfg.dnssec.max_connection_walks == 0 {
		cfg.dnssec.max_connection_walks = derive_chain_walks(cfg.server.max_connections)
		cfg.server.sizing.derived_connection_walks = true
	}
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

// A list url, which the fetcher reads with either scheme and no other.
@(private)
is_http_url :: proc(s: string) -> bool {
	return has_scheme(s, "http://") || has_scheme(s, "https://")
}

// A list url goes into a request line and `Host` the same way.
@(private)
LIST_URL_RULE :: "a list url must be an http:// or https:// url of visible ASCII, its host present, with no userinfo and any port 0 to 65535 in digits"
