package config

// The `server`, `listeners` and `ddr` sections.

import "core:fmt"
import "core:strings"
import "core:time"
import "elodin:dns"
import "elodin:quote"
import "elodin:sandbox"
import "elodin:netx"
import "elodin:yaml"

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
	load_sandbox(l, n, cfg)
	load_allow_from(l, n, cfg)
	load_identity(l, n, cfg)
	if rl := yaml.get(n, "rate_limit"); rl != nil {
		load_rate_limit(l, rl, cfg)
	}
}

// `server.sandbox`: one of `sandbox.MODE_NAMES`, in any case.
@(private)
load_sandbox :: proc(l: ^Loader, n: ^yaml.Node, cfg: ^Config) {
	s: string
	if !opt_string(l, n, "sandbox", &s, "server") {
		return
	}
	folded := dns.name_fold(s, context.temp_allocator)
	for name, mode in sandbox.MODE_NAMES {
		if folded == name {
			cfg.server.sandbox = mode
			return
		}
	}
	names := sandbox.MODE_NAMES
	errorf(l, "server.sandbox: unknown mode %q (want %s, %s or %s)", quote.Quoted(s), names[.Off], names[.Basic], names[.Strict])
}

// `server.rate_limit`, the mapping `rl`.
@(private)
load_rate_limit :: proc(l: ^Loader, rl: ^yaml.Node, cfg: ^Config) {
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

	out, made := dns.alloc_slice([]Prefix, len(list), l.allocator)
	if !made {
		return
	}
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
	if dst.port < 0 || dst.port > int(max(u16)) || (dst.enabled && dst.port == 0) {
		errorf(l, "%s.port: must be between 1 and %d", path, max(u16))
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
	if bare == "" || dns.name_at_or_below(name, RESOLVER_ARPA) {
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
		if len(label) == 0 || len(label) > dns.MAX_LABEL_LEN || label[0] == '-' || label[len(label) - 1] == '-' {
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
