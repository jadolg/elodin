package config

import "core:fmt"
import "core:slice"
import "core:path/filepath"
import "core:strings"
import "core:testing"

/*
A key nobody reads is refused, at every level of the file.

Each line below is a misspelling or a mis-nesting of a real key, and each one
would pass `--check` with the default left in force - rebind protection off,
RRL at 500 - if the loader only asked for the keys it knew.
*/
@(test)
test_unknown_keys_are_refused :: proc(t: ^testing.T) {
	src := `
rebind:
  enable: true
server:
  max_connection_per_prefix: 24
  rate_limit:
    response_per_second: 50
    overrides:
      - { prefix: 198.51.100.0/24, responses_per_second: 5, slp: 1 }
rate_limit:
  enabled: true
listeners:
  udp: { enabled: true, recieve_buffer: 1MiB }
upstream:
  servers:
    - { address: 1.1.1.1, verfiy: false }
  zones:
    - domains: [corp.example]
      servers: [10.0.0.1]
      stratgy: race
blocking:
  lists:
    - { url: "https://example.com/list", fromat: hosts }
rewrites:
  - { domain: nas.home, answer: 192.168.1.50, tll: 60 }
cookies:
  requires: true
`
	for want in ([]string {
			"rebind.enable",
			"server.max_connection_per_prefix",
			"server.rate_limit.response_per_second",
			"server.rate_limit.overrides[0].slp",
			"rate_limit",
			"listeners.udp.recieve_buffer",
			"upstream.servers[0].verfiy",
			"upstream.zones[0].stratgy",
			"blocking.lists[0].fromat",
			"rewrites[0].tll",
			"cookies.requires",
		}) {
		expect_refused(t, src, strings.concatenate({want, ": unknown key"}, context.temp_allocator), exact = true)
	}
}

/*
A key only some kinds of server read is refused on the others, as an unknown
one is: `url` dialled by nothing but https, a certificate name or `verify` on a
server with no certificate, a `bootstrap` for an address that is already an IP
(#908). On the kinds that read them, each loads.
*/
@(test)
test_a_key_its_kind_ignores_is_refused :: proc(t: ^testing.T) {
	SERVER :: "upstream:\n  servers:\n    - %s\n"
	refused := [][2]string {
		{`{type: udp, address: 1.1.1.1, url: "https://dns.google/dns-query"}`, "upstream.servers[0].url: " + URL_NEEDS_HTTPS},
		{`{type: tcp, address: 1.1.1.1, url: "https://dns.google/dns-query"}`, "upstream.servers[0].url: " + URL_NEEDS_HTTPS},
		{`{type: tls, address: 1.1.1.1, hostname: one.one.one.one, url: "https://dns.google/dns-query"}`, "upstream.servers[0].url: " + URL_NEEDS_HTTPS},
		{"{type: udp, address: 1.1.1.1, hostname: one.one.one.one}", "upstream.servers[0].hostname: " + NAME_NEEDS_TLS},
		{"{type: tcp, address: 1.1.1.1, hostname: one.one.one.one}", "upstream.servers[0].hostname: " + NAME_NEEDS_TLS},
		{"{address: 1.1.1.1, verify: false}", "upstream.servers[0].verify: " + VERIFY_NEEDS_TLS},
		{"{type: tcp, address: 1.1.1.1, verify: true}", "upstream.servers[0].verify: " + VERIFY_NEEDS_TLS},
		{`"udp://1.1.1.1#one.one.one.one"`, `upstream.servers[0]: "udp://1.1.1.1#one.one.one.one": ` + SHORTHAND_NAME_NEEDS_TLS},
		{`"tcp://1.1.1.1#one.one.one.one"`, `upstream.servers[0]: "tcp://1.1.1.1#one.one.one.one": ` + SHORTHAND_NAME_NEEDS_TLS},
		{"{address: 1.1.1.1, bootstrap: [9.9.9.9]}", "upstream.servers[0].bootstrap: " + BOOTSTRAP_NEEDS_A_NAME},
		{"{type: tls, address: 1.1.1.1, hostname: one.one.one.one, bootstrap: [9.9.9.9]}", "upstream.servers[0].bootstrap: " + BOOTSTRAP_NEEDS_A_NAME},
		{`{url: "https://dns.google/dns-query", address: 8.8.8.8, bootstrap: [9.9.9.9]}`, "upstream.servers[0].bootstrap: " + BOOTSTRAP_NEEDS_A_NAME},
	}
	for c in refused {
		expect_refused(t, fmt.tprintf(SERVER, c[0]), c[1], exact = true)
	}
	// A route's servers are loaded as the default group's are.
	expect_refused(
		t,
		"upstream:\n  servers: [1.1.1.1]\n  zones:\n    - domains: [corp.example]\n      servers: [{address: 10.0.0.1, verify: false}]\n",
		"upstream.zones[0].servers[0].verify: " + VERIFY_NEEDS_TLS,
		exact = true,
	)
	// A route's own bootstrap that none of its servers asks: each an IP, or
	// each with a bootstrap of its own.
	ROUTE :: "upstream:\n  servers: [1.1.1.1]\n  zones:\n    - domains: [corp.example]\n      bootstrap: [9.9.9.9]\n      servers: [%s]\n"
	for servers in ([]string{"10.0.0.1, tls://10.0.0.2#dc.corp.example", "{address: dc.corp.example, bootstrap: [10.0.0.53]}"}) {
		expect_refused(t, fmt.tprintf(ROUTE, servers), "upstream.zones[0].bootstrap: " + ROUTE_BOOTSTRAP_UNASKED, exact = true)
	}
	// And asked, by one server with a name and no bootstrap of its own.
	expect_loads(t, fmt.tprintf(ROUTE, "10.0.0.1, dc.corp.example"))
	// Every stray key of one server is reported in the one run.
	stray := fmt.tprintf(SERVER, `{type: udp, address: 1.1.1.1, verify: true, hostname: x.example, url: "https://a.example/q"}`)
	if messages, ok := expect_refused(t, stray, "upstream.servers[0].url: " + URL_NEEDS_HTTPS, exact = true, count = 3); ok {
		for want in ([]string{"upstream.servers[0].hostname: " + NAME_NEEDS_TLS, "upstream.servers[0].verify: " + VERIFY_NEEDS_TLS}) {
			testing.expectf(t, slice.contains(messages, want), "no refusal is %q: %v", want, messages)
		}
	}
	// A key of the wrong shape on a kind that ignores it is one refusal, for
	// its shape.
	for c in ([][2]string {
			{"{type: udp, address: 1.1.1.1, verify: [x]}", "upstream.servers[0].verify: expected true or false"},
			{"{type: udp, address: 1.1.1.1, url: [x]}", "upstream.servers[0].url: expected a string"},
			{"{type: tcp, address: 1.1.1.1, hostname: {a: b}}", "upstream.servers[0].hostname: expected a string"},
		}) {
		expect_refused(t, fmt.tprintf(SERVER, c[0]), c[1], exact = true, count = 1)
	}
	// The same keys where they are read.
	for server in ([]string {
			`{type: https, url: "https://dns.google/dns-query", address: 8.8.8.8, hostname: dns.google, verify: false}`,
			`{url: "https://dns.google/dns-query", bootstrap: [9.9.9.9]}`,
			"{type: tls, address: 1.1.1.1, hostname: one.one.one.one, verify: false}",
			`"tls://1.1.1.1#one.one.one.one"`,
			"{address: dns.example, bootstrap: [9.9.9.9]}",
			"{type: tls, address: dns.example, bootstrap: [9.9.9.9]}",
		}) {
		expect_loads(t, fmt.tprintf(SERVER, server))
	}
	free_all(context.temp_allocator)
}

/*
A section written as one value or a list, where its settings belong, is refused
too: `yaml.keys` has nothing to offer for it, so `rebind: true` would read as a
section with no keys in it and leave rebind protection off. And a list written
as one value or a mapping - a single URL for `blocking.lists`, one rule under
`rewrites` with no `-` - would read as an empty list.
*/
@(test)
test_misshapen_sections_are_refused :: proc(t: ^testing.T) {
	cases := [][2]string {
		{"rebind: true\n", "rebind: expected"},
		{"server:\n  rate_limit: false\n", "server.rate_limit: expected"},
		{"listeners:\n  doh: true\n", "listeners.doh: expected"},
		{"cookies: [require]\n", "cookies: expected"},
		{"rewrites:\n  domain: nas.home\n  answer: 192.168.1.50\n", "rewrites: expected"},
		{"blocking:\n  lists: https://example.com/hosts\n", "blocking.lists: expected"},
		{"blocking:\n  lists:\n    -\n", "blocking.lists[0]: needs either a url or a file"},
		{"upstream:\n  servers:\n    address: 10.0.0.1\n", "upstream.servers: expected"},
		{
			MINIMAL + "  zones:\n    - domains: [corp.example]\n      servers:\n        address: 10.0.0.1\n",
			"upstream.zones[0].servers: expected",
		},
	}
	for c in cases {
		// A case about `upstream` writes the section itself: a second one would
		// be refused as a duplicate key before the loader saw either.
		src := c[0]
		if !strings.has_prefix(src, "upstream:") {
			src = strings.concatenate({MINIMAL, c[0]}, context.temp_allocator)
		}
		expect_refused(t, src, c[1], prefix = true)
	}
	free_all(context.temp_allocator)
}

// A list entry in the wrong shape is said to be that once, not also reported as
// missing every key it was meant to hold.
@(test)
test_a_misshapen_entry_is_one_error :: proc(t: ^testing.T) {
	for src in ([]string {
			MINIMAL + "rewrites:\n  - nas.home\n",
			MINIMAL + "blocking:\n  lists:\n    - [a, b]\n",
			"upstream:\n  servers:\n    - 1.1.1.1\n    - [9.9.9.9]\n",
		}) {
		expect_refused(t, src, "expected a mapping", count = 1)
	}
	free_all(context.temp_allocator)
}

// Every shipped example still loads: each key in them is one the loader reads.
@(test)
test_examples_load :: proc(t: ^testing.T) {
	paths, gerr := filepath.glob("examples/*.yaml", context.temp_allocator)
	testing.expectf(t, gerr == nil, "examples/*.yaml: %v", gerr)
	testing.expect(t, len(paths) > 0, "no examples found; run from the repository root")
	for p in paths {
		// Docker Compose's files, which run the image with examples/docker.yaml
		// and examples/docker-public.yaml and are no configuration of elodin's.
		if base := filepath.base(p); base == "compose.yaml" || base == "compose-public.yaml" {
			continue
		}
		// Any refusal but a missing file: an example naming a certificate that is
		// not on this machine is refused for that, and rightly. Matching only
		// "unknown key" would let a duplicate key (a parse error) or a section in
		// the wrong shape through.
		_, err := load_file(p, context.temp_allocator)
		if e, has := err.?; has {
			for m in e.messages {
				testing.expectf(t, strings.has_suffix(m, "does not exist"), "%s: %s", p, m)
			}
		}
	}
}
