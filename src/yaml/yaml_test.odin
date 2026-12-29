package yaml

import "core:fmt"
import "core:strings"
import "core:testing"
import "core:time"

// Dotted path lookup: at(root, "cache.max_entries").
@(private = "file")
at :: proc(n: ^Node, path: string) -> ^Node {
	cur := n
	rest := path
	for key in strings.split_iterator(&rest, ".") {
		cur = get(cur, key)
	}
	return cur
}

@(private = "file")
DOC :: `
# elodin sample
log:
  level: debug
  queries: true

listeners:
  udp:
    enabled: true
    address: "0.0.0.0"
    port: 53
  doh:
    enabled: false
    path: /dns-query

upstream:
  strategy: round_robin
  timeout: 2500ms
  servers:
    - name: cloudflare
      type: tls
      address: 1.1.1.1
      port: 853
      hostname: cloudflare-dns.com
    - name: google
      type: https
      url: https://dns.google/dns-query   # inline comment
      bootstrap: [8.8.8.8, 8.8.4.4]
    - name: router
      type: udp
      address: 192.168.1.1

blocking:
  response: nxdomain
  custom_ipv6: "::"
  refresh: 24h
  rules:
    - "||doubleclick.net^"
    - ads.example.com
  flow: {a: 1, b: two}
  banner: |
    line one
    line two
`

@(test)
test_parse_nested_mapping :: proc(t: ^testing.T) {
	root, err := parse(DOC, context.temp_allocator)
	if !testing.expectf(t, err == nil, "parse failed: %v", err) {
		return
	}

	lvl, ok := as_string(at(root, "log.level"))
	testing.expect(t, ok, "log.level missing")
	testing.expect_value(t, lvl, "debug")

	q, qok := as_bool(at(root, "log.queries"))
	testing.expect(t, qok, "log.queries missing")
	testing.expect(t, q, "log.queries should be true")

	port, pok := as_int(at(root, "listeners.udp.port"))
	testing.expect(t, pok, "port missing")
	testing.expect_value(t, port, i64(53))

	addr, aok := as_string(at(root, "listeners.udp.address"))
	testing.expect(t, aok, "address missing")
	testing.expect_value(t, addr, "0.0.0.0")

	path, pathok := as_string(at(root, "listeners.doh.path"))
	testing.expect(t, pathok, "path missing")
	testing.expect_value(t, path, "/dns-query")
	free_all(context.temp_allocator)
}

@(test)
test_parse_sequence_of_maps :: proc(t: ^testing.T) {
	root, err := parse(DOC, context.temp_allocator)
	if !testing.expectf(t, err == nil, "parse failed: %v", err) {
		return
	}

	servers := items(at(root, "upstream.servers"))
	if !testing.expect_value(t, len(servers), 3) {
		return
	}

	n0, n0_ok := as_string(get(servers[0], "name"))
	testing.expect(t, n0_ok, "name missing")
	testing.expect_value(t, n0, "cloudflare")
	p0, p0_ok := as_int(get(servers[0], "port"))
	testing.expect(t, p0_ok, "port missing")
	testing.expect_value(t, p0, i64(853))
	h0, h0_ok := as_string(get(servers[0], "hostname"))
	testing.expect(t, h0_ok, "hostname missing")
	testing.expect_value(t, h0, "cloudflare-dns.com")

	// A URL's "://" must not be mistaken for a key separator, and the trailing
	// inline comment must be stripped.
	u1, u1_ok := as_string(get(servers[1], "url"))
	testing.expect(t, u1_ok, "url missing")
	testing.expect_value(t, u1, "https://dns.google/dns-query")

	boot, bok := as_string_list(get(servers[1], "bootstrap"), context.temp_allocator)
	testing.expect(t, bok, "bootstrap list missing")
	if !testing.expect_value(t, len(boot), 2) {
		return
	}
	testing.expect_value(t, boot[1], "8.8.4.4")

	n2, n2_ok := as_string(get(servers[2], "name"))
	testing.expect(t, n2_ok, "name missing")
	testing.expect_value(t, n2, "router")
	free_all(context.temp_allocator)
}

@(test)
test_scalars_and_flow :: proc(t: ^testing.T) {
	root, err := parse(DOC, context.temp_allocator)
	if !testing.expectf(t, err == nil, "parse failed: %v", err) {
		return
	}

	// A quoted "::" must survive; unquoted it would look like a key separator.
	v6, ok := as_string(at(root, "blocking.custom_ipv6"))
	testing.expect(t, ok, "custom_ipv6 missing")
	testing.expect_value(t, v6, "::")

	d, dok := as_duration(at(root, "blocking.refresh"))
	testing.expect(t, dok, "refresh missing")
	testing.expect_value(t, d, 24 * time.Hour)

	td, tdok := as_duration(at(root, "upstream.timeout"))
	testing.expect(t, tdok, "timeout missing")
	testing.expect_value(t, td, 2500 * time.Millisecond)

	rules, rok := as_string_list(at(root, "blocking.rules"), context.temp_allocator)
	testing.expect(t, rok, "rules missing")
	if !testing.expect_value(t, len(rules), 2) {
		return
	}
	testing.expect_value(t, rules[0], "||doubleclick.net^")
	testing.expect_value(t, rules[1], "ads.example.com")

	fa, faok := as_int(at(root, "blocking.flow.a"))
	testing.expect(t, faok, "flow.a missing")
	testing.expect_value(t, fa, i64(1))
	fb, fb_ok := as_string(at(root, "blocking.flow.b"))
	testing.expect(t, fb_ok, "blocking.flow.b missing")
	testing.expect_value(t, fb, "two")

	banner, bok := as_string(at(root, "blocking.banner"))
	testing.expect(t, bok, "banner missing")
	testing.expect_value(t, banner, "line one\nline two\n")
	free_all(context.temp_allocator)
}

@(test)
test_duration_forms :: proc(t: ^testing.T) {
	root, err := parse("a: 30\nb: 1h30m\nc: 250ms\nd: 7d\n", context.temp_allocator)
	if !testing.expectf(t, err == nil, "parse failed: %v", err) {
		return
	}

	a, a_ok := as_duration(get(root, "a"))
	testing.expect(t, a_ok, "a missing")
	testing.expect_value(t, a, 30 * time.Second)
	b, b_ok := as_duration(get(root, "b"))
	testing.expect(t, b_ok, "b missing")
	testing.expect_value(t, b, 90 * time.Minute)
	c, c_ok := as_duration(get(root, "c"))
	testing.expect(t, c_ok, "c missing")
	testing.expect_value(t, c, 250 * time.Millisecond)
	d, d_ok := as_duration(get(root, "d"))
	testing.expect(t, d_ok, "d missing")
	testing.expect_value(t, d, 7 * 24 * time.Hour)
	free_all(context.temp_allocator)
}

// A sum too large to hold saturates rather than wrapping into a small figure
// that a caller's ceiling would let through (#499).
@(test)
test_an_overflowing_duration_saturates :: proc(t: ^testing.T) {
	root, err := parse(
		"a: 99999999999999999999h99999999999999999999h5s\nb: 6148914692903184us6148914692903184us6148914692903184us\n",
		context.temp_allocator,
	)
	if !testing.expectf(t, err == nil, "parse failed: %v", err) {
		return
	}
	for key in ([]string{"a", "b"}) {
		v, ok := as_duration(get(root, key))
		testing.expectf(t, ok && v == max(time.Duration), "%s read %v, %v", key, v, ok)
	}
	free_all(context.temp_allocator)
}

// An integer past what an i64 holds is refused rather than wrapped into a small
// one that a caller's range check would let through (#316).
@(test)
test_an_overflowing_integer_is_refused :: proc(t: ^testing.T) {
	root, err := parse(
		"a: 18446744073709551617\nb: -18446744073709551615\nc: 9223372036854775808\nd: 0x10000000000000000\ne: ++5\nf: 9223372036854775807\ng: -9223372036854775808\n",
		context.temp_allocator,
	)
	if !testing.expectf(t, err == nil, "parse failed: %v", err) {
		return
	}
	for key in ([]string{"a", "b", "c", "d", "e"}) {
		v, ok := as_int(get(root, key))
		testing.expectf(t, !ok, "%s read as %d", key, v)
	}
	f, fok := as_int(get(root, "f"))
	testing.expectf(t, fok && f == max(i64), "f read %d, %v", f, fok)
	g, gok := as_int(get(root, "g"))
	testing.expectf(t, gok && g == min(i64), "g read %d, %v", g, gok)
	free_all(context.temp_allocator)
}

// A fraction is rounded to the nanosecond, so "2.3h" is 8280s on the dot and not
// a nanosecond short of it (#316).
@(test)
test_a_fractional_duration_is_rounded :: proc(t: ^testing.T) {
	root, err := parse("a: 2.3h\nb: 0.7m\n", context.temp_allocator)
	if !testing.expectf(t, err == nil, "parse failed: %v", err) {
		return
	}
	a, a_ok := as_duration(get(root, "a"))
	testing.expect(t, a_ok, "a missing")
	testing.expect_value(t, a, 8280 * time.Second)
	b, b_ok := as_duration(get(root, "b"))
	testing.expect(t, b_ok, "b missing")
	testing.expect_value(t, b, 42 * time.Second)
	free_all(context.temp_allocator)
}

@(test)
test_byte_size_forms :: proc(t: ^testing.T) {
	Case :: struct {
		text:  string,
		value: i64,
		ok:    bool,
	}

	CASES := []Case {
		{"1024", 1024, true},
		{"64MiB", 64 * 1024 * 1024, true},
		{"64 MiB", 64 * 1024 * 1024, true},
		{"512KiB", 512 * 1024, true},
		{"512KB", 512_000, true},
		{"2GiB", 2 * 1024 * 1024 * 1024, true},
		{"1B", 1, true},
		{"0", 0, true},
		// A size is one number and one unit. Everything else is a typo, and a
		// typo that parses is a bound nobody chose.
		{"1MiB512KiB", 0, false},
		{"64 MiBs", 0, false},
		{"MiB", 0, false},
		{"-1", 0, false},
		{"64.5MiB", 0, false},
		{"0x40", 0, false},
		{"", 0, false},
		// Past what an i64 holds, as a count and once multiplied by the unit.
		{"9223372036854775808", 0, false},
		{"8589934592GiB", 0, false},
		{"99999999999GiB", 0, false},
	}

	for c in CASES {
		root, err := parse(fmt.tprintf("size: %q\n", c.text), context.temp_allocator)
		if !testing.expectf(t, err == nil, "parse failed for %q: %v", c.text, err) {
			continue
		}
		v, ok := as_bytes(get(root, "size"))
		testing.expectf(t, ok == c.ok, "%q: parsed=%v, expected %v", c.text, ok, c.ok)
		if c.ok {
			testing.expectf(t, v == c.value, "%q came to %d, expected %d", c.text, v, c.value)
		}
		free_all(context.temp_allocator)
	}
}

@(test)
test_top_level_sequence_under_key :: proc(t: ^testing.T) {
	// Sequence entries aligned with their parent key, which YAML allows.
	src := `
rewrites:
- domain: nas.home
  answer: 192.168.1.50
- domain: printer.home
  answer: 192.168.1.51
`
	root, err := parse(src, context.temp_allocator)
	if !testing.expectf(t, err == nil, "parse failed: %v", err) {
		return
	}

	rw := items(get(root, "rewrites"))
	if !testing.expect_value(t, len(rw), 2) {
		return
	}
	d0, d0_ok := as_string(get(rw[0], "domain"))
	testing.expect(t, d0_ok, "domain missing")
	testing.expect_value(t, d0, "nas.home")
	a1, a1_ok := as_string(get(rw[1], "answer"))
	testing.expect(t, a1_ok, "answer missing")
	testing.expect_value(t, a1, "192.168.1.51")
	free_all(context.temp_allocator)
}

@(test)
test_escapes_and_quotes :: proc(t: ^testing.T) {
	src := "a: \"tab\\there\"\nb: 'it''s fine'\nc: \"hash # not comment\"\nd: plain # comment\n"
	root, err := parse(src, context.temp_allocator)
	if !testing.expectf(t, err == nil, "parse failed: %v", err) {
		return
	}

	a, a_ok := as_string(get(root, "a"))
	testing.expect(t, a_ok, "a missing")
	testing.expect_value(t, a, "tab\there")
	b, b_ok := as_string(get(root, "b"))
	testing.expect(t, b_ok, "b missing")
	testing.expect_value(t, b, "it's fine")
	c, c_ok := as_string(get(root, "c"))
	testing.expect(t, c_ok, "c missing")
	testing.expect_value(t, c, "hash # not comment")
	d, d_ok := as_string(get(root, "d"))
	testing.expect(t, d_ok, "d missing")
	testing.expect_value(t, d, "plain")
	free_all(context.temp_allocator)
}

@(test)
test_null_and_missing :: proc(t: ^testing.T) {
	root, err := parse("a:\nb: null\nc: ~\nd: \"null\"\n", context.temp_allocator)
	if !testing.expectf(t, err == nil, "parse failed: %v", err) {
		return
	}

	testing.expect(t, is_null(get(root, "a")), "empty value should be null")
	testing.expect(t, is_null(get(root, "b")), "null should be null")
	testing.expect(t, is_null(get(root, "c")), "~ should be null")
	testing.expect(t, !is_null(get(root, "d")), "quoted null is a string")
	testing.expect(t, is_null(get(root, "missing")), "missing key should be null")
	free_all(context.temp_allocator)
}

@(test)
test_tab_indentation_rejected :: proc(t: ^testing.T) {
	_, err := parse("a:\n\tb: 1\n", context.temp_allocator)
	testing.expect(t, err != nil, "tab indentation should be rejected")
	free_all(context.temp_allocator)
}

@(test)
test_mismatched_flow_close_rejected :: proc(t: ^testing.T) {
	// A flow collection closed by the wrong bracket is refused. The item
	// scanner consumes nothing at a stray closer, so a loop that went on past
	// one would append an empty scalar per turn until memory ran out.
	cases := []string{"a: [x}", "a: [1, 2}", "a: [}", "a: {k: [v}}", "a: [[1]}"}
	for src in cases {
		_, err := parse(src, context.temp_allocator)
		testing.expectf(t, err != nil, "%q should be rejected", src)
		free_all(context.temp_allocator)
	}
}

@(test)
test_escaped_quote_does_not_close_scalar :: proc(t: ^testing.T) {
	// `\"` does not close double-quote mode: what follows it is still quoted,
	// so a `#` is content and not a comment, and a `: ` is not a key separator.
	root, err := parse("key: \"val\\\" # not comment\"\n", context.temp_allocator)
	if !testing.expectf(t, err == nil, "parse failed: %v", err) {
		return
	}
	v, ok := as_string(get(root, "key"))
	testing.expect(t, ok, "key missing")
	testing.expect_value(t, v, "val\" # not comment")
	free_all(context.temp_allocator)
}

@(test)
test_escaped_quote_in_quoted_key :: proc(t: ^testing.T) {
	root, err := parse("\"a\\\": b\": 1\n", context.temp_allocator)
	if !testing.expectf(t, err == nil, "parse failed: %v", err) {
		return
	}
	v, ok := as_int(get(root, "a\": b"))
	testing.expect(t, ok, "key missing")
	testing.expect_value(t, v, i64(1))
	free_all(context.temp_allocator)
}

@(test)
test_escaped_quote_in_sequence_entry :: proc(t: ^testing.T) {
	// The `: ` inside the quoted entry is content: the entry is a scalar, not a
	// `- key: value` mapping.
	root, err := parse("list:\n  - \"a\\\": b\"\n", context.temp_allocator)
	if !testing.expectf(t, err == nil, "parse failed: %v", err) {
		return
	}
	l := items(get(root, "list"))
	if !testing.expect_value(t, len(l), 1) {
		free_all(context.temp_allocator)
		return
	}
	v, ok := as_string(l[0])
	testing.expect(t, ok, "entry is not a scalar")
	testing.expect_value(t, v, "a\": b")
	free_all(context.temp_allocator)
}

@(test)
test_escaped_quote_in_flow_collection :: proc(t: ^testing.T) {
	root, err := parse("a: [\"x\\\" # y\", plain]\n", context.temp_allocator)
	if !testing.expectf(t, err == nil, "parse failed: %v", err) {
		return
	}
	l, ok := as_string_list(get(root, "a"), context.temp_allocator)
	testing.expect(t, ok, "flow list missing")
	if !testing.expect_value(t, len(l), 2) {
		free_all(context.temp_allocator)
		return
	}
	testing.expect_value(t, l[0], "x\" # y")
	testing.expect_value(t, l[1], "plain")
	free_all(context.temp_allocator)
}

@(test)
test_escaped_backslash_still_closes_scalar :: proc(t: ^testing.T) {
	// The escape skip covers exactly one byte, so a trailing `\\` has to leave
	// the quote after it free to close the scalar. Three scanners track quotes
	// independently - comment stripping, key splitting and flow items - and each
	// one is pinned here, because a skip one byte too wide reads as correct
	// until a value ends in a backslash.
	root, err := parse("a: \"ends \\\\\" # comment\nb: 2\n", context.temp_allocator)
	if !testing.expectf(t, err == nil, "parse failed: %v", err) {
		return
	}
	v, ok := as_string(get(root, "a"))
	testing.expect(t, ok, "a missing")
	testing.expect_value(t, v, "ends \\")
	n, nok := as_int(get(root, "b"))
	testing.expect(t, nok, "b missing")
	testing.expect_value(t, n, i64(2))

	kroot, kerr := parse("\"a\\\\\": 1\n", context.temp_allocator)
	if !testing.expectf(t, kerr == nil, "parse failed: %v", kerr) {
		return
	}
	kv, kok := as_int(get(kroot, "a\\"))
	testing.expect(t, kok, "key missing")
	testing.expect_value(t, kv, i64(1))

	froot, ferr := parse("a: [\"x\\\\\", plain]\n", context.temp_allocator)
	if !testing.expectf(t, ferr == nil, "parse failed: %v", ferr) {
		return
	}
	l, lok := as_string_list(get(froot, "a"), context.temp_allocator)
	testing.expect(t, lok, "flow list missing")
	if !testing.expect_value(t, len(l), 2) {
		free_all(context.temp_allocator)
		return
	}
	testing.expect_value(t, l[0], "x\\")
	testing.expect_value(t, l[1], "plain")
	free_all(context.temp_allocator)
}

@(test)
test_block_scalar_keeps_comment_characters :: proc(t: ^testing.T) {
	// Inside a block scalar a `#` is content, not a comment: neither a
	// whole-line comment nor an inline one is stripped from the body.
	root, err := parse("a: |\n  # not a comment\nb: |\n  text # not a comment\n", context.temp_allocator)
	if !testing.expectf(t, err == nil, "parse failed: %v", err) {
		return
	}
	a, aok := as_string(get(root, "a"))
	testing.expect(t, aok, "a missing")
	testing.expect_value(t, a, "# not a comment\n")
	b, bok := as_string(get(root, "b"))
	testing.expect(t, bok, "b missing")
	testing.expect_value(t, b, "text # not a comment\n")
	free_all(context.temp_allocator)
}

@(test)
test_block_scalar_keeps_blank_lines :: proc(t: ^testing.T) {
	// Blank lines inside a block scalar are content too, kept between the
	// paragraphs rather than dropped with the document's own blank lines.
	root, err := parse("a: |\n  one\n\n  two\n", context.temp_allocator)
	if !testing.expectf(t, err == nil, "parse failed: %v", err) {
		return
	}
	a, ok := as_string(get(root, "a"))
	testing.expect(t, ok, "a missing")
	testing.expect_value(t, a, "one\n\ntwo\n")
	free_all(context.temp_allocator)
}

@(test)
test_block_scalar_keeps_document_markers :: proc(t: ^testing.T) {
	root, err := parse("a: |\n  ---\n  x\n  ...\n", context.temp_allocator)
	if !testing.expectf(t, err == nil, "parse failed: %v", err) {
		return
	}
	a, ok := as_string(get(root, "a"))
	testing.expect(t, ok, "a missing")
	testing.expect_value(t, a, "---\nx\n...\n")
	free_all(context.temp_allocator)
}

@(test)
test_block_scalar_ends_at_dedent :: proc(t: ^testing.T) {
	// Taking the body verbatim must stop at the block's indentation. Past it a
	// comment is a comment again and a blank line is just a separator, or the
	// rest of the document would be swallowed into the scalar.
	src := `
a: |
  x # kept

# dropped
b: 2
`
	root, err := parse(src, context.temp_allocator)
	if !testing.expectf(t, err == nil, "parse failed: %v", err) {
		return
	}
	a, aok := as_string(get(root, "a"))
	testing.expect(t, aok, "a missing")
	testing.expect_value(t, a, "x # kept\n")
	b, bok := as_int(get(root, "b"))
	testing.expect(t, bok, "b missing")
	testing.expect_value(t, b, i64(2))
	free_all(context.temp_allocator)
}

@(test)
test_block_scalar_ends_below_its_own_indent :: proc(t: ^testing.T) {
	// The key's indentation only bounds the first body line. After that the
	// block's own indentation is the boundary, so a line that clears the key
	// but falls short of the block is outside it and a comment again.
	root, err := parse("a: |\n    x\n  # c\nb: 2\n", context.temp_allocator)
	if !testing.expectf(t, err == nil, "parse failed: %v", err) {
		return
	}
	a, aok := as_string(get(root, "a"))
	testing.expect(t, aok, "a missing")
	testing.expect_value(t, a, "x\n")
	n, nok := as_int(get(root, "b"))
	testing.expect(t, nok, "b missing")
	testing.expect_value(t, n, i64(2))

	froot, ferr := parse("a: >\n    deep\n  # c\nb: 2\n", context.temp_allocator)
	if !testing.expectf(t, ferr == nil, "parse failed: %v", ferr) {
		return
	}
	f, fok := as_string(get(froot, "a"))
	testing.expect(t, fok, "folded a missing")
	testing.expect_value(t, f, "deep\n")
	free_all(context.temp_allocator)
}

@(test)
test_block_scalar_stops_at_its_own_indent :: proc(t: ^testing.T) {
	// The block's own indentation, not the key's, ends it when the scalar is
	// read back as well as when it is scanned: a content line that clears the
	// key but falls short of the block ends the scalar rather than joining it.
	_, err := parse("a: |\n    x\n  y\nb: 2\n", context.temp_allocator)
	testing.expectf(t, err != nil, "a line short of the block's indent should end the block")
	if err == nil {
		free_all(context.temp_allocator)
		return
	}
	testing.expect_value(t, err.?.line, 3)

	_, ferr := parse("a: >\n    deep\n  y\nb: 2\n", context.temp_allocator)
	testing.expectf(t, ferr != nil, "folded: a line short of the block's indent should end the block")

	// A line at exactly the block's indentation is still part of the block.
	root, ok := parse("a: |\n    x\n    y\n", context.temp_allocator)
	if !testing.expectf(t, ok == nil, "parse failed: %v", ok) {
		return
	}
	a, aok := as_string(get(root, "a"))
	testing.expect(t, aok, "a missing")
	testing.expect_value(t, a, "x\ny\n")
	free_all(context.temp_allocator)
}

@(test)
test_block_scalar_as_sequence_entry :: proc(t: ^testing.T) {
	// A block scalar as a bare sequence entry, `- |`, is read as a block
	// scalar, not through the plain-scalar path, which would read its body as
	// YAML and fail the parse.
	root, err := parse("- |\n  text # kept\n- x\n", context.temp_allocator)
	if !testing.expectf(t, err == nil, "parse failed: %v", err) {
		return
	}
	seq := items(root)
	if !testing.expect_value(t, len(seq), 2) {
		free_all(context.temp_allocator)
		return
	}
	t0, ok0 := as_string(seq[0])
	testing.expect(t, ok0, "first item missing")
	testing.expect_value(t, t0, "text # kept\n")
	t1, ok1 := as_string(seq[1])
	testing.expect(t, ok1, "second item missing")
	testing.expect_value(t, t1, "x")

	// A folded scalar works the same way, and deeper indentation is fine.
	froot, ferr := parse("- >\n  one\n  two\n- 2\n", context.temp_allocator)
	if !testing.expectf(t, ferr == nil, "folded parse failed: %v", ferr) {
		return
	}
	fseq := items(froot)
	if !testing.expect_value(t, len(fseq), 2) {
		free_all(context.temp_allocator)
		return
	}
	f0, fok := as_string(fseq[0])
	testing.expect(t, fok, "folded item missing")
	testing.expect_value(t, f0, "one two\n")
	f1, f1ok := as_int(fseq[1])
	testing.expect(t, f1ok, "folded int missing")
	testing.expect_value(t, f1, i64(2))

	// A nested sequence resolves the parent column through two dashes.
	nroot, nerr := parse("- - |\n    t\n", context.temp_allocator)
	if !testing.expectf(t, nerr == nil, "nested parse failed: %v", nerr) {
		return
	}
	nseq := items(nroot)
	if !testing.expect_value(t, len(nseq), 1) {
		free_all(context.temp_allocator)
		return
	}
	inner := items(nseq[0])
	if !testing.expect_value(t, len(inner), 1) {
		free_all(context.temp_allocator)
		return
	}
	iv, iok := as_string(inner[0])
	testing.expect(t, iok, "nested item missing")
	testing.expect_value(t, iv, "t\n")

	// An entry with no body at all is an empty scalar, not the string "|".
	eroot, eerr := parse("- |\n- x\n", context.temp_allocator)
	if !testing.expectf(t, eerr == nil, "empty parse failed: %v", eerr) {
		return
	}
	eseq := items(eroot)
	if !testing.expect_value(t, len(eseq), 2) {
		free_all(context.temp_allocator)
		return
	}
	ev, eok := as_string(eseq[0])
	testing.expect(t, eok, "empty item missing")
	testing.expect_value(t, ev, "")
	free_all(context.temp_allocator)
}

@(test)
test_bad_block_scalar_headers_error :: proc(t: ^testing.T) {
	// A block header is `|` or `>` with at most one chomping indicator and one
	// indentation indicator, and a plain scalar may not start with `|` or `>`.
	// Reading `- |x` as the scalar "|x", or `|+x` as `|+` with the trailing byte
	// dropped, would accept what is invalid YAML. All of these error, as they do
	// in PyYAML.
	srcs := []string{
		"- |x\n",
		"- |+x\n",
		"- >file\n",
		"- | x\n",
		"a: |x\n",
		"a: |+x\n",
		"a: >y\n",
		// Each indicator at most once: neither the last one given nor the two
		// digits read as one.
		"a: |-+\n  x\n",
		"a: >+-\n  x\n",
		"a: |12\n   x\n",
		"- |21\n   x\n",
	}
	for src in srcs {
		_, err := parse(src, context.temp_allocator)
		testing.expectf(t, err != nil, "%q: parsed, but it is not a block header YAML accepts", src)
	}
	free_all(context.temp_allocator)
}

@(test)
test_folded_scalar_blank_line_is_a_break :: proc(t: ^testing.T) {
	// Folding joins lines with a space, but a blank line between them is a
	// paragraph break. The scanner keeps blank lines so they reach the folder,
	// and folding them as spaces would double the separator.
	root, err := parse("a: >\n  one\n  two\n\n  three\n", context.temp_allocator)
	if !testing.expectf(t, err == nil, "parse failed: %v", err) {
		return
	}
	a, ok := as_string(get(root, "a"))
	testing.expect(t, ok, "a missing")
	testing.expect_value(t, a, "one two\nthree\n")
	free_all(context.temp_allocator)
}

@(test)
test_block_scalar_under_escaped_quote_key :: proc(t: ^testing.T) {
	// Deciding whether a line opens a block scalar runs the key through
	// find_key_colon, so a key holding an escaped quote exercises both that
	// and the verbatim body at once.
	root, err := parse("\"a\\\": b\": |\n  # content\n  x # tail\nc: 2\n", context.temp_allocator)
	if !testing.expectf(t, err == nil, "parse failed: %v", err) {
		return
	}
	v, ok := as_string(get(root, "a\": b"))
	testing.expect(t, ok, "key missing")
	testing.expect_value(t, v, "# content\nx # tail\n")
	c, cok := as_int(get(root, "c"))
	testing.expect(t, cok, "c missing")
	testing.expect_value(t, c, i64(2))
	free_all(context.temp_allocator)
}

@(test)
test_block_scalar_body_allows_tabs :: proc(t: ^testing.T) {
	// Indentation is spaces, but past it a tab is content like any other byte.
	// A tab straight after the indentation is the case to pin: the
	// document-wide tab check must not reject it, since the body is content.
	root, err := parse("a: |\n  \ty\nb: 2\n", context.temp_allocator)
	if !testing.expectf(t, err == nil, "parse failed: %v", err) {
		return
	}
	a, ok := as_string(get(root, "a"))
	testing.expect(t, ok, "a missing")
	testing.expect_value(t, a, "\ty\n")

	mid, merr := parse("a: |\n  x\ty\n", context.temp_allocator)
	if !testing.expectf(t, merr == nil, "parse failed: %v", merr) {
		return
	}
	m, mok := as_string(get(mid, "a"))
	testing.expect(t, mok, "a missing")
	testing.expect_value(t, m, "x\ty\n")
	free_all(context.temp_allocator)
}

// A block scalar row: the document, where its value sits (a top-level key, or
// with `key` empty an index into a top-level sequence) and what YAML 1.2.2
// reads there.
@(private = "file")
Block_Row :: struct {
	name:  string,
	doc:   string,
	key:   string,
	index: int,
	want:  string,
}

@(private = "file")
block_value :: proc(root: ^Node, row: Block_Row) -> (string, bool) {
	if row.key != "" {
		return as_string(get(root, row.key))
	}
	seq := items(root)
	if row.index >= len(seq) {
		return "", false
	}
	return as_string(seq[row.index])
}

/*
Block scalars read as YAML 1.2.2 section 8.1 reads them: chomping acts on line
breaks only (8.1.1.2), an indentation indicator sets the content's column
(8.1.1.1), and a folded block keeps the breaks around a more-indented line
(8.1.3, 6.5). The `spec_8_*` rows are the spec's own examples; the others are
#909's, with the value PyYAML 6.0.3 reads.
*/
@(test)
test_block_scalars_read_as_yaml_1_2 :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	SPEC_8_1 :: "- | # Empty header\n literal\n- >1 # Indentation indicator\n  folded\n- |+ # Chomping indicator\n keep\n\n- >1- # Both indicators\n  strip\n"
	SPEC_8_2 :: "- |\n detected\n- >\n \n  \n  # detected\n- |1\n  explicit\n- >\n \t\n detected\n"
	SPEC_8_4 :: "strip: |-\n  text\nclip: |\n  text\nkeep: |+\n  text\n"
	SPEC_8_5 :: " # Strip\n  # Comments:\nstrip: |-\n  # text\n  \n # Clip\n  # comments:\n\nclip: |\n  # text\n \n # Keep\n  # comments:\n\nkeep: |+\n  # text\n\n # Trail\n  # comments.\n"
	SPEC_8_6 :: "strip: >-\n\nclip: >\n\nkeep: |+\n\n"
	rows := []Block_Row {
		{name = "fold_clip", doc = "a: >\n  one\n  two\n", key = "a", want = "one two\n"},
		{name = "fold_keep", doc = "a: >+\n  one\n  two\n\n", key = "a", want = "one two\n\n"},
		{name = "lit_keep_trailing_blank", doc = "a: |+\n  one\n\nb: 2\n", key = "a", want = "one\n\n"},
		{name = "lit_clip_trailing_spaces", doc = "a: |\n  one  \n  two  \n", key = "a", want = "one  \ntwo  \n"},
		{name = "lit_strip_trailing_spaces", doc = "a: |-\n  two  \n", key = "a", want = "two  "},
		{name = "fold_more_indented", doc = "a: >\n  one\n    two\n  three\n", key = "a", want = "one\n  two\nthree\n"},
		{name = "indicator_then_chomp", doc = "a: |1-\n  x\n", key = "a", want = " x"},
		{name = "chomp_then_indicator", doc = "a: |-1\n  x\n", key = "a", want = " x"},
		{name = "spec_8_1 literal", doc = SPEC_8_1, index = 0, want = "literal\n"},
		{name = "spec_8_1 folded", doc = SPEC_8_1, index = 1, want = " folded\n"},
		{name = "spec_8_1 keep", doc = SPEC_8_1, index = 2, want = "keep\n\n"},
		{name = "spec_8_1 strip", doc = SPEC_8_1, index = 3, want = " strip"},
		{name = "spec_8_2 detected", doc = SPEC_8_2, index = 0, want = "detected\n"},
		{name = "spec_8_2 leading blanks", doc = SPEC_8_2, index = 1, want = "\n\n# detected\n"},
		{name = "spec_8_2 explicit", doc = SPEC_8_2, index = 2, want = " explicit\n"},
		{name = "spec_8_2 tab", doc = SPEC_8_2, index = 3, want = "\t\ndetected\n"},
		{name = "spec_8_4 strip", doc = SPEC_8_4, key = "strip", want = "text"},
		{name = "spec_8_4 clip", doc = SPEC_8_4, key = "clip", want = "text\n"},
		{name = "spec_8_4 keep", doc = SPEC_8_4, key = "keep", want = "text\n"},
		{name = "spec_8_5 strip", doc = SPEC_8_5, key = "strip", want = "# text"},
		{name = "spec_8_5 clip", doc = SPEC_8_5, key = "clip", want = "# text\n"},
		{name = "spec_8_5 keep", doc = SPEC_8_5, key = "keep", want = "# text\n\n"},
		{name = "spec_8_6 strip", doc = SPEC_8_6, key = "strip", want = ""},
		{name = "spec_8_6 clip", doc = SPEC_8_6, key = "clip", want = ""},
		{name = "spec_8_6 keep", doc = SPEC_8_6, key = "keep", want = "\n"},
		{name = "spec_8_7", doc = "a: |\n literal\n \ttext\n\n", key = "a", want = "literal\n\ttext\n"},
		{
			name = "spec_8_8",
			doc = "a: |\n \n  \n  literal\n   \n  \n  text\n\n # Comment\n",
			key = "a",
			want = "\n\nliteral\n \n\ntext\n",
		},
		{name = "spec_8_9", doc = "a: >\n folded\n text\n\n", key = "a", want = "folded text\n"},
		{
			name = "spec_8_10",
			doc = "a: >\n\n folded\n line\n\n next\n line\n   * bullet\n\n   * list\n   * lines\n\n last\n line\n\n# Comment\n",
			key = "a",
			want = "\nfolded line\nnext line\n  * bullet\n\n  * list\n  * lines\n\nlast line\n",
		},
		{name = "spec_8_21", doc = "literal: |2\n  value\n", key = "literal", want = "value\n"},
		{name = "eof_fold_clip", doc = "a: >\n  x", key = "a", want = "x"},
		{name = "eof_keep", doc = "a: |+\n  x", key = "a", want = "x"},
		{name = "eof_keep_spaces_line", doc = "a: |+\n  x\n  ", key = "a", want = "x\n"},
		{name = "eof_keep_empty_lines", doc = "a: |+\n  x\n \n ", key = "a", want = "x\n\n"},
		{name = "eof_keep_only_spaces", doc = "a: |+\n  ", key = "a", want = ""},
		{name = "eof_keep_only_an_empty_line", doc = "a: |+\n\n", key = "a", want = "\n"},
		// A lone CR is a line break (section 5.4), at the end of the input too.
		{name = "eof_cr_literal", doc = "a: |\n  x\r", key = "a", want = "x\n"},
		{name = "eof_cr_folded", doc = "a: >\r\n  x\r\n  y\r", key = "a", want = "x y\n"},
		{name = "eof_cr_keep", doc = "a: |+\n  x\r", key = "a", want = "x\n"},
		{name = "eof_cr_folded_keep", doc = "a: >+\n  x\r", key = "a", want = "x\n"},
		{name = "eof_cr_keep_spaces_line", doc = "a: |+\n  x\n  \r", key = "a", want = "x\n\n"},
		{name = "lone_cr_lines", doc = "a: |\r  x\r  y\r", key = "a", want = "x\ny\n"},
		{name = "lone_cr_in_a_body", doc = "a: |\n  x\r  y\n", key = "a", want = "x\ny\n"},
	}
	for row in rows {
		root, err := parse(row.doc, context.temp_allocator)
		if !testing.expectf(t, err == nil, "%s: %v", row.name, err) {
			continue
		}
		got, ok := block_value(root, row)
		testing.expectf(t, ok && got == row.want, "%s: read %q, YAML reads %q", row.name, got, row.want)
	}
}

// What YAML 1.2.2 refuses in a block scalar is refused here too, naming the
// line: a leading blank line deeper than the content (8.1.1.1, example 8.3), a
// content line short of the block's indentation (example 8.3), an indentation
// indicator out of [1-9], and a tab where the indentation is (6.1).
@(test)
test_invalid_block_scalars_are_refused :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	Row :: struct {
		name: string,
		doc:  string,
		line: int,
	}
	rows := []Row {
		{"spec_8_3 leading blank deeper", "- |\n  \n text\n", 2},
		{"spec_8_3 short line", "- >\n  text\n text\n", 3},
		{"spec_8_3 short of the indicator", "- |2\n text\n", 2},
		{"indicator 0", "a: |0\n  x\n", 1},
		{"indicator of two digits", "a: |10\n  x\n", 1},
		{"tab in the indentation", "a: |\n  x\n\t\n  y\nb: 2\n", 3},
		{"tab before the content is found", "a: |\n\t\n  y\n", 2},
	}
	for row in rows {
		_, err := parse(row.doc, context.temp_allocator)
		e, has := err.?
		if !testing.expectf(t, has, "%s: parsed, YAML refuses it", row.name) {
			continue
		}
		testing.expectf(t, e.line == row.line, "%s: refused at line %d (%s), want line %d", row.name, e.line, e.msg, row.line)
	}

	// A line of other white space is refused for what it is, not as a tab.
	_, err := parse("a: |\n  x\n\u00a0\nb: 1\n", context.temp_allocator)
	if e, has := err.?; testing.expect(t, has, "a no-break space line ending a block parsed") {
		testing.expectf(t, e.line == 3 && e.msg != TAB_INDENT_MSG, "refused at line %d as %q", e.line, e.msg)
	}
}

/*
A lone CR is a line break, as CR LF and LF are (YAML 1.2.2 section 5.4,
`b-break`), everywhere a line ends: between keys, in a sequence, after a
comment. Read as text, it would join two lines into one value.
*/
@(test)
test_a_lone_cr_is_a_line_break :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	root, err := parse("a: x # c\rb: 2\rc:\r- p\r- q\r", context.temp_allocator)
	if !testing.expectf(t, err == nil, "parse failed: %v", err) {
		return
	}
	a, aok := as_string(get(root, "a"))
	testing.expectf(t, aok && a == "x", "a: %q", a)
	b, bok := as_int(get(root, "b"))
	testing.expectf(t, bok && b == 2, "b: %v", b)
	c := items(get(root, "c"))
	testing.expectf(t, len(c) == 2, "c has %d entries, want 2", len(c))

	// A plain scalar does not run on to the next line, so a CR inside one is
	// the line it ends, refused like any line that is not `key: value`.
	_, perr := parse("a: x\ry\n", context.temp_allocator)
	if e, has := perr.?; testing.expect(t, has, "a CR inside a plain scalar was read as text") {
		testing.expect_value(t, e.line, 2)
	}
}

@(test)
test_folded_scalar_keeps_a_leading_blank :: proc(t: ^testing.T) {
	// A folded block that opens on a blank line keeps it, as the literal form
	// does. Only the space joining two lines needs a line before it.
	root, err := parse("a: >-\n\n  one\n  two\n", context.temp_allocator)
	if !testing.expectf(t, err == nil, "parse failed: %v", err) {
		return
	}
	a, ok := as_string(get(root, "a"))
	testing.expect(t, ok, "a missing")
	testing.expect_value(t, a, "\none two")

	lit, lerr := parse("a: |\n\n  one\n", context.temp_allocator)
	if !testing.expectf(t, lerr == nil, "parse failed: %v", lerr) {
		return
	}
	l, lok := as_string(get(lit, "a"))
	testing.expect(t, lok, "literal a missing")
	testing.expect_value(t, l, "\none\n")
	free_all(context.temp_allocator)
}

@(test)
test_block_scalar_line_endings_and_eof :: proc(t: ^testing.T) {
	// A CR LF is one line break, not a break and an empty line, and a body keeps
	// its trailing spaces where the rest of the document loses them.
	crlf, cerr := parse("a: |\r\n  x # k\r\nb: 2\r\n", context.temp_allocator)
	if !testing.expectf(t, cerr == nil, "parse failed: %v", cerr) {
		return
	}
	c, cok := as_string(get(crlf, "a"))
	testing.expect(t, cok, "a missing")
	testing.expect_value(t, c, "x # k\n")
	n, nok := as_int(get(crlf, "b"))
	testing.expect(t, nok, "b missing")
	testing.expect_value(t, n, i64(2))

	// A body that runs to the end of input without a closing newline has no
	// final line break for clip to keep (YAML 1.2.2 `b-chomped-last`).
	eof, eerr := parse("a: |\n  x # k", context.temp_allocator)
	if !testing.expectf(t, eerr == nil, "parse failed: %v", eerr) {
		return
	}
	e, eok := as_string(get(eof, "a"))
	testing.expect(t, eok, "a missing at EOF")
	testing.expect_value(t, e, "x # k")
	free_all(context.temp_allocator)
}

@(test)
test_block_scalar_under_sequence_entry :: proc(t: ^testing.T) {
	// The block's parent is the entry's content column, not the dash's own, so
	// a key aligned with `banner` has to close the scalar rather than join it.
	src := `
list:
  - name: one
    banner: |
      # inside
    other: two
`
	root, err := parse(src, context.temp_allocator)
	if !testing.expectf(t, err == nil, "parse failed: %v", err) {
		return
	}
	l := items(get(root, "list"))
	if !testing.expect_value(t, len(l), 1) {
		free_all(context.temp_allocator)
		return
	}
	banner, bok := as_string(get(l[0], "banner"))
	testing.expect(t, bok, "banner missing")
	testing.expect_value(t, banner, "# inside\n")
	other, ook := as_string(get(l[0], "other"))
	testing.expect(t, ook, "other missing")
	testing.expect_value(t, other, "two")
	free_all(context.temp_allocator)
}

@(test)
test_bad_mapping_line_reports_line_number :: proc(t: ^testing.T) {
	_, err := parse("a: 1\nb: 2\nthis is not a mapping\n", context.temp_allocator)
	e, has := err.?
	testing.expect(t, has, "expected an error")
	testing.expect_value(t, e.line, 3)
	free_all(context.temp_allocator)
}

@(test)
test_deep_flow_nesting_rejected :: proc(t: ^testing.T) {
	// Deeply nested flow collections must produce an error, not a stack
	// overflow. MAX_DEPTH + 1 open brackets is enough to trigger it.
	b := strings.builder_make(context.temp_allocator)
	strings.write_string(&b, "a: ")
	for _ in 0 ..< MAX_DEPTH + 1 {
		strings.write_byte(&b, '[')
	}
	for _ in 0 ..< MAX_DEPTH + 1 {
		strings.write_byte(&b, ']')
	}
	strings.write_byte(&b, '\n')
	_, err := parse(strings.to_string(b), context.temp_allocator)
	testing.expect(t, err != nil, "deeply nested flow should be rejected")
	if e, has := err.?; has {
		testing.expect_value(t, e.msg, "too deeply nested")
	}
	free_all(context.temp_allocator)
}

@(test)
test_deep_block_nesting_rejected :: proc(t: ^testing.T) {
	// Deeply nested block structures must produce an error, not a stack
	// overflow. Each line indented one more than the last gives O(N) depth.
	b := strings.builder_make(context.temp_allocator)
	for i in 0 ..< MAX_DEPTH + 1 {
		for _ in 0 ..< i * 2 {
			strings.write_byte(&b, ' ')
		}
		strings.write_string(&b, fmt.tprintf("k%d:\n", i))
	}
	// Write a final scalar value at the deepest level.
	for _ in 0 ..< (MAX_DEPTH + 1) * 2 {
		strings.write_byte(&b, ' ')
	}
	strings.write_string(&b, "val\n")
	_, err := parse(strings.to_string(b), context.temp_allocator)
	testing.expect(t, err != nil, "deeply nested block should be rejected")
	if e, has := err.?; has {
		testing.expect_value(t, e.msg, "too deeply nested")
	}
	free_all(context.temp_allocator)
}

/*
A key written twice in one mapping is refused rather than the last one winning.

Kept, the first is thrown away with nothing to say so: a second `rebind:` block
added lower down a config file, or `enabled: true` followed by `enabled: false`,
leaves a setting the operator can see in the file doing nothing.
*/
@(test)
test_duplicate_keys_are_refused :: proc(t: ^testing.T) {
	for c in ([][2]string {
			{"rebind:\n  enabled: true\nrebind:\n  allow_loopback: true\n", "duplicate key \"rebind\""},
			{"rebind:\n  enabled: true\n  enabled: false\n", "duplicate key \"enabled\""},
			{"- name: a\n  name: b\n", "duplicate key \"name\""},
			{"x: {a: 1, a: 2}\n", "duplicate key \"a\""},
			// Document markers are skipped, so a second document repeating a
			// section is the same mapping naming it twice.
			{"rebind:\n  enabled: true\n---\nrebind:\n  enabled: false\n", "duplicate key \"rebind\""},
		}) {
		_, err := parse(c[0], context.temp_allocator)
		e, has := err.?
		testing.expectf(t, has && strings.contains(e.msg, c[1]), "%q: %v", c[0], err)
	}
	free_all(context.temp_allocator)
}

/*
YAML 1.2.2 section 7.3.3 (ns-plain-first): a plain scalar may not start with a
c-indicator, and `-`, `?` and `:` only when a non-space follows. A conforming
parser reads `&f x` as an anchor and `*.lan` as an alias, so taking either as
text would give the file a meaning no other YAML reader gives it.
*/
@(test)
test_a_plain_scalar_may_not_start_with_an_indicator :: proc(t: ^testing.T) {
	for c in ([]struct {
			src:  string,
			line: int,
		} {
			{"log:\n  file: &f /tmp/x.log\n", 2},
			{"rewrites:\n  - domain: *.lan\n", 2},
			{"a: !!str x\n", 1},
			{"a: %x\n", 1},
			{"a: @x\n", 1},
			{"a: `x\n", 1},
			{"a: ,x\n", 1},
			{"a: ]x\n", 1},
			{"a: }x\n", 1},
			{"a: \"\n", 1},
			{"a: '\n", 1},
			{"a: ? x\n", 1},
			{"a: ?\n", 1},
			{"a: :\n", 1},
			{"a: - x\n", 1},
			{"a: -\n", 1},
			{"- *x\n", 1},
			{"&a key: v\n", 1},
			{"? key: v\n", 1},
			{"a: [1, *x]\n", 1},
			{"a: [|x]\n", 1},
			{"a: [#x]\n", 1},
			{"a: [-[x]]\n", 1},
			{"a: {k: &x v}\n", 1},
			{"a: {!t k: v}\n", 1},
			{"a: |x\n", 1},
			{"- >x\n", 1},
			{"a: b: c\n", 1},
			{"a: x:\ty\n", 1},
			{"a: x:\n", 1},
			{"a: [x: y]\n", 1},
			{"a: [fe80::]\n", 1},
			{"a: {k: v w: z}\n", 1},
			{"a: [a[b]]\n", 1},
			{"a: {k: v[x]}\n", 1},
			{"a: -\tx\n", 1},
		}) {
		_, err := parse(c.src, context.temp_allocator)
		e, has := err.?
		// "quote it" or "quote a value", not the "quoted" of a generic message.
		testing.expectf(t, has && e.line == c.line && strings.contains(e.msg, "quote ") && !strings.contains(e.msg, "malformed"), "%q: %v", c.src, err)
	}
	// Each 7.3.3 rule names itself, so `fd00::` says what to fix.
	for c in ([][2]string{{"a: fd00::\n", "end in"}, {"a: b: c\n", "hold `: `"}, {"a: [a[b]]\n", "bracket"}}) {
		_, err := parse(c[0], context.temp_allocator)
		e, has := err.?
		testing.expectf(t, has && strings.contains(e.msg, c[1]), "%q: %v", c[0], err)
	}
	// A quote left unescaped inside a quoted scalar ends it, and a `,` that
	// separates nothing is no more YAML than one that starts a plain scalar;
	// two entries need one between them.
	for src in ([]string{"a: \"x\" \"y\"\n", "a: 'x' 'y'\n", "a: '''\n", "a: [\"x\" \"y\"]\n", "a: {k: 'x' 'y'}\n", "a: [,x]\n", "a: [x,,y]\n", "a: [ ,]\n", "a: {, k: v}\n", "a: [x,\t,y]\n", "a: [[a] [b]]\n"}) {
		_, err := parse(src, context.temp_allocator)
		testing.expectf(t, err != nil, "%q parsed", src)
	}
	// A trailing `,` is.
	trail, terr := parse("a: [x, ]\nb: {k: v,}\n", context.temp_allocator)
	testing.expectf(t, terr == nil && len(items(at(trail, "a"))) == 1 && len(keys(at(trail, "b"))) == 1, "trailing comma: %v", terr)
	// Each indicator is fine quoted, inside a scalar, and where 7.3.3 lets
	// `-`, `?` and `:` lead.
	root, err := parse("a: \"*.lan\"\nb: '&f'\nc: x*y&z!\nd: -1\ne: ?x\nf: :x\ng: [-1, ?x, \"!t\"]\nh: -[x]\n", context.temp_allocator)
	if !testing.expectf(t, err == nil, "parse failed: %v", err) {
		return
	}
	for want in ([][2]string{{"a", "*.lan"}, {"b", "&f"}, {"c", "x*y&z!"}, {"d", "-1"}, {"e", "?x"}, {"f", ":x"}, {"h", "-[x]"}}) {
		v, ok := as_string(at(root, want[0]))
		testing.expectf(t, ok && v == want[1], "%s: %q (%v)", want[0], v, ok)
	}
	// A `:` with no space after it is text, a key may end in one, and a
	// doubled or escaped quote stays inside its scalar.
	more, merr := parse("a:: v\nb: 12:30\nc: [fe80::1, \"::\"]\nd: 'it''s'\ne: \"say \\\"hi\\\"\"\n", context.temp_allocator)
	if !testing.expectf(t, merr == nil, "parse failed: %v", merr) {
		return
	}
	for want in ([][2]string{{"a:", "v"}, {"b", "12:30"}, {"d", "it's"}, {"e", "say \"hi\""}}) {
		v, ok := as_string(at(more, want[0]))
		testing.expectf(t, ok && v == want[1], "%s: %q (%v)", want[0], v, ok)
	}
	c, cok := as_string_list(at(more, "c"), context.temp_allocator)
	testing.expectf(t, cok && len(c) == 2 && c[0] == "fe80::1" && c[1] == "::", "c: %v", c)
	// A quote inside a plain scalar is text, and hides neither a comment, a
	// key's `: ` nor a flow `,` behind it (YAML 1.2.2 sections 7.3.1-7.3.3).
	// A quote after `:` and a tab, or after a flow `,`, opens one, `''` does
	// not close it, and a stray closer leaves the depth at zero.
	mid, mderr := parse("a: don't # c\nb: 5\" # c\nc: [x'y, z]\ndon't: x\ne: x 'y # c\nf: x - 'y # c'\ng:\t'x # y'\nh: [x, 'y # z']\ni: 'it''s # x'\nj]: v\n", context.temp_allocator)
	if !testing.expectf(t, mderr == nil, "parse failed: %v", mderr) {
		return
	}
	hl, hok := as_string_list(at(mid, "h"), context.temp_allocator)
	testing.expectf(t, hok && len(hl) == 2 && hl[1] == "y # z", "h: %v", hl)
	for want in ([][2]string{{"a", "don't"}, {"b", "5\""}, {"don't", "x"}, {"e", "x 'y"}, {"f", "x - 'y"}, {"g", "x # y"}, {"i", "it's # x"}, {"j]", "v"}}) {
		v, ok := as_string(at(mid, want[0]))
		testing.expectf(t, ok && v == want[1], "%s: %q (%v)", want[0], v, ok)
	}
	mc, mcok := as_string_list(at(mid, "c"), context.temp_allocator)
	testing.expectf(t, mcok && len(mc) == 2 && mc[0] == "x'y" && mc[1] == "z", "c: %v", mc)
	seq, serr := parse("- 'a # b'\n- [\"x, y\", z]\n", context.temp_allocator)
	testing.expectf(t, serr == nil && len(items(seq)) == 2, "quoted entries: %v", serr)
	if serr == nil && len(items(seq)) == 2 {
		v, ok := as_string(items(seq)[0])
		testing.expectf(t, ok && v == "a # b", "entry: %q (%v)", v, ok)
		testing.expect_value(t, len(items(items(seq)[1])), 2)
	}
	g, gok := as_string_list(at(root, "g"), context.temp_allocator)
	testing.expectf(t, gok && len(g) == 3 && g[0] == "-1" && g[1] == "?x" && g[2] == "!t", "g: %v", g)
	free_all(context.temp_allocator)
}

/*
`\xNN` is the code point U+00NN (YAML 1.2 section 5.7), written as UTF-8 like
`\uNNNN`, and both take hex digits only: no sign, no digit separator, and no
surrogate half, which is not a character.
*/
@(test)
test_hex_escapes_are_code_points_of_hex_digits :: proc(t: ^testing.T) {
	root, err := parse("a: \"caf\\xe9\"\nb: \"\\u00e9\\x41\"\nc: \"\\U0001F600\"\n", context.temp_allocator)
	if testing.expectf(t, err == nil, "parse failed: %v", err) {
		a, a_ok := as_string(get(root, "a"))
		testing.expectf(t, a_ok && a == "café", "a read as %q (%v)", a, a_ok)
		b, b_ok := as_string(get(root, "b"))
		testing.expectf(t, b_ok && b == "éA", "b read as %q (%v)", b, b_ok)
		c, c_ok := as_string(get(root, "c"))
		testing.expectf(t, c_ok && c == "\U0001F600", "c read as %q (%v)", c, c_ok)
	}
	free_all(context.temp_allocator)

	// The single-character escapes of section 5.7 beside them.
	named, nerr := parse("a: \"\\a\\b\\e\\f\\v\\ \\\t\\N\\_\\L\\P\"\n", context.temp_allocator)
	if testing.expectf(t, nerr == nil, "parse failed: %v", nerr) {
		a, ok := as_string(get(named, "a"))
		testing.expectf(t, ok && a == "\a\b\e\f\v \t\u0085\u00a0\u2028\u2029", "a read as %q (%v)", a, ok)
	}
	free_all(context.temp_allocator)

	refused := []string{
		"a: \"\\x+1\"\n",
		"a: \"\\x_4\"\n",
		"a: \"\\u+041\"\n",
		"a: \"\\u0_41\"\n",
		"a: \"\\ud800\"\n",
		"a: \"\\x4\"\n",
		"a: \"\\U00110000\"\n",
		"a: \"\\UFFFFFFFF\"\n",
		"a: \"\\U0000d800\"\n",
	}
	for src in refused {
		_, rerr := parse(src, context.temp_allocator)
		testing.expectf(t, rerr != nil, "%q was accepted", src)
		free_all(context.temp_allocator)
	}
}

/*
YAML 1.2.2 section 10.3.2, the core schema: a boolean is `true`, `True`,
`TRUE`, `false`, `False` or `FALSE`, and an integer `[-+]? [0-9]+`, `0o [0-7]+`
or `0x [0-9a-fA-F]+`, plain. YAML 1.1's forms and anything quoted are strings.
*/
@(test)
test_booleans_and_integers_are_yaml_1_2_core :: proc(t: ^testing.T) {
	Bool_Case :: struct {
		src:  string,
		want: bool,
		ok:   bool,
	}
	for c in ([]Bool_Case {
			{"true", true, true},
			{"True", true, true},
			{"TRUE", true, true},
			{"false", false, true},
			{"False", false, true},
			{"FALSE", false, true},
			{"tRUE", false, false},
			{"yes", false, false},
			{"no", false, false},
			{"on", false, false},
			{"off", false, false},
			{"y", false, false},
			{"n", false, false},
			{"\"true\"", false, false},
			{"'false'", false, false},
		}) {
		doc, err := parse(strings.concatenate({"k: ", c.src, "\n"}, context.temp_allocator), context.temp_allocator)
		if !testing.expectf(t, err == nil, "%s: %v", c.src, err) {
			continue
		}
		v, ok := as_bool(get(doc, "k"))
		testing.expectf(t, ok == c.ok && v == c.want, "%s read as %v (%v), want %v (%v)", c.src, v, ok, c.want, c.ok)
	}

	Int_Case :: struct {
		src:  string,
		want: i64,
		ok:   bool,
	}
	for c in ([]Int_Case {
			{"38053", 38053, true},
			{"+5", 5, true},
			{"-7", -7, true},
			{"007", 7, true},
			{"0x12c", 300, true},
			{"0x12C", 300, true},
			{"0o454", 300, true},
			{"3_8053", 0, false},
			{"0b101", 0, false},
			{"+0x35", 0, false},
			{"-0o7", 0, false},
			{"0X12c", 0, false},
			{"0O454", 0, false},
			{"\"53\"", 0, false},
			{"'0x35'", 0, false},
			{"0x", 0, false},
			{"+", 0, false},
			{"9223372036854775807", max(i64), true},
			{"-9223372036854775808", min(i64), true},
			{"9223372036854775808", 0, false},
		}) {
		doc, err := parse(strings.concatenate({"k: ", c.src, "\n"}, context.temp_allocator), context.temp_allocator)
		if !testing.expectf(t, err == nil, "%s: %v", c.src, err) {
			continue
		}
		v, ok := as_int(get(doc, "k"))
		testing.expectf(t, ok == c.ok && v == c.want, "%s read as %d (%v), want %d (%v)", c.src, v, ok, c.want, c.ok)
	}
	free_all(context.temp_allocator)
}

/*
YAML 1.2.2 section 9.1.1: a document may open with a byte order mark, which is
not content, so a file an editor saved with one reads as the same mapping. A
BOM anywhere else is content still.
*/
@(test)
test_a_leading_byte_order_mark_is_not_content :: proc(t: ^testing.T) {
	doc, err := parse(BYTE_ORDER_MARK + "listeners:\n  port: 53\n", context.temp_allocator)
	if testing.expectf(t, err == nil, "a BOM-led document was refused: %v", err) {
		port, ok := as_int(get(get(doc, "listeners"), "port"))
		testing.expectf(t, ok && port == 53, "listeners.port read as %d (%v) behind a BOM", port, ok)
	}
	// Each document may open with one, as files run together with `cat` do.
	joined, jerr := parse("a: 1\n---\n" + BYTE_ORDER_MARK + "b: 2\n", context.temp_allocator)
	if testing.expectf(t, jerr == nil, "a BOM after a document marker was refused: %v", jerr) {
		b, ok := as_int(get(joined, "b"))
		testing.expectf(t, ok && b == 2, "b read as %d (%v) behind a BOM after ---", b, ok)
	}
	// Or ahead of the `---`, as a file saved with one and run on behind another
	// with `cat` has it.
	catted, cerr := parse("a: 1\n" + BYTE_ORDER_MARK + "---\nk: 1\n", context.temp_allocator)
	if testing.expectf(t, cerr == nil, "a BOM ahead of a document marker was refused: %v", cerr) {
		k, ok := as_int(get(catted, "k"))
		testing.expectf(t, ok && k == 1, "k read as %d (%v) after a BOM-led ---", k, ok)
	}
	// After a comment it is content: 9.1.1 puts the BOM ahead of the comments.
	commented, comerr := parse("# c\n" + BYTE_ORDER_MARK + "b: 2\n", context.temp_allocator)
	if testing.expectf(t, comerr == nil, "a BOM after a comment was refused: %v", comerr) {
		_, plain_b := as_int(get(commented, "b"))
		testing.expect(t, !plain_b, "a BOM after a comment was taken out")
		kept, has_kept := as_int(get(commented, BYTE_ORDER_MARK + "b"))
		testing.expectf(t, has_kept && kept == 2, "the key with the BOM read as %d (%v)", kept, has_kept)
	}
	inner, ierr := parse("k: " + BYTE_ORDER_MARK + "v\n", context.temp_allocator)
	if testing.expectf(t, ierr == nil, "a BOM in a value was refused: %v", ierr) {
		v, ok := as_string(get(inner, "k"))
		testing.expectf(t, ok && v == BYTE_ORDER_MARK + "v", "a BOM inside a value was taken out: %q", v)
	}
	free_all(context.temp_allocator)
}
