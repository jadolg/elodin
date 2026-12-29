#!/usr/bin/env python3
"""Each lint rule fires on what it names and stays quiet on what it allows."""
# Run by `mise run check`.
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lint  # noqa: E402

PROD, TEST, HTTP = "src/dns/x.odin", "src/dns/x_test.odin", "src/h2/x.odin"

# (rules, path, line, rule expected to fire or None)
LINES = [
    (lint.ADDED, TEST, 'reply := test_reply(n, .A, a_record(n, {192, 0, 2, 7}, 300))', "positional-ttl"),
    (lint.ADDED, TEST, 'answer := cname_record(n, target, ttl)', "positional-ttl"),
    (lint.ADDED, TEST, 'reply := test_reply(n, .A, a_record(n, {192, 0, 2, 7}, ttl = 300))', None),
    (lint.ADDED, TEST, 'reply := test_reply(n, .A, a_record(n, addr))', None),
    (lint.ADDED, TEST, 'r := cname_record(n, target)', None),
    (lint.ADDED, TEST, 'x := a_record(fmt.tprintf("%s.example.", n), {192, 0, 2, 1}, 300)', "positional-ttl"),
    (lint.ADDED, TEST, 'x := a_record(n, addr_of(i), 300)', "positional-ttl"),
    (lint.ADDED, TEST, 'x := cname_record(name_at(i), target, 300)', "positional-ttl"),
    (lint.ADDED, TEST, 'x := cname_record(name_at(i), target, ttl = 300)', None),
    (lint.ADDED, TEST, 'x := a_record(fmt.tprintf("%s.example.", n), {192, 0, 2, 1})', None),
    (lint.TREE, PROD, 'if strings.equal_fold(a, "DS") {', "equal-fold"),
    (lint.ADDED, "src/server/x.odin", 'data := [2]u8{u8(value >> 8), u8(value)}', "be16-by-hand"),
    (lint.ADDED, "src/server/x.odin", 'framed[0] = u8(len(response) >> 8)', "be16-by-hand"),
    (lint.ADDED, TEST, 'n := int(b[0]) << 8 | int(b[1])', "be16-by-hand"),
    (lint.ADDED, PROD, 'if u16(data[i]) << 8 | u16(data[i + 1]) == tag {', "be16-by-hand"),
    (lint.ADDED, "src/dns/util.odin", 'return u16(msg[at]) << 8 | u16(msg[at + 1])', None),
    (lint.ADDED, PROD, 'dns.put_be16(data[:], 0, value)', None),
    (lint.ADDED, PROD, 'flags := u8(f >> 4)', None),
    (lint.ADDED, PROD, 'out[at], out[at + 1] = u8(len(msg) >> 8), u8(len(msg))', "be16-by-hand"),
    (lint.ADDED, "src/server/x.odin", 'out[0], out[1], out[2] = u8(length >> 16), u8(length >> 8), u8(length)', None),
    (lint.ADDED, "src/server/x.odin", 'out[0], out[1], out[2], out[3] = u8(v >> 24), u8(v >> 16), u8(v >> 8), u8(v)', None),
    (lint.ADDED, PROD, 'x := u8(a) + f(b >> 8)', None),
    (lint.ADDED, "src/server/x.odin", 'h.length = int(buf[0]) << 16 | int(buf[1]) << 8 | int(buf[2])', None),
    (lint.ADDED, "src/server/x.odin", 'v := int(b[0]) << 24 | int(b[1]) << 16 | int(b[2]) << 8 | int(b[3])', None),
    (lint.ADDED, "src/server/x.odin", 'out[0], out[1], out[2] = u8(n >> 16),u8(n >> 8), u8(n)', None),
    (lint.ADDED, "src/server/x.odin", 'out[2 * i] = u8(x >> 8)', "be16-by-hand"),
    (lint.ADDED, "src/server/x.odin", 'buf[p^] = u8(v >> 8)', "be16-by-hand"),
    (lint.ADDED, "src/upstream/x.odin", 'length := (int(prefix[0]) << 8) | int(prefix[1])', "be16-by-hand"),
    (lint.ADDED, "src/upstream/x.odin", 'length := int(prefix[0]) << 8 + int(prefix[1])', "be16-by-hand"),
    (lint.ADDED, "src/server/x.odin", 'x := u8(v >> 8), u8(v) // not >> 16', "be16-by-hand"),
    (lint.ADDED, TEST, 'answers[i] = a_record(name, {10, 0, u8(i >> 8), u8(i)})', None),
    (lint.ADDED, "src/itest/x.odin", 'answers[i] = {name = n, data = dns.Rdata_A{addr = {10, 0, u8(i >> 8), u8(i)}}}', None),
    (lint.ADDED, "src/tlsx/x.odin", 'data := [2]u8{u8(value >> 8), u8(value)}', None),
    (lint.ADDED, PROD, 'hdr[0] = u8(a >> 4) | u8(b >> 8)', None),
    (lint.ADDED, PROD, 'b[2] = u8(v >> 8)', None),
    (lint.ADDED, PROD, 'frame[0] = u8(length >> 8)  // the high byte', "be16-by-hand"),
    (lint.ADDED, PROD, 'payload[at] = u8(code >> 8)', "be16-by-hand"),
    (lint.ADDED, "src/server/x.odin", "if resp[3] & 0x0f != u8(dns.Rcode.NX_Domain) {", "header-flags-by-hand"),
    (lint.ADDED, "src/server/x.odin", "out[2] |= 0x02", "header-flags-by-hand"),
    (lint.ADDED, TEST, "wire[3] &~= 0x20", "header-flags-by-hand"),
    (lint.ADDED, "src/dns/decode.odin", "return len(msg) > 2 && msg[2] & 0x80 != 0", None),
    (lint.ADDED, PROD, "nat64 := addr[2] == 0xff && addr[3] == 0x9b", None),
    (lint.ADDED, PROD, "flags.tc = true", None),
    (lint.ADDED, "src/server/x.odin", "wire[3] = (wire[3] | 0x80) &~ 0x40", "header-flags-by-hand"),
    (lint.ADDED, "src/server/x.odin", "if resp[3] & 15 == 3 {", "header-flags-by-hand"),
    (lint.ADDED, "src/netx/x.odin", "if addr[3] & 0x80 != 0 {", None),
    (lint.ADDED, "src/server/x.odin", "if st.resp[3] & 0x0f != u8(dns.Rcode.NX_Domain) {", "header-flags-by-hand"),
    (lint.ADDED, "src/server/x.odin", "ctx.wire[2] |= 0x02", "header-flags-by-hand"),
    (lint.ADDED, "src/server/x.odin", "x := 0x0f & resp[3]", "header-flags-by-hand"),
    (lint.ADDED, "src/server/x.odin", "if src_addr[3] & 0x80 != 0 {", None),
    (lint.ADDED, "src/server/x.odin", "if p.octets[2] & 0x80 != 0 {", None),
    (lint.ADDED, "src/netx/x.odin", "n := x[2] | 1", None),
    (lint.ADDED, PROD, "ok := a[2] && b[3]", None),
    (lint.TREE, TEST, 'testing.expect(t, strings.equal_fold(a, b))', None),
    (lint.TREE, HTTP, "v := strings.trim_space(raw)", "trim-space-http"),
    (lint.TREE, "src/yaml/x.odin", "v := strings.trim_space(raw)", None),
    (lint.TREE, PROD, 'n, ok := strconv.parse_uint(s)', "strconv-int"),
    (lint.TREE, "src/metrics/x.odin", 'n, ok := strconv.parse_u64(s)', None),
    (lint.TREE, PROD, 'v, ok := strconv.parse_f64(s)', None),
    (lint.TREE, PROD, 'n, ok := strconv.parse_i64_of_base(s, 10)', "strconv-int"),
    (lint.TREE, PROD, 'n, ok := strconv.parse_u64_maybe_prefixed(s)', "strconv-int"),
    (lint.TREE, PROD, 'n := strconv.atoi(s)', "strconv-int"),
    (lint.TREE, PROD, 'switch strings.to_lower(s, a) {', "case-map"),
    (lint.TREE, PROD, 'import "elodin:testkit"', "testkit-import"),
    (lint.SHELL, "scripts/x.sh", "if curl -fsS \"$url\" | grep -q '^elodin_'; then", "pipe-grep-q"),
    (lint.SHELL, "scripts/x.sh", "until docker logs \"$name\" 2>&1 | grep -qE \"$2\"; do", "pipe-grep-q"),
    (lint.SHELL, "scripts/x.sh", "cmd | grep --quiet x", "pipe-grep-q"),
    (lint.SHELL, "scripts/x.sh", "if grep -q '^elodin_' <<<\"$metrics\"; then", None),
    (lint.SHELL, "scripts/x.sh", "cmd | grep -c x", None),
    (lint.SHELL, "scripts/x.sh", "cmd | grep -E -q x", "pipe-grep-q"),
    (lint.SHELL, "scripts/x.sh", "cmd | grep -m1 x", "pipe-grep-q"),
    (lint.SHELL, "scripts/x.sh", "cmd |& grep -q x", "pipe-grep-q"),
    (lint.SHELL, "scripts/x.sh", "cmd | egrep -q x", "pipe-grep-q"),
    (lint.SHELL, "scripts/x.sh", "  # never: cmd | grep -q x", None),
    (lint.SHELL, "scripts/x.sh", "cmd | grep -E x | wc -l", None),
    (lint.SHELL, "scripts/x.sh", "if grep -q a <<<\"$h\" || grep -q b <<<\"$d\"; then", None),
    (lint.TREE, TEST, 'if err == .Timeout || err == .Would_Block {', "timed-out"),
    (lint.TREE, PROD, 'return e == .Would_Block || e == .Timeout', "timed-out"),
    (lint.TREE, "src/netx/addr.odin", 'return err == .Timeout || err == .Would_Block', None),
    (lint.TREE, "src/upstream/x_test.odin", 'u, err := net.make_bound_udp_socket(a, port)', "bound-udp"),
    (lint.TREE, "src/server/x.odin", 'probe, err := net.make_bound_udp_socket(a, 0) // probe', "bound-udp"),
    (lint.TREE, "src/upstream/pipeline.odin", '_ = net.set_option(c.stream.socket, .Receive_Timeout, left)', "stream-wait"),
    (lint.TREE, "src/upstream/doh.odin", 'tlsx.set_write_timeout(s.tls, left)', "stream-wait"),
    (lint.TREE, "src/upstream/http.odin", '_ = net.set_option(s.socket, .Send_Timeout, wait)', "stream-wait"),
    (lint.TREE, "src/upstream/http.odin", 'tlsx.set_read_timeout(s.tls, wait)', "stream-wait"),
    (lint.TREE, "src/upstream/h2client.odin", 'tlsx.set_timeouts(stream.tls, d, d)', "stream-wait"),
    (lint.TREE, "src/upstream/doh.odin", 'set_socket_timeouts(socket, d)', "stream-wait"),
    (lint.TREE, "src/upstream/pipeline.odin", 'loop.cond_wait_until(&u.conn_cond, &u.mu, time.tick_add(time.tick_now(), remaining))', "dial-wait"),
    (lint.TREE, "src/upstream/h2client.odin", 'loop.cond_wait_until(&u.conn_cond, &u.mu, deadline)', "dial-wait"),
    (lint.TREE, "src/upstream/pipeline.odin", '_ = loop.cond_wait_until(&w.cond, &c.mu, w.deadline)', None),
    (lint.TREE, "src/upstream/h2client.odin", '_ = loop.cond_wait_until(&h.u.conn_cond, &h.u.mu, deadline)', "dial-wait"),
    (lint.TREE, "src/upstream/h2client.odin", 'loop.cond_broadcast(&u.conn_cond)', None),
    (lint.TREE, "src/upstream/dial.odin", 'set_socket_timeouts :: proc(socket: net.Any_Socket, timeout: time.Duration) {', None),
    (lint.TREE, "src/upstream/x_test.odin", 'set_or_fail(t, listener, .Receive_Timeout, d)', None),
    (lint.TREE, "src/server/x.odin", 'tlsx.set_read_timeout(conn, d)', None),
    (lint.TREE, TEST, 'dry := mem.Allocator{procedure = testkit.fail_nth_proc, data = &f}', "fail-nth-by-hand"),
    (lint.TREE, TEST, 'dry := mem.Allocator{testkit.fail_nth_proc, &f}', "fail-nth-by-hand"),
    (lint.TREE, TEST, 'dry := testkit.fail_nth(&f)', None),
    (lint.TREE, "src/dns/x_test.odin", 'one := mem.Allocator{procedure = fail_nth_proc, data = &f}', None),
    (lint.TREE, "src/netx/udp.odin", 'socket, err := net.make_bound_udp_socket(address, port)', None),
    (lint.TREE, "src/server/x.odin", 'u, err := netx.bound_udp_socket(a, port)', None),
    (lint.TREE, "src/server/x.odin", 'u, err := net.make_bound_udp_socket(a, port) // lint:allow a reason', None),
    (lint.TREE, PROD, 'if err == .Timeout {', None),
    (lint.TREE, PROD, 'import tk "elodin:testkit"', "testkit-import"),
    (lint.TREE, TEST, 'import "elodin:testkit"', None),
    (lint.TREE, PROD, 'import tk "../testkit"', "testkit-import"),
    (lint.TREE, PROD, "// see resolver.odin:12", "line-number"),
    (lint.TREE, PROD, "/* see resolver.odin:12 */", "line-number"),
    (lint.TREE, PROD, 'switch strings.to_lower(s, a) { // lint:allow names are ASCII', None),
    (lint.TREE, PROD, 'switch strings.to_lower(s, a) { // lint:allow', "case-map"),
    (lint.ADDED, TEST, "l, err := net.listen_tcp(net.Endpoint{address = net.IP4_Loopback, port = 0})", "loopback-listener"),
    (lint.ADDED, "src/testkit/testkit_test.odin", "l, err := net.listen_tcp(net.Endpoint{address = net.IP4_Loopback, port = 0})", None),
    (lint.ADDED, PROD, "l, err := net.listen_tcp(net.Endpoint{address = net.IP4_Loopback, port = 0})", None),
    (lint.ADDED, TEST, "x, _ := f()", "discard"),
    (lint.ADDED, TEST, "_ = f()", "discard"),
    (lint.ADDED, PROD, "_ = f()", None),
    (lint.ADDED, TEST, "for _, v in xs {", None),
    (lint.ADDED, TEST, "time.sleep(time.Millisecond)", "sleep"),
    (lint.ADDED, "src/testkit/x.odin", "x, _ := f()", "discard"),
    (lint.ADDED, TEST, "start := time.now()", "wall-clock"),
    (lint.ADDED, TEST, "n, ok := strconv.parse_int(s)", "strconv-int-test"),
    (lint.ADDED, "src/itest/x.odin", "n := strconv.atoi(s)", "strconv-int-test"),
    (lint.ADDED, TEST, "v, ok := strconv.parse_f64(s)", None),
    (lint.ADDED, TEST, "// `strconv.parse_int` would take a sign", None),
    (lint.ADDED, PROD, "// the fix makes this hold", "narration"),
    (lint.ADDED, PROD, "// it holds no longer than max_ttl", None),
    (lint.ADDED, TEST, "// a reader, since there is now one per socket", "narration"),
    (lint.ADDED, TEST, "// the same bytes as before", None),
    (lint.ADDED, TEST, "// the shape of the finding", "narration"),
    (lint.ADDED, PROD, "// there is no finding", None),
]

SOURCES = [
    ('testing.expect(t, ok, "got %v")\n', True),
    ('testing.expect(t, ok, "got %v") // note\n', True),
    ('testing.expect(\n\tt,\n\tok,\n\t"got %d",\n)\n', True),
    ('testing.expect(t, !os.exists(fmt.tprintf("%s.tmp", p)), "left behind")\n', False),
    ('testing.expect(t, f(")", "%"), "plain")\n', False),
    ('testing.expect(t, ok, "100\\" done")\n', False),
    ('testing.expect(t, ok, "a \\") b %v")\n', True),
    ('testing.expectf(t, ok, "got %v", x)\n', False),
    ('// call testing.expect() here\n', False),
    ('// testing.expect(t, ok, "got %v")\n', False),
    ('testing.expect()\n', False),
    ("testing.expect(t, c == '(', \"got %v\")\n", True),
    ("testing.expect(t, c == '\\'', \"got %v\")\n", True),
    ('testing.expect(t, ok, "got %v") // lint:allow a literal percent\n', False),
]

failures = []
for rules, path, line, want in LINES:
    hits = []
    lint.check(rules, path, 1, line, hits)
    got = hits[0].split(": ")[1] if hits else None
    if got != want:
        failures.append(f"{path}: {line!r}: got {got}, want {want}")
for source, want in SOURCES:
    hits = []
    lint.expect_formats(TEST, source, hits)
    if bool(hits) != want:
        failures.append(f"expect-format on {source!r}: got {bool(hits)}, want {want}")

# (path, source, quoted-format expected)
QUOTED = [
    (PROD, 'logx.warnf("rule %q adds nothing", rule)\n', True),
    (PROD, 'logx.warnf("rule %q adds nothing", quote.Quoted(rule))\n', False),
    (PROD, 'errorf(l, "%s: %q is not %d", path, quote.Quoted(s), n)\n', False),
    (PROD, 'errorf(l, "%s: %q is not %d", path, s, n)\n', True),
    # The second of two.
    (PROD, 'f("%q and %q", quote.Quoted(a), b)\n', True),
    # A literal percent is no verb, and a named argument no value.
    (PROD, 'fmt.aprintf("100%% of %q", quote.Quoted(p), allocator = a)\n', False),
    (PROD, 'fmt.aprintf("100%% of %q", p, allocator = a)\n', True),
    # Across lines, and a format joined from literals.
    (PROD, 'logx.warnf(\n\t"a %s " +\n\t"b %q",\n\tx,\n\ty,\n)\n', True),
    # Nested: the inner call is the one formatting.
    (PROD, 'g(l, s, fmt.tprintf("%s: %q", p, quote.Quoted(s)))\n', False),
    (PROD, 'g(l, s, fmt.tprintf("%s: %q", p, s))\n', True),
    (PROD, '// logx.warnf("%q", s)\n', False),
    (PROD, 'logx.warnf("%q", s) // lint:allow an enum name\n', False),
    (TEST, 'logx.warnf("%q", s)\n', False),
    ("src/itest/x.odin", 'fmt.eprintfln("%q", s)\n', False),
    ("scripts/re2diff/elodin/main.odin", 'fmt.eprintfln("%q", s)\n', False),
    # A `//` inside a literal before the call starts no comment.
    (PROD, 'logx.warnf("see https://x %s", fmt.tprintf("%q", s))\n', True),
    # An apostrophe in a comment inside the call starts no rune literal.
    (PROD, "logx.warnf( // the server's name\n\t\"x %q\", name)\n", True),
    (PROD, "logx.warnf( // the server's name\n\t\"x %q\", quote.Quoted(name))\n", False),
    # A call written in a comment is no call; one in a literal is a %q no call formats.
    (PROD, 's := "f(%q, x)"\n', True),
    (PROD, 's := "f(%s, x)"\n', False),
    (PROD, '/* logx.warnf("%q", s) */\n', False),
    # A raw format.
    (PROD, 'logx.warnf(`list %q`, s)\n', True),
    (PROD, 'logx.warnf(`list %q`, quote.Quoted(s))\n', False),
    # Flags, width and precision: unwrapped, and wrapped, which the formatter refuses.
    (PROD, 'logx.warnf("list %10q", s)\n', True),
    (PROD, 'logx.warnf("list %-20q", quote.Quoted(s))\n', True),
    (PROD, 'logx.warnf("list %#q", quote.Quoted(s))\n', True),
    (PROD, 'logx.warnf("list %.3q", quote.Quoted(s))\n', True),
    # A `*` takes a value of its own before its verb's.
    (PROD, 'f("%*d %q", w, n, quote.Quoted(s))\n', False),
    (PROD, 'f("%*d %q", w, n, s)\n', True),
    (PROD, 'f("%.*f %q", p, x, quote.Quoted(s))\n', False),
    # An argument index cannot be paired, wherever fmt reads one: before the verb,
    # after a width or precision, or on a `*`.
    (PROD, 'f("%[1]q", quote.Quoted(s))\n', True),
    (PROD, 'logx.warnf("rule %-20[1]q adds nothing", rule)\n', True),
    (PROD, 'f("%.0[1]q", s)\n', True),
    (PROD, 'f("%*[2]d %q", n, w, quote.Quoted(s))\n', True),
    (PROD, 'f("%.*[2]f %q", x, p, quote.Quoted(s))\n', True),
    # Wrapped, under another verb.
    (PROD, 'f("[%s]", quote.Quoted(s))\n', True),
    (PROD, 'f("[%v] %q", quote.Quoted(s), quote.Quoted(t))\n', True),
    # The format is the first literal holding a verb: `eventf`'s comes after its name.
    (PROD, 'logx.eventf(.Warn, "list", "name=%q", rule)\n', True),
    (PROD, 'logx.eventf(.Warn, "list", "name=%q", quote.Quoted(rule))\n', False),
    # A %q in a format the lint cannot read: a constant, or a literal joined to one.
    (PROD, 'MSG :: "rule %q adds nothing"\nlogx.warnf(MSG, quote.Quoted(rule))\n', True),
    (PROD, 'logx.warnf("rule %q " + HINT, quote.Quoted(rule))\n', True),
    (PROD, 'MSG :: "rule %q adds nothing" // lint:allow an enum name\n', False),
    # lint:allow on a line from the call's name to its format's end.
    (PROD, 'logx.warnf(\n\t"x %q", // lint:allow an enum name\n\tname,\n)\n', False),
    # Not past it: an allow for another rule on a value's line hides nothing.
    (PROD, 'logx.warnf(\n\t"x %q",\n\tname,\n) // lint:allow an enum name\n', True),
    (PROD, 'errorf(\n\tl,\n\t"%q is %d",\n\tname, // lint:allow strconv: a kernel figure\n\tn,\n)\n', True),
    # A precision of no digits is a precision.
    (PROD, 'logx.warnf("list %.q", name)\n', True),
    (PROD, 'logx.warnf("list %5.q", quote.Quoted(name))\n', True),
    # %w and {:q} write a rune past ASCII as themselves; {} cannot be paired with %q's values.
    (PROD, 'logx.warnf("list %w", name)\n', True),
    (PROD, 'logx.warnf("list %w", quote.Quoted(name))\n', True),
    (PROD, 'logx.warnf("rule {:q} adds nothing", rule)\n', True),
    (PROD, 'logx.warnf("rule {0:w}", rule)\n', True),
    (PROD, 'logx.warnf("{} %q", quote.Quoted(a), b)\n', True),
    (PROD, 'MSG :: "rule {:q}"\n', True),
    # {{ is a brace, and {} with no %q quotes nothing.
    (PROD, 'logx.warnf("{{%q}}", quote.Quoted(a))\n', False),
    (PROD, 'ok := strings.contains_any(s, "[]{}")\n', False),
    # Offsets hold past CRLF line ends and a form feed.
    (PROD, 'x := 1\r\ny := 2\f\r\nlogx.warnf("a %s b %q", x, y)\r\n', True),
    (PROD, 'x := 1\r\ny := 2\f\r\nlogx.warnf("a %s b %q", x, quote.Quoted(y))\r\n', False),
]
for path, source, want in QUOTED:
    hits = []
    lint.quoted_formats(path, source, hits)
    if bool(hits) != want:
        failures.append(f"quoted-format on {source!r}: got {hits}, want {want}")

# (source, mock-stop-before-start expected)
STOPS = [
    ("\tm := mock_make(\"a\", p)\n\tdefer mock_stop(m)\n\tif !mock_start_or_skip(r, m, NAME) {\n\t\treturn\n\t}\n", True),
    ("\tm := mock_make(\"a\", p)\n\tif !mock_start_or_skip(r, m, NAME) {\n\t\treturn\n\t}\n\tdefer mock_stop(m)\n", False),
    # Another block's start of a mock of the same name is not this one's.
    ("\tif a {\n\t\tdefer mock_stop(m)\n\t}\n\tif mock_start_or_skip(r, m, NAME) {\n\t}\n", False),
    ("\tdefer mock_stop(m) // lint:allow started by mock_start above\n\tmock_start_or_skip(r, m, NAME)\n", False),
    # `start_signed_pair` frees the mock it could not start too.
    ("\tdefer mock_stop(m)\n\tsrv, port, ok := start_signed_pair(r, m, ANCHOR, NAME)\n", True),
    # A raw string's column-0 line is inside the block.
    ("\tdefer mock_stop(m)\n\tconfig := `a:\nb: 1\n`\n\tif !mock_start_or_skip(r, m, NAME) {\n\t}\n", True),
]
for source, want in STOPS:
    hits = []
    lint.mock_stop_before_start("src/itest/x.odin", source, hits)
    if bool(hits) != want:
        failures.append(f"mock-stop-before-start on {source!r}: got {hits}, want {want}")

CLOSES = [
    ("\tclose_conn(&c)\n\tnet.close(c.socket)\n", True),
    ("\tclose_conn(&held.c)\n\tnet.close(held.c.socket)\n", True),
    ("\tclose_conn(&c)\n\tnet.close(other.socket)\n", False),
    ("\tclose_conn(&c)\n", False),
    ("\t\ts.c.tls = nil\n", True),
    ("\t\ts.c = {}\n", False),
]
# Outside the itest a `tls` field is another type's.
hits = []
lint.tls_cleared_alone("src/upstream/x.odin", "\ts.tls = nil\n", hits)
if hits:
    failures.append(f"socket-closed-twice outside the itest: got {hits}")
for source, want in CLOSES:
    hits = []
    lint.socket_closed_twice("src/itest/x.odin", source, hits)
    lint.tls_cleared_alone("src/itest/x.odin", source, hits)
    if bool(hits) != want:
        failures.append(f"socket-closed-twice on {source!r}: got {hits}, want {want}")

# (source, line checked, size-literal expected)
CODE = [
    ("buf: [512]u8\n", 1, True),
    ("n := 1232\n", 1, True),
    ("if len(m) > 65535 {\n", 1, True),
    ("MAX :: 65535\n", 1, False),
    ("n := 1232 // lint:allow the RFC 9715 figure itself\n", 1, False),
    ("n := f() // fits in 512 bytes\n", 1, False),
    ('s := "512 bytes"\n', 1, False),
    ("/*\nthe 1232 ceiling\n*/\n", 2, False),
    ("x := 5120 + 0.512 + v512\n", 1, False),
    ("MAX : u16 : 65535\n", 1, False),
    ("\tbuf: []u8, limit := 1232,\n", 1, True),
    ("\ta: u8, b: [512]u8,\n", 1, True),
    ("outer: for x in buf[:512] {\n", 1, True),
    ("for i in 512..<n {\n", 1, True),
    ("case 1232..=max:\n", 1, True),
    ("for i in 0..<512 {\n", 1, True),
    ("x := 512.0\n", 1, False),
    ("outer: for i := 0; i < 512; i += 1 {\n", 1, True),
    ("case: n := 512\n", 1, True),
    ("Frame :: distinct [512]u8\n", 1, True),
    ("Buf :: [1232]u8\n", 1, True),
    ("SIZES : [2]int : {512, 1232}\n", 1, True),
    ("LIMIT : type_of(x) : 512\n", 1, False),
    ("SHIFTED :: 65535 >> 1\n", 1, False),
    ("n := 65_535\n", 1, True),
    ("buf: [1_232]u8\n", 1, True),
    ("read_reply :: proc(buf: []u8, limit := 1232) -> int {\n", 1, True),
    ("Frame :: struct { data: [512]u8 }\n", 1, True),
    ("/* outer /* inner */ replies over 512 bytes */\n", 1, False),
    ("/* a /* b */ c */ n := 512\n", 1, True),
    ("c := '\"' // 512\n", 1, False),
]
for source, n, want in CODE:
    hits = []
    lint.check_code(TEST, n, source.splitlines()[n - 1], lint.code_only(source), hits)
    if bool(hits) != want:
        failures.append(f"size-literal on {source!r}: got {bool(hits)}, want {want}")

# (sources, procedures the test-only rule should name)
PROCS = [
    ({"src/dns/a.odin": "used :: proc() {}\n", "src/dns/b.odin": "x := used()\n"}, []),
    ({"src/dns/a.odin": "lonely :: proc() {}\n", "src/dns/a_test.odin": "lonely()\n"}, ["lonely"]),
    ({"src/dns/a.odin": "package dns\nharness :: proc() {}\n", "src/itest/c.odin": "dns.harness()\n"}, []),
    ({"src/dns/a.odin": "package dns\nfuzzed :: proc() {}\n", "src/fuzz/dns/f.odin": "dns.fuzzed()\n"}, ["fuzzed"]),
    ({"src/dns/a.odin": "package dns\nboth :: proc() {}\n", "src/fuzz/dns/f.odin": "dns.both()\n", "src/server/x.odin": "dns.both()\n"}, []),
    ({"src/loop/a.odin": "package loop\nwait :: proc() {}\n", "src/loop/b.odin": "sync.wait()\n"}, ["wait"]),
    ({"src/tlsx/a.odin": "package tlsx\nread :: proc() {}\n", "src/itest/c.odin": "read()\n"}, ["read"]),
    ({"src/main/main.odin": "package main\nmain :: proc() {}\n"}, []),
    ({"src/dns/a.odin": "@(private)\n// what it does\nhelper :: proc() {}\n"}, []),
    ({"src/dns/a.odin": "@(test)\ncheck :: proc() {}\n"}, []),
    ({"src/dns/a.odin": "package dns\nopt :: proc() {}\n", "src/server/x.odin": 'import d "elodin:dns"\nx := d.opt()\n'}, []),
    ({"src/dns/a.odin": "seam :: proc() {} // lint:allow read by another package's tests\n"}, []),
    ({"src/dns/a.odin": "@(private)\nhelper :: proc() {}\n"}, []),
    ({"src/dns/a.odin": "@(init)\nstart :: proc() {}\n"}, []),
    ({"src/dns/a_test.odin": "fixture :: proc() {}\n"}, []),
    ({"src/testkit/a.odin": "package testkit\nshared :: proc() {}\n", "src/dns/a_test.odin": "testkit.shared()\n"}, []),
    ({"src/dns/a.odin": "fast :: #force_inline proc() {}\n", "src/dns/a_test.odin": "fast()\n"}, ["fast"]),
    ({"src/dns/a.odin": "twin :: proc() {}\n", "src/cache/b.odin": "twin :: proc() {}\n"}, ["twin", "twin"]),
    ({"src/dns/a.odin": "named :: proc() {}\n", "src/dns/b.odin": "// see named\nx := \"named\"\n"}, ["named"]),
    ({"src/dns/a.odin": "@(private, thread_local)\ntl: int\n\nopen :: proc() {}\n"}, ["open"]),
    ({"src/dns/a.odin": "@(fini)\nstop :: proc() {}\n"}, []),
    ({"src/dns/a.odin": '@(export, link_name = "elodin_cb")\ncb :: proc "c" () {}\n'}, []),
    ({"src/dns/a.odin": "handler :: proc() {}\n", "src/dns/b.odin": "h := handler\n"}, []),
]
for sources, want in PROCS:
    hits = []
    lint.test_only_procs(sources, hits)
    got = sorted(h.split("test-only: ")[1].split(" ")[0] for h in hits)
    if got != want:
        failures.append(f"test-only on {sources!r}: got {got}, want {want}")

SHA = "@" + "0123456789" * 4
CHECKOUT = "      - uses: actions/checkout@v7\n"
NO_PERSIST = "        with:\n          persist-credentials: false\n"
# (workflow source, rules expected to fire, in order)
WORKFLOWS = [
    ("      - uses: jdx/mise-action@v5\n", ["unpinned-action"]),
    (f"      - uses: jdx/mise-action{SHA} # v5.5.0\n", []),
    (f"      - uses: 'jdx/mise-action{SHA}'\n", []),
    ("      - uses: jdx/mise-action@0123456789\n", ["unpinned-action"]),
    (f"      - uses: jdx/mise-action{SHA}0\n", ["unpinned-action"]),
    ("      - uses: docker/login-action@main # 0123456789012345678901234567890123456789\n", ["unpinned-action"]),
    ("    uses: org/repo/.github/workflows/x.yml@v1\n", ["unpinned-action"]),
    (f"    uses: org/repo/.github/workflows/x.yml{SHA}\n", []),
    ("      - uses: docker://alpine:3.24\n", ["unpinned-action"]),
    ("      - uses: docker://alpine:3.24@sha256:" + "ab" * 32 + "\n", []),
    ("        uses: ./.github/actions/core-dumps\n", []),
    ("      - uses: actions/upload-artifact@v7\n", []),
    ("      - uses: jdx/mise-action@v5 # lint:allow a test of the exemption\n", []),
    (CHECKOUT, ["checkout-credentials"]),
    (CHECKOUT + NO_PERSIST, []),
    (CHECKOUT + "        with:\n          fetch-depth: 2\n\n          persist-credentials: false  # no token\n", []),
    (CHECKOUT + "        with:\n          persist-credentials: true\n", ["checkout-credentials"]),
    (CHECKOUT + "      - uses: x/y" + SHA + "\n" + NO_PERSIST, ["checkout-credentials"]),
    (CHECKOUT + "      # persist-credentials: false\n", ["checkout-credentials"]),
    (CHECKOUT + "        with:\n          persist-credentials: falsehood\n", ["checkout-credentials"]),
    ("      - name: Check out\n        uses: actions/checkout@v7\n" + NO_PERSIST, []),
    ("      - name: Check out\n        uses: actions/checkout@v7\n      - run: true\n", ["checkout-credentials"]),
]
WORKFLOWS += [
    ("      -   uses: jdx/mise-action@v5\n", ["unpinned-action"]),
    ("      - {uses: jdx/mise-action@v5, with: {cache: true}}\n", ["unpinned-action"]),
    ("      - run: echo uses: x/y@v1 # uses: a/b@v1\n", ["unpinned-action"]),
    ("      - run: true # uses: jdx/mise-action@v5\n", []),
    (CHECKOUT + "        with:\n          persist-credentials: 'false'\n", []),
    (CHECKOUT + '        with:\n          persist-credentials: "false"\n', []),
    (CHECKOUT + "        with: {fetch-depth: 2, persist-credentials: false}\n", []),
    (CHECKOUT + "        with: {persist-credentials: false-ish}\n", ["checkout-credentials"]),
    (CHECKOUT + "        with:\n          no-persist-credentials: false\n", ["checkout-credentials"]),
    ("      - {uses: actions/checkout@v7, with: {persist-credentials: false}}\n", []),
    ("      - name: c\n        with:\n          persist-credentials: false\n        uses: actions/checkout@v7\n", []),
    ("      - name: c\n        with:\n          persist-credentials: false\n      - uses: actions/checkout@v7\n",
     ["checkout-credentials"]),
    ("      - name: c\n        with:\n          paths:\n            - a\n          # note\n\n"
     "          persist-credentials: false\n        uses: actions/checkout@v7\n        # note\n      # next step\n", []),
    ("      - name: c\n        with:\n          paths:\n            - a\n        uses: actions/checkout@v7\n"
     "      - with:\n          persist-credentials: false\n", ["checkout-credentials"]),
]
WORKFLOWS += [
    (CHECKOUT + "        env:\n          persist-credentials: false\n", ["checkout-credentials"]),
    (CHECKOUT + "        with:\n      - run: true\n", ["checkout-credentials"]),
    (CHECKOUT + "        env:\n          persist-credentials: false\n        with:\n          fetch-depth: 2\n",
     ["checkout-credentials"]),
    (CHECKOUT + "        with:\n          persist-credentials: false\n          persist-credentials: true\n",
     ["checkout-credentials"]),
    (CHECKOUT + "        with:\n          persist-credentials: false\n        env:\n          persist-credentials: true\n", []),
    (CHECKOUT + "        with:\n          ref: main\n          extra:\n            persist-credentials: false\n",
     ["checkout-credentials"]),
    ("      - with:\n          persist-credentials: false\n        uses: actions/checkout@v7\n", []),
    ("      - {uses: actions/checkout@v7, env: {persist-credentials: false}}\n", ["checkout-credentials"]),
]
WORKFLOWS += [
    ("      - name: Check out with: history\n        uses: actions/checkout@v7\n"
     "        with: {persist-credentials: false}\n", []),
    (CHECKOUT + "        env:\n          with:\n            persist-credentials: false\n", ["checkout-credentials"]),
    ("      -   uses: actions/checkout@v7\n          with:\n            persist-credentials: false\n", []),
    ("      - with: {persist-credentials: false}\n        uses: actions/checkout@v7\n", []),
    ("      - uses:\n          jdx/mise-action@v5\n", ["unpinned-action"]),
    (f"      - uses:\n          jdx/mise-action{SHA}\n", ["unpinned-action"]),
    ("      - uses: >-\n          jdx/mise-action@v5\n", ["unpinned-action"]),
    ("      - uses: # the action\n          jdx/mise-action@v5\n", ["unpinned-action"]),
    ("      - run: echo reuses:\n", []),
]
for source, want in WORKFLOWS:
    hits = []
    lint.workflow_steps(".github/workflows/x.yml", source, hits)
    got = [h.split(": ")[1] for h in hits]
    if got != want:
        failures.append(f"workflow on {source!r}: got {got}, want {want}")

# (script text, whether it sets pipefail)
PIPEFAILS = [
    ("set -euo pipefail\n", True),
    ("#!/bin/bash\nset -o pipefail\n", True),
    ("  set -eu -o pipefail\n", True),
    ("# no pipefail here\n", False),
    ("set +o pipefail\n", False),
    ("set -eu # pipefail is not wanted\n", False),
]
for source, want in PIPEFAILS:
    if bool(lint.PIPEFAIL.search(source)) != want:
        failures.append(f"pipefail in {source!r}: want {want}")

for f in failures:
    print(f, file=sys.stderr)
sys.exit(1 if failures else 0)
