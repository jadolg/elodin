#!/usr/bin/env python3
"""Refuse the code patterns review rounds and the #638 audit kept finding."""
# Two kinds of rule. TREE rules hold for every line in src/ and fail on any hit.
# ADDED rules hold only for lines this branch adds (`git diff` against LINT_BASE,
# by default the merge base with origin/main), because the tree has older
# instances that are correct where they stand. A line carrying `lint:allow`
# followed by a reason is exempt from both. `testing.expect` calls are read
# whole, across lines, since the format sits in the last argument.
import collections
import itertools
import os
import re
import subprocess  # nosec B404: fixed argument lists, no shell
import sys

ROOT = subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=True).stdout.strip()  # nosec B603 B607
ALLOW = re.compile(r"lint:allow\s+\S")


def is_test(path):
    return path.endswith("_test.odin") or path.startswith(("src/itest/", "src/fuzz/", "src/testkit/"))


def is_http(path):
    name = os.path.basename(path)
    return path.startswith("src/h2/") or (
        path.startswith(("src/upstream/", "src/server/")) and name.startswith(("http", "doh"))
    )


# Files that read integers the kernel wrote (/proc, cgroup), not config or wire.
KERNEL_READERS = ("src/metrics/", "src/config/sizing.odin")

# strconv's integer parsers, which take + and _ and wrap on overflow.
STRCONV_INT = r"\bstrconv\.(parse_(int|uint|i(8|16|32|64|128)|u(8|16|32|64|128))(_of_base|_maybe_prefixed)?|atoi)\("

# (name, pattern, applies-to-path, message)
TREE = [
    ("equal-fold", r"\bstrings\.equal_fold\(", lambda p: not is_test(p),
     "strings.equal_fold folds Unicode (ſ matches s); use dns.name_equal_fold"),
    ("trim-space-http", r"\bstrings\.trim_space\(", is_http,
     "strings.trim_space strips NBSP, VT and FF, which are not HTTP OWS; use trim_ows"),
    ("strconv-int", STRCONV_INT,
     lambda p: not is_test(p) and not p.startswith(KERNEL_READERS),
     "strconv's integer parsers take + and _ and wrap on overflow; read digits-only and bounded (parse_rdata_u16)"),
    ("case-map", r"\bstrings\.to_(lower|upper)\(", lambda p: not is_test(p),
     "strings.to_lower maps non-ASCII letters onto ASCII ones (U+0130 to i); use dns.name_fold"),
    ("testkit-import", r'^import\s+(\w+\s+)?"(elodin:|(\.\./)+)testkit"', lambda p: not is_test(p),
     "elodin:testkit is test code, held only to the test rules; production code does not import it"),
    ("timed-out", r"\.Timeout\s*\|\|.*\.Would_Block|\.Would_Block\s*\|\|.*\.Timeout", lambda p: p != "src/netx/addr.odin",
     "a receive timeout reads as either error; call netx.timed_out"),
    ("line-number", r"\.odin:[0-9]+", lambda p: True,
     "name the symbol, not a line number, which goes stale"),
    ("posix-open-flags",
     r"posix\.(open|openat)\(.*\.(DIRECTORY|NOFOLLOW|DIRECT|LARGEFILE)\b"
     r"|posix\.O_Flags\{.*\.(DIRECTORY|NOFOLLOW|DIRECT|LARGEFILE)\b",
     lambda p: True,
     "core:sys/posix's O_DIRECTORY, O_NOFOLLOW, O_DIRECT and O_LARGEFILE are the x86 values on every architecture; open with core:sys/linux"),
    ("bound-udp", r"\bnet\.make_bound_udp_socket\(", lambda p: not p.startswith("src/netx/"),
     "net.make_bound_udp_socket hands back a socket it could not bind still open; call netx.bound_udp_socket"),
    ("stream-wait", r"\.(Receive|Send)_Timeout\b|\btlsx\.set_((read|write)_timeout|timeouts)\(|\bset_socket_timeouts\(",
     lambda p: p.startswith("src/upstream/") and not is_test(p),
     "bound a stream read or write in upstream with stream_set_read_deadline / stream_set_write_deadline, which note it for the tests"),
    ("dial-wait", r"\bloop\.cond_wait\w*\([^)]*\bconn_cond\b",
     lambda p: p.startswith("src/upstream/") and not is_test(p),
     "wait for another caller's dial with wait_for_dial_locked, which notes the deadline for the tests"),
    ("fail-nth-by-hand", r"\btestkit\.fail_nth_proc\b", lambda p: True,
     "a Fail_Nth allocator built by hand has no backing; call testkit.fail_nth(&f)"),
]

# One argument of a fixture call, with one level of nested call or braces.
FIXTURE_ARG = r"(?:[^,(){}]|\([^()]*\)|\{[^{}]*\})+"

ADDED = [
    # A record fixture's TTL is a defaulted int, so it is passed by name. An
    # argument may hold one level of call or braces: `name_at(i)`, `{192, 0, 2, 1}`.
    ("positional-ttl",
     r"\b(?:a_record|cname_record)\(\s*" + FIXTURE_ARG + r",\s*" + FIXTURE_ARG + r",\s*(?!ttl\s*=)[^\s)]",
     is_test,
     "a defaulted int is passed by name: ttl = N"),
    # Tests only: a fixture that cannot be built must fail the test there. In
    # production a best-effort write or close is a deliberate discard.
    ("discard", r"(,\s*_\s*:?=\s)|^\s*_\s*=\s", is_test,
     "a test never discards an error or ok; check it, or say why with lint:allow"),
    ("loopback-listener", r"\bnet\.listen_tcp\(net\.Endpoint\{address = net\.IP4_Loopback, port = 0\}\)",
     lambda p: p.endswith("_test.odin") and not p.startswith("src/testkit/"),
     "a loopback listener in a test is testkit.listen_loopback, which closes it again on failure"),
    ("sleep", r"\btime\.sleep\(", is_test,
     "wait on an event (sema, cond, wait_for_log), not a duration"),
    ("wall-clock", r"\btime\.now\(", is_test,
     "measure durations with time.tick_now, not the wall clock"),
    # Tests and the itest read the server's output and the wire too, where a
    # signed or underscored number is a bug the test would miss.
    ("strconv-int-test", STRCONV_INT, is_test,
     "strconv's integer parsers take + and _ and wrap on overflow; read digits-only (netx.parse_decimal)"),
    # The high and low byte of one value side by side, a high byte stored alone
    # at any index but a fixed non-zero one, or two bytes read back into one.
    # Left alone: a line whose code shifts by 16 or 24, a 24- or 32-bit field's,
    # and an IPv4 address built from a counter. Only where elodin:dns is the
    # package's to use.
    ("be16-by-hand",
     r"^(?![^/]*(>>|<<)\s*(16|24)\b)(?!.*\b(addr|a_record|IP4_Address)\b)(?:"
     r".*\bu8\((?P<v>[^()]+(\([^()]*\))?)\s*>>\s*8\)\s*,\s*u8\((?P=v)\)"
     r"|.*\[(?![1-9]\])[^\]]+\]\s*=\s*u8\([^()]*(\([^()]*\))?\s*>>\s*8\)\s*(//.*)?$"
     r"|.*\b(int|u16|u32)\([^()]*\]\)\s*<<\s*8\s*\)?\s*[|+]\s*(int|u16|u32)\()",
     lambda p: re.match(r"src/(dns|server|upstream|cache|dnssec|filter|itest|fuzz|main)/", p) is not None
     and p != "src/dns/util.odin",
     "a big-endian u16 by hand; read a message's fields with a dns.peek_*, or use dns.be16/dns.put_be16 "
     "(or dns.append_u16) where the length is checked, as they panic past the end"),
    # A mask on byte 2 or 3 of a buffer that is not named like an address, on
    # either side of the operator, in the packages that handle DNS messages.
    ("header-flags-by-hand",
     r"(?<!\w)(?!(\w*addr|ip|prefix|mask|v4|v6|bytes|octets)\[)\w+\[[23]\]\)?\s*(&~?=?|\|=?)\s*(0x|\d)"
     r"|(0x[0-9a-fA-F]+|\b\d+)\s*[&|]\s*(?!(\w*addr|ip|prefix|mask|v4|v6|bytes|octets)\[)\w+\[[23]\]",
     lambda p: re.match(r"src/(dns|server|upstream|cache|dnssec|itest)/", p) is not None
     and p not in ("src/dns/decode.odin", "src/dns/edns.odin"),
     "header flags by hand; read them with dns.peek_flags or dns.peek_rcode and write them with dns.put_flags"),
    ("narration", r"\b(before this (change|fix|PR)|the fix\b|this (change|PR)\b|today\b|there is now\b|the finding\b)",
     lambda p: True,
     "describe the code as it is, not its history or this PR"),
]


# Added code only: comments and strings may name the figure. A scalar
# constant's own declaration (`NAME :: 512`, `NAME : T : 512`, T one token) is
# where it is named; a type, a procedure or a composite literal is not one.
SIZE_LITERAL = ("size-literal", r"(?<!\w)(?<!\d\.)(512|1232|65535)(?!\w|\.\d)", lambda p: True,
                "name the size: dns.MAX_UDP_SIZE, dns.EDNS_UDP_SIZE, config.DEFAULT_MAX_UDP_RESPONSE, server.UPSTREAM_UDP_SIZE, dns.MAX_MESSAGE")
CONSTANT = re.compile(r"^\s*[A-Za-z_]\w*\s*:(\s*[^\s:=]+\s*)?:(?!=)"
                      r"(?!\s*(#\w+\s+)*(proc|struct|union|enum|bit_set|bit_field|distinct|matrix|map)\b|\s*[\[{^])")
# `65_535` is 65535.
SEPARATOR = re.compile(r"(?<=\d)_(?=\d)")


def block_end(source, i):
    """The index past the block comment opened at `i`, nested ones counted, as Odin's nest."""
    depth, end = 1, i + 2
    while end < len(source) and depth:
        step = source[end:end + 2]
        depth += 1 if step == "/*" else -1 if step == "*/" else 0
        end += 2 if step in ("/*", "*/") else 1
    return end


def token_end(source, i):
    """The index past the comment or literal that opens at `i`, or None where code does."""
    if source.startswith("//", i):
        end = source.find("\n", i)
        return len(source) if end < 0 else end
    if source.startswith("/*", i):
        return block_end(source, i)
    if source[i] in "\"'`":
        return skip_literal(source, i) + 1
    return None


def blanked(source, literals=False):
    """`source` with its comments blanked, and its literals too if `literals`, line breaks and offsets kept."""
    out = list(source)
    i = 0
    while i < len(source):
        end = token_end(source, i)
        if end is None:
            i += 1
            continue
        if literals or source[i] == "/":
            for k in range(i, min(end, len(out))):
                if out[k] != "\n":
                    out[k] = " "
        i = end
    return "".join(out)


def code_only(source):
    """`source` with its comments and literals blanked, line breaks kept."""
    return blanked(source, literals=True).splitlines()


def check_code(path, n, text, code, hits):
    """The rules that read code, not comments or literals, on added line `n` (`text` as written)."""
    name, pattern, applies, message = SIZE_LITERAL
    if n > len(code) or not applies(path) or ALLOW.search(text) or CONSTANT.match(code[n - 1]):
        return
    if re.search(pattern, SEPARATOR.sub("", code[n - 1])):
        hits.append(f"{path}:{n}: {name}: {message}\n    {text.strip()}")


# A third-party action runs with the job's token and builds what a release
# ships, so it is pinned by commit, which its author cannot move after review.
# GitHub's own (actions/*) and this repository's (./) are exempt.
# `uses:` as a block key or inside a flow mapping, its value bare or quoted.
USES = re.compile(r"""(?:^|[\s{,])uses:\s*(["']?)([^\s"',}>|][^\s"',}]*)\1""")
# `uses:` whose value is not on its line: a plain scalar on the next, or a block scalar.
USES_ELSEWHERE = re.compile(r"(?:^|[\s{,])uses:\s*([>|][-+0-9]*)?\s*$")
PINNED = re.compile(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}|docker://[^@\s]+@sha256:[0-9a-f]{64}")
WITH = re.compile(r"(?:^|[\s{,])with:\s*")
CREDENTIALS = re.compile(r"""(?:^|[\s{,])persist-credentials:\s*(["']?)([^\s"',}]*)\1""")
YAML_COMMENT = re.compile(r"(?:^|\s)#.*")


def indent(text):
    return len(text) - len(text.lstrip())


def step_lines(lines, i):
    """The lines, comments removed, of the list item that holds line `i`."""
    # From the `-` that opens it to the next line no deeper than that `-`.
    start = i
    if not lines[i].lstrip().startswith("-"):
        while start > 0 and not (lines[start].lstrip().startswith("-") and indent(lines[start]) < indent(lines[i])):
            start -= 1
    dash = indent(lines[start])
    end = start + 1
    while end < len(lines):
        code = YAML_COMMENT.sub("", lines[end])
        if code.strip() and indent(code) <= dash:
            break
        end += 1
    return [YAML_COMMENT.sub("", t) for t in lines[start:end]]


def step_keys(step):
    """The step's lines with its `-` blanked, and the column its own keys sit at."""
    after = step[0].lstrip()[1:]
    key = indent(step[0]) + 1 + indent(after)
    return [" " * key + after.lstrip()] + step[1:], key


def step_inputs(step):
    """The text of the step's own `with:` mapping: its flow form, or its keys' lines."""
    lines, key = step_keys(step)
    if lines[0][key:].startswith("{"):
        m = WITH.search(lines[0])
        return [lines[0][m.end():]] if m else []
    for i, text in enumerate(lines):
        if indent(text) == key and text.lstrip().startswith("with:"):
            rest = text.lstrip()[len("with:"):].strip()
            below = itertools.takewhile(lambda t: indent(t) > key, (t for t in lines[i + 1:] if t.strip()))
            return [rest] if rest.startswith("{") else keys_of(list(below))
    return []


def keys_of(block):
    """The lines of a block mapping's own keys, those at its first line's depth."""
    return [t for t in block if indent(t) == indent(block[0])]


def keeps_token(step):
    """Whether a checkout step leaves persist-credentials at its default."""
    # Every value given must be false: actions/checkout reads anything but
    # "true" as false, and a loader may keep either of two duplicates.
    values = [m.group(2) for t in step_inputs(step) for m in CREDENTIALS.finditer(t)]
    return not values or any(v != "false" for v in values)


def workflow_steps(path, source, hits):
    """Third-party actions pinned by commit, and checkouts that keep no token."""
    lines = source.splitlines()
    for i, text in enumerate(lines):
        if ALLOW.search(text):
            continue
        if USES_ELSEWHERE.search(YAML_COMMENT.sub("", text)):
            hits.append(f"{path}:{i + 1}: unpinned-action: write the action on its `uses:` line, "
                        f"where the pin is checked\n    {text.strip()}")
        for m in USES.finditer(YAML_COMMENT.sub("", text)):
            ref = m.group(2)
            if not ref.startswith(("./", "actions/")) and not PINNED.fullmatch(ref):
                hits.append(f"{path}:{i + 1}: unpinned-action: pin a third-party action by full commit SHA, "
                            f"its version in a comment; a tag can be moved\n    {text.strip()}")
            if ref.startswith("actions/checkout@") and keeps_token(step_lines(lines, i)):
                hits.append(f"{path}:{i + 1}: checkout-credentials: actions/checkout keeps the job's token in "
                            f".git/config for every later step; set persist-credentials: false\n    {text.strip()}")


def workflow_files():
    out = subprocess.run(["git", "ls-files", ".github/*.yml", ".github/*.yaml"], cwd=ROOT,  # nosec B603 B607
                         capture_output=True, text=True, check=True).stdout
    return [p for p in out.split() if os.path.exists(os.path.join(ROOT, p))]


# Shell scripts under pipefail. (name, pattern, applies-to-path, message)
SHELL = [
    ("pipe-grep-q", r"^(?!\s*#).*?(?<!\|)\|&?\s*e?grep\b[^|;&]*?\s(-[a-zA-Z]*[qm][a-zA-Z0-9]*|--quiet|--max-count)\b",
     lambda p: True,
     "grep -q or -m stops at its match, so the writer can die of SIGPIPE on the rest and pipefail fails the pipeline; "
     "read the output whole (`grep -q x <<<\"$(cmd)\"`)"),
]

# A `set` line that turns pipefail on: `set -o pipefail`, `set -euo pipefail`.
PIPEFAIL = re.compile(r"^\s*set\b[^\n#]*\s-\w*o\s+pipefail", re.M)


def shell_sources():
    """Each tracked shell script, by `.sh` or by a `#!` naming sh or bash, with its text."""
    out = subprocess.run(["git", "ls-files"], cwd=ROOT,  # nosec B603 B607
                         capture_output=True, text=True, check=True).stdout
    for path in out.split():
        full = os.path.join(ROOT, path)
        if not os.path.isfile(full):
            continue
        with open(full, encoding="utf-8", errors="replace") as f:
            source = f.read()
        if path.endswith(".sh") or re.match(r"#!\S*/(env\s+)?(ba)?sh\b", source):
            yield path, source


def shell_scripts(hits):
    """Check every shell script that sets pipefail against `SHELL`."""
    for path, source in shell_sources():
        if PIPEFAIL.search(source):
            for n, text in enumerate(source.splitlines(), 1):
                check(SHELL, path, n, text, hits)


def odin_files():
    out = subprocess.run(["git", "ls-files", "src/*.odin", "scripts/*.odin"], cwd=ROOT,  # nosec B603 B607
                         capture_output=True, text=True, check=True).stdout
    return [p for p in out.split() if os.path.exists(os.path.join(ROOT, p))]


def added_lines(base):
    # Prefixes fixed, so a user's diff.noprefix or diff.mnemonicPrefix can't hide the paths.
    diff = subprocess.run(["git", "diff", "-U0", "--no-color", "--no-ext-diff", "--src-prefix=a/", "--dst-prefix=b/",
                           base, "--", "*.odin"], cwd=ROOT,  # nosec B603 B607
                          capture_output=True, text=True, check=True).stdout
    path, line = None, 0
    for text in diff.splitlines():
        if text.startswith("+++ "):
            path = text[6:] if text.startswith("+++ b/") else None
        elif text.startswith("@@"):
            line = int(re.match(r"@@ -\S+ \+(\d+)", text).group(1))
        elif text.startswith("+") and path:
            yield path, line, text[1:]
            line += 1


def check(rules, path, n, text, hits):
    if ALLOW.search(text):
        return
    for name, pattern, applies, message in rules:
        if applies(path) and re.search(pattern, text):
            hits.append(f"{path}:{n}: {name}: {message}\n    {text.strip()}")


def skip_literal(source, i):
    """The index of the quote closing the literal opened at `i`, escapes and raw strings respected."""
    quote = source[i]
    if quote == "`":
        end = source.find("`", i + 1)
        return len(source) if end < 0 else end
    i += 1
    while i < len(source) and source[i] != quote:
        i += 2 if source[i] == "\\" else 1
    return i


def call_spans(source, i):
    """Where each argument of the call whose `(` ends just before `i` starts and ends, blanks trimmed."""
    depth, spans, start = 1, [], i
    while i < len(source) and depth:
        c = source[i]
        if c in "\"'`":
            i = skip_literal(source, i)
        elif c in "([{)]}":
            depth += 1 if c in "([{" else -1
        elif c == "," and depth == 1:
            spans.append((start, i))
            start = i + 1
        i += 1
    spans.append((start, i - 1))
    return [span for span in map(lambda span: trimmed(source, span), spans) if span[0] < span[1]]


def trimmed(source, span):
    """`span` of `source` without the blanks at either end."""
    s, e = span
    return s + len(source[s:e]) - len(source[s:e].lstrip()), s + len(source[s:e].rstrip())


def call_args(source, i):
    """The arguments of the call whose `(` ends just before `i`, as written."""
    return [source[s:e] for s, e in call_spans(source, i)]


def expect_formats(path, source, hits):
    """`testing.expect` calls, however many lines they span, whose last argument is a string holding `%`."""
    for m in re.finditer(r"\btesting\.expect\(", source):
        line_start = source.rfind("\n", 0, m.start()) + 1
        if "//" in source[line_start:m.start()]:
            continue
        given = call_args(source, m.end())
        n = source.count("\n", 0, m.start()) + 1
        line = source.splitlines()[n - 1]
        if given and re.fullmatch(r'"(?:[^"\\]|\\.)*%(?:[^"\\]|\\.)*"', given[-1]) and not ALLOW.search(line):
            hits.append(f"{path}:{n}: expect-format: testing.expect does not format its message; use testing.expectf\n    {line.strip()}")


# A `fmt` verb as Odin's reads it: flags, width and precision (its `.` kept, as
# `%.q` sets one; a `*` may name its argument), an argument index, then the
# verb's letter; or a `{...}` placeholder, or `{{`.
VERB = re.compile(r"%([-+# 0]*)(\d+|\*(?:\[\d+\])?)?(\.\d*|\.\*(?:\[\d+\])?)?(\[\d+\])?([a-zA-Z%])|(\{\{|\{[^{}]*\})")
# The verbs that write a rune past ASCII as itself: `{q` is a `{:q}` or `{:w}` placeholder.
RAW = ("q", "w", "{q")
# One string literal, raw or not.
LITERAL = r'(?:"(?:[^"\\]|\\.)*"|`[^`]*`)'
# A format written as one literal, or several joined with `+`.
FORMAT = re.compile(LITERAL + r"(?:\s*\+\s*" + LITERAL + r")*", re.S)
# An argument passed by name, such as `allocator = a`.
NAMED = re.compile(r"[A-Za-z_]\w*\s*=(?!=)")
QUOTED = "quote.Quoted("


def verb_text(flags, width, prec, verb):
    """A verb as written."""
    return f"%{flags}{width}{prec}{verb}"


def verbs_of(text):
    """The verbs of `text` as (flags, index, width, precision, verb), `%%` and `{{` left out."""
    # A placeholder is verb `{`, or `{q` if it writes as `q` or `w` does.
    out = []
    for flags, width, prec, index, verb, brace in VERB.findall(text):
        if brace and brace != "{{":
            out.append(("", "", "", "", "{q" if ":" in brace and brace[-2] in "qw" else "{"))
        elif verb and verb != "%":
            out.append((flags, index, width, prec, verb))
    return out


def quoted_miss(flags, width, prec, verb, value):
    """What is wrong with `verb` taking `value`, or None."""
    wrapped = value.startswith(QUOTED)
    if verb == "w":
        return f"%w writes a rune past ASCII as itself; give {value} with a plain %q of quote.Quoted(...)"
    if verb != "q":
        return f"quote.Quoted takes %q; %{verb} writes %!{verb}(quote.Quoted)" if wrapped else None
    if not wrapped:
        return f"%q writes a rune past ASCII as itself; give {value} as quote.Quoted({value})"
    if flags or width or prec:
        return f"quote.Quoted takes a plain %q; {verb_text(flags, width, prec, 'q')} writes %!q(quote.Quoted)"
    return None


def format_misses(verbs, values):
    """What is wrong with how `verbs` take `values` where one of them is `%q`, as messages."""
    misses = []
    for flags, index, width, prec, verb in verbs:
        if index or "[" in width + prec:
            return [f"{verb_text(flags, width, prec + index, verb)} names its argument; give the values in order, so each %q can be checked"]
        if verb.startswith("{"):
            return ["a {} placeholder cannot be paired with the values in order, and {:q} writes a rune past ASCII "
                    "as itself; use % verbs and a plain %q of quote.Quoted(...)"]
        # A `*` width or precision takes a value of its own first.
        values = values[(width == "*") + (prec == ".*"):]
        if not values:
            break
        misses.append(quoted_miss(flags, width, prec, verb, values[0]))
        values = values[1:]
    return [m for m in misses if m]


def call_misses(given):
    """Which of a call's arguments `given` is its format (None if none is), and what is wrong with the values it quotes."""
    # The format is the first argument made of literals that holds a verb, so
    # `logx.eventf`'s comes after the event's name.
    for k, arg in enumerate(given):
        verbs = format_verbs(arg)
        if verbs:
            values = [a for a in given[k + 1:] if not NAMED.match(a)]
            return k, format_misses(verbs, values) if quoting(verbs, values) else []
    return None, []


def format_verbs(arg):
    """The verbs of `arg` if it is made of literals."""
    return verbs_of(arg) if FORMAT.fullmatch(arg) else []


def quoting(verbs, values):
    """Whether a format quotes: a verb in `RAW` among `verbs`, or a `quote.Quoted` among `values`."""
    return any(v[4] in RAW for v in verbs) or any(a.startswith(QUOTED) for a in values)


def q_literals(source):
    """Where each string literal outside the comments that holds a verb in `RAW` starts."""
    at, i = [], 0
    while i < len(source):
        end = token_end(source, i)
        if end is None:
            i += 1
            continue
        if source[i] in "\"`" and any(v[4] in RAW for v in verbs_of(source[i:end])):
            at.append(i)
        i = end
    return at


def report_quoted(path, source, span, misses, hits):
    """`misses` at the line `span` starts on, unless a line it reaches says lint:allow."""
    lines = source.split("\n")
    first, last = source.count("\n", 0, span[0]), source.count("\n", 0, span[1])
    if any(ALLOW.search(line) for line in lines[first:last + 1]):
        return
    for miss in misses:
        hits.append(f"{path}:{first + 1}: quoted-format: {miss}\n    {lines[first].strip()}")


def quoted_formats(path, source, hits):
    """Calls outside the tests whose format holds `%q`, with a value it quotes not given as `quote.Quoted(...)`."""
    # `fmt`'s `%q` writes a printable rune past ASCII as itself, so a name spelled in
    # look-alike letters reads as the name it imitates; `quote.Quoted` escapes them.
    # Calls are found in the code alone and read with their literals, comments
    # blanked. `%w` and a `{:q}` placeholder write as `%q` does, and any placeholder
    # in a format that quotes is refused, as it cannot be paired with the values in
    # order. A literal holding such a verb that no call reads as its format - a
    # constant, or one joined to a constant - cannot be checked, and is refused.
    if not path.startswith("src/") or is_test(path) or path.startswith("src/quote/"):
        return
    code, text = blanked(source, literals=True), blanked(source)
    unread = set(q_literals(source))
    for m in re.finditer(r"\b[A-Za-z_][\w.]*\(", code):
        spans = call_spans(text, m.end())
        k, misses = call_misses([text[s:e] for s, e in spans])
        if k is None:
            continue
        unread = {i for i in unread if not spans[k][0] <= i < spans[k][1]}
        # An allow counts from the call's name to the end of its format, not on a
        # value's line, where it may be for another rule.
        report_quoted(path, source, (m.start(), spans[k][1]), misses, hits)
    for i in sorted(unread):
        report_quoted(path, source, (i, i), ["%q in a format no call reads; write the format as literals at the call, its values after it"], hits)


# A procedure declaration, `#force_inline` and other directives allowed.
PROC = re.compile(r"^([a-z_][a-z0-9_]*)\s*::\s*(?:#\w+\s+)*proc\b")
# What the runtime or the linker calls, with no Odin caller.
UNCALLED = ("@(private", "@(init", "@(fini", "@(export", "@(test")
ENTRY = "main"
# Comments and string literals, whose words call nothing.
NOT_CODE = re.compile(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|`[^`]*`|\'(?:\\.|[^\'\\\n])+\'', re.S)
# A name as its own package uses it, and as another package does.
UNQUALIFIED = re.compile(r"(?<![.\w])([a-z_][a-z0-9_]*)\b")
QUALIFIED = re.compile(r"\b([a-z_][a-z0-9_]*)\.([a-z_][a-z0-9_]*)\b")
DEFINITION = re.compile(r"\b([a-z_][a-z0-9_]*)\s*::")
PACKAGE = re.compile(r"^package\s+(\w+)", re.M)
# An elodin package imported under an alias of its own.
ALIAS = re.compile(r'^import\s+(\w+)\s+"elodin:(\w+)"', re.M)


def mock_stop_before_start(path, source, hits):
    """A `defer mock_stop(m)` registered before a start that frees `m` on failure, in its block."""
    # `mock_start_or_skip`, and `start_signed_pair` through it, stop and free a
    # mock that will not start, so a stop deferred before them frees the mock
    # twice and aborts the suite. The block ends at a closing brace less
    # indented than the defer; a raw string's column-0 lines do not end it.
    lines = source.splitlines()
    for i, line in enumerate(lines):
        m = re.match(r"^(\t*)defer mock_stop\((\w+)\)", line)
        if not m or ALLOW.search(line):
            continue
        depth, start = len(m.group(1)), re.compile(r"\b(?:mock_start_or_skip|start_signed_pair)\(\w+,\s*" + re.escape(m.group(2)) + r"\b")
        for later in lines[i + 1:]:
            if later.lstrip("\t").startswith("}") and len(later) - len(later.lstrip("\t")) < depth:
                break
            if start.search(later):
                hits.append(f"{path}:{i + 1}: mock-stop-before-start: a start that fails frees the mock; "
                            f"defer mock_stop after it says yes\n    {line.strip()}")
                break


def socket_closed_twice(path, source, hits):
    """`net.close(c.socket)` within a few lines after `close_conn(c)`."""
    # `close_conn` closes the socket, the TLS session's close included, so a
    # second close may shut a descriptor another thread has been handed since.
    lines = source.splitlines()
    for i, line in enumerate(lines):
        m = re.search(r"\bclose_conn\(&?([\w.]+)\)", line)
        if not m:
            continue
        again = re.compile(r"\bnet\.close\(" + re.escape(m.group(1)) + r"\.socket\)")
        for j in range(i + 1, min(i + 4, len(lines))):
            if again.search(lines[j]) and not ALLOW.search(lines[j]):
                hits.append(f"{path}:{j + 1}: socket-closed-twice: close_conn already closed "
                            f"the socket\n    {lines[j].strip()}")


def tls_cleared_alone(path, source, hits):
    """An itest connection's `tls` cleared outside `close_conn`, its socket kept."""
    # A TLS session's close closes its socket too, so clearing only `tls` leaves
    # a closed socket for `close_conn` to close again. `close_conn` itself is
    # the one place that clears it.
    if "src/itest/" not in path or path.endswith("itest/client.odin"):
        return
    for i, line in enumerate(source.splitlines()):
        if re.search(r"\.tls\s*=\s*nil\b", line) and not ALLOW.search(line):
            hits.append(f"{path}:{i + 1}: socket-closed-twice: a closed TLS session took its socket "
                        f"with it; clear the whole connection\n    {line.strip()}")


def test_only_procs(sources, hits):
    """Exported procedures outside test files that nothing outside test files calls."""
    # A procedure only tests use lives in a test file of its package. The itest
    # is a caller in its own right: it cannot reach another package's test files.
    # A fuzz target is not: it exercises production code, and a procedure that
    # only a fuzz target calls is one that nothing ships. `main`, and procedures under an attribute in
    # `UNCALLED`, are left out, and a cross-package test seam says why with
    # lint:allow. A use is the bare name in code of its own package, or
    # `package.name` in another's - outside comments, strings and `name ::`
    # declarations.
    #
    # shortcut: names are matched, not resolved, so a parameter, local or field of
    # the same name in its package, or a call from its own body, counts as a use
    # and hides a test-only procedure; it never flags one with a real caller.
    # Upgrade to a parser if one slips through.
    callers = {path: src for path, src in sources.items()
               if not path.endswith("_test.odin") and not path.startswith("src/fuzz/")}
    local, qualified = count_uses(callers)
    for path, source in callers.items():
        if is_test(path):
            continue
        package = PACKAGE.search(source)
        package = package.group(1) if package else os.path.basename(os.path.dirname(path))
        uses = local[os.path.dirname(path)]
        lines = source.splitlines()
        for i, line in enumerate(lines):
            name = checked_proc(lines, i)
            if name and uses[name] + qualified[(package, name)] <= 0:
                hits.append(f"{path}:{i + 1}: test-only: {name} has no caller outside test files; "
                            f"move it to a test file of its package\n    {line.strip()}")


def count_uses(callers):
    """Each directory's bare uses of a name, and every `package.name` use, aliases resolved."""
    local = collections.defaultdict(collections.Counter)
    qualified = collections.Counter()
    for path, source in callers.items():
        code = NOT_CODE.sub(" ", source)
        uses = local[os.path.dirname(path)]
        uses.update(UNQUALIFIED.findall(code))
        uses.subtract(DEFINITION.findall(code))
        aliases = dict(ALIAS.findall(source))
        qualified.update((aliases.get(pkg, pkg), name) for pkg, name in QUALIFIED.findall(code))
    return local, qualified


def checked_proc(lines, i):
    """The procedure declared on `lines[i]` that the rule holds to a caller, or None."""
    m = PROC.match(lines[i])
    if not m or m.group(1) == ENTRY or ALLOW.search(lines[i]):
        return None
    # The attributes above it, past its doc comment.
    above = i
    while above > 0 and lines[above - 1].startswith(("@(", "//", "/*", " *", "*/")):
        above -= 1
    if any(a.startswith(UNCALLED) for a in lines[above:i]):
        return None
    return m.group(1)


def resolve_base():
    base = os.environ.get("LINT_BASE")
    if not base:
        r = subprocess.run(["git", "merge-base", "origin/main", "HEAD"], cwd=ROOT, capture_output=True, text=True)  # nosec B603 B607
        if r.returncode != 0:
            sys.exit("lint: no merge base with origin/main; fetch it or set LINT_BASE")
        base = r.stdout.strip()
    return base


def main():
    hits = []
    sources = {}
    for path in odin_files():
        with open(os.path.join(ROOT, path), encoding="utf-8", errors="replace") as f:
            source = f.read()
        sources[path] = source
        for n, text in enumerate(source.splitlines(), 1):
            check(TREE, path, n, text, hits)
        expect_formats(path, source, hits)
        quoted_formats(path, source, hits)
        mock_stop_before_start(path, source, hits)
        socket_closed_twice(path, source, hits)
        tls_cleared_alone(path, source, hits)
    test_only_procs(sources, hits)
    for path in workflow_files():
        with open(os.path.join(ROOT, path), encoding="utf-8") as f:
            workflow_steps(path, f.read(), hits)
    shell_scripts(hits)
    code = {}
    for path, n, text in added_lines(resolve_base()):
        check(ADDED, path, n, text, hits)
        if path in sources:
            if path not in code:
                code[path] = code_only(sources[path])
            check_code(path, n, text, code[path], hits)
    for h in hits:
        print(h, file=sys.stderr)
    if hits:
        sys.exit(f"lint: {len(hits)} finding(s); fix each, or mark a deliberate one `{ALLOW} <reason>`")


if __name__ == "__main__":
    main()
