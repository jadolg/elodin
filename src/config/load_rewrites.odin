package config

// The `rewrites` section: each rule's domain and the records it answers with.

import "core:fmt"
import "core:net"
import "core:strings"
import "core:unicode"
import "elodin:dns"
import "elodin:quote"
import "elodin:netx"
import "elodin:yaml"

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
	for e, i in entries {
		if rw, ok := load_rewrite(l, e, fmt.tprintf("rewrites[%d]", i)); ok {
			append(&out, rw)
		}
	}
	cfg.rewrites = out[:]
}

/*
One rule of `rewrites`, at `path`; false where it is refused, which is said.

The whole rule goes for any one mistake in it. A rule kept without the answer it
lost would rest on these errors being fatal to `load_string`, and a rule with an
empty `answers` reads to the server as a record-only rule with nothing to say,
which it would step over in silence.
*/
@(private)
load_rewrite :: proc(l: ^Loader, e: ^yaml.Node, path: string) -> (rw: Rewrite, ok: bool) {
	rw = Rewrite {
		ttl = 300,
		ptr = true,
	}
	if !check_keys(l, e, path, "domain", "ttl", "ptr", "answer", "answers") {
		return {}, false
	}
	written := ""
	opt_string(l, e, "domain", &written, path)
	// Trimmed before the `*.` is looked for, so " *.lan" is the wildcard it
	// reads as, and a domain of spaces alone is no domain rather than the root.
	domain := strings.trim(written, ASCII_SPACE)
	if domain == "" {
		errorf(l, "%s: missing domain", path)
		return {}, false
	}
	opt_ttl(l, e, "ttl", &rw.ttl, path)
	opt_bool(l, e, "ptr", &rw.ptr, path)
	if !rewrite_domain(l, &rw, domain, written, path) {
		return {}, false
	}
	answers, answers_ok := rewrite_answers(l, e, path)
	if !answers_ok {
		return {}, false
	}
	rw.answers = answers
	return rw, true
}

/*
The name a rule is for, `domain` as `written` with its edges trimmed, into
`rw.domain` and `rw.wildcard`; false where it is refused, which is said.

It is held to the same limits as the names in its answers. A rule is matched
against the question name off the wire, which a decoder has already held to
those limits - so a domain with a 64-byte label in it is a rule no query can
ever equal, sitting in a configuration that `--check` passed and quietly
matching nothing. Same outcome the answer-side check exists to prevent, and the
same one line to prevent it.
*/
@(private)
rewrite_domain :: proc(l: ^Loader, rw: ^Rewrite, domain, written, path: string) -> bool {
	domain := domain
	// A bare `*` is `*.` without its dot, as `canonical_zone_entry` reads it,
	// and is refused below with it.
	if domain == "*" {
		domain = "*."
	}
	if strings.has_prefix(domain, "*.") {
		rw.wildcard = true
		domain = domain[2:]
	}
	domain_ok: bool
	rw.domain, domain_ok = canonical_domain(l, domain, fmt.tprintf("%s.domain: %q", path, quote.Quoted(written)))
	if !domain_ok || !name_fits_the_wire(l, rw.domain, fmt.tprintf("%s.domain", path)) {
		return false
	}
	// `*.` is every name below the root, which is every name: one rule over
	// the whole name space, refused as `upstream.zones` refuses the root.
	if rw.wildcard && rw.domain == "." {
		errorf(l, "%s.domain: \"*.\" rewrites every name; write the zone the rule is for, such as *.lan", path)
		return false
	}
	return true
}

/*
The answers of the rule `e`, at `path`, parsed and held to one name and one
message; false where any is refused, which is said.

Whichever of the two spellings the rule used is the one its errors are reported
against: being pointed at `answers[0]` by a file that says `answer:` is being
pointed at a key that is not there.

Both at once is refused rather than resolved. `answer:` would win and `answers:`
would be dropped in silence, and since a rule can hold several records the
obvious way to add an MX to a rule that already has an address is to write the
second key underneath the first - which would throw the MX away and pass
`--check` while doing it.
*/
@(private)
rewrite_answers :: proc(l: ^Loader, e: ^yaml.Node, path: string) -> ([]Rewrite_Answer, bool) {
	answers_node := yaml.get(e, "answer")
	key := "answer"
	if answers_node == nil {
		answers_node = yaml.get(e, "answers")
		key = "answers"
	} else if yaml.get(e, "answers") != nil {
		errorf(l, "%s: has both `answer` and `answers`; put every record under one of them", path)
		return nil, false
	}
	raw, ok := yaml.as_string_list(answers_node, l.allocator)
	if !ok || len(raw) == 0 {
		errorf(l, "%s: missing answer", path)
		return nil, false
	}
	// A single value written as a scalar has no index to name, while a list
	// does however long it is.
	listed := len(yaml.items(answers_node)) > 0
	apath := fmt.tprintf("%s.%s", path, key)

	answers := make([dynamic]Rewrite_Answer, 0, len(raw), l.allocator)
	for a, ai in raw {
		ans, parsed := parse_rewrite_answer(l, a, fmt.tprintf("%s[%d]", apath, ai) if listed else apath)
		if !parsed {
			return nil, false
		}
		append(&answers, ans)
	}
	if !answers_agree(l, answers[:], apath) || !answers_fit_a_message(l, answers[:], apath) {
		return nil, false
	}
	return answers[:], true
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
there can be (255 bytes) plus its ten-byte header, and the sum is held to
`MAX_ANSWER_BYTES`, what the message has once its header and question are
written; in a real message that name is written once and pointed at thereafter.
A record within `MAX_RECORD_RDATA` fits on its own, so what this refuses takes
hundreds of small records at one name, or a few TXT records tens of kilobytes
long.
*/
@(private)
answers_fit_a_message :: proc(l: ^Loader, answers: []Rewrite_Answer, path: string) -> bool {
	total := 0
	records := 0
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
			// Not a record: `apply_rewrite` answers a `block` rule as listed and
			// sends none of its records, as `answers_agree` says.
			continue
		}
		records += 1
		total += dns.MAX_NAME_WIRE + dns.RECORD_FIXED_WIRE + rdata
	}
	if total > MAX_ANSWER_BYTES {
		errorf(
			l,
			"%s: these %d records come to about %d bytes, and one answer may be at most %d",
			path,
			records,
			total,
			MAX_ANSWER_BYTES,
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

	if head, rest, typed := split_first_field(trimmed); typed {
		return parse_typed_answer(l, trimmed, head, rest, path)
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

// The long form `trimmed`: the type token `head`, then its RDATA `rest`.
@(private)
parse_typed_answer :: proc(l: ^Loader, trimmed, head, rest, path: string) -> (ans: Rewrite_Answer, ok: bool) {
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

	The short form would take it: `PTR nas.home` becomes a CNAME to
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
		errorf(l, "%s: MX preference %q is not a number from 0 to %d", path, quote.Quoted(fields[0]), max(u16))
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
			errorf(l, "%s: SRV %s %q is not a number from 0 to %d", path, names[i], quote.Quoted(fields[i]), max(u16))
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
		if len(rest) > dns.MAX_CHARACTER_STRING {
			errorf(l, "%s: TXT string is %d bytes, and each may be at most %d", path, len(rest), dns.MAX_CHARACTER_STRING)
			return nil, false
		}
		append(&strs, strings.clone(rest, l.allocator))
		return strs[:], true
	}

	if !quoted_txt_strings(l, rest, path, &strs) {
		return nil, false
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

// The quoted strings of `rest`, appended to `strs`; false where one is refused, which is said.
@(private)
quoted_txt_strings :: proc(l: ^Loader, rest, path: string, strs: ^[dynamic]string) -> bool {
	i := 0
	for i < len(rest) {
		// Whitespace between strings, and nothing else may sit there.
		if rest[i] == ' ' || rest[i] == '\t' {
			i += 1
			continue
		}
		if rest[i] != '"' {
			errorf(l, "%s: TXT has %q outside a quoted string", path, quote.Quoted(rest[i:]))
			return false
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
			return false
		}
		s := strings.to_string(b)
		if len(s) > dns.MAX_CHARACTER_STRING {
			errorf(l, "%s: TXT string is %d bytes, and each may be at most %d", path, len(s), dns.MAX_CHARACTER_STRING)
			return false
		}
		append(strs, s)
	}
	return true
}

// See `answers_fit_a_message`: the bytes a 65535-byte message has for its answer
// records, headers included, once the header and a question of the longest name
// there can be are written.
@(private)
MAX_ANSWER_BYTES :: dns.MAX_MESSAGE - dns.HEADER_SIZE - (dns.MAX_NAME_WIRE + 4)

// See `parse_txt_strings`: the largest RDATA that always leaves room for the
// header, the question and the record's own header in a 65535-byte message.
@(private)
MAX_RECORD_RDATA :: MAX_ANSWER_BYTES - (dns.MAX_NAME_WIRE + dns.RECORD_FIXED_WIRE)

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
	n := netx.parse_decimal(s, u64(max(u16))) or_return
	return u16(n), true
}
