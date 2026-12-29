package config

import "core:fmt"
import "core:strings"
import "core:testing"
import "elodin:dns"

/*
The zone-file form of `answers:`, which is the half of a rewrite rule that says
what the record is rather than which name it is for.

Every case here is written the way the operator's other documents write it - a
registrar's mail setup page, a SIP provider's instructions, an SPF generator -
because that is the whole argument for the syntax: the fields are in the order
the RFC prints them, so a rule can be copied across without being translated.
*/
@(private = "file")
answers_doc :: proc(answers: string) -> string {
	return strings.concatenate(
		{MINIMAL + "rewrites:\n  - domain: example.com\n    answers: ", answers, "\n"},
		context.temp_allocator,
	)
}

@(private = "file")
rules_from :: proc(t: ^testing.T, answers: string, loc := #caller_location) -> []Rewrite {
	cfg, ok := expect_loads(t, answers_doc(answers), loc = loc)
	if !ok {
		return nil
	}
	return cfg.rewrites
}

@(test)
test_rewrite_mx_answer :: proc(t: ^testing.T) {
	rules := rules_from(t, `["MX 10 mail.example.com"]`)
	if !testing.expect(t, len(rules) == 1 && len(rules[0].answers) == 1, "expected one answer") {
		return
	}
	a := rules[0].answers[0]
	testing.expect_value(t, a.kind, Rewrite_Kind.MX)
	testing.expect_value(t, a.preference, u16(10))
	testing.expect_value(t, a.name, "mail.example.com.")

	// RFC 7505's null MX: the domain accepts no mail, and the root is a legal
	// exchange for saying so.
	null_mx := rules_from(t, `["MX 0 ."]`)
	if testing.expect(t, len(null_mx) == 1 && len(null_mx[0].answers) == 1, "expected one answer") {
		testing.expect_value(t, null_mx[0].answers[0].preference, u16(0))
		testing.expect_value(t, null_mx[0].answers[0].name, ".")
	}

	free_all(context.temp_allocator)
}

/*
A padded number is that number.

`MX 000010` is ten: refusing it while saying it "is not a number from 0 to
65535" would be a message arguing with itself. The reverse-name parser refuses a
padded octet on purpose - `050` there is a second spelling of a name - and the
distinction is worth keeping straight: a preference is a number, and a number
has one value however it is written.
*/
@(test)
test_rewrite_numbers_may_be_padded :: proc(t: ^testing.T) {
	rules := rules_from(t, `["MX 000010 mail.example.com", "MX 0020 backup.example.com"]`)
	if !testing.expect(t, len(rules) == 1 && len(rules[0].answers) == 2, "expected two answers") {
		return
	}
	testing.expect_value(t, rules[0].answers[0].preference, u16(10))
	testing.expect_value(t, rules[0].answers[1].preference, u16(20))

	srv := rules_from(t, `["SRV 00 05 05060 sip.example.com"]`)
	if testing.expect(t, len(srv) == 1 && len(srv[0].answers) == 1, "expected one answer") {
		testing.expect_value(t, srv[0].answers[0].weight, u16(5))
		testing.expect_value(t, srv[0].answers[0].port, u16(5060))
	}

	// Out of range is still out of range, however it is spelled, and a run of
	// digits long enough to overflow is refused rather than counted.
	over := [?]string{`["MX 65536 mail.example.com"]`, `["MX 00065536 mail.example.com"]`}
	for a in over {
		expect_refused(t, answers_doc(a), "rewrites[0].answers[0]", "preference")
	}

	free_all(context.temp_allocator)
}

@(test)
test_rewrite_srv_answer :: proc(t: ^testing.T) {
	rules := rules_from(t, `["SRV 0 5 5060 sip.example.com"]`)
	if !testing.expect(t, len(rules) == 1 && len(rules[0].answers) == 1, "expected one answer") {
		return
	}
	a := rules[0].answers[0]
	testing.expect_value(t, a.kind, Rewrite_Kind.SRV)
	testing.expect_value(t, a.priority, u16(0))
	testing.expect_value(t, a.weight, u16(5))
	testing.expect_value(t, a.port, u16(5060))
	testing.expect_value(t, a.name, "sip.example.com.")

	free_all(context.temp_allocator)
}

/*
TXT in both of its shapes, and the reason there are two.

Unquoted is the whole of the rest, so the common one-line record needs no
ceremony. Quoted is a sequence, which is what a TXT record is and what anything
longer than 255 bytes has to be written as.
*/
@(test)
test_rewrite_txt_answer :: proc(t: ^testing.T) {
	bare := rules_from(t, `["TXT hello world"]`)
	if testing.expect(t, len(bare) == 1 && len(bare[0].answers) == 1, "expected one answer") {
		a := bare[0].answers[0]
		testing.expect_value(t, a.kind, Rewrite_Kind.TXT)
		if testing.expect_value(t, len(a.strings), 1) {
			testing.expect_value(t, a.strings[0], "hello world")
		}
	}

	quoted := rules_from(t, `['TXT "v=spf1 -all"']`)
	if testing.expect(t, len(quoted) == 1 && len(quoted[0].answers) == 1, "expected one answer") {
		if testing.expect_value(t, len(quoted[0].answers[0].strings), 1) {
			testing.expect_value(t, quoted[0].answers[0].strings[0], "v=spf1 -all")
		}
	}

	pair := rules_from(t, `['TXT "part one" "part two"']`)
	if testing.expect(t, len(pair) == 1 && len(pair[0].answers) == 1, "expected one answer") {
		strs := pair[0].answers[0].strings
		if testing.expect_value(t, len(strs), 2) {
			testing.expect_value(t, strs[0], "part one")
			testing.expect_value(t, strs[1], "part two")
		}
	}

	// A quote and a backslash, which is the whole of the escaping.
	escaped := rules_from(t, `['TXT "say \"hi\" \\ once"']`)
	if testing.expect(t, len(escaped) == 1 && len(escaped[0].answers) == 1, "expected one answer") {
		if testing.expect_value(t, len(escaped[0].answers[0].strings), 1) {
			testing.expect_value(t, escaped[0].answers[0].strings[0], `say "hi" \ once`)
		}
	}

	// An empty string is a legal TXT record and says something: the name has one
	// and it holds nothing.
	empty := rules_from(t, `['TXT ""']`)
	if testing.expect(t, len(empty) == 1 && len(empty[0].answers) == 1, "expected one answer") {
		if testing.expect_value(t, len(empty[0].answers[0].strings), 1) {
			testing.expect_value(t, empty[0].answers[0].strings[0], "")
		}
	}

	free_all(context.temp_allocator)
}

// The explicit spellings of the three kinds that already had a short form, which
// an operator who has learned the type token will reach for.
@(test)
test_rewrite_explicit_address_and_name_types :: proc(t: ^testing.T) {
	rules := rules_from(t, `["A 192.168.1.50", "AAAA fd00::1"]`)
	if !testing.expect(t, len(rules) == 1 && len(rules[0].answers) == 2, "expected two answers") {
		return
	}
	testing.expect_value(t, rules[0].answers[0].kind, Rewrite_Kind.A)
	testing.expect_value(t, rules[0].answers[0].v4, [4]u8{192, 168, 1, 50})
	testing.expect_value(t, rules[0].answers[1].kind, Rewrite_Kind.AAAA)
	testing.expect_value(
		t,
		rules[0].answers[1].v6,
		[16]u8{0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
	)

	// On its own, an alias being the one answer that cannot share a name.
	alias := rules_from(t, `["CNAME new.example.com"]`)
	if testing.expect(t, len(alias) == 1 && len(alias[0].answers) == 1, "expected one answer") {
		testing.expect_value(t, alias[0].answers[0].kind, Rewrite_Kind.CNAME)
		testing.expect_value(t, alias[0].answers[0].name, "new.example.com.")
	}

	free_all(context.temp_allocator)
}

/*
A CNAME cannot sit beside other records at the same name (RFC 2181 section
10.1), and there cannot be two of them.

With a rule able to carry several types, a mixed list is the natural thing to
write, which is why the check sits beside them. A resolver meeting a CNAME beside an MX has met a
malformed answer, and what it does with one is its own business: some take the
first record, some refuse the lot.
*/
@(test)
test_a_cname_cannot_share_its_name :: proc(t: ^testing.T) {
	answers := [?]string {
		`["CNAME web.example.com", 'TXT "v=spf1 -all"']`,
		`["CNAME web.example.com", "MX 10 mail.example.com"]`,
		`[new.example.com, 192.168.1.50]`,
		`["CNAME one.example.com", "CNAME two.example.com"]`,
	}
	for a in answers {
		expect_refused(t, answers_doc(a), "CNAME")
	}

	// `block` is not a record and answers before the rest of the rule is looked
	// at, so it may sit anywhere.
	with_block := rules_from(t, `[block, new.example.com]`)
	testing.expect(t, len(with_block) == 1, "block beside a CNAME should load")

	free_all(context.temp_allocator)
}

/*
The short form, which is most of what is in anybody's file.

Pinned here beside the typed form because the two share a parser: a bare
address is an address, a bare name is a CNAME, and `block` is the name sunk.
*/
@(test)
test_rewrite_short_form :: proc(t: ^testing.T) {
	rules := rules_from(t, `[192.168.1.50, "fd00::10", block]`)
	if !testing.expect(t, len(rules) == 1 && len(rules[0].answers) == 3, "expected three answers") {
		return
	}
	testing.expect_value(t, rules[0].answers[0].kind, Rewrite_Kind.A)
	testing.expect_value(t, rules[0].answers[1].kind, Rewrite_Kind.AAAA)
	testing.expect_value(t, rules[0].answers[2].kind, Rewrite_Kind.Block)

	alias := rules_from(t, `[new.example.com]`)
	if testing.expect(t, len(alias) == 1 && len(alias[0].answers) == 1, "expected one answer") {
		testing.expect_value(t, alias[0].answers[0].kind, Rewrite_Kind.CNAME)
		testing.expect_value(t, alias[0].answers[0].name, "new.example.com.")
	}

	free_all(context.temp_allocator)
}

/*
An error names the key the rule actually used.

`answer:` and `answers:` are both accepted, so a file that says the first and is
told about `answers[0]` is being pointed at a key it does not contain. A scalar
has no index to name either.
*/
@(test)
test_rewrite_errors_name_the_key_that_was_used :: proc(t: ^testing.T) {
	singular := MINIMAL + "rewrites:\n  - domain: example.com\n    answer: \"MX ten mail.example.com\"\n"
	expect_refused(t, singular, "rewrites[0].answer: MX preference", prefix = true)

	// A list keeps its index, however long it is.
	expect_refused(t, answers_doc(`["MX ten mail.example.com"]`), "rewrites[0].answers[0]: MX preference", prefix = true)

	free_all(context.temp_allocator)
}

/*
A bare type token is a name, not a type, and a host really can be called `mx`.

This is what keeps the two forms from colliding, and it is the one case where
being wrong would be silent: read as a type, `answer: mx` would be an MX record
with no preference and no exchange, and there is no such thing.
*/
@(test)
test_a_bare_type_token_is_a_cname :: proc(t: ^testing.T) {
	tokens := [?]string{"mx", "txt", "srv", "a", "cname"}
	for name in tokens {
		rules := rules_from(t, strings.concatenate({"[", name, "]"}, context.temp_allocator))
		if testing.expectf(t, len(rules) == 1 && len(rules[0].answers) == 1, "%s: expected one answer", name) {
			a := rules[0].answers[0]
			testing.expectf(t, a.kind == .CNAME, "%s should be a CNAME, got %v", name, a.kind)
			testing.expect_value(
				t,
				a.name,
				strings.concatenate({name, "."}, context.temp_allocator),
			)
		}
	}
	free_all(context.temp_allocator)
}

/*
What the typed form buys: a mistake in it is an error with the rule named,
rather than a CNAME to something nobody meant.

Each of these is a plausible slip - a word where a number goes, a field left
out, one too many, an unterminated quote, a string over the wire's limit - and
each has exactly one reading, which is why it can be refused.
*/
@(test)
test_rewrite_typed_answers_are_checked :: proc(t: ^testing.T) {
	Case :: struct {
		answers: string,
		wants:   string,
	}
	cases := [?]Case {
		{`["MX ten mail.example.com"]`, "preference"},
		{`["MX 70000 mail.example.com"]`, "preference"},
		{`["MX 10"]`, "MX takes a preference and a host"},
		{`["MX 10 mail.example.com extra"]`, "MX takes a preference and a host"},
		{`["SRV 0 5 sip.example.com"]`, "SRV takes a priority"},
		{`["SRV 0 5 notaport sip.example.com"]`, "port"},
		{`["SRV 0 five 5060 sip.example.com"]`, "weight"},
		{`["A not.an.address"]`, "A needs an IPv4 address"},
		{`["A fd00::1"]`, "A needs an IPv4 address"},
		{`["AAAA 192.168.1.50"]`, "AAAA needs an IPv6 address"},
		{`['TXT "never closed']`, "never closed"},
		{`['TXT "one" two']`, "outside a quoted string"},
	}
	for c in cases {
		// Every one of them names the rule and the answer that was wrong.
		expect_refused(t, answers_doc(c.answers), c.wants, "rewrites[0].answers[0]")
	}
	free_all(context.temp_allocator)
}

/*
A type this does not answer, and a type that does not exist, are both errors
rather than a CNAME to a name with a space in it.

`PTR nas.home` is the plausible one - the reverse synthesis is documented right
beside this - and read as a name it would be an alias to the name
`ptr nas.home`, which `encode_name` puts on the wire quite happily, so every
client asking that name would get it, whatever type they asked for. A typo has the
same non-reading and so gets the same refusal.
*/
@(test)
test_rewrite_unknown_type_token_is_refused :: proc(t: ^testing.T) {
	answers := [?]string {
		`["PTR nas.home"]`,
		`["NS ns1.internal"]`,
		`["CAA 0 issue letsencrypt.org"]`,
		`["HTTPS 1 . alpn=h2"]`,
		`["MXX 10 mail.example.com"]`,
		// No type at all, several fields: read as a name, a nonsense CNAME.
		`["some random text"]`,
	}
	for a in answers {
		expect_refused(t, answers_doc(a), "rewrites[0].answers[0]", "record type")
	}

	// And MX, a type it does answer, is answered, so the refusal is about the
	// token rather than about anything having a space in it.
	rules := rules_from(t, `["MX 10 mail.example.com"]`)
	testing.expect(t, len(rules) == 1 && len(rules[0].answers) == 1, "MX should still parse")

	free_all(context.temp_allocator)
}

/*
`block` and `deny` fold case like the type tokens beside them.

`Block` read as a name is a CNAME to the host `block`, which is not merely
different from what was asked for but the opposite of it: the name resolves
instead of being sunk.
*/
@(test)
test_rewrite_block_folds_case :: proc(t: ^testing.T) {
	spellings := [?]string{"block", "Block", "BLOCK", "deny", "DENY"}
	for s in spellings {
		rules := rules_from(t, strings.concatenate({"[", s, "]"}, context.temp_allocator))
		if testing.expectf(t, len(rules) == 1 && len(rules[0].answers) == 1, "%s: expected one answer", s) {
			testing.expectf(
				t,
				rules[0].answers[0].kind == .Block,
				"%s should sink the name, got %v",
				s,
				rules[0].answers[0].kind,
			)
		}
	}
	free_all(context.temp_allocator)
}

/*
A name the wire cannot carry is a startup error, not a rule that quietly does
nothing.

Checked at load time because of where the failure would go: the record would
fail to encode at query time, `apply_rewrite` would give up, and the query would
carry on to the upstream - so the internal name the rule was written for leaves
the building and the public answer comes back, with nothing logged. A 64-byte label
and a name over 255 bytes are the two ways to write one.
*/
@(test)
test_rewrite_names_must_fit_on_the_wire :: proc(t: ^testing.T) {
	long_label := strings.concatenate(
		{strings.repeat("a", dns.MAX_LABEL_LEN + 1, context.temp_allocator), ".example.com"},
		context.temp_allocator,
	)
	deep := strings.repeat("abcdefghij.", 26, context.temp_allocator)

	answers := [?]string {
		strings.concatenate({`["MX 10 `, long_label, `"]`}, context.temp_allocator),
		// An empty label, which is the same class of unencodable name and the
		// one an operator actually produces, by typing a dot twice.
		`["MX 10 mail..example.org"]`,
		strings.concatenate({`["SRV 0 5 5060 `, long_label, `"]`}, context.temp_allocator),
		strings.concatenate({`["CNAME `, long_label, `"]`}, context.temp_allocator),
		strings.concatenate({`[`, long_label, `]`}, context.temp_allocator),
		strings.concatenate({`["MX 10 `, deep, `"]`}, context.temp_allocator),
	}
	for a in answers {
		expect_refused(t, answers_doc(a), "rewrites[0].answers[0]", "cannot be put on the wire")
	}

	// 63 bytes is the label limit, so one of exactly that is fine.
	ok_label := strings.concatenate(
		{strings.repeat("a", dns.MAX_LABEL_LEN, context.temp_allocator), ".example.com"},
		context.temp_allocator,
	)
	rules := rules_from(t, strings.concatenate({`["MX 10 `, ok_label, `"]`}, context.temp_allocator))
	testing.expect(t, len(rules) == 1 && len(rules[0].answers) == 1, "a 63-byte label should parse")

	free_all(context.temp_allocator)
}

/*
Both keys on one rule is refused rather than resolved in silence.

Resolving it would let `answer:` win and drop `answers:`, and since rules can
hold several records the obvious way to add an MX to a rule that has an address
is to write the second key under the first - which would throw the MX away and
pass `--check` while doing it.
*/
@(test)
test_a_rule_may_not_have_both_answer_keys :: proc(t: ^testing.T) {
	src := MINIMAL + "rewrites:\n  - domain: example.com\n    answer: 192.168.1.50\n    answers: [\"MX 10 mail.example.com\"]\n"
	expect_refused(t, src, "rewrites[0]", "both")
	free_all(context.temp_allocator)
}

/*
The rule's own `domain:` is held to the wire's limits too.

A rule is matched against a name that came off the wire, so a domain the wire
cannot carry is a rule no query can ever equal: it sits in a configuration
`--check` passed, matching nothing, which is the outcome the answer-side check
is there to prevent.
*/
@(test)
test_rewrite_domain_must_fit_the_wire :: proc(t: ^testing.T) {
	long_label := strings.concatenate(
		{strings.repeat("a", dns.MAX_LABEL_LEN + 1, context.temp_allocator), ".home"},
		context.temp_allocator,
	)
	src := strings.concatenate(
		{
			MINIMAL + "rewrites:\n  - domain: ",
			long_label,
			"\n    answer: 192.168.1.50\n",
		},
		context.temp_allocator,
	)
	expect_refused(t, src, "rewrites[0].domain cannot be put on the wire", prefix = true)

	// A wildcard's suffix is a name as well, and is checked the same way.
	wild := strings.concatenate(
		{
			MINIMAL + "rewrites:\n  - domain: \"*.",
			long_label,
			"\"\n    answer: 192.168.1.50\n",
		},
		context.temp_allocator,
	)
	expect_refused(t, wild, "rewrites[0].domain cannot be put on the wire", prefix = true)

	free_all(context.temp_allocator)
}

/*
Records that each fit and together do not.

A rule answers with all of its records of the queried type at once, and the
encoder's response to a message it cannot fill is to truncate rather than to
complain - at the same 65535 over TCP as over UDP, so the client has nowhere
larger to retry. Here it is hundreds of records at one name.
*/
@(test)
test_a_rule_may_not_hold_more_than_a_message :: proc(t: ^testing.T) {
	long := strings.repeat("x", dns.MAX_CHARACTER_STRING, context.temp_allocator)
	b := strings.builder_make(context.temp_allocator)
	strings.write_string(&b, "[")
	for i in 0 ..< 300 {
		if i > 0 {
			strings.write_string(&b, ", ")
		}
		strings.write_string(&b, "\"TXT ")
		strings.write_string(&b, long)
		strings.write_string(&b, "\"")
	}
	strings.write_string(&b, "]")

	expect_refused(t, answers_doc(strings.to_string(b)), "rewrites[0]", "at most")

	// A handful of the same records is fine, the limit being about hundreds.
	ok_rules := rules_from(t, `["TXT one", "TXT two", "TXT three"]`)
	testing.expect(t, len(ok_rules) == 1, "three TXT records should load")

	free_all(context.temp_allocator)
}

// The strings of a TXT record whose RDATA is exactly `rdata` bytes: 255-byte
// strings, each 256 with its length octet, and one shorter for what is left.
@(private = "file")
txt_strings :: proc(rdata: int) -> []string {
	assert(rdata > 0)
	strs := make([dynamic]string, context.temp_allocator)
	for left := rdata; left > 0; {
		n := min(left, 1 + dns.MAX_CHARACTER_STRING) - 1
		append(&strs, strings.repeat("x", n, context.temp_allocator))
		left -= 1 + n
	}
	return strs[:]
}

// `txt_strings(rdata)` as a quoted TXT answer.
@(private = "file")
txt_of_rdata :: proc(rdata: int) -> string {
	b := strings.builder_make(context.temp_allocator)
	strings.write_string(&b, "'TXT")
	for s in txt_strings(rdata) {
		strings.write_string(&b, " \"")
		strings.write_string(&b, s)
		strings.write_string(&b, "\"")
	}
	strings.write_string(&b, "'")
	return strings.to_string(b)
}

/*
A record at the per-record limit loads, and the answer limit charges each
record's header once (#907).

A record of `MAX_RECORD_RDATA` is one `parse_txt_strings` holds to what always
fits, so the answer it makes up on its own must not be refused for the header
it already left room for. Two records are refused one byte past the answer's
budget, and load at it.
*/
@(test)
test_the_answer_limit_charges_each_record_header_once :: proc(t: ^testing.T) {
	// The premise: a record of `MAX_RECORD_RDATA` fits a message at the longest
	// owner and question name there can be, uncompressed.
	label := strings.repeat("a", dns.MAX_LABEL_LEN, context.temp_allocator)
	tail := strings.repeat("b", dns.MAX_NAME_WIRE - 3 * (1 + dns.MAX_LABEL_LEN) - 2, context.temp_allocator)
	owner := strings.concatenate({label, ".", label, ".", label, ".", tail, "."}, context.temp_allocator)
	m := dns.Message {
		question = {{name = owner, type = .TXT, class = .IN}},
		answer   = {{name = owner, type = .TXT, class = .IN, ttl = 300, data = dns.Rdata_TXT{strings = txt_strings(MAX_RECORD_RDATA)}}},
	}
	wire, truncated, err := dns.encode_message(m, context.temp_allocator, compress = false)
	if !testing.expectf(t, err == nil && !truncated, "premise: the record fits a message: err %v, truncated %v", err, truncated) {
		return
	}
	testing.expect_value(t, len(wire), dns.MAX_MESSAGE)

	rules := rules_from(t, strings.concatenate({"[", txt_of_rdata(MAX_RECORD_RDATA), "]"}, context.temp_allocator))
	testing.expect(t, len(rules) == 1, "one record at the per-record limit should load")

	// Two records, each charged the longest owner and its header, at the answer's
	// budget and one byte past it.
	headers := 2 * (dns.MAX_NAME_WIRE + dns.RECORD_FIXED_WIRE)
	first := MAX_RECORD_RDATA - 1000
	pair :: proc(first, second: int) -> string {
		return strings.concatenate({"[", txt_of_rdata(first), ", ", txt_of_rdata(second), "]"}, context.temp_allocator)
	}
	at := rules_from(t, pair(first, MAX_ANSWER_BYTES - headers - first))
	testing.expect(t, len(at) == 1, "two records at the answer's budget should load")
	want := fmt.tprintf("come to about %d bytes, and one answer may be at most %d", MAX_ANSWER_BYTES + 1, MAX_ANSWER_BYTES)
	expect_refused(t, answers_doc(pair(first, MAX_ANSWER_BYTES - headers - first + 1)), "rewrites[0].answers", want)

	// `block` sends no record, so it is not charged: beside a record at the
	// per-record limit, the rule still loads.
	blocked := rules_from(t, strings.concatenate({"[", txt_of_rdata(MAX_RECORD_RDATA), ", block]"}, context.temp_allocator))
	testing.expect(t, len(blocked) == 1, "a record at the per-record limit beside block should load")

	free_all(context.temp_allocator)
}

/*
An answer that cannot be parsed takes its whole rule with it.

Relying on `load_string` treating these errors as fatal would be all that kept
a half-parsed rule out of the resolver, and a rule with no usable answers reads
to the server as a record-only rule it should step over. The rule is dropped
here instead, the way every other failure in `load_rewrites`
drops one.
*/
@(test)
test_a_bad_answer_drops_its_rule :: proc(t: ^testing.T) {
	src := MINIMAL + "rewrites:\n  - domain: example.com\n    answers: [\"MX ten mail.example.com\", 192.168.1.50]\n  - domain: other.example\n    answer: 192.168.1.51\n"
	cfg, err := load_string(src, context.temp_allocator)
	if _, has := err.?; !testing.expect(t, has, "a bad answer was accepted") {
		return
	}
	// The rule with the bad answer is gone rather than standing with one answer
	// missing; the rule after it is untouched.
	if testing.expectf(t, len(cfg.rewrites) == 1, "wanted only other.example.: %v", cfg.rewrites) {
		testing.expect_value(t, cfg.rewrites[0].domain, "other.example.")
		testing.expect_value(t, cfg.rewrites[0].answers[0].v4, [4]u8{192, 168, 1, 51})
	}

	free_all(context.temp_allocator)
}

/*
The 255-byte limit on one <character-string>, which is the length octet in front
of it and not a policy of this file's.

Refused rather than split, because splitting changes what the record says: where
the pieces join is the client's business, and a DKIM key cut somewhere this
server chose is a mail domain that fails to verify with nothing in the log.
*/
@(test)
test_rewrite_txt_string_length_limit :: proc(t: ^testing.T) {
	long := strings.repeat("x", dns.MAX_CHARACTER_STRING + 1, context.temp_allocator)
	expect_refused(t, answers_doc(strings.concatenate({`["TXT `, long, `"]`}, context.temp_allocator)), "rewrites[0].answers[0]", "255")

	// And 255 exactly is fine, the limit being inclusive.
	ok_len := strings.repeat("x", dns.MAX_CHARACTER_STRING, context.temp_allocator)
	rules := rules_from(t, strings.concatenate({`["TXT `, ok_len, `"]`}, context.temp_allocator))
	if testing.expect(t, len(rules) == 1 && len(rules[0].answers) == 1, "expected one answer") {
		testing.expect_value(t, len(rules[0].answers[0].strings[0]), dns.MAX_CHARACTER_STRING)
	}

	free_all(context.temp_allocator)
}

/*
`*.` is a wildcard on the root, which is every name there is: one rule that
rewrites every query, written in a way nothing about the file admits to. Refused
as `upstream.zones` and `rebind.allow_domains` refuse the root.
*/
@(test)
test_a_wildcard_on_the_root_is_refused :: proc(t: ^testing.T) {
	// The root refusal itself, not any other error on the same domain.
	expect_refused(
		t,
		MINIMAL + "rewrites:\n  - domain: \"*.\"\n    answer: 192.168.1.50\n",
		"rewrites[0].domain",
		"rewrites every name",
	)
	free_all(context.temp_allocator)
}

// `*` alone names what `*.` does, and is refused the same way.
@(test)
test_a_bare_star_rewrite_is_refused_as_the_root :: proc(t: ^testing.T) {
	expect_refused(
		t,
		MINIMAL + "rewrites:\n  - domain: \"*\"\n    answer: 192.168.1.50\n",
		"rewrites[0].domain: \"*.\" rewrites every name; write the zone the rule is for, such as *.lan",
		exact = true,
		count = 1,
	)
	free_all(context.temp_allocator)
}
