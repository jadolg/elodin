package dnssec

import "base:runtime"
import "core:mem"
import "core:strings"
import "core:testing"
import "core:time"
import "elodin:dns"
import "elodin:loop"
import "elodin:testkit"

/*
Real signed DNS traffic, captured from a public resolver and frozen here.

The validator is exercised against genuine chains - root and com signed with
RSA/SHA-256, cloudflare.com and example.com with ECDSA P-256, ed25519.nl with
Ed25519 - plus real NSEC and NSEC3 denial proofs and a real insecure
delegation. Generating these with our own signer instead would let a
canonicalisation bug agree with itself and still pass.

The signatures have fixed validity windows, so the tests pin `now` to
FIXTURE_TIME, which sits inside every one of them.

The generated tables beside the tests that use them (`DG_FIXTURES`,
`SH_FIXTURES`, ...) are the output of `testdata/gen/sign_fixtures.py`, signed
inside the same window. The helpers below read either kind.
*/

/*
2026-08-02T10:00:00Z, which falls inside the validity period of every signature
in the fixtures. Passing the time in rather than reading the clock is what keeps
captured traffic usable as a test vector: the bytes are frozen, so the moment
they are judged against has to be too.
*/
FIXTURE_TIME :: 1785664800

fixture_now :: proc() -> time.Time {
	return time.unix(FIXTURE_TIME, 0)
}

/*
A fixture's instant on the zone cache's clock, for a test that seeds or reads the
cache by hand. `FIXTURE_TIME` is the moment of the call, so an entry seeded at it
lies on the same clock as one a walk stores: live to any walk until its lifetime
has run on the real clock, however long the test binary had run before seeding
it. A test moving its own clock forward still expires it.
*/
fixture_moment :: proc(t: time.Time) -> loop.Moment {
	return loop.moment_add(loop.moment_now(), time.diff(fixture_now(), t))
}

holds :: proc(records: []dns.Record, name: string, type: dns.Type) -> bool {
	for rec in records {
		if rec.type == type && dns.name_equal_fold(rec.name, name) {
			return true
		}
	}
	return false
}

// How many RRSIGs at `name` cover `covered`. Asked for by what it covers,
// because one owner carries signatures over several types at once and "an
// RRSIG survived" would be answered by any of them.
holds_signature_over :: proc(records: []dns.Record, name: string, covered: dns.Type) -> int {
	return len(sigs_covering(records, name, covered, .IN, context.temp_allocator))
}

// Every name in `names` owns its own slot of `v`'s non-cut table, so a test that
// remembers them all loses none of them to a collision (issue #362).
expect_distinct_non_cut_slots :: proc(t: ^testing.T, v: ^Validator, names: []string) {
	// Hashed as the table hashes them: folded, so a name's case cannot pick
	// a different slot from the one the walk would use.
	slot_of :: proc(v: ^Validator, name: string) -> int {
		buf: [dns.MAX_NAME_PRESENTATION]u8
		key, ok := dns.fold_into(name, buf[:])
		if !ok {
			panic("a name too long to fold")
		}
		return non_cut_slot(v, key)
	}
	slots := make([]int, len(names), context.temp_allocator)
	for name, i in names {
		slots[i] = slot_of(v, name)
		for other, j in names[:i] {
			testing.expectf(t, slots[j] != slots[i], "%s and %s share non-cut slot %d", name, other, slots[i])
		}
	}
}

// An Ed25519 zone key for `example.com.`, the one the signatures in
// `check_signature_test.odin` and `signing_scratch_test.odin` are made with.
ED25519_KEY_RDATA :: "0101030fe6087a0da6db23c6753cb6ee6edc1cc7683652baa4d3edf04c5c62bd8cbfc884"
ED25519_KEY_TAG :: 14506

// `ED25519_KEY_RDATA` as a key set of one. A key that does not decode or parse
// is a broken test, so it panics.
ed25519_key :: proc() -> []Dnskey {
	rdata := testkit.unhex(ED25519_KEY_RDATA)
	key, err := parse_dnskey(rdata)
	if err != .None {
		panic("the test key does not parse")
	}
	keys := make([]Dnskey, 1, context.temp_allocator)
	keys[0] = key
	return keys
}

/*
An RRSIG record at `owner` carrying `sig`, its RDATA laid out as RFC 4034
section 3.1 has it. What tests forge signatures with: nothing about it has to
verify, only parse.
*/
rrsig_record :: proc(owner: string, sig: Rrsig, ttl := u32(300)) -> dns.Record {
	name: [dns.MAX_NAME_WIRE]u8
	n, err := dns.encode_name(sig.signer, name[:])
	if err != .None {
		panic("cannot encode the signer")
	}
	out := make([dynamic]u8, 0, RRSIG_SIGNER + n + len(sig.signature), context.temp_allocator)
	dns.append_u16(&out, u16(sig.type_covered))
	append(&out, sig.algorithm, sig.labels)
	dns.append_u32(&out, sig.original_ttl)
	dns.append_u32(&out, sig.expiration)
	dns.append_u32(&out, sig.inception)
	dns.append_u16(&out, sig.key_tag)
	append(&out, ..name[:n])
	append(&out, ..sig.signature)
	return dns.Record{name = owner, type = .RRSIG, class = .IN, ttl = ttl, data = dns.Rdata_Raw{data = out[:]}}
}

// Where the fields `rrsig_mutant` alters sit in RRSIG RDATA (RFC 4034 section 3.1).
RRSIG_ORIGINAL_TTL :: 4
RRSIG_EXPIRATION :: 8
RRSIG_INCEPTION :: 12
RRSIG_KEY_TAG :: 16
RRSIG_SIGNER :: RRSIG_FIXED_PREFIX

/*
What `rrsig_mutant` changes in a copy of a genuine signature:

- `Signature`: the last eight bytes of the signature flipped, so it no longer
  verifies while every field the free pre-checks read stays genuine;
- `Key_Tag`: the key tag flipped, naming a key the zone never published, which
  `signature_worth_trying` refuses without doing any work;
- `Closed_Window`: the expiration set to the inception, a window that closed
  the moment it opened;
- `Original_Ttl`: one bit of the Original TTL, which is signed data and not the
  signature.
*/
Rrsig_Damage :: enum {
	Signature,
	Key_Tag,
	Closed_Window,
	Original_Ttl,
}

// A copy of the RRSIG `real` with `damage` done to its RDATA. Everything else
// about the record is kept.
rrsig_mutant :: proc(real: dns.Record, damage: bit_set[Rrsig_Damage], allocator := context.temp_allocator) -> dns.Record {
	rdata, is_raw := raw_rdata(real)
	if !is_raw {
		panic("the signature to copy did not arrive as raw RDATA")
	}
	out := make([]u8, len(rdata), allocator)
	copy(out, rdata)
	if .Signature in damage {
		// The signature starts after the signer name, which RRSIG RDATA carries
		// uncompressed, so a short signature never takes the signer with it.
		start := RRSIG_SIGNER
		for start < len(out) && out[start] != 0 {
			start += int(out[start]) + 1
		}
		for i in max(start + 1, len(out) - 8) ..< len(out) {
			out[i] ~= 0xff
		}
	}
	if .Key_Tag in damage {
		out[RRSIG_KEY_TAG] ~= 0xff
		out[RRSIG_KEY_TAG + 1] ~= 0xff
	}
	if .Closed_Window in damage {
		copy(out[RRSIG_EXPIRATION:RRSIG_INCEPTION], out[RRSIG_INCEPTION:RRSIG_KEY_TAG])
	}
	if .Original_Ttl in damage {
		out[RRSIG_ORIGINAL_TTL] ~= 0x01
	}
	return dns.Record{name = real.name, type = .RRSIG, class = real.class, ttl = real.ttl, data = dns.Rdata_Raw{data = out}}
}

// An NSEC record at `owner` naming `next` and holding `types`.
nsec_rr :: proc(owner, next: string, types: []dns.Type) -> Nsec_Rr {
	return Nsec_Rr{owner = owner, rr = Nsec{next = next, types = testkit.type_bitmap(..types)}}
}

// What the temporary arena has handed out so far, for a test that measures
// what a call costs by the difference.
arena_used :: proc() -> int {
	return int((cast(^runtime.Arena)context.temp_allocator.data).total_used)
}

// A request's decode counter already past its budget, so the first charge
// against it is refused.
SPENT :: dns.REQUEST_DECODE_BUDGET + 1

// The fixture under `key` in `table`, the captured set when that is nil. A key
// the table lacks is a broken test.
fixture :: proc(key: string, table: []Fixture = nil) -> Fixture {
	for f in (table if table != nil else FIXTURES) {
		if f.key == key {
			return f
		}
	}
	panic("no fixture under that key")
}

// The reply under `key` in `fixtures`, decoded. A missing key or a wire that is
// not hex is a broken test, not a verdict, so it panics.
scenario_fixture :: proc(fixtures: []Fixture, key: string) -> []u8 {
	return testkit.unhex(fixture(key, fixtures).wire)
}

// The reply `fixtures` holds for a lookup, the way an upstream would answer it.
// No fixture is no answer; a fixture that is not hex is a broken test, so it
// panics rather than read as an upstream that never replied.
fixture_answer :: proc(fixtures: []Fixture, name: string, type: dns.Type, allocator: mem.Allocator) -> ([]u8, bool) {
	for f in fixtures {
		if f.type == type && dns.name_equal_fold(f.name, name) {
			return testkit.unhex(f.wire, allocator), true
		}
	}
	return nil, false
}

// Answers from the table `ctx` points at (a `^[]Fixture`), standing in for the
// upstream the validator would otherwise have to ask.
scenario_query :: proc(ctx: rawptr, name: string, type: dns.Type, allocator: mem.Allocator, _: ^time.Tick) -> ([]u8, bool) {
	return fixture_answer((^[]Fixture)(ctx)^, name, type, allocator)
}

/*
The trust anchors in `texts`, DS records in presentation form; nil for none,
which `Options` reads as the built-in root anchors. A fixture anchor that does
not parse is a broken test, so it panics rather than hand back a nil validator
every caller would have to check.
*/
fixture_anchors :: proc(texts: ..string) -> []Trust_Anchor {
	if len(texts) == 0 {
		return nil
	}
	anchors := make([]Trust_Anchor, len(texts), context.temp_allocator)
	for text, i in texts {
		anchor, ok := parse_trust_anchor(text, context.temp_allocator)
		if !ok {
			panic("a fixture trust anchor does not parse")
		}
		anchors[i] = anchor
	}
	return anchors
}

// A validator answered from `fixtures` and anchored at `anchors`, with the NSEC3
// iteration ceiling `max_nsec3_iterations` sets (zero for the default).
scenario_validator :: proc(fixtures: ^[]Fixture, anchors: ..string, max_nsec3_iterations := 0) -> ^Validator {
	return make_validator(scenario_query, fixtures, Options{anchors = fixture_anchors(..anchors), max_nsec3_iterations = max_nsec3_iterations})
}

/*
`wire` with every RRSIG taken out of its answer section, re-encoded; false, with
the failure reported, if it does not decode or encode.
*/
without_rrsigs :: proc(t: ^testing.T, wire: []u8, loc := #caller_location) -> (stripped: []u8, ok: bool) {
	msg, derr := dns.decode_message(wire, context.temp_allocator)
	if !testing.expectf(t, derr == .None, "the fixture should decode: %v", derr, loc = loc) {
		return nil, false
	}
	kept := make([dynamic]dns.Record, 0, len(msg.answer), context.temp_allocator)
	for rec in msg.answer {
		if rec.type != .RRSIG {
			append(&kept, rec)
		}
	}
	msg.answer = kept[:]
	enc: dns.Encode_Error
	stripped, _, enc = dns.encode_message(msg, context.temp_allocator)
	return stripped, testing.expectf(t, enc == .None, "the stripped answer should encode: %v", enc, loc = loc)
}

// An NSEC3 iteration ceiling under the generated zones' twelve iterations.
STRICT_NSEC3_ITERATIONS :: 5

// `wire`, the reply to `qname`'s `qtype`, validated at `now` by a fresh validator
// answered from `fixtures` and anchored at `anchors`, gone again by the return.
scenario_validate :: proc(fixtures: ^[]Fixture, qname: string, qtype: dns.Type, wire: []u8, anchors: ..string, now := i64(FIXTURE_TIME)) -> Result {
	v := scenario_validator(fixtures, ..anchors)
	defer destroy_validator(v)
	return validate(v, qname, qtype, wire, time.unix(now, 0))
}

/*
An upstream that counts what it is asked: every lookup, the lookups no fixture
answers, the first name asked, and every name and type in order. The names and
the list are on the temporary allocator, so a `free_all` of it ends the record:
an upstream is read before that, and made anew after. It answers from
`fixtures`, so with none it answers nothing. A nil ctx refuses without
counting, for a test that reaches no upstream at all.
*/
Counting_Upstream :: struct {
	fixtures: []Fixture,
	calls:    int,
	misses:   int,
	first:    string,
	asked:    [dynamic]Lookup,
}

// One name and type a `Counting_Upstream` was asked for.
Lookup :: struct {
	name: string,
	type: dns.Type,
}

// Whether `u` was asked for `type` at `name`.
counting_asked :: proc(u: Counting_Upstream, name: string, type: dns.Type) -> bool {
	for ask in u.asked {
		if ask.type == type && dns.name_equal_fold(ask.name, name) {
			return true
		}
	}
	return false
}

counting_query :: proc(ctx: rawptr, name: string, type: dns.Type, allocator: mem.Allocator, _: ^time.Tick) -> ([]u8, bool) {
	if ctx == nil {
		return nil, false
	}
	u := (^Counting_Upstream)(ctx)
	u.calls += 1
	if u.first == "" {
		u.first = strings.clone(name, context.temp_allocator)
	}
	if u.asked == nil {
		u.asked = make([dynamic]Lookup, context.temp_allocator)
	}
	append(&u.asked, Lookup{strings.clone(name, context.temp_allocator), type})
	wire, ok := fixture_answer(u.fixtures, name, type, allocator)
	if !ok {
		u.misses += 1
	}
	return wire, ok
}

Fixture :: struct {
	key:   string,
	name:  string,
	type:  dns.Type,
	wire:  string,
}

FIXTURES := []Fixture{
	{
		key   = "root_dnskey",
		name  = ".",
		type  = .DNSKEY,
		wire  = "123481a000010004000000010000300001000030000100000b4901080100030803010001e0980fa67b5962952deb9682" +
			"8c0a3fede0f86b357272caabb6b709a431429bfc6dfb85548d169c6df7a9a487fccc3d2018227eb7737f85d8fc340b9f" +
			"2049f4c7da3b2016b8468499827e1903e2c1555fb2d1b0480d4c71f14952db5382ad87baeef8280461b40f303e8fcddd" +
			"7732610b4d873faa08ce4d05bdde731fe76b0eac61a6fd2f14ba7f6714d2ad37fbe04fe4ab3451e7fc58909aff58b309" +
			"813ebcc930a25b55fad10d6b78695e267b8e57bfc5d81a66b3e2e591a6c8b548df88355d562b365b0209398dbc54087f" +
			"35b949315016c4298b3733c859fdaf72f34b1c4f08dc1d9421bce1b111d0199dc2a6c5e936a7bfe17130e6afada8648f" +
			"8c08cb99000030000100000b4901080101030803010001acffb409bcc939f831f7a1e5ec88f7a59255ec53040be43202" +
			"7390a4ce896d6f9086f3c5e177fbfe118163aaec7af1462c47945944c4e2c026be5e98bbcded25978272e1e3e079c509" +
			"4d573f0e83c92f02b32d3513b1550b826929c80dd0f92cac966d17769fd5867b647c3f38029abdc48152eb8f207159ec" +
			"c5d232c7c1537c79f4b7ac28ff11682f21681bf6d6aba555032bf6f9f036beb2aaa5b3778d6eebfba6bf9ea191be4ab0" +
			"caea759e2f773a1f9029c73ecb8d5735b9321db085f1b8e2d8038fe2941992548cee0d67dd4547e11dd63af9c9fc1c54" +
			"66fb684cf009d7197c2cf79e792ab501e6a8a1ca519af2cb9b5f6367e94c0d47502451357be1b5000030000100000b49" +
			"01080101030803010001af7a8deba49d995a792aefc80263e991efdbc86138a931deb2c65d5682eab5d3b03738e3dfdc" +
			"89d96da64c86c0224d9ce02514d285da3068b19054e5e787b2969058e98e12566c8c808c40c0b769e1db1a24a1bd9b31" +
			"e303184a31fc7bb56b85bbba8abc02cd5040a444a36d47695969849e16ad856bb58e8fac8855224400319bdab224d83f" +
			"c0e66aab32ff74bfeaf0f91c454e6850a1295207bbd4cdde8f6ffb08faa9755c2e3284efa01f99393e18786cb132f1e6" +
			"6ebc6517318e1ce8a3b7337ebb54d035ab57d9706ecd9350d4afacd825e43c8668eece89819caf6817af62dc4fbd82f0" +
			"e33f6647b2b6bda175f14607f59f4635451e6b27df282ef73d8700002e000100000b490113003008000002a3006a8795" +
			"006a6be5804f660090aa5a3c4c8a0e134db3dae2ce9c8e11c2b6370834e2539011e5202f5ef97d1d56ef34f30a8f7a2e" +
			"97f9c6e31e37dbd9287ab7eb6622ea95f5d417822f925e8d1274ab839f94dbb68e48d9a6a5b825635e8a6d20689c5dd9" +
			"f83c30c87baa0f6066731f14bccaf32d87b9dbdef891772c3fcc8c83e974f77f184212ab29e638b631366a25d9e28c76" +
			"20c9dd13715537f3984a3c42a5c6183128cd67f9a4cf57bd36b6d8b2c9dfb3476e5c13d1e7879e1c4ac2de6ae111fb61" +
			"a6e60b63655207b947f1a80900f45897668b5dfd3bb0f2c910dad5810748f8a074b0d18d7b809b0d5a701acb6e6bd2ec" +
			"5f63d596dcd8c9b530ef76e33eb3f4bdc65cf95a495d4d2700002904d0000080000000",
	},
	{
		key   = "com_ds",
		name  = "com.",
		type  = .DS,
		wire  = "123481a0000100020000000103636f6d00002b0001c00c002b000100014c7500244d060d028acbb0cd28f41250a80a49" +
			"1389424d341522d946b0da0c0291f2d3d771d7805ac00c002e000100014c750113002b0801000151806a7f49906a6e18" +
			"00e1b40054a52c6f77fdbd45157af37579a576e7a219967bb5e147adaf3ad171cff95910a6b08f5c51eecf1d9cfa42c9" +
			"0ac8645beba3f777ae9f6b14c6a6c1a1574de2e7b5b88c678b8da7eec4d96bb044efbc88022531c8ed1512169bed91bf" +
			"72732780000042635c45e71d8ee8de61b7a702c67e663cdaf8a6f3a292b5c8840f5a3ecd19b8954ee9f92aaea32c98ba" +
			"6f63576e5ccfa3bdcefdefabe4bcae80d97564581360f1659be7d9ebacad26e7b4a3192ac517b478a6a227c1926b8861" +
			"7be0f7abf05c7d34853a19ac06e067f70fb2b17db2acf99ad358dce265c44d98d5303b6560d7279f15e8aa20f0551973" +
			"93eb355ef35805f676609837e2d83a15c1bd6d8500002904d0000080000000",
	},
	{
		key   = "com_dnskey",
		name  = "com.",
		type  = .DNSKEY,
		wire  = "123481a0000100030000000103636f6d0000300001c00c003000010000173700440100030da3aa27a7eb7aea8960dcf1" +
			"61b885da69ab68813dceaea1ebaade3c224606bb1c16f2d4a7415306c8ef934a6a7cb1346d903f649be37f550befb6a5" +
			"4cf2b6bdfdc00c003000010000173700440101030db71f0465101ddbe2bf0c9455d12fa16c1cda44f4bf1ba2553418ad" +
			"1f3aa9b06973f21b84eb532cf4035ee8d4832ca26d89306a7d32560c0cb0129d450ac10835c00c002e00010000173700" +
			"5700300d01000151806a79d9fb6a66124f4d0603636f6d00816a16200155ff4df8b97041eec6aa374984f6b4c53e5309" +
			"fcb9ee5b72a8baf07225c0180aa8b3add93956e2f7fd551a8370820bc709440a9749b779a39f267c00002904d0000080" +
			"000000",
	},
	{
		key   = "cloudflare_ds",
		name  = "cloudflare.com.",
		type  = .DS,
		wire  = "123481a000010002000000010a636c6f7564666c61726503636f6d00002b0001c00c002b000100015180002409430d02" +
			"32996839a6d808afe3eb4a795a0e6a7a39a76fc52ff228b22b76f6d63826f2b9c00c002e0001000151800057002b0d02" +
			"000151806a728b2b6a694043a1e603636f6d00a33ae938958c3a6ed0aae608121a2efcdedb68819c5f3c99e12772b9b6" +
			"3a5f0e3bd08506080e56db3013f2a711000f16435b3944912e58bcb2feb5cabeeb3f5c00002904d0000080000000",
	},
	{
		key   = "cloudflare_dnskey",
		name  = "cloudflare.com.",
		type  = .DNSKEY,
		wire  = "123481a000010003000000010a636c6f7564666c61726503636f6d0000300001c00c003000010000064900440100030d" +
			"a09311112cf9138818cd2feae970ebbd4d6a30f6088c25b325a39abbc5cd1197aa098283e5aaf421177c2aa5d714992a" +
			"9957d1bcc18f98cd71f1f1806b65e148c00c003000010000064900440101030d99db2cc14cabdc33d6d77da63a2f15f7" +
			"1112584f234e8d1dc428e39e8a4a97e1aa271a555dc90701e17e2a4c4b6f120b7c32d44f4ac02bd894cf2d4be7778a19" +
			"c00c002e000100000649006200300d0200000e106a9f95446a4f29c409430a636c6f7564666c61726503636f6d001e19" +
			"786d37fa6e2e9fb13915c014c2cf750b17fdec49ddb3ac2339b972a8c2d4c7dd462a7d86ff8845de3d936f3d0a49d1b5" +
			"52f29dd0be471bda727d007b704200002904d0000080000000",
	},
	{
		key   = "cloudflare_a",
		name  = "www.cloudflare.com.",
		type  = .A,
		wire  = "123481a00001000300000001037777770a636c6f7564666c61726503636f6d0000010001c00c000100010000012c0004" +
			"68107b60c00c000100010000012c000468107c60c00c002e00010000012c006600010d030000012c6a6fcfb06a6d1090" +
			"86c9037777770a636c6f7564666c61726503636f6d0012a1ba1b2fed4ff11f805c85448ca14f97d9f8e1bc19d2bb42d6" +
			"8ea940630d1e3e17a8595f7f2edc21ce8b8491f08d97598e6f81232b080266c495ef71f8fbfe00002904d00000800000" +
			"00",
	},
	{
		key   = "nxdomain_com",
		name  = "zzzz-does-not-exist-xq7.com.",
		type  = .A,
		wire  = "123481830001000000080001177a7a7a7a2d646f65732d6e6f742d65786973742d78713703636f6d0000010001c02400" +
			"06000100000384003d01610c67746c642d73657276657273036e657400056e73746c640c766572697369676e2d677273" +
			"c0246a6e700e000007080000038400093a8000000384c024002e000100000384005700060d01000003846a77aa8e6a6e" +
			"5fa6a1e603636f6d005b658f99fbe9829253f728ff5c81f3378e7a41c1258cc488cf223e624622d5aa14a7858d63b368" +
			"d07077d699e4242ecdadbacb6f607e334961b3aa260336961e204e304c50494a35393849545449304b324f4c4a475035" +
			"35355045554145424553c02400320001000003840022010100000014b82b9b1c9e45b01ad84ea40ef5760ef610221f1f" +
			"0006200000000012c0d9002e000100000384005700320d02000003846a73d3956a6a88ada1e603636f6d00657874f60c" +
			"70d861fdebe6a9f9557a5506ead85e659dd440773fe423783202a37113ac6b68244b29292cfd58c03f6ca583556ab068" +
			"c9d364768b76635a0b5c5920434b30504f4a4d473837344c4a5245463745464e38343330515649543842534dc0240032" +
			"00010000038400230101000000146501a1f9b0431d4a29c7dfa99833a16ff9c8a2b5000722000000000290c18b002e00" +
			"0100000384005700320d02000003846a73d4b26a6a89caa1e603636f6d0004be77410e98eb351c448375d0cf4cb3d96c" +
			"8389f8e6f12d12f5a6098752fab9eee8460907602dec0a4e57056532e72f5dc205e94f688b0d641eadf7bf46910c2033" +
			"524c32513538323035363837433849394b43394d563436444748434e533435c024003200010000038400220101000000" +
			"141eea2feef1df6fac894c59e741d01887c9ce8fc30006200000000012c23e002e000100000384005700320d02000003" +
			"846a7283476a69385fa1e603636f6d004b599aa07375a70f39703b070ee8d45eb230b761ec043882a3e04e4728079f27" +
			"88820816b46f613013180cb9d297313f6749ea3288157891d650c6ed1d81ef3e00002904d0000080000000",
	},
	{
		key   = "nxdomain_root",
		name  = "zzzz-does-not-exist-xq7.",
		type  = .A,
		wire  = "123481a30001000000060001177a7a7a7a2d646f65732d6e6f742d65786973742d787137000001000100000600010001" +
			"5180004001610c726f6f742d73657276657273036e657400056e73746c640c766572697369676e2d67727303636f6d00" +
			"78c38765000007080000038400093a800001518000002e000100015180011300060800000151806a7f49906a6e1800e1" +
			"b400cd888ff57af6242a3d009e9338faf167e668ee7f02a6ffafe6532180209538a918e7c30c859a73cb1f61bb4a8f2f" +
			"e3e7f4bced0ffeb3e76be16fe74ce610b22814e07608a27cbb6c6ee1ed6a931493d001b89c89129c720d308ee04aa832" +
			"be49d547251960a230e7c81b14a2e9346b1a575c6c4ef5192aaa8e2824bb68fc122cf46e8adb01562a3db9cce53e2204" +
			"ef09ff8fe8c3d63772b1388152e533c4a4ab81f9f2ebe477d2a1f31f7f1c940a73f96e0585c86bf150d30346c3cb00fd" +
			"42c563bf96a74bf5fd094ccbc6ea1105ba5cd70b26d915b017401574057fca8be89e50efa7c705e2946fccad4fef17ef" +
			"fe140dc01754a304dfcc3de51bbea43ed323027a7700002f0001000151800009000006200000000003c192002e000100" +
			"0151800113002f0801000151806a7f49906a6e1800e1b40000ba7c09a78757cbb7541ab49a91151ddf09a7d4cb30a431" +
			"49a75a5e9a85f5312be072bfea00a2474a1c7621c8ed425e0c3d9d4e52d0d9df7b58ec382b55fd92490eeb111cc086be" +
			"94ce748574b99e6460e2d6e951c343860a9975ae50f45940d12e3dd5d596dae43169a2f8e5d7793732ccecbebc2e1a83" +
			"ba715dea692f34214e73495362155e4da7ad41cc0deb41b9100339d21abc94c4cbbe1754c6bf75f52d170ed997d75e26" +
			"885952a16c3d7b3e4c1230896007ccb5e3e01137ab27337f6fac9c744f03c49c39f57eee6164a4b2b91f5634b928caf2" +
			"33d91872b38e1befb51c7593d6826cbc1b8acec8bb19380483a808eefeac38c578a4b8b9cf31da1c00002f0001000151" +
			"80000f03616161000008220000000003800100002e0001000151800113002f0800000151806a7f49906a6e1800e1b400" +
			"6b3e140eb5e061fcd4c0470c581855d77384d379b5e6bd2c102634446bb78dcdc5022f9650a7754789b4012d952fa10e" +
			"a629d115399d6bb200d7dda87e2c8c6226b45c4471db03ad8f84bf2d849618fc8fdaf56daadd4efba0df8132d116c7bc" +
			"9a2a9b901a998bfe1afdaf8a3cf2b22961e76d4d3f6c3e55bae73226b561f9856b6fb7b993dee975991ff980256563eb" +
			"e44f852d463051cf9ffa3eacb07d298576a2e07b0ddaef8db418a81f32da52e9ebe5096e718ed90d21462bf64af24b19" +
			"8d085eb34f185628f711ca152e4419e1abb5705321bf7727eab978a2df23e087d8cd2577a6feadc581b7e644d2d09239" +
			"c818557fc45f6eb664c9c7e0c9e53e4900002904d0000080000000",
	},
	{
		key   = "nodata_cloudflare",
		name  = "nosuchname-xq7.cloudflare.com.",
		type  = .A,
		wire  = "123481a000010000000400010e6e6f737563686e616d652d7871370a636c6f7564666c61726503636f6d0000010001c0" +
			"1b000600010000012c0020036e7333c01b03646e73c01b8faa63b4000027100000096000093a800000012cc01b002e00" +
			"010000012c006200060d020000012c6a6fcfbe6a6d109e86c90a636c6f7564666c61726503636f6d00a13b81ed883e86" +
			"7fe523c75b95150024a2e5963f11b7b0e6e5de148bfec1a6ad6977f318e9517de07791715e3f94ef6c102e8e02a6c5ec" +
			"b55c142b6405c1b465c00c002f00010000012c003401000e6e6f737563686e616d652d7871370a636c6f7564666c6172" +
			"6503636f6d0000110000000000030000000000000000000080c00c002e00010000012c0062002f0d030000012c6a6fcf" +
			"be6a6d109e86c90a636c6f7564666c61726503636f6d0046a85f17aa209532c11c495cbb7ffb69b0df07a48e2fa1f312" +
			"af6610a149daf1c908307e2b022f63fce8c08eebf8ff94947f8e952e55e186fb869f6acc43c22f00002904d000008000" +
			"0000",
	},
	{
		key   = "example_ds",
		name  = "example.com.",
		type  = .DS,
		wire  = "123481a00001000200000001076578616d706c6503636f6d00002b0001c00c002b000100015180002409430d02c988ec" +
			"423e3880eb8dd8a46fe06ca230ee23f35b578d64e78b29c3e1c83d245ac00c002e0001000151800057002b0d02000151" +
			"806a7293416a694859a1e603636f6d00cb88ae94db97c54d10d5a9771db6de5da288373eae26d7d11cb95d65066b2464" +
			"3188f0a7791b9fa743ef65baf8a04c14ba8d9602ff4a306dd86c5c82185ac71e00002904d0000080000000",
	},
	{
		key   = "example_dnskey",
		name  = "example.com.",
		type  = .DNSKEY,
		wire  = "123481a00001000500000001076578616d706c6503636f6d0000300001c00c0030000100000dd900440100030d323c99" +
			"89e94fd06aa7888d7e8fec001bfdedd089830c8963d42c51d28a1b91940748a1f616ac7ab66d8d718bb9ecf389f374b3" +
			"0962e4a888d91d2d66879c1b6bc00c0030000100000dd900440100030d9318a98e821b3590ec5aa10a698686aba7ccfd" +
			"74e1ad1a75b9ee8057d47f9f7796c691827825896f8ecf104123fd0e95018156ffb505a39997a197f129865adcc00c00" +
			"30000100000dd900440100030da09311112cf9138818cd2feae970ebbd4d6a30f6088c25b325a39abbc5cd1197aa0982" +
			"83e5aaf421177c2aa5d714992a9957d1bcc18f98cd71f1f1806b65e148c00c0030000100000dd900440101030d99db2c" +
			"c14cabdc33d6d77da63a2f15f71112584f234e8d1dc428e39e8a4a97e1aa271a555dc90701e17e2a4c4b6f120b7c32d4" +
			"4f4ac02bd894cf2d4be7778a19c00c002e000100000dd9005f00300d0200000e106aa833046a57c7840943076578616d" +
			"706c6503636f6d00fee3a5889091f8b1ab34d82b607e048b8f400435dd983498e4910692f2b5593e715473e13825cd06" +
			"ed6a8340826cb345f34db4d9c5d358c0e10b049364350fe700002904d0000080000000",
	},
	{
		key   = "example_a",
		name  = "www.example.com.",
		type  = .A,
		wire  = "123481a0000100030000000103777777076578616d706c6503636f6d0000010001c00c00010001000000540004ac4293" +
			"f3c00c000100010000005400046814179ac00c002e000100000054005f00010d030000012c6a6fcee56a6d0fc586c907" +
			"6578616d706c6503636f6d00610fe1b0c379212c4f6e893dc8ba7dd0a591d65357bdf774bb85aaac35dd02c2cde3af3e" +
			"71f32950f0fc504113d37a5a9c8264912332ff24dff438a718b233ba00002904d0000080000000",
	},
	{
		key   = "nl_ds",
		name  = "nl.",
		type  = .DS,
		wire  = "123481a00001000200000001026e6c00002b0001c00c002b000100014f0e002443010d02c5dfddc91e7532562a35f3c2" +
			"cd30823894be08f20101f1abf45c8ab9739f3f49c00c002e000100014f0e0113002b0801000151806a7f49906a6e1800" +
			"e1b4001b46b85ae2447f09965927c5c959316ecb89248cda213ed66d5f39c42172c530720b46747b076f11bd751449fb" +
			"52c46654d6775122101bb585aeafee097c9fcc6380d47c016229565a3b84a4c49c5e057b40c9a86cdc168e1e05da79c0" +
			"77dc382ce290198461e50f08559662287e8e94f09171f9e2575d1988c82d49660c6083f8eef2995bde7568364853f126" +
			"42c8bb6f03094c69b8876248b52270dd50bf210d71cc1f09dc585d8c50aaa0acf6b95fd513164faceeacc9f3997ba2bf" +
			"1a49fdd38b05346877381dd42f26868d80db7feaf16d020211338bcb46f547a6fafbc63362ce844f3558a10b913f4d4b" +
			"8995961820504c3ba0b49a4b18209f3d11438500002904d0000080000000",
	},
	{
		key   = "nl_dnskey",
		name  = "nl.",
		type  = .DNSKEY,
		wire  = "123481a00001000300000001026e6c0000300001c00c00300001000000b000440100030d02b85436679153d344e1f01b" +
			"39177a0e39ed674bc33f73e8428b734711a0fe07678940921a9fe7689764706e7f63df92544e9fe61fcd642a86cb6f8a" +
			"87f15e13c00c00300001000000b000440101030d69e0dd16673f24b3f2bdaed8e1b4b64856df5a6c5a892ae7ab082cf8" +
			"3d4f2923d2aeec48447fba8072e12785d8233ad2693dee93aaecc777398d5f14e01f0efac00c002e0001000000b00056" +
			"00300d0100000e106a91f1de6a6c50b24301026e6c00d8d401c445b1f6f48613e250d266295929efb1f2f580ab9d185a" +
			"1260bcc49f090a7e5985fe2cf1d042453403255daa79574e2a5f648ed3a3fab3d36ae9c7408c00002904d00000800000" +
			"00",
	},
	{
		key   = "ed25519_ds",
		name  = "ed25519.nl.",
		type  = .DS,
		wire  = "123481a000010002000000010765643235353139026e6c00002b0001c00c002b000100000e100024b1cb0f021579ce72" +
			"1a8adf5ef5222d48d6065fdd06e7bce5c0154ec3ef1f30cc0d06eaaac00c002e000100000e100056002b0d0200000e10" +
			"6a88212a6a62828901d3026e6c00983a3ab2d6bcdc49e513ff25760f874efd75ede7e8d7798a51435991d56f315d38a4" +
			"d6b1c3586c0eb9db06520e7c407dbc05c7b325156c9a33a34a30a29fc8ad00002904d0000080000000",
	},
	{
		key   = "ed25519_dnskey",
		name  = "ed25519.nl.",
		type  = .DNSKEY,
		wire  = "123481a000010003000000010765643235353139026e6c0000300001c00c0030000100000e1000240100030fdadb2d64" +
			"08e09a50d378f9f43555eb0070499a0f382e8685571ccb9756a78c62c00c0030000100000e1000240101030f9b53442c" +
			"b55540a9787c7567fca29d78d3b43eb60a193dc819b62c793f1770aac00c002e000100000e10005e00300f0200000e10" +
			"6a7d09006a615980b1cb0765643235353139026e6c00995bef6ec009dce54ea20c0331d0a46b2daca66eb59dd2ac787d" +
			"0efa9037fbb2963a059b1bacd1561c999eab9ecd2297f27db17d536c96445f7a9f110a53460f00002904d00000800000" +
			"00",
	},
	{
		key   = "ed25519_a",
		name  = "ed25519.nl.",
		type  = .A,
		wire  = "123481a000010002000000010765643235353139026e6c0000010001c00c0001000100000e1000044d489652c00c002e" +
			"000100000e10005e00010f0200000e106a7d09006a6159806c0e0765643235353139026e6c00249309b7893a83726845" +
			"dbd2f23abe8c1a5b5fa8f141af1c320f54c1697cb7e26de55eb6ed730ce7782fb8c7f34b5d1b7ca986ff0b3c1f749ce3" +
			"2155432a8d0400002904d0000080000000",
	},
	{
		key   = "reddit_ds",
		name  = "reddit.com.",
		type  = .DS,
		wire  = "1234818000010000000600010672656464697403636f6d00002b0001c0130006000100000071003d01610c67746c642d" +
			"73657276657273036e657400056e73746c640c766572697369676e2d677273c0136a6e6d34000007080000038400093a" +
			"8000000384c013002e000100000071005700060d01000003846a77a7b46a6e5ccca1e603636f6d005101b2a17740485d" +
			"00c8f32b7170f3773932bd8600a195bc4c6f91aa76227ba30105026ca783f31acc86ed12ab773aaf9bba7424b37541c0" +
			"1264602b81ce7ff720316c676b68763476626b663967656a37366c6c39766f38723275343763716a75c0130032000100" +
			"00007100220101000000140d6149944e5129ffdaa760857752a23570e6b4370006200000000012c0c8002e0001000000" +
			"71005700320d02000003846a7682536a6d376ba1e603636f6d00a1d41aab09b2ea6dc7752834efe7886e42bf69acf476" +
			"a1afab3252e5ea6419a133093759007439a80985b7304ae56dcf45da98fb1dfccd76fecaa318d2bf50f720636b30706f" +
			"6a6d673837346c6a7265663765666e38343330717669743862736dc013003200010000007100230101000000146501a1" +
			"f9b0431d4a29c7dfa99833a16ff9c8a2b5000722000000000290c17a002e000100000071005700320d02000003846a73" +
			"d4b26a6a89caa1e603636f6d0004be77410e98eb351c448375d0cf4cb3d96c8389f8e6f12d12f5a6098752fab9eee846" +
			"0907602dec0a4e57056532e72f5dc205e94f688b0d641eadf7bf46910c00002904d0000080000000",
	},
	{
		key   = "reddit_a",
		name  = "www.reddit.com.",
		type  = .A,
		wire  = "123481800001000500000001037777770672656464697403636f6d0000010001c00c0005000100000106001706726564" +
			"646974036d617006666173746c79036e657400c02c000100010000001600049765018cc02c0001000100000016000497" +
			"65418cc02c000100010000001600049765818cc02c000100010000001600049765c18c00002904d0000080000000",
	},
	{
		key   = "cloudflare_www_ds",
		name  = "www.cloudflare.com.",
		type  = .DS,
		wire  = "123481a00001000200000001037777770a636c6f7564666c61726503636f6d00002b0001c00c002b00010000012c0024" +
			"09430d0256171d8070a7e777c000824b52799a576bbafbfe97a6412cecd9c115a3ec35d2c00c002e00010000012c0062" +
			"002b0d030000012c6a6fd49b6a6d157b86c90a636c6f7564666c61726503636f6d0026f40b56835a493e250b7c908ea3" +
			"b86b5cb17e0ea417037306e7ae0f57887046107e468e23e0758dfbc7e298bee019732e0832b30677b1f6984bdde2e9b2" +
			"78df00002904d0000080000000",
	},
	{
		key   = "cloudflare_www_dnskey",
		name  = "www.cloudflare.com.",
		type  = .DNSKEY,
		wire  = "123481a00001000300000001037777770a636c6f7564666c61726503636f6d0000300001c00c00300001000000cc0044" +
			"0100030da09311112cf9138818cd2feae970ebbd4d6a30f6088c25b325a39abbc5cd1197aa098283e5aaf421177c2aa5" +
			"d714992a9957d1bcc18f98cd71f1f1806b65e148c00c00300001000000cc00440101030d99db2cc14cabdc33d6d77da6" +
			"3a2f15f71112584f234e8d1dc428e39e8a4a97e1aa271a555dc90701e17e2a4c4b6f120b7c32d44f4ac02bd894cf2d4b" +
			"e7778a19c00c002e0001000000cc006600300d0300000e106a9f82526a4f16d20943037777770a636c6f7564666c6172" +
			"6503636f6d003897120557ea0ef9b7ef56cbde6f48e4b5f22c30d6c036c77f697258ace69203310f2816e7205138d43d" +
			"c59a46bb5fb58efbf5f040731af06d2e5bfb4deb501400002904d0000080000000",
	},
	{
		key   = "example_www_ds",
		name  = "www.example.com.",
		type  = .DS,
		wire  = "123481a0000100000004000103777777076578616d706c6503636f6d00002b0001c0100006000100000708003207656c" +
			"6c696f7474026e730a636c6f7564666c617265c01803646e73c0388fb2a42b000027100000096000093a8000000708c0" +
			"10002e000100000708005f00060d02000007086a6fd49b6a6d157b86c9076578616d706c6503636f6d00cfb7a2b7b2d8" +
			"cba112f1970e8fe8971a2cd3ca7b62ee2788025ed97a1ce1edff1ed1006f8f6f7d9fd67f74d39a58ac1521a6538b0614" +
			"fdf1d634bf573d33281bc00c002f0001000007080021010003777777076578616d706c6503636f6d000009400d800c54" +
			"0b0d04c00101c0c00c002e000100000708005f002f0d03000007086a6fd49b6a6d157b86c9076578616d706c6503636f" +
			"6d004c228728a64bc6285a04e2918371020119c294985c0379711eb5e62836e8dbae08a9b98a268eb44d89c896dbd9e7" +
			"528eb49c9498bf2713fb9d37bce30aee3f0c00002904d0000080000000",
	},
	{
		key   = "net_ds",
		name  = "net.",
		type  = .DS,
		wire  = "123481a00001000200000001036e657400002b0001c00c002b0001000116c6002491d30d022f0bec2d6f79dfbd1d08fd" +
			"21a3af92d0e39a4b9ef1e3f4111fff282490da453bc00c002e0001000116c60113002b0801000151806a7f49906a6e18" +
			"00e1b40099e6fdcd4743c64c899945650c141e4ba53ef445e3c06a28335e27fc6df38f09b5ad0e66cb49f539cb8c2c86" +
			"8d3bd3d73370583e5294ba31cd1e9136ea6dd2c1895071ec5485b3be1a99ceafde91bfc367f68756dbc4505209936d96" +
			"983cd50fefe96495f838e3cbbb7d6879d8583c94c18f8e83fa067f42eeb1f92bfb8e0028f77209444e38258f7ac233ef" +
			"5edfe750192175fb6c3c55dc19b28515407b0fe77e90d9c19dd49e6161a3f4f0b8c682c87f6b178c2754a2695fb79bdb" +
			"0fef54c68d2be28f392074e857e3d469678232f947e5c9cd6d62d919873d07ea400d5b21240fead6ebae4a0ce9a6e7fe" +
			"8a08453274206dc28d051c3138fae723b33f3d9e00002904d0000080000000",
	},
	{
		key   = "net_dnskey",
		name  = "net.",
		type  = .DNSKEY,
		wire  = "123481a00001000300000001036e65740000300001c00c0030000100001d9400440100030d97bae08d1fceb40d18d033" +
			"dd416008bbb54231b4e68b37cd4064f824253824acb5861eeabcb1d664722272cd012a7037992ee26fc11da6d0e0ead5" +
			"a45dcbf7efc00c0030000100001d9400440101030d1e20681a9cc344082b0e65175d34a797b8c25fa1f1e5bce45368d2" +
			"c4c6d5234d724bed771323a08670a27415d4d1b1f6822db0f4685819a72953a0abb70a0536c00c002e000100001d9400" +
			"5700300d01000151806a79dbdb6a66142f91d3036e6574005d733be5ce9e20a1421b8d03cb31799d8b0752d2319b9c67" +
			"963a85bfdcf039a3a2465252671900ac95fc38b7671b93700f6d5ff5e06f8d8fb3e8eac4794a948200002904d0000080" +
			"000000",
	},
	{
		key   = "fastly_ds",
		name  = "fastly.net.",
		type  = .DS,
		wire  = "12348180000100000006000106666173746c79036e657400002b0001c0130006000100000139003d01610c67746c642d" +
			"73657276657273c013056e73746c640c766572697369676e2d67727303636f6d006a6e72a7000007080000038400093a" +
			"8000000384c013002e000100000139005700060d01000003846a77ad276a6e623f1c68036e657400338a2bb25b4b0ed6" +
			"b4ef7c676bdfef33a5946b644d5efc73274a3a6382e6de3678c76471db3f986d2dbdb6aa7efa762940b2854656dc9a78" +
			"c29be08255693fa0206170323269653935706a74366f636d383775396b37673065653962746a353534c0130032000100" +
			"00013900220101000000145644ac805b84b97e065d7f0b783079205a40d32d0006200000000012c0c8002e0001000001" +
			"39005700320d02000003846a7553116a6c08291c68036e657400ff2112f76ee3ccf687522e16ddbf337a0e7213203ac6" +
			"217b684498326f0c7351dada85d266bb768c04afc62fe58bdca2322419a3e65e1faad89e9a42ceb15067206131727439" +
			"38627335716763396e6669353173396863693437756c6a67366a68c013003200010000013900230101000000145077da" +
			"df30f5710b9d695185c8cdc1f0fbdca1bb000722000000000290c17a002e000100000139005700320d02000003846a74" +
			"02f26a6ab80a1c68036e657400968c810dafa8fc8e3048c39e1d5a4fdbadf0841f3b253bf5f71c6cc36d2643c7d4d250" +
			"84a631ead838b5eb68e5e2e2be43ba9d484198d5713e4df1d9d239a78000002904d0000080000000",
	},
	{
		key   = "nxdomain_root_ds",
		name  = "zzzz-does-not-exist-xq7.",
		type  = .DS,
		wire  = "123481a30001000000060001177a7a7a7a2d646f65732d6e6f742d65786973742d78713700002b000100000600010001" +
			"5180004001610c726f6f742d73657276657273036e657400056e73746c640c766572697369676e2d67727303636f6d00" +
			"78c387c8000007080000038400093a800001518000002e000100015180011300060800000151806a7ff2506a6ec0c0e1" +
			"b400085d7dfda95ebd04443f69595b2132a97923a657faefb7ca7ee7212ce5e15c9cc4442e9ab2d8c40638e9902a3d94" +
			"78595aa267167899b1a1eea6dc5c5b72fc507c947618693417fa1e2a3534ff0c81f8ff7273d31cd7bbe80a93af1638ba" +
			"db84365d2d25f38a4ea12cd191413bda65e5b6ca51d0320ab93a7ac588dba7cc359ef1dbdc6087cceb2f3598a257cab1" +
			"f8ee5e4af99040353777e578e1db276520873984c9cad8f789bcf6ea8ec4c0cd9e1b53ba3bc31b00d8af380cb699cb4d" +
			"9f4959002b66236dffd1af50a2e3ca77439ccb6e0ff5166acf642d4d2081d5a9c542b0d6ab31e306dba2a6e2020a71e5" +
			"a4d93a1200d26bbc447274fb8e46b5909d4e027a7700002f0001000151800009000006200000000003c192002e000100" +
			"0151800113002f0801000151806a7ff2506a6ec0c0e1b4008255f1183be827a9ac292d4572ea38395025f18204c457b9" +
			"4a428b30b909154dac7ff49324ffd1e50a356076946108f20e441b94d95681cd69f841c3ae380ca9b9152836a51ce138" +
			"58087dd2dd431d633f972a98dbd4cfa8127d14ac376220ac6197d330440199eaf96e56dc1067ad7dc947cb7eb05faab4" +
			"1aed28af5eb9646c6a9dfc42e12e28b6108a82e5edffafb0327dfaba351b54ea0a9ae39f9308efaa622a008d6cd44fcd" +
			"bf9c47bbde4a6d935c4f6fccf55312fb8a5d4341762a32db9dd37b9f71776bd47b592bef9a501f505748e90732719224" +
			"cb61efba4c80ff3191422e90fd7d3e7376de6fc909a32a0dec5803cfa430e41785aff8caa5e8240b00002f0001000151" +
			"80000f03616161000008220000000003800100002e0001000151800113002f0800000151806a7ff2506a6ec0c0e1b400" +
			"3688f14e2e8f281d2dbef2db0928b9cb77351c82716237abfb85cbfc6e99a16217360d6d123221a8d77f108394e7ac7e" +
			"d7e4fa06fe1dddcc54f9da34096eaa053a02969062798bc3a9a0a7a8229a39967dbe00a5cad526b6f3d7e162c650da30" +
			"0e6095f9998055fbe0f474d6dc4099caba877ad290702dc5b1af853efbdf4e8730da9af22459074bcd00bf5bbd1ea60b" +
			"1bca526ea4b84cb742047295f7d466ccbd322a19b37ac8076d5abcf6e71b8098b69f9fcadad9ca881d422ef104dbea96" +
			"edd74627726152f9c2ff860bca2d87c7d2d9fbaa92985f7734dc2c34b74c7130ff63a19373952699d4691ff05ec46e8b" +
			"bca77ff2386476fb618730fd16491fd800002904d0000080000000",
	},
	{
		key   = "nxdomain_com_ds",
		name  = "zzzz-does-not-exist-xq7.com.",
		type  = .DS,
		wire  = "123481830001000000080001177a7a7a7a2d646f65732d6e6f742d65786973742d78713703636f6d00002b0001c02400" +
			"06000100000384003d01610c67746c642d73657276657273036e657400056e73746c640c766572697369676e2d677273" +
			"c0246a6f085c000007080000038400093a8000000384c024002e000100000384005700060d01000003846a7842dc6a6e" +
			"f7f4a1e603636f6d00ab07fd482e445743100d6a07f679fa800e959151b4569068429840b3b0ba7fb32e4f9a1e80eda5" +
			"4750514d4a6c84f022840803a8afce0423f30a3d4d78587a7d204e304c50494a35393849545449304b324f4c4a475035" +
			"35355045554145424553c02400320001000003840022010100000014b82b9b1c9e45b01ad84ea40ef5760ef610221f1f" +
			"0006200000000012c0d9002e000100000384005700320d02000003846a73d3956a6a88ada1e603636f6d00657874f60c" +
			"70d861fdebe6a9f9557a5506ead85e659dd440773fe423783202a37113ac6b68244b29292cfd58c03f6ca583556ab068" +
			"c9d364768b76635a0b5c5920434b30504f4a4d473837344c4a5245463745464e38343330515649543842534dc0240032" +
			"00010000038400230101000000146501a1f9b0431d4a29c7dfa99833a16ff9c8a2b5000722000000000290c18b002e00" +
			"0100000384005700320d02000003846a73d4b26a6a89caa1e603636f6d0004be77410e98eb351c448375d0cf4cb3d96c" +
			"8389f8e6f12d12f5a6098752fab9eee8460907602dec0a4e57056532e72f5dc205e94f688b0d641eadf7bf46910c2033" +
			"524c32513538323035363837433849394b43394d563436444748434e533435c024003200010000038400220101000000" +
			"141eea2feef1df6fac894c59e741d01887c9ce8fc30006200000000012c23e002e000100000384005700320d02000003" +
			"846a77c9456a6e7e5da1e603636f6d00da361adc2b3eea785e9d1ad33793d190f0331b0ab729cde0cea1d904d2da1419" +
			"80842ee8803114d8380c076ea792a57a099a88c7844f50618df44e07726851c500002904d0000080000000",
	},
	{
		key   = "nodata_cloudflare_ds",
		name  = "nosuchname-xq7.cloudflare.com.",
		type  = .DS,
		wire  = "123481a000010000000400010e6e6f737563686e616d652d7871370a636c6f7564666c61726503636f6d00002b0001c0" +
			"1b000600010000012c0020036e7333c01b03646e73c01b8faa63b4000027100000096000093a800000012cc01b002e00" +
			"010000012c006200060d020000012c6a7068086a6da8e886c90a636c6f7564666c61726503636f6d00834cba14760128" +
			"24aa55e18b80c201f4ed2c1f7134b53dc7eee7ca27c6906a602975c3a642fca0660425634ca4ccd20a692cb9f9aeeb45" +
			"d0baa3bb5f006979f1c00c002f00010000012c003401000e6e6f737563686e616d652d7871370a636c6f7564666c6172" +
			"6503636f6d0000110000000000030000000000000000000080c00c002e00010000012c0062002f0d030000012c6a7068" +
			"086a6da8e886c90a636c6f7564666c61726503636f6d00a093fdb85940556c34c4345ac4cde670ae916968937191ff1e" +
			"171620e373094c70436db9532abb52afab92f98211f17eb31add58c1a831e66897849d2d11094700002904d000008000" +
			"0000",
	},
}

/*
A fresh hashing allowance, held to `max_iterations` per record.

Every call gets its own, the way every client question does. The proofs
take one rather than a bare ceiling so that no path can hash without being
charged for it - see `MAX_NSEC3_ROUNDS_PER_QUERY`.
*/
budget_at :: proc(max_iterations: int) -> ^Nsec3_Budget {
	b := new(Nsec3_Budget, context.temp_allocator)
	b.max_iterations = max_iterations
	return b
}
