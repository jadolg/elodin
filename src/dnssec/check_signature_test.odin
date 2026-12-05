package dnssec

import "core:crypto/ed25519"
import "core:testing"
import "elodin:dns"
import "elodin:testkit"

/*
`check_signature` on its own, at the point where nothing else is guarding it.

One of the tests it makes is duplicated on every path that reaches it -
`signature_worth_trying` also refuses a lapsed signature, and since #193 the two
chain-walk loops run it as well - and that duplication is deliberate: one call
decides whether to spend a verification, the other decides the answer. The other
two are made nowhere else. The cheap pre-check reads a key tag, an algorithm and
a pair of dates; whether the signer may sign the owner name at all, and whether
the Labels field agrees with that name, are asked here and only here, on every
DS and DNSKEY the chain of trust is built out of.

That makes them worth testing where they live rather than through a caller that
has already refused the same signature for its own reasons. Each test below
takes a real Ed25519 signature that verifies, changes one field, and expects a
refusal. Where the field is inside the signed data, the signature is made again
over the changed field (`cs_resign`, or a fixed vector below), so the arithmetic
succeeds and only the rule can refuse it:

  - a validity window that has closed, or has not opened. An attacker replaying
    a signature the zone has since rotated away from needs only for nobody to
    read the dates.
  - a signer that is not an ancestor of the owner name. Without this any signed
    zone may vouch for any name on the internet, which is the hierarchy itself
    going away.
  - a Labels field that disagrees with the owner name. Too many labels is
    nonsense; too few is a claim that the answer came from a wildcard, and a
    forged claim of that sort sends the validator looking for a denial proof
    over a name the attacker chose.
*/

@(private = "file")
CS_PLAIN_SIG ::
	"800c80cf38a569a0905c7b59170241df08cd21d8e1f2c500cdafea9f80641d70" +
	"17ac1408528ea0e89b4c5ddf40ff1838db43681ba856095c0bfa5ea6af60ec0b"
@(private = "file")
CS_WILDCARD_SIG ::
	"a8ed75e817a41b1637d8778ea4c7cb6aeda93c1486209cfefe84bd70b2bbc2f0" +
	"5763b7f507f69528f1830037f5824183241c36ebc76e33b10c2e1b2b9da5d10e"

/*
The two below are the forgeries a check that only verifies bytes would let
through. Each is a real signature, made over exactly the fields it carries, so
the arithmetic succeeds and only the rule refuses it - which is the situation
the rule exists for. A signature that disagreed with its own header would be
caught by the maths and would prove nothing about whether the rule is still
there.
*/

// Signed with `example.org.` in the signer field, over a name in example.com.
@(private = "file")
CS_OUT_OF_BAILIWICK_SIG ::
	"cfcf57c6e45c05a8ee42e7a38e711f770a9445eee73f1dd8fcbf2a25ae45a7df" +
	"51f225457778886f76f1cde9f884150938551908278ac59e176343b35c740303"

// Signed with a Labels field of 1, so the wildcard it claims to have come from
// is `*.com.` - above the zone that signed it.
@(private = "file")
CS_ABOVE_ZONE_SIG ::
	"42390c8d7c4bc99e205e38348449b6239247c05b8f16d77eb6179f70b1c91636" +
	"5428363de5f62121da9a69c9533739c7d1fea2748b3ae42742b65841731b4807"

@(private = "file")
CS_INCEPTION :: 1783072800
@(private = "file")
CS_EXPIRATION :: 2101024800

@(private = "file")
cs_sig :: proc(hex_signature: string) -> Rrsig {
	signature := testkit.unhex(hex_signature)
	return Rrsig {
		type_covered = .A,
		algorithm = ALG_ED25519,
		labels = 3,
		original_ttl = 3600,
		expiration = CS_EXPIRATION,
		inception = CS_INCEPTION,
		key_tag = ED25519_KEY_TAG,
		signer = "example.com.",
		signature = signature,
	}
}

@(private = "file")
cs_records :: proc() -> []dns.Record {
	records := make([]dns.Record, 1, context.temp_allocator)
	records[0] = dns.Record {
		name  = "www.example.com.",
		type  = .A,
		class = .IN,
		ttl   = 3600,
		data  = dns.Rdata_A{addr = {192, 0, 2, 1}},
	}
	return records
}

/*
`sig` signed over exactly the fields it carries, with `signing_owner` as the
name the signature covers (the wildcard, for a Labels field short of the
owner's), and the key that verifies it. The key comes from a fixed seed, so the
vector is the same every run.
*/
@(private = "file")
cs_resign :: proc(t: ^testing.T, sig: Rrsig, signing_owner: string) -> (signed: Rrsig, keys: []Dnskey) {
	// A vector that could not be made fails the test: with no key, every case
	// below would be refused for that alone and pass.
	defer testing.expect(t, keys != nil, "cs_resign could not make the signature")
	seed: [ed25519.PRIVATE_KEY_SIZE]u8
	for &b, i in seed {
		b = u8(i + 1)
	}
	priv: ed25519.Private_Key
	if !ed25519.private_key_set_bytes(&priv, seed[:]) {
		return
	}
	// Flags 257, protocol 3, Ed25519, then the public key.
	rdata := make([]u8, 4 + ed25519.PUBLIC_KEY_SIZE, context.temp_allocator)
	copy(rdata, []u8{0x01, 0x01, 0x03, ALG_ED25519})
	ed25519.private_key_public_bytes(&priv, rdata[4:])
	key, kerr := parse_dnskey(rdata)
	if kerr != .None {
		return
	}
	signed = sig
	signed.key_tag = key.tag
	data, built := signing_input(signed, signing_owner, .IN, cs_records())
	if !built {
		return
	}
	signed.signature = make([]u8, ed25519.SIGNATURE_SIZE, context.temp_allocator)
	ed25519.sign(&priv, data, signed.signature)
	keys = make([]Dnskey, 1, context.temp_allocator)
	keys[0] = key
	return
}

@(test)
test_check_signature_accepts_the_signature_it_should :: proc(t: ^testing.T) {
	// The control. Every test below is this one with a single field moved, so
	// if this fails the rest say nothing.
	result, encloser := check_signature(
		cs_sig(CS_PLAIN_SIG),
		"www.example.com.",
		.IN,
		cs_records(),
		ed25519_key(),
		FIXTURE_TIME,
		context.temp_allocator,
	)
	testing.expect_value(t, result, Verify_Result.Ok)
	testing.expect_value(t, encloser, "")
	free_all(context.temp_allocator)
}

@(test)
test_check_signature_reads_the_validity_window_itself :: proc(t: ^testing.T) {
	/*
	The chain walk calls in here without the cheaper currency check in front of
	it, so a DS or DNSKEY signature that has lapsed is refused here or not at
	all. A signature the zone has rotated away from is exactly what an attacker
	who kept a copy would replay.
	*/
	records := cs_records()
	keys := ed25519_key()

	lapsed := cs_sig(CS_PLAIN_SIG)
	result, result_encloser := check_signature(lapsed, "www.example.com.", .IN, records, keys, CS_EXPIRATION + 1, context.temp_allocator)
	testing.expectf(t, result_encloser == "", "no wildcard was expanded, yet the encloser %q was claimed", result_encloser)
	testing.expect_value(t, result, Verify_Result.Bad)

	early, early_encloser := check_signature(lapsed, "www.example.com.", .IN, records, keys, CS_INCEPTION - SIG_INCEPTION_SKEW - 1, context.temp_allocator)
	testing.expectf(t, early_encloser == "", "no wildcard was expanded, yet the encloser %q was claimed", early_encloser)
	testing.expect_value(t, early, Verify_Result.Bad)

	// And the boundaries themselves are inside the window, the inception's
	// with its skew.
	on_inception, on_inception_encloser := check_signature(lapsed, "www.example.com.", .IN, records, keys, CS_INCEPTION - SIG_INCEPTION_SKEW, context.temp_allocator)
	testing.expectf(t, on_inception_encloser == "", "no wildcard was expanded, yet the encloser %q was claimed", on_inception_encloser)
	testing.expect_value(t, on_inception, Verify_Result.Ok)
	on_expiration, on_expiration_encloser := check_signature(lapsed, "www.example.com.", .IN, records, keys, CS_EXPIRATION, context.temp_allocator)
	testing.expectf(t, on_expiration_encloser == "", "no wildcard was expanded, yet the encloser %q was claimed", on_expiration_encloser)
	testing.expect_value(t, on_expiration, Verify_Result.Ok)
	free_all(context.temp_allocator)
}

@(test)
test_check_signature_refuses_a_signer_outside_the_owners_zone :: proc(t: ^testing.T) {
	/*
	A zone may sign only what is inside it. Drop this and the hierarchy stops
	meaning anything: any name with a signed zone of its own could vouch for any
	other name on the internet, and the chain of trust would no longer say who
	is allowed to answer for what.

	Each signature is made over the signer it names, so the arithmetic succeeds
	and nothing but the bailiwick check stands between this call and a verdict of
	Ok.
	*/
	records := cs_records()

	// A sibling zone, and a child of the owner rather than a parent.
	for signer in ([]string{"example.org.", "attacker.example.", "www.www.example.com.", "ample.com."}) {
		moved := cs_sig(CS_PLAIN_SIG)
		moved.signer = signer
		sig, keys := cs_resign(t, moved, "www.example.com.")
		result, result_encloser := check_signature(sig, "www.example.com.", .IN, records, keys, FIXTURE_TIME, context.temp_allocator)
		testing.expectf(t, result_encloser == "", "no wildcard was expanded, yet the encloser %q was claimed", result_encloser)
		testing.expectf(t, result == .Bad, "%q must not be able to sign www.example.com., got %v", signer, result)
	}

	// The control: a parent zone is inside bailiwick, so the same signature
	// from `com.` is accepted.
	moved := cs_sig(CS_PLAIN_SIG)
	moved.signer = "com."
	sig, keys := cs_resign(t, moved, "www.example.com.")
	in_bailiwick, in_bailiwick_encloser := check_signature(sig, "www.example.com.", .IN, records, keys, FIXTURE_TIME, context.temp_allocator)
	testing.expectf(t, in_bailiwick_encloser == "", "no wildcard was expanded, yet the encloser %q was claimed", in_bailiwick_encloser)
	testing.expect_value(t, in_bailiwick, Verify_Result.Ok)
	free_all(context.temp_allocator)
}

@(test)
test_check_signature_refuses_a_labels_field_the_owner_contradicts :: proc(t: ^testing.T) {
	/*
	RFC 4034 section 3.1.3. The Labels field counts the owner name's labels, so
	more of them than the name has is nonsense, and fewer than the signer's zone
	has is a signature reaching above its own zone.
	*/
	records := cs_records()

	// Each signed over the Labels field it carries, so only the rule refuses it.
	for labels in ([]u8{4, 5, 255}) {
		moved := cs_sig(CS_PLAIN_SIG)
		moved.labels = labels
		sig, keys := cs_resign(t, moved, "www.example.com.")
		result, result_encloser := check_signature(sig, "www.example.com.", .IN, records, keys, FIXTURE_TIME, context.temp_allocator)
		testing.expectf(t, result_encloser == "", "no wildcard was expanded, yet the encloser %q was claimed", result_encloser)
		testing.expectf(t, result == .Bad, "a labels field of %d over a three-label name must be refused", labels)
	}

	// Fewer labels than the signer zone carries: `example.com.` is two, so one
	// would put the wildcard, `*.com.`, above the zone that signed it.
	moved := cs_sig(CS_PLAIN_SIG)
	moved.labels = 1
	sig, keys := cs_resign(t, moved, "*.com.")
	result, result_encloser := check_signature(sig, "www.example.com.", .IN, records, keys, FIXTURE_TIME, context.temp_allocator)
	testing.expectf(t, result_encloser == "", "a refused wildcard claim must report no encloser, got %q", result_encloser)
	testing.expect_value(t, result, Verify_Result.Bad)
	free_all(context.temp_allocator)
}

@(test)
test_check_signature_reports_the_encloser_a_wildcard_expansion_claims :: proc(t: ^testing.T) {
	/*
	A Labels field one short of the owner name says the zone answered out of
	`*.example.com.`, and the signature really is over that wildcard - so the
	verification succeeds and the caller is handed the closest encloser the
	answer is claiming.

	That name is the whole point: the caller has to go and find a denial proof
	lined up with it, showing the queried name genuinely did not exist and the
	wildcard was entitled to answer. Handing back the wrong encloser, or none,
	is how a wildcard answer gets accepted for a name that exists.
	*/
	expansion := cs_sig(CS_WILDCARD_SIG)
	expansion.labels = 2
	result, encloser := check_signature(
		expansion,
		"www.example.com.",
		.IN,
		cs_records(),
		ed25519_key(),
		FIXTURE_TIME,
		context.temp_allocator,
	)
	testing.expect_value(t, result, Verify_Result.Ok)
	testing.expect_value(t, encloser, "example.com.")

	// The same signature does not verify with its Labels field put back to the
	// owner name's own count: the bytes it was made over name the wildcard, not
	// the queried name.
	as_plain := cs_sig(CS_WILDCARD_SIG)
	plain_result, plain_result_encloser := check_signature(
		as_plain,
		"www.example.com.",
		.IN,
		cs_records(),
		ed25519_key(),
		FIXTURE_TIME,
		context.temp_allocator,
	)
	testing.expectf(t, plain_result_encloser == "", "no wildcard was expanded, yet the encloser %q was claimed", plain_result_encloser)
	testing.expect_value(t, plain_result, Verify_Result.Bad)
	free_all(context.temp_allocator)
}

@(test)
test_check_signature_counts_a_literal_wildcard_owner_without_its_asterisk :: proc(t: ^testing.T) {
	/*
	`*.example.com.` is an ordinary name a zone may hold records for, and RFC
	4034 section 3.1.3 counts its labels without the asterisk - so a correct
	signature over it carries 2, not 3. Counting the asterisk would make that
	signature look one label short, which is the mark of a wildcard expansion,
	and the answer would be sent off for a proof that the name does not exist
	when it plainly does.
	*/
	sig := cs_sig(CS_PLAIN_SIG)
	sig.labels = 2
	records := cs_records()
	records[0].name = "*.example.com."

	result, encloser := check_signature(sig, "*.example.com.", .IN, records, ed25519_key(), FIXTURE_TIME, context.temp_allocator)
	// The bytes were signed over `www.`, so this cannot verify - but it must
	// fail on the signature, not by being mistaken for an expansion.
	testing.expect_value(t, result, Verify_Result.Bad)
	testing.expect_value(t, encloser, "")
	free_all(context.temp_allocator)
}

@(test)
test_check_signature_refuses_a_consistent_out_of_bailiwick_signature :: proc(t: ^testing.T) {
	/*
	The signature here really was made with `example.org.` as its signer, over
	these records, by the key handed in. Everything agrees; the arithmetic
	succeeds. The only thing that refuses it is the rule that a zone signs what
	is inside it.

	That is what makes this the test worth having. Pointing a signer field
	somewhere else without re-signing produces bytes that fail on the maths
	alone, and would go on passing if the bailiwick check were deleted
	tomorrow - so it would tell us nothing. This one goes bad the moment the
	rule does.
	*/
	sig := cs_sig(CS_OUT_OF_BAILIWICK_SIG)
	sig.signer = "example.org."
	result, result_encloser := check_signature(sig, "www.example.com.", .IN, cs_records(), ed25519_key(), FIXTURE_TIME, context.temp_allocator)
	testing.expectf(t, result_encloser == "", "no wildcard was expanded, yet the encloser %q was claimed", result_encloser)
	testing.expect_value(t, result, Verify_Result.Bad)
	free_all(context.temp_allocator)
}

@(test)
test_check_signature_refuses_a_consistent_wildcard_above_the_signing_zone :: proc(t: ^testing.T) {
	/*
	A Labels field of 1 under a signer of `example.com.` claims the answer was
	expanded from `*.com.` - a wildcard two labels above the zone that signed
	it. The signature was made over exactly that, so it verifies.

	Left unchecked, `check_signature` would hand its caller `com.` as the
	closest encloser the answer claims, and the caller would go looking for a
	denial proof anchored there. A zone that holds one name gets to make
	statements about the shape of its grandparent, which is the hierarchy
	inverted. The Labels field has to be held to the signer's own depth before
	any of that is computed.
	*/
	sig := cs_sig(CS_ABOVE_ZONE_SIG)
	sig.labels = 1
	result, encloser := check_signature(sig, "www.example.com.", .IN, cs_records(), ed25519_key(), FIXTURE_TIME, context.temp_allocator)
	testing.expect_value(t, result, Verify_Result.Bad)
	testing.expectf(t, encloser == "", "no encloser should be claimed on a refusal, got %q", encloser)
	free_all(context.temp_allocator)
}

@(private = "file")
cs_colliding :: proc(decoys: int) -> []Dnskey {
	real := ed25519_key()
	keys := make([dynamic]Dnskey, 0, decoys + 1, context.temp_allocator)
	for i in 0 ..< decoys {
		// The same tag, algorithm and flags as the key that signed - only the
		// key bytes differ, which is what makes each one a verification that
		// has to be run in order to be refused.
		decoy := real[0]
		bytes := make([]u8, len(real[0].public_key), context.temp_allocator)
		copy(bytes, real[0].public_key)
		bytes[0] ~= u8(i + 1)
		decoy.public_key = bytes
		append(&keys, decoy)
	}
	append(&keys, real[0])
	return keys[:]
}

@(test)
test_check_signature_bounds_the_keys_one_signature_is_tried_against :: proc(t: ^testing.T) {
	/*
	`MAX_VERIFICATIONS_PER_QUERY` counts calls into here, and that bounds the
	crypto only if a call means a verification. A key tag is a 16-bit checksum
	over the RDATA rather than an identity, so a signature naming one may name
	several keys, and the loop has to try each of them because any could be the
	one that made it. Uncounted, every further key sharing the tag would be
	another full verification charged to nobody, so the query's allowance would
	bound `MAX_KEYS_PER_ZONE` times what it counted - sixty-four signature
	checks buying four thousand.

	The multiplier is the zone's to choose and needs no cleverness: nothing
	requires a DNSKEY RRset's records to be distinct, so sixty-four copies of
	one key does it. That is the collision half of KeyTrap (CVE-2023-50387),
	the half an attempt count does not reach.

	Padding a key set has to survive the zone's own self-signature and the DS
	above it, so only the zone's owner can put it there and only against their
	own zone - which is why the bound may sit as low as it does.
	*/

	// A handful of collisions is a rollover's bad luck rather than an attack,
	// so everything up to the bound still reaches the key that signed.
	within := cs_colliding(MAX_KEYS_PER_SIGNATURE - 1)
	result, result_encloser := check_signature(
		cs_sig(CS_PLAIN_SIG),
		"www.example.com.",
		.IN,
		cs_records(),
		within,
		FIXTURE_TIME,
		context.temp_allocator,
	)
	testing.expectf(t, result_encloser == "", "no wildcard was expanded, yet the encloser %q was claimed", result_encloser)
	testing.expect_value(t, result, Verify_Result.Ok)

	// Past it the attempts stop, and the genuine key sitting behind the padding
	// is never reached - the same trade `MAX_VERIFICATIONS_PER_QUERY` makes for
	// the signatures themselves.
	padded := cs_colliding(MAX_KEYS_PER_ZONE)
	bounded, bounded_encloser := check_signature(
		cs_sig(CS_PLAIN_SIG),
		"www.example.com.",
		.IN,
		cs_records(),
		padded,
		FIXTURE_TIME,
		context.temp_allocator,
	)
	testing.expectf(t, bounded_encloser == "", "no wildcard was expanded, yet the encloser %q was claimed", bounded_encloser)
	testing.expectf(
		t,
		bounded == .Bad,
		"%d keys sharing one tag were all verified against for a single signature (%v): one budget unit buys that many verifications",
		MAX_KEYS_PER_ZONE,
		bounded,
	)
	free_all(context.temp_allocator)
}
