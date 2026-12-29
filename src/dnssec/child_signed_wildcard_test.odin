package dnssec

import "core:testing"

/*
A child zone's key passed off as the parent's wildcard: the aggressive-NSEC
poisoning of CVE-2026-11721 (BIND), CVE-2026-44690 (Unbound) and CVE-2026-52688
(PowerDNS Recursor).

Whoever holds a securely delegated child, `evil.cwtest.`, signs an address for
`victim.cwtest.` - a name in the parent - with a Labels field that makes it an
expansion of `*.cwtest.`, and sends it beside the parent's own NSEC proving no
closer name exists. A resolver that checks the proof and the signature but not
that they come from the same zone serves the forged address at AD=1. Nothing is
forged on the way to the child's key, and the parent's records come from one
harmless query, so this is the whole of what the attacker needs.

elodin does not synthesise answers from cached NSEC (RFC 8198), so it never
had the cached form of this. What these tests pin is the validation underneath
it, which a forwarded answer goes through just the same: a Labels field may not
name an encloser above the signer (`check_signature`), and the key has to be
the signer's. That a signer has to hold the owner (`signer_holds`) is pinned in
check_signature_test, by
`test_check_signature_refuses_a_signer_outside_the_owners_zone`: the forgery
here breaks the Labels rule as well, so without `signer_holds` it is still
refused.

`cw_honest_wildcard` is the control: the parent's wildcard answering for the
same name with the same proof. If it stops validating, the refusals below pass
for the wrong reason.

Generated - `testdata/gen/sign_fixtures.py`, scenario
`child_signs_parent_wildcard`. Ed25519 throughout, root replaced by a trust
anchor of the generator's own making.
*/

@(private = "file")
CW_ANCHOR :: ". IN DS 3684 15 2 D9B401672E0C50A3FA04A74C93F79559820D836756BAFCA058E304CCD1F5EBE8"

@(private = "file")
CW_FIXTURES := []Fixture{
	{
		key   = "cw_root_dnskey",
		name  = ".",
		type  = .DNSKEY,
		wire  = "1234858000010002000000000000300001000030000100000e1000240101030f91d7c1f532c00fb97958f1ed3fc6e652" +
			"cd522681e18ca7245ef6e9427b80a26e00002e000100000e10005300300f0000000e107d3b18206a4788200e640048ba" +
			"4c6a29288d20f3b5b6926245b4a80989c15e7d35f579fbabd70b436f4d162a29e8606d33035c0c77ece12649341f887b" +
			"607fe085b73f28fb95f950e1f905",
	},
	{
		key   = "cw_parent_ds",
		name  = "cwtest.",
		type  = .DS,
		wire  = "1234858000010002000000000663777465737400002b00010663777465737400002b000100000e100024cdfa0f021fed" +
			"480e1d63f1b52c33eb94cba9b34d074bf8296c682336d59c3350a23e81540663777465737400002e000100000e100053" +
			"002b0f0100000e107d3b18206a4788200e64001c7b2f90a7106a263c3975b214fe51bdf49efc4e6347d7f35d5a31fc2b" +
			"7a5a7d3375c6a21004a5528cbf295e8daf225c762d2c8cebcbd7a11e2783aa06f3b30b",
	},
	{
		key   = "cw_parent_dnskey",
		name  = "cwtest.",
		type  = .DNSKEY,
		wire  = "12348580000100020000000006637774657374000030000106637774657374000030000100000e1000240101030fcfbf" +
			"bba233c5c6920ac6149bc75efc90db9cca7816c592dc6e5ba4cf630a9af20663777465737400002e000100000e10005a" +
			"00300f0100000e107d3b18206a478820cdfa0663777465737400b6b2a9acadbea57ead22811cf019831311fe0a5fa6a8" +
			"8fa5a8288fc3dd112590ab17b2d327ee5afd8dd844a3dd538f44e47d32d683ee6468ddb7fa5d5bb7b70f",
	},
	{
		key   = "cw_child_ds",
		name  = "evil.cwtest.",
		type  = .DS,
		wire  = "123485800001000200000000046576696c0663777465737400002b0001046576696c0663777465737400002b00010000" +
			"0e100024edd40f02d47ac00ffc59b6508d469f7d691252798a31ba026574411e5f3a13c5198f9491046576696c066377" +
			"7465737400002e000100000e10005a002b0f0200000e107d3b18206a478820cdfa06637774657374000af353b12bc19c" +
			"3026e72737aa0f1f776581a2263a211911e4c9face43ad450cc42e5d63b4fb5c9a8f6169d1c40339d7201a220e5dfed6" +
			"dadfeddb5965e73a06",
	},
	{
		key   = "cw_child_dnskey",
		name  = "evil.cwtest.",
		type  = .DNSKEY,
		wire  = "123485800001000200000000046576696c066377746573740000300001046576696c0663777465737400003000010000" +
			"0e1000240101030f0a1b87dc69f6461b0616b8f9532f746ad650db9d74dbbbb347cbd2e2c3b8602d046576696c066377" +
			"7465737400002e000100000e10005f00300f0200000e107d3b18206a478820edd4046576696c06637774657374005d89" +
			"b68c35f3f46fd43ea8f99a6dfe70cb90f6060385972c8b1cbcc116c1af8ed2311e444094eeefa5a3fccffd463621a1ef" +
			"b6ce535a1da9596759b69e884e06",
	},
	{
		key   = "cw_victim_ds",
		name  = "victim.cwtest.",
		type  = .DS,
		wire  = "1234858000010000000600000676696374696d0663777465737400002b0001012a0663777465737400002f000100000e" +
			"100015046576696c06637774657374000006400000000003012a0663777465737400002e000100000e10005a002f0f01" +
			"00000e107d3b18206a478820cdfa066377746573740003ab7df60f968560e66708cc78257f7557029e1cced155250ae5" +
			"00b2f9ff3ff0c4e22177b15164bd1e71b0011be33faea0f7ae25faeb77c56821fe22026a3f0b047265616c0663777465" +
			"737400002f000100000e10001006637774657374000006400000000003047265616c0663777465737400002e00010000" +
			"0e10005a002f0f0200000e107d3b18206a478820cdfa0663777465737400e39e192b0037091b0a842bce3d44f22faacf" +
			"4cddba50099f83c653582a81ae95735340105fe576afc2157add4dcac3cf8a50951963073f536b47046d06da350e0663" +
			"7774657374000006000100000e100032026e7306637774657374000a686f73746d617374657206637774657374000000" +
			"000100000e100000038400093a800000012c0663777465737400002e000100000e10005a00060f0100000e107d3b1820" +
			"6a478820cdfa06637774657374003dc20176cd4ce8689bae0e3e4f37b5885a81e3f6c602efc314d778c8e9c31624114f" +
			"6e26c85c6bb4fcb8ff0e80332062706e0daef00bdece43eacaa54bfdef0a",
	},
	{
		key   = "cw_honest_wildcard",
		name  = "victim.cwtest.",
		type  = .A,
		wire  = "1234858000010002000400000676696374696d0663777465737400000100010676696374696d06637774657374000001" +
			"000100000e100004c00002010676696374696d0663777465737400002e000100000e10005a00010f0100000e107d3b18" +
			"206a478820cdfa0663777465737400681820f4a143c2d3ff99d37d4a314d0e5ffbd6b610070eafb60d1a68568e23ee7a" +
			"3e190c9f65e0997c8b3be960ea6c49b2124a34d78c31272c40c1bdb3eb2204047265616c0663777465737400002f0001" +
			"00000e10001006637774657374000006400000000003047265616c0663777465737400002e000100000e10005a002f0f" +
			"0200000e107d3b18206a478820cdfa0663777465737400e39e192b0037091b0a842bce3d44f22faacf4cddba50099f83" +
			"c653582a81ae95735340105fe576afc2157add4dcac3cf8a50951963073f536b47046d06da350e066377746573740000" +
			"06000100000e100032026e7306637774657374000a686f73746d617374657206637774657374000000000100000e1000" +
			"00038400093a800000012c0663777465737400002e000100000e10005a00060f0100000e107d3b18206a478820cdfa06" +
			"637774657374003dc20176cd4ce8689bae0e3e4f37b5885a81e3f6c602efc314d778c8e9c31624114f6e26c85c6bb4fc" +
			"b8ff0e80332062706e0daef00bdece43eacaa54bfdef0a",
	},
	{
		key   = "cw_child_signed_wildcard",
		name  = "victim.cwtest.",
		type  = .A,
		wire  = "1234858000010002000400000676696374696d0663777465737400000100010676696374696d06637774657374000001" +
			"000100000e100004cb0071420676696374696d0663777465737400002e000100000e10005f00010f0100000e107d3b18" +
			"206a478820edd4046576696c066377746573740005ab6ba2070826839517d4060917be49641cf8499afa3ebc493fec47" +
			"e0ff400fa19f41ef98b35fd854ce7c87d29293c5abdc50085bbbbcf7ff617a20dba87a0d047265616c06637774657374" +
			"00002f000100000e10001006637774657374000006400000000003047265616c0663777465737400002e000100000e10" +
			"005a002f0f0200000e107d3b18206a478820cdfa0663777465737400e39e192b0037091b0a842bce3d44f22faacf4cdd" +
			"ba50099f83c653582a81ae95735340105fe576afc2157add4dcac3cf8a50951963073f536b47046d06da350e06637774" +
			"657374000006000100000e100032026e7306637774657374000a686f73746d6173746572066377746573740000000001" +
			"00000e100000038400093a800000012c0663777465737400002e000100000e10005a00060f0100000e107d3b18206a47" +
			"8820cdfa06637774657374003dc20176cd4ce8689bae0e3e4f37b5885a81e3f6c602efc314d778c8e9c31624114f6e26" +
			"c85c6bb4fcb8ff0e80332062706e0daef00bdece43eacaa54bfdef0a",
	},
	{
		key   = "cw_child_key_parent_signer",
		name  = "victim.cwtest.",
		type  = .A,
		wire  = "1234858000010002000400000676696374696d0663777465737400000100010676696374696d06637774657374000001" +
			"000100000e100004cb0071420676696374696d0663777465737400002e000100000e10005a00010f0100000e107d3b18" +
			"206a478820cdfa066377746573740083ce5bb31895d0e1abd7ac248264202b5498fceba31abf334b6cd0ed6a82b5cf17" +
			"2791946ddf0d6118badb3a5d8dd57010e1a5cacda9e54ecc1d04d2748b8e04047265616c0663777465737400002f0001" +
			"00000e10001006637774657374000006400000000003047265616c0663777465737400002e000100000e10005a002f0f" +
			"0200000e107d3b18206a478820cdfa0663777465737400e39e192b0037091b0a842bce3d44f22faacf4cddba50099f83" +
			"c653582a81ae95735340105fe576afc2157add4dcac3cf8a50951963073f536b47046d06da350e066377746573740000" +
			"06000100000e100032026e7306637774657374000a686f73746d617374657206637774657374000000000100000e1000" +
			"00038400093a800000012c0663777465737400002e000100000e10005a00060f0100000e107d3b18206a478820cdfa06" +
			"637774657374003dc20176cd4ce8689bae0e3e4f37b5885a81e3f6c602efc314d778c8e9c31624114f6e26c85c6bb4fc" +
			"b8ff0e80332062706e0daef00bdece43eacaa54bfdef0a",
	},
	{
		key   = "cw_child_claims_parent_encloser",
		name  = "www.evil.cwtest.",
		type  = .A,
		wire  = "12348580000100020004000003777777046576696c06637774657374000001000103777777046576696c066377746573" +
			"74000001000100000e100004cb00714203777777046576696c0663777465737400002e000100000e10005f00010f0100" +
			"000e107d3b18206a478820edd4046576696c066377746573740005ab6ba2070826839517d4060917be49641cf8499afa" +
			"3ebc493fec47e0ff400fa19f41ef98b35fd854ce7c87d29293c5abdc50085bbbbcf7ff617a20dba87a0d047265616c06" +
			"63777465737400002f000100000e10001006637774657374000006400000000003047265616c0663777465737400002e" +
			"000100000e10005a002f0f0200000e107d3b18206a478820cdfa0663777465737400e39e192b0037091b0a842bce3d44" +
			"f22faacf4cddba50099f83c653582a81ae95735340105fe576afc2157add4dcac3cf8a50951963073f536b47046d06da" +
			"350e06637774657374000006000100000e100032026e7306637774657374000a686f73746d6173746572066377746573" +
			"74000000000100000e100000038400093a800000012c0663777465737400002e000100000e10005a00060f0100000e10" +
			"7d3b18206a478820cdfa06637774657374003dc20176cd4ce8689bae0e3e4f37b5885a81e3f6c602efc314d778c8e9c3" +
			"1624114f6e26c85c6bb4fcb8ff0e80332062706e0daef00bdece43eacaa54bfdef0a",
	},
	{
		key   = "cw_child_honest",
		name  = "www.evil.cwtest.",
		type  = .A,
		wire  = "12348580000100020000000003777777046576696c06637774657374000001000103777777046576696c066377746573" +
			"74000001000100000e100004cb00714203777777046576696c0663777465737400002e000100000e10005f00010f0300" +
			"000e107d3b18206a478820edd4046576696c0663777465737400acffec3fa2323810bc6935995ea0034b51c6048a86eb" +
			"b9a2d8ead44ddb5a92e29661f07bb9851fccad6b64b365490a4213e447faf573f0976fc23a1cbbd3da0d",
	},
	{
		key   = "cw_child_www_ds",
		name  = "www.evil.cwtest.",
		type  = .DS,
		wire  = "12348580000100000002000003777777046576696c0663777465737400002b000103777777046576696c066377746573" +
			"7400002f000100000e100015046576696c0663777465737400000640000000000303777777046576696c066377746573" +
			"7400002e000100000e10005f002f0f0300000e107d3b18206a478820edd4046576696c0663777465737400186cedee20" +
			"b27b93d92c4607d8192b4351b8ea7b8c26ce9a16e5af7948def22f70a78be94fb4a0bab7a3b4a859b7345e6bb549c5d6" +
			"c90b721e47eee55009ba00",
	},
}

@(test)
test_a_parent_wildcard_answer_validates :: proc(t: ^testing.T) {
	result := scenario_validate(&CW_FIXTURES, "victim.cwtest.", .A, scenario_fixture(CW_FIXTURES, "cw_honest_wildcard"), CW_ANCHOR)
	testing.expectf(t, result.status == .Secure, "the parent's own wildcard should validate, got %v (%q)", result.status, result.reason)
	free_all(context.temp_allocator)
}

@(test)
test_the_child_zone_validates_on_its_own :: proc(t: ^testing.T) {
	// The other control: the child is a sound, secure zone, so what is refused
	// below is the signature's reach and not a broken chain to its key.
	result := scenario_validate(&CW_FIXTURES, "www.evil.cwtest.", .A, scenario_fixture(CW_FIXTURES, "cw_child_honest"), CW_ANCHOR)
	testing.expectf(t, result.status == .Secure, "the child's own answer should validate, got %v (%q)", result.status, result.reason)
	free_all(context.temp_allocator)
}

@(test)
test_a_child_signature_is_no_parent_wildcard :: proc(t: ^testing.T) {
	/*
	Signer `evil.cwtest.`, owner `victim.cwtest.`, Labels 1: the owner is not
	in the signer's zone and the Labels field names an encloser above it, so the
	signature is refused before the parent's proof is ever looked at, and the
	proof - genuine, and covering the right name - does not rescue it.
	*/
	result := scenario_validate(&CW_FIXTURES, "victim.cwtest.", .A, scenario_fixture(CW_FIXTURES, "cw_child_signed_wildcard"), CW_ANCHOR)
	testing.expectf(t, result.status == .Bogus, "a child-signed wildcard for a parent name should be bogus, got %v (%q)", result.status, result.reason)
	free_all(context.temp_allocator)
}

@(test)
test_a_child_key_naming_the_parent_as_signer_is_bogus :: proc(t: ^testing.T) {
	// The signer field and key tag name `cwtest.`'s key and the signature is
	// consistent with both, but it was made with the child's key, so only
	// verifying it tells.
	result := scenario_validate(&CW_FIXTURES, "victim.cwtest.", .A, scenario_fixture(CW_FIXTURES, "cw_child_key_parent_signer"), CW_ANCHOR)
	testing.expectf(t, result.status == .Bogus, "the child's key under the parent's name should be bogus, got %v (%q)", result.status, result.reason)
	free_all(context.temp_allocator)
}

@(test)
test_a_child_signature_cannot_claim_a_parent_encloser :: proc(t: ^testing.T) {
	/*
	A name inside the child, which the child may sign, with a Labels field of
	one: an expansion of `*.cwtest.`, an encloser one label above the zone that
	signed it. RFC 4035 section 5.3.1 has the Labels field no smaller than the
	signer's own count, and the parent's proof beside it is no proof of this.

	The reason is part of the test: without that rule the signature verifies,
	and the answer is still bogus, but as an unproven wildcard expansion.
	*/
	result := scenario_validate(&CW_FIXTURES, "www.evil.cwtest.", .A, scenario_fixture(CW_FIXTURES, "cw_child_claims_parent_encloser"), CW_ANCHOR)
	testing.expectf(t, result.status == .Bogus && result.reason == NO_VALID_SIGNATURE, "a child signature claiming the parent's wildcard should be bogus, got %v (%q)", result.status, result.reason)
	free_all(context.temp_allocator)
}
