package config

import "core:net"
import "core:testing"

// Which addresses `address_is_public` and `origin_is_public` take for the
// public internet, the judgement a list fetch's redirects are held to.

@(test)
test_address_is_public_classifies_reserved_ranges :: proc(t: ^testing.T) {
	Case :: struct {
		text:   string,
		public: bool,
	}
	CASES := []Case {
		{"8.8.8.8", true},
		{"1.1.1.1", true},
		{"0.0.0.0", false},
		{"10.1.2.3", false},
		{"127.0.0.1", false},
		{"100.64.0.1", false},
		// The address a cloud metadata service answers on.
		{"169.254.169.254", false},
		{"172.16.0.1", false},
		{"172.31.255.255", false},
		// Just outside the private range, and ordinary public space.
		{"172.32.0.1", true},
		{"192.168.1.1", false},
		{"224.0.0.1", false},
		{"2606:4700:4700::1111", true},
		{"::1", false},
		{"fe80::1", false},
		{"fd00::1", false},
		{"ff02::1", false},
		// Reserved ranges spelled as IPv4-mapped IPv6 are still reserved.
		{"::ffff:127.0.0.1", false},
		{"::ffff:8.8.8.8", true},
		// RFC 6052 section 3.1: the well-known NAT64 prefix carries a global
		// IPv4 address or none, and a NAT64 network's stack connects to the one
		// it carries - so it is judged as that address.
		{"64:ff9b::808:808", true},
		{"64:ff9b::7f00:1", false},
		{"64:ff9b::a9fe:a9fe", false},
		{"64:ff9b::c0a8:101", false},
		{"64:ff9b::", false},
		// RFC 8215's local-use prefix, its /96 judged the same way, so a list
		// host a DNS64 synthesised under it is public when its IPv4 one is.
		{"64:ff9b:1::808:808", true},
		{"64:ff9b:1::7f00:1", false},
		{"64:ff9b:1::a9fe:a9fe", false},
		// The IPv4-translated form (RFC 2765) and 6to4 (RFC 3056).
		{"::ffff:0:a9fe:a9fe", false},
		{"::ffff:0:808:808", true},
		{"2002:a9fe:a9fe::1", false},
		{"2002:c0a8:101::1", false},
		{"2002:808:808::1", true},
		// The IPv4-compatible form, deprecated but parsed (RFC 4291 2.5.5.1).
		{"::127.0.0.1", false},
		{"::8.8.8.8", true},
		{"::1:2", false},
		// The rest of the special-purpose registries that is not globally
		// reachable (RFC 6890), each just inside and just outside.
		{"100.63.255.255", true},
		{"100.128.0.0", true},
		{"192.0.0.9", false},
		{"192.0.1.0", true},
		{"192.0.2.1", false},
		{"198.18.0.1", false},
		{"198.19.255.255", false},
		{"198.20.0.0", true},
		{"198.51.100.1", false},
		{"203.0.113.1", false},
		{"255.255.255.255", false},
		{"223.255.255.255", true},
		// Another layout under the local-use prefix cannot be read, so as a
		// target it is not public.
		{"64:ff9b:1:ffff::1", false},
		{"64:ff9b:1:abcd::a9fe:a9fe", false},
		{"64:ff9b:2::1", true},
		{"100::1", false},
		{"100:0:0:1::1", false},
		{"100:0:0:2::1", true},
		{"2001:2::1", false},
		{"2001:2:1::1", true},
		{"2001:db8::1", false},
		{"2001:db9::1", true},
		{"3fff:fff::1", false},
		{"3fff:1000::1", true},
		{"5f00::1", false},
		{"5f01::1", true},
		{"fec0::1", false},
		{"feff:ffff::1", false},
	}
	for c in CASES {
		addr := net.parse_address(c.text)
		if addr == nil {
			testing.expectf(t, false, "%q did not parse as an address", c.text)
			continue
		}
		testing.expectf(t, address_is_public(addr) == c.public, "%q: expected public=%v", c.text, c.public)
	}
	// Nothing at all is not somewhere a redirect may name.
	testing.expect(t, !address_is_public(nil), "a nil address was treated as public")
}

/*
The origin side of the same table. An address under the local-use NAT64 prefix
that cannot be read is a public origin, so its redirects stay held to the public
rule; one that can is judged by the IPv4 address it carries, like any other.
*/
@(test)
test_origin_is_public_keeps_the_guard_on_what_it_cannot_read :: proc(t: ^testing.T) {
	Case :: struct {
		text:   string,
		public: bool,
	}
	cases := []Case {
		{"8.8.8.8", true},
		{"10.0.0.1", false},
		{"64:ff9b::c0a8:101", false},
		{"64:ff9b:1::808:808", true},
		{"64:ff9b:1::c0a8:101", false},
		{"64:ff9b:1:abcd::a9fe:a9fe", true},
		{"64:ff9b:1:ffff::1", true},
	}
	for c in cases {
		testing.expectf(t, origin_is_public(net.parse_address(c.text)) == c.public, "%q: expected public=%v", c.text, c.public)
	}
	testing.expect(t, !origin_is_public(nil), "no address at all was a public origin")
}
