package itest

import "core:mem"

/*
RDATA for the parity mock's synthetic zone, one shape per record type.

The point of writing these by hand is the compression pointers. RFC 1035 section
4.1.4 lets a name inside RDATA point at an earlier name in the same message, and
the types that predate RFC 3597 use it; a resolver that copies such a blob into
a message laid out differently produces a record naming a host nobody asked
about. elodin expands those names on the way through
(`src/dns/rdata_raw.odin`), and the only way to know that still works is for an
upstream to keep sending them - so every type whose layout permits a pointer
gets one here.

The values are not meant to be plausible, only to be well formed and to have the
right shape: a signature that is not a signature still has to survive the trip
byte for byte.
*/

@(private)
pm_rdata :: proc(r: ^Pg_Rand, qtype: u16, allocator: mem.Allocator) -> []u8 {
	buf := make([dynamic]u8, 0, 64, allocator)

	switch qtype {
	case 1: // A
		return pm_bytes(r, 4, allocator)

	case 28: // AAAA
		return pm_bytes(r, 16, allocator)

	case 2, 3, 4, 7, 8, 9, 12, 23: // NS, MD, MF, MB, MG, MR, PTR, NSAP-PTR - compressible, so compressed
		return PM_PTR_Q

	case 5: // CNAME
		// A full name rather than a pointer at the question: a CNAME whose
		// target is its own owner is a loop, and the loop check is a different
		// test's business.
		return pg_encode_name("target.parity.test.", allocator)

	case 39: // DNAME - same reasoning as CNAME
		return pg_encode_name("elsewhere.parity.test.", allocator)

	case 6: // SOA
		append(&buf, ..pg_encode_name("ns1.parity.test.", allocator))
		append(&buf, ..pg_encode_name("hostmaster.parity.test.", allocator))
		pm_put32(&buf, 2026090801) // serial
		pm_put32(&buf, 7200) // refresh
		pm_put32(&buf, 3600) // retry
		pm_put32(&buf, 1209600) // expire
		pm_put32(&buf, 300) // minimum
		return buf[:]

	case 15, 18, 21, 36: // MX, AFSDB, RT, KX - {2, 0, 1}
		pm_put16(&buf, 10)
		append(&buf, ..PM_PTR_Q)
		return buf[:]

	case 14, 17: // MINFO, RP - {0, 0, 2}
		append(&buf, ..PM_PTR_Q)
		append(&buf, ..PM_PTR_Q)
		return buf[:]

	case 26: // PX - {2, 0, 2}
		pm_put16(&buf, 20)
		append(&buf, ..PM_PTR_Q)
		append(&buf, ..PM_PTR_Q)
		return buf[:]

	case 33: // SRV - {6, 0, 1}
		pm_put16(&buf, 1) // priority
		pm_put16(&buf, 10) // weight
		pm_put16(&buf, 443) // port
		append(&buf, ..PM_PTR_Q)
		return buf[:]

	case 35: // NAPTR - {4, 3, 1}
		pm_put16(&buf, 100) // order
		pm_put16(&buf, 10) // preference
		pm_char_string(&buf, "u")
		pm_char_string(&buf, "E2U+sip")
		pm_char_string(&buf, "!^.*$!sip:info@parity.test!")
		append(&buf, ..PM_PTR_Q)
		return buf[:]

	case 24: // SIG - {18, 0, 1}
		append(&buf, ..pm_bytes(r, 18, allocator))
		append(&buf, ..PM_PTR_Q)
		append(&buf, ..pm_bytes(r, 32, allocator))
		return buf[:]

	case 16, 99: // TXT, SPF
		// Empty, ordinary and full-length character-strings in one record. The
		// empty one is legal and the one a length-prefix walker gets wrong.
		pm_char_string(&buf, "")
		pm_char_string(&buf, "v=parity1 shape=txt")
		// A run of them, because the decoder sizes its list from a count it
		// takes off the wire before it reads anything (issue #351): a count that
		// disagreed with the read by one would show up here as a record the
		// upstream and elodin describe differently.
		for _ in 0 ..< 64 {
			pm_char_string(&buf, "")
		}
		long := make([]u8, 255, allocator)
		for i in 0 ..< 255 {
			long[i] = 'x'
		}
		append(&buf, 255)
		append(&buf, ..long)
		return buf[:]

	case 13: // HINFO
		pm_char_string(&buf, "ODIN")
		pm_char_string(&buf, "parity")
		return buf[:]

	case 257: // CAA
		append(&buf, 0) // flags
		pm_char_string(&buf, "issue")
		append(&buf, "parity.test")
		return buf[:]

	case 64, 65: // SVCB, HTTPS
		return pm_svcb(r, allocator)

	case 52: // TLSA
		append(&buf, 3, 1, 1) // usage, selector, matching type
		append(&buf, ..pm_bytes(r, 32, allocator))
		return buf[:]

	case 44: // SSHFP
		append(&buf, 4, 2) // algorithm, fingerprint type
		append(&buf, ..pm_bytes(r, 32, allocator))
		return buf[:]

	case 43: // DS
		pm_put16(&buf, 12345) // key tag
		append(&buf, 13, 2) // algorithm, digest type
		append(&buf, ..pm_bytes(r, 32, allocator))
		return buf[:]

	case 48: // DNSKEY
		pm_put16(&buf, 257) // flags: zone key, secure entry point
		append(&buf, 3, 13) // protocol, algorithm
		append(&buf, ..pm_bytes(r, 64, allocator))
		return buf[:]

	case 46: // RRSIG
		pm_put16(&buf, 1) // type covered
		append(&buf, 13, 2) // algorithm, labels
		pm_put32(&buf, 3600) // original ttl
		pm_put32(&buf, 1788000000) // expiration
		pm_put32(&buf, 1785000000) // inception
		pm_put16(&buf, 12345) // key tag
		// RFC 4034 section 3.1.7: the signer's name is never compressed.
		append(&buf, ..pg_encode_name("parity.test.", allocator))
		append(&buf, ..pm_bytes(r, 64, allocator))
		return buf[:]

	case 47: // NSEC
		append(&buf, ..pg_encode_name("next.parity.test.", allocator))
		pm_type_bitmap(&buf)
		return buf[:]

	case 50: // NSEC3
		append(&buf, 1, 0) // hash algorithm, flags
		pm_put16(&buf, 10) // iterations
		append(&buf, 8)
		append(&buf, ..pm_bytes(r, 8, allocator)) // salt
		append(&buf, 20)
		append(&buf, ..pm_bytes(r, 20, allocator)) // next hashed owner
		pm_type_bitmap(&buf)
		return buf[:]

	case 51: // NSEC3PARAM
		append(&buf, 1, 0)
		pm_put16(&buf, 10)
		append(&buf, 8)
		append(&buf, ..pm_bytes(r, 8, allocator))
		return buf[:]

	case 29: // LOC
		append(&buf, 0, 0x12, 0x16, 0x13)
		append(&buf, ..pm_bytes(r, 12, allocator))
		return buf[:]

	case 256: // URI
		pm_put16(&buf, 10) // priority
		pm_put16(&buf, 1) // weight
		append(&buf, "https://parity.test/")
		return buf[:]

	case 108: // EUI48
		return pm_bytes(r, 6, allocator)

	case 61: // OPENPGPKEY
		return pm_bytes(r, 96, allocator)

	case 30, 45, 55, 58, 62, 66, 107, 260:
		return pm_rdata_named(r, qtype, allocator)
	}

	// Everything unassigned or unmodelled: opaque bytes, which is precisely
	// what RFC 3597 section 2 says a resolver must carry without understanding.
	return pm_bytes(r, 16 + pg_int(r, 48), allocator)
}

/*
The rarer types that hold a name, or a name only sometimes, where it has to be
well formed: random bytes in its place would be a different test.
*/
@(private = "file")
pm_rdata_named :: proc(r: ^Pg_Rand, qtype: u16, allocator: mem.Allocator) -> []u8 {
	buf := make([dynamic]u8, 0, 64, allocator)
	name := pg_encode_name("named.parity.test.", allocator)
	switch qtype {
	case 30: // NXT
		append(&buf, ..PM_PTR_Q)
		append(&buf, 0x62, 0, 0x80, 0x08)
	case 45, 260: // IPSECKEY, AMTRELAY: nothing, IPv4, IPv6 or a name
		kind := pg_int(r, 4)
		append(&buf, 10, u8(kind))
		if qtype == 45 {
			append(&buf, 2) // algorithm
		}
		switch kind {
		case 1:
			append(&buf, ..pm_bytes(r, 4, allocator))
		case 2:
			append(&buf, ..pm_bytes(r, 16, allocator))
		case 3:
			append(&buf, ..name)
		}
		if qtype == 45 {
			append(&buf, ..pm_bytes(r, 32, allocator))
		}
	case 55: // HIP, with two rendezvous servers
		append(&buf, 16, 2, 0, 32)
		append(&buf, ..pm_bytes(r, 48, allocator))
		append(&buf, ..name)
		append(&buf, ..name)
	case 58: // TALINK
		append(&buf, ..name)
		append(&buf, 0)
	case 62: // CSYNC
		pm_put32(&buf, 2026090801)
		pm_put16(&buf, 3)
		pm_type_bitmap(&buf)
	case 66: // DSYNC: CDS, NOTIFY, port 5300
		append(&buf, 0, 59, 1, 0x14, 0xb4)
		append(&buf, ..name)
	case 107: // LP
		pm_put16(&buf, 10)
		append(&buf, ..name)
	}
	return buf[:]
}

/*
SVCB and HTTPS RDATA.

Its own proc because it is the one modern type whose RDATA is a list rather than
a record, and because RFC 9460 section 2.2 forbids compressing the TargetName -
so this is the type that must come back with a full name where the older ones
come back with an expanded pointer.
*/
@(private = "file")
pm_svcb :: proc(r: ^Pg_Rand, allocator: mem.Allocator) -> []u8 {
	buf := make([dynamic]u8, 0, 64, allocator)
	pm_put16(&buf, 1) // priority
	append(&buf, ..pg_encode_name("svc.parity.test.", allocator))

	// alpn: two length-prefixed protocol ids inside the one parameter, which is
	// how the list is written (RFC 9460 section 7.1.1).
	pm_put16(&buf, 1)
	pm_put16(&buf, 6)
	append(&buf, 2, 'h', '3', 2, 'h', '2')

	// port
	pm_put16(&buf, 3)
	pm_put16(&buf, 2)
	pm_put16(&buf, 8443)

	// ipv4hint
	pm_put16(&buf, 4)
	pm_put16(&buf, 4)
	append(&buf, ..pm_bytes(r, 4, allocator))

	return buf[:]
}

@(private = "file")
pm_char_string :: proc(buf: ^[dynamic]u8, s: string) {
	append(buf, u8(len(s)))
	append(buf, s)
}

// An NSEC type bitmap covering window 0: A, NS, SOA, TXT, AAAA, RRSIG and NSEC.
@(private = "file")
pm_type_bitmap :: proc(buf: ^[dynamic]u8) {
	append(buf, 0) // window block 0
	append(buf, 6) // bitmap length
	// Bit n of byte b is type b*8 + n, counted from the high bit.
	append(buf, 0x62) // A (1), NS (2), SOA (6)
	append(buf, 0x00)
	append(buf, 0x80) // TXT (16)
	append(buf, 0x08) // AAAA (28)
	append(buf, 0x00)
	append(buf, 0x03) // RRSIG (46), NSEC (47)
}

/*
A second legal shape for the types whose RDATA has one that a reader is likely to
get wrong: the null forms, the empty ones, and the lists with more in them. False
for a type with none.
*/
@(private)
pm_rdata_variant :: proc(r: ^Pg_Rand, qtype: u16, allocator: mem.Allocator) -> (rdata: []u8, has: bool) {
	buf := make([dynamic]u8, 0, 64, allocator)
	switch qtype {
	case 2: // NS at the root
		append(&buf, 0)
	case 6: // SOA with both names the root and every number at its top
		append(&buf, 0, 0)
		for _ in 0 ..< 5 {
			pm_put32(&buf, 0xffff_ffff)
		}
	case 10, 42, 64000: // No RDATA at all (RFC 3597 section 5; RFC 3123 section 4)
	case 15: // Null MX (RFC 7505)
		append(&buf, 0, 0, 0)
	case 16: // One empty character-string
		append(&buf, 0)
	case 33: // SRV for a service not offered (RFC 2782)
		append(&buf, 0, 0, 0, 0, 0, 0, 0)
	case 35: // NAPTR with nothing in its strings and no replacement
		append(&buf, 0, 1, 0, 1, 0, 0, 0, 0)
	case 43, 59: // The DS a CDS asks to have deleted (RFC 8078 section 4)
		append(&buf, 0, 0, 0, 0, 0)
	case 60: // The same as a CDNSKEY
		append(&buf, 0, 0, 3, 0, 0)
	case 46: // RRSIG by the root, over a type nobody knows
		pm_put16(&buf, 65534)
		append(&buf, 8, 0)
		pm_put32(&buf, 86400)
		// Under 2^31 ahead: past that it reads as lapsed (RFC 4034 section 3.1.5).
		pm_put32(&buf, 3000000000)
		pm_put32(&buf, 1785000000)
		pm_put16(&buf, 20326)
		append(&buf, 0)
		append(&buf, ..pm_bytes(r, 256, allocator))
	case 47: // NSEC with a second window, for CAA
		append(&buf, ..pg_encode_name("next.parity.test.", allocator))
		pm_type_bitmap(&buf)
		append(&buf, 1, 1, 0x40)
	case 48: // A 4096-bit RSA key: the exponent, then a modulus of that many bits
		pm_put16(&buf, 256)
		append(&buf, 3, 8, 3, 1, 0, 1)
		append(&buf, ..pm_bytes(r, 4096 / 8, allocator))
	case 50: // NSEC3, opt-out, no salt, no types: an empty non-terminal
		append(&buf, 1, 1, 0, 0, 0, 20)
		append(&buf, ..pm_bytes(r, 20, allocator))
	case 64, 65:
		pm_svcb_variant(&buf, r, allocator)
	case 257: // CAA, critical, with an empty value
		append(&buf, 128)
		pm_char_string(&buf, "issuewild")
	case:
		return nil, false
	}
	return buf[:], true
}

@(private = "file")
pm_svcb_variant :: proc(buf: ^[dynamic]u8, r: ^Pg_Rand, allocator: mem.Allocator) {
	switch pg_int(r, 3) {
	case 0: // AliasMode at a service that does not exist (RFC 9460 section 2.5.1)
		append(buf, 0, 0, 0)
	case 1: // AliasMode
		append(buf, 0, 0)
		append(buf, ..pg_encode_name("svc.parity.test.", allocator))
	case 2: // The owner as target; mandatory, alpn, ech, ipv6hint and a private key
		append(buf, 0, 1, 0)
		append(buf, 0, 0, 0, 2, 0, 1)
		append(buf, 0, 1, 0, 3, 2, 'h', '2')
		append(buf, 0, 5, 0, 8)
		append(buf, ..pm_bytes(r, 8, allocator))
		append(buf, 0, 6, 0, 16)
		append(buf, ..pm_bytes(r, 16, allocator))
		append(buf, 0xff, 0x01, 0, 0)
	}
}
