package cache

import "core:testing"
import "elodin:dns"

/*
A reply with a name read out of a TTL is not kept (issue #892): the cache counts
the TTL down in the wire it stores, and the name with it. An owner like that
fails the decode; one in RDATA leaves the record raw with its pointer in it, and
`put` refuses the message.
*/
@(test)
test_a_reply_naming_a_ttl_is_not_kept :: proc(t: ^testing.T) {
	c := make_cache(Options{max_entries = 8, max_ttl = 7 * 86400})
	defer destroy(c)
	defer free_all(context.temp_allocator)

	Case :: struct {
		label:  string,
		type:   dns.Type,
		// What comes before the name in the RDATA.
		head:   []u8,
		// 26 is the TTL's second octet: 2 'a' 'b', then RDLENGTH's zero.
		target: u8,
		kept:   bool,
	}
	cases := [?]Case {
		{"a CNAME into its TTL", .CNAME, {}, 26, false},
		{"an MX into its TTL", .MX, {0, 10}, 26, false},
		{"an HTTPS into its TTL", .HTTPS, {0, 1}, 26, false},
		{"an SVCB into its TTL", .SVCB, {0, 1}, 26, false},
		{"a CNAME to the question", .CNAME, {}, dns.HEADER_SIZE, true},
		{"an MX to the question", .MX, {0, 10}, dns.HEADER_SIZE, true},
		{"an HTTPS to the question", .HTTPS, {0, 1}, dns.HEADER_SIZE, true},
	}
	for k in cases {
		wire := make([dynamic]u8, context.temp_allocator)
		append(&wire, 0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0)
		append(&wire, 1, 'x', 0, 0, u8(k.type), 0, 1)
		append(&wire, 0xc0, dns.HEADER_SIZE, 0, u8(k.type), 0, 1, 0, 2, 'a', 'b', 0, u8(len(k.head) + 2))
		append(&wire, ..k.head)
		append(&wire, 0xc0, k.target)
		msg, err := dns.decode_message(wire[:], context.temp_allocator)
		if !testing.expectf(t, err == .None && len(msg.answer) == 1, "%s: the premise: decodes as %v", k.label, err) {
			continue
		}
		kb: [KEY_MAX]u8
		key := make_key(kb[:], "x.", k.type, .IN, false)
		kept := put(c, key, wire[:], msg)
		testing.expectf(t, kept == k.kept, "%s: kept %v, want %v", k.label, kept, k.kept)
	}
}
