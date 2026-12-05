package server

import "core:net"
import "core:testing"
import "elodin:dns"

/*
`mock_heard` counts what its matcher takes and skips the rest, so the cases that
read "nothing was forwarded" off it, through `mock_untouched` and
`nothing_reached`, are reading the right datagrams: all of them with no
matcher, an empty one included; with `name`, any type asked about it; with
`query`, its own question only.
*/
@(test)
test_mock_heard_counts_what_its_matcher_takes :: proc(t: ^testing.T) {
	socket, _, bound := bind_mock(t)
	if !bound {
		return
	}
	defer net.close(socket)
	at, berr := net.bound_endpoint(socket)
	if !testing.expectf(t, berr == nil, "cannot read the mock's port: %v", berr) {
		return
	}
	client, cerr := net.make_unbound_udp_socket(.IP4)
	if !testing.expectf(t, cerr == nil, "cannot open a client: %v", cerr) {
		return
	}
	defer net.close(client)

	asked := test_query("a.example.")
	sent := [][]u8{asked, test_query("A.example.", .AAAA), test_query("b.example."), {}}
	Case :: struct {
		name:  string,
		query: []u8,
		want:  int,
	}
	cases := []Case {
		{want = len(sent)},
		{name = "a.example.", want = 2},
		{query = asked, want = 1},
		{query = test_query("c.example."), want = 0},
	}
	for c, i in cases {
		for wire in sent {
			_, err := net.send_udp(client, wire, at)
			if !testing.expectf(t, err == nil, "case %d: cannot send: %v", i, err) {
				return
			}
		}
		first: dns.Question
		testing.expectf(t, mock_heard(socket, name = c.name, query = c.query, first = &first) == c.want, "case %d: not %d heard", i, c.want)
		if c.want > 0 {
			testing.expectf(t, dns.name_equal_fold(first.name, "a.example."), "case %d: the first heard asked %q", i, first.name)
		}
	}
	testing.expect(t, mock_untouched(socket), "an empty socket read as touched")
}
