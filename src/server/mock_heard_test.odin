package server

import "core:net"
import "core:sys/linux"
import "core:testing"
import "elodin:dns"
import "elodin:netx"

/*
`mock_heard` counts what its matcher takes and skips the rest, so the cases that
read "nothing was forwarded" off it, through `mock_untouched` and
`nothing_reached`, are reading the right datagrams: all of them with no
matcher, an empty one included; with `name`, any type asked about it; with
`query`, its own question only. A datagram too long to read whole is matched on
what fits, which is where its question is.

The mock is connected to the test's client, so the kernel drops what any other
sender aims at its port: a port that may have been another case's a moment ago,
whose server can still be retrying to it, would otherwise add to the exact
counts here. A stranger's datagram each round checks that it does.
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
	client, cerr := netx.bound_udp_socket(net.IP4_Loopback, 0)
	if !testing.expectf(t, cerr == nil, "cannot open a client: %v", cerr) {
		return
	}
	defer net.close(client)
	from, ferr := net.bound_endpoint(client)
	if !testing.expectf(t, ferr == nil, "cannot read the client's port: %v", ferr) {
		return
	}
	peer := linux.Sock_Addr_In {
		sin_family = .INET,
		sin_port   = u16be(from.port),
		sin_addr   = {127, 0, 0, 1},
	}
	if errno := linux.connect(linux.Fd(socket), &peer); !testing.expectf(t, errno == .NONE, "cannot connect the mock: %v", errno) {
		return
	}
	stranger, serr := net.make_unbound_udp_socket(.IP4)
	if !testing.expectf(t, serr == nil, "cannot open a stranger: %v", serr) {
		return
	}
	defer net.close(stranger)
	// Whatever arrived between the bind and the connect.
	if !testing.expect(t, mock_heard(socket) >= 0, "cannot drain the mock") {
		return
	}

	asked := test_query("a.example.")
	sent := [][]u8{{}, asked, test_query("A.example.", .AAAA), test_query("b.example.")}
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
		// Dropped by the connect, or every count here is one too many.
		if _, err := net.send_udp(stranger, asked, at); !testing.expectf(t, err == nil, "case %d: the stranger cannot send: %v", i, err) {
			return
		}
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

	long: [MOCK_BUF + 1]u8
	copy(long[:], asked)
	if _, err := net.send_udp(client, long[:], at); !testing.expectf(t, err == nil, "cannot send the long datagram: %v", err) {
		return
	}
	testing.expect_value(t, mock_heard(socket, query = asked), 1)
}
