package netx

import "core:net"
import "core:testing"

/*
A refused bind leaves no socket behind, and a bind that succeeds holds its
port. Linux hands out the lowest free descriptor, so a socket the refused bind
left open would hold the number the next socket gets.
*/
@(test)
test_a_refused_udp_bind_leaves_nothing_open :: proc(t: ^testing.T) {
	held, herr := bound_udp_socket(net.IP4_Loopback, 0)
	if !testing.expectf(t, herr == nil, "cannot bind a loopback socket: %v", herr) {
		return
	}
	defer net.close(held)
	at, berr := net.bound_endpoint(held)
	if !testing.expectf(t, berr == nil, "cannot read the port bound: %v", berr) {
		return
	}
	testing.expect(t, at.port != 0, "the socket holds no port")

	free, ferr := net.make_unbound_udp_socket(.IP4)
	if !testing.expectf(t, ferr == nil, "cannot open a socket: %v", ferr) {
		return
	}
	net.close(free)

	refused, rerr := bound_udp_socket(net.IP4_Loopback, at.port)
	testing.expectf(t, rerr != nil, "a second bind on udp/%d was not refused", at.port)
	testing.expect_value(t, refused, net.UDP_Socket{})

	next, nerr := net.make_unbound_udp_socket(.IP4)
	if !testing.expectf(t, nerr == nil, "cannot open a socket: %v", nerr) {
		return
	}
	defer net.close(next)
	testing.expectf(t, next == free, "the next socket is %v, not %v: the refused bind left one open", next, free)

	_, nil_err := bound_udp_socket(nil, 0)
	testing.expect_value(t, nil_err, net.Network_Error(net.Parse_Endpoint_Error.Bad_Address))
}
