package netx

import "core:net"
import "core:os"

// The kernel's default for IPV6_V6ONLY. Unreadable is the usual default, off.
bindv6only :: proc() -> bool {
	data, err := os.read_entire_file("/proc/sys/net/ipv6/bindv6only", context.temp_allocator)
	return err == nil && len(data) > 0 && data[0] == '1'
}

/*
A UDP socket bound to `address` and `port`, or an error and nothing left open.

`net.make_bound_udp_socket` hands back the socket it could not bind still open,
and its caller cannot tell that socket from none by its number: under `odin
test` fd 0 is free, so a socket may be 0. Created and bound in two steps here,
the refused bind's socket is closed before the error goes back.
*/
bound_udp_socket :: proc(address: net.Address, port: int) -> (socket: net.UDP_Socket, err: net.Network_Error) {
	if address == nil {
		return {}, .Bad_Address
	}
	socket = net.make_unbound_udp_socket(net.family_from_address(address)) or_return
	if berr := net.bind(socket, {address, port}); berr != nil {
		net.close(socket)
		return {}, berr
	}
	return socket, nil
}
