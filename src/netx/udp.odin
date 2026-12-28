package netx

import "core:net"
import "core:os"
import "core:sys/posix"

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

/*
Ask for a receive buffer of `bytes`, which the kernel caps at `rmem_max`, and
say what it granted: the room datagrams are charged against on the queue, which
Linux reports as twice what was asked for (socket(7)). 0 if it refused or would
not say.

Through `setsockopt` rather than `net.set_option`: core:net's buffer-size
option binds the value in a `case` listing several types, where it stays an
`any`, and hands the kernel the `any`'s data pointer as the size.
*/
set_receive_buffer :: proc(socket: net.UDP_Socket, bytes: int) -> (granted: int) {
	want := i32(bytes)
	if posix.setsockopt(posix.FD(socket), i32(posix.SOL_SOCKET), .RCVBUF, &want, posix.socklen_t(size_of(want))) != .OK {
		return 0
	}
	got: i32
	size := posix.socklen_t(size_of(got))
	if posix.getsockopt(posix.FD(socket), i32(posix.SOL_SOCKET), .RCVBUF, &got, &size) != .OK || got <= 0 {
		return 0
	}
	return int(got)
}
