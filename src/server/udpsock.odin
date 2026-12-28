package server

import "core:net"
import "core:sys/posix"
import "elodin:logx"

/*
Socket options the UDP listener needs and `core:net` will not set. The
pktinfo ones are `loop.want_destination`'s, beside the code that reads them.

`net.set_option` knows the name `Reuse_Port` and refuses it - the option is in
its enum and not in the switch that implements one - and it sets
`Receive_Buffer_Size` without saying what the kernel granted, which is the half
of that setting worth reporting. Both go through `setsockopt` directly, which is
what `core:net` does underneath in any case.

`SO_REUSEPORT` is not in `core:sys/posix` either, since POSIX does not define
it. The number is Linux's, the only platform the event loops run on, and is
stable ABI: changing it would break every compiled program on the system.
*/
@(private)
SO_REUSEPORT :: 15

/*
Let this socket share its port with the other readers'.

Set before the bind, which is where it has to be: the kernel decides whether a
port may be shared when it is asked for, so a socket that binds without this
holds the port alone whatever is set afterwards.

Every socket sharing a port must have been bound by the same effective uid, so
what this opens is available to whoever can already run as this server's user -
which, for a port bound before `drop_privileges`, is root. A second elodin is
the one case that would qualify and must not be let in, and `start_udp` asks a
plain bind first so that it still meets the `Address_In_Use` it always did.
*/
@(private)
set_reuse_port :: proc(socket: net.UDP_Socket) -> bool {
	on: b32 = true
	res := posix.setsockopt(
		posix.FD(socket),
		i32(posix.SOL_SOCKET),
		posix.Sock_Option(SO_REUSEPORT),
		&on,
		posix.socklen_t(size_of(on)),
	)
	if res != .OK {
		logx.errorf(
			"listeners.udp: the kernel refused SO_REUSEPORT (%v), so the readers cannot share a port",
			posix.errno(),
		)
		return false
	}
	return true
}
