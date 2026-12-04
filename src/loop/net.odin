package loop

import "base:intrinsics"
import "core:net"
import "core:sys/linux"
import "core:time"

/*
`core:net`'s socket calls, for sockets in non-blocking mode.

Every socket the server reads or writes on a loop is non-blocking, because a
blocking one would put the whole loop to sleep in the kernel. These take the same
arguments and return the same values as the calls they wrap, and wait where those
would have blocked: the call is made, and when it says `Would_Block` the fiber
waits for the descriptor and makes it again.

How long they wait is the socket's own `SO_RCVTIMEO` or `SO_SNDTIMEO`, read when
the first attempt would block, so everything that sets those today - a
connection's `client_timeout`, an upstream exchange's deadline, a listener's poll
interval - goes on meaning what it meant, and a wait that runs out returns
`Would_Block` exactly as a timed-out blocking call does on Linux. The deadline is
taken from the moment the call began, so a socket that was left in blocking mode
after all - the kernel having already waited the whole timeout - is not waited on
a second time.

A cancelled fiber's call returns as a timeout does.
*/

/*
A socket read or written from a fiber must be non-blocking, or the call sleeps
in the kernel with the whole loop under it - every other fiber on the thread
waiting out this one's timeout. Nothing at the call says which a socket is, so
in a debug build - the integration suite's - every call made on a fiber checks,
and a socket created or adopted without `set_blocking(false)` stops the process
where it is used rather than showing up as a loop that answers one query at a
time. A system call per socket call, which is why it is debug only.
*/
@(private)
assert_nonblocking :: proc(fd: linux.Fd, loc := #caller_location) {
	when ODIN_DEBUG {
		if current() == nil {
			return
		}
		flags, err := linux.fcntl(fd, linux.F_GETFL)
		assert(err != .NONE || .NONBLOCK in flags, "a blocking socket was used on a loop", loc)
	}
}

/*
The timeout a socket option (`.RCVTIMEO`, `.SNDTIMEO`) holds, zero for none or
one that cannot be read.

Read with the system call itself: `core:sys/linux`'s `getsockopt` passes the size
of the pointer it is given as the option's length, which for a `timeval` is half
of it, and the kernel refuses the read - every socket would look as if it had no
timeout, and a wait meant to end would last for ever.
*/
socket_timeout :: proc(fd: linux.Fd, option: linux.Socket_Option) -> time.Duration {
	tv: linux.Time_Val
	size := u32(size_of(tv))
	ret := intrinsics.syscall(
		linux.SYS_getsockopt,
		uintptr(fd),
		uintptr(linux.SOL_SOCKET),
		uintptr(option),
		uintptr(&tv),
		uintptr(&size),
	)
	if _, err := syscall_result(ret); err != .NONE {
		return 0
	}
	return time.Duration(tv.seconds) * time.Second + time.Duration(tv.microseconds) * time.Microsecond
}

// The deadline a socket timeout option gives a call that began at `start`, or
// the zero tick for none.
@(private)
socket_deadline :: proc(fd: linux.Fd, option: linux.Socket_Option, start: Tick) -> Tick {
	d := socket_timeout(fd, option)
	if d == 0 {
		return {}
	}
	return time.tick_add(start, d)
}

/*
Wait for `fd` until `deadline`: the one the caller gave when it comes `armed`,
otherwise the one the socket option gives, computed once. False when the wait ended without the descriptor becoming ready: a timeout, a
cancellation, or a descriptor epoll will not take.

A wait that ends without parking - the deadline already spent, the fiber
cancelled, epoll refusing the descriptor - counts as a turn, as a completed call
does: the read and accept loops retry on `Would_Block`, and a retry that never
parks would otherwise hold the loop for as long as the cause lasts.
*/
@(private)
socket_wait :: proc(
	fd: linux.Fd,
	events: Events,
	option: linux.Socket_Option,
	start: Tick,
	deadline: ^Tick,
	armed: ^bool,
) -> bool {
	if !armed^ {
		deadline^ = socket_deadline(fd, option, start)
		armed^ = true
	}
	if deadline^ != (Tick{}) && time.tick_diff(tick_now(), deadline^) <= 0 {
		take_turn()
		return false
	}
	switch wait_fd(fd, events, deadline^) {
	case .Ready:
		return true
	case .Cancelled, .Failed:
		// Either may return without parking; one that parked has its count reset.
		take_turn()
	case .Timeout, .Interrupted:
	}
	return false
}

recv_tcp :: proc(socket: net.TCP_Socket, buf: []u8) -> (int, net.TCP_Recv_Error) {
	assert_nonblocking(linux.Fd(socket))
	start := tick_now()
	deadline: Tick
	armed: bool
	for {
		n, err := net.recv_tcp(socket, buf)
		if err != .Would_Block {
			take_turn()
			return n, err
		}
		if !socket_wait(linux.Fd(socket), {.In}, .RCVTIMEO, start, &deadline, &armed) {
			return 0, .Would_Block
		}
	}
}

/*
Write all of `buf`, as `net.send_tcp` does, or say why not. What was written
before a failure is counted in `n`.
*/
send_tcp :: proc(socket: net.TCP_Socket, buf: []u8) -> (n: int, err: net.TCP_Send_Error) {
	assert_nonblocking(linux.Fd(socket))
	start := tick_now()
	deadline: Tick
	armed: bool
	for {
		wrote, serr := net.send_tcp(socket, buf[n:])
		n += wrote
		if serr != .Would_Block {
			take_turn()
			return n, serr
		}
		if !socket_wait(linux.Fd(socket), {.Out}, .SNDTIMEO, start, &deadline, &armed) {
			return n, .Would_Block
		}
	}
}

/*
Read one datagram. With `local`, it is read with `recvmsg` and its local end put
there, as `want_destination` asked the kernel to report it; see `Udp_Local`.
Without, it is a `recvfrom`, which costs less.
*/
recv_udp :: proc(socket: net.UDP_Socket, buf: []u8, local: ^Udp_Local = nil) -> (int, net.Endpoint, net.UDP_Recv_Error) {
	return recv_udp_armed(socket, buf, {}, false, local)
}

/*
`recv_udp`, waiting until `deadline` rather than for the socket's
timeout option. The option costs a `setsockopt` to set and a `getsockopt` to
read back, both per query on a socket that lives for one exchange (#612). The
zero tick is no deadline.
*/
recv_udp_until :: proc(socket: net.UDP_Socket, buf: []u8, deadline: Tick) -> (int, net.Endpoint, net.UDP_Recv_Error) {
	return recv_udp_armed(socket, buf, deadline, true, nil)
}

/*
`send_udp` waiting until `deadline`, as `recv_udp_until` does, and for a
connected socket, so it takes no address: `send` rides the route the
connect cached, where a `sendto` naming the peer looks one up again per datagram
(`udp_sendmsg`'s connected fast path is for a send without one).
*/
send_udp_until :: proc(socket: net.UDP_Socket, buf: []u8, deadline: Tick) -> (int, net.UDP_Send_Error) {
	assert_nonblocking(linux.Fd(socket))
	deadline, armed := deadline, true
	for {
		n, errno := linux.send(linux.Fd(socket), buf, {})
		if errno != .EAGAIN {
			take_turn()
			return n, nil if errno == .NONE else .Unknown
		}
		if !socket_wait(linux.Fd(socket), {.Out}, .SNDTIMEO, {}, &deadline, &armed) {
			return 0, .Would_Block
		}
	}
}

@(private)
recv_udp_armed :: proc(
	socket: net.UDP_Socket,
	buf: []u8,
	deadline: Tick,
	armed: bool,
	// Where to put the local end, read with `recvmsg`; nil reads with
	// `recvfrom`.
	local: ^Udp_Local,
) -> (
	int,
	net.Endpoint,
	net.UDP_Recv_Error,
) {
	assert_nonblocking(linux.Fd(socket))
	// Read only to arm from the socket's option; a deadline given needs no clock.
	start := Tick{} if armed else tick_now()
	deadline, armed := deadline, armed
	for {
		n: int
		from: net.Endpoint
		err: net.UDP_Recv_Error
		if local != nil {
			n, from, local^, err = recvmsg_udp(socket, buf)
		} else {
			n, from, err = net.recv_udp(socket, buf)
		}
		if err != .Would_Block {
			take_turn()
			return n, from, err
		}
		if !socket_wait(linux.Fd(socket), {.In}, .RCVTIMEO, start, &deadline, &armed) {
			return 0, {}, .Would_Block
		}
	}
}

/*
Send one datagram to `to`. With `from`'s address known it is a `sendmsg` that
leaves from it (see `Udp_Local`), and otherwise a `sendto`, which costs less.
A `from` the kernel refuses as a source falls back to the `sendto`.
*/
send_udp :: proc(socket: net.UDP_Socket, buf: []u8, to: net.Endpoint, from: Udp_Local = {}) -> (int, net.UDP_Send_Error) {
	assert_nonblocking(linux.Fd(socket))
	start := tick_now()
	deadline: Tick
	armed: bool
	for {
		n: int
		err: net.UDP_Send_Error
		if from.address != nil {
			n, err = sendmsg_udp(socket, buf, to, from)
		}
		/*
		A source the kernel will not send from costs the source, not the answer:
		an address a local route serves but no interface holds (AnyIP), or one
		removed since the query arrived. Linux refuses one with EINVAL over IPv6
		and ENETUNREACH over IPv4, so any failure but a full queue is retried as a
		`sendto`, which leaves from the address the route picks.
		*/
		if from.address == nil || (err != nil && err != .Would_Block) {
			n, err = net.send_udp(socket, buf, to)
		}
		if err != .Would_Block {
			take_turn()
			return n, err
		}
		if !socket_wait(linux.Fd(socket), {.Out}, .SNDTIMEO, start, &deadline, &armed) {
			return 0, .Would_Block
		}
	}
}

/*
`net.accept_tcp`, for a listening socket in non-blocking mode. The connection it
returns is non-blocking as well, ready for this package's reads and writes.
*/
accept_tcp :: proc(listener: net.TCP_Socket) -> (net.TCP_Socket, net.Endpoint, net.Accept_Error) {
	assert_nonblocking(linux.Fd(listener))
	start := tick_now()
	deadline: Tick
	armed: bool
	for {
		client, from, err := net.accept_tcp(listener)
		if err == nil {
			if net.set_blocking(client, false) != nil {
				net.close(client)
				// Retried as a connection that went away between the SYN and the
				// accept would be: the queue has moved on either way.
				take_turn()
				return {}, {}, .Aborted
			}
			take_turn()
			return client, from, nil
		}
		if err != .Would_Block {
			// Counted as the other wrappers count their errors: an accept loop
			// retries an aborted connection at once, and a queue of them would
			// otherwise hold the loop.
			take_turn()
			return {}, {}, err
		}
		if !socket_wait(linux.Fd(listener), {.In}, .RCVTIMEO, start, &deadline, &armed) {
			return {}, {}, .Would_Block
		}
	}
}
