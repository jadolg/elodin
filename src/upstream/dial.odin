package upstream

import "core:c"
import "core:net"
import "core:sys/linux"
import "core:sys/posix"
import "core:time"
import "elodin:loop"
import "elodin:tlsx"

/*
Connect with a deadline.

core:net's dial has no timeout, and SO_SNDTIMEO does not apply to connect(), so
a black-holed upstream would tie up the query for the kernel's full SYN retry
budget (over two minutes on Linux). That defeats the point of having fallback
upstreams, so the connect is done by hand: non-blocking connect, then a wait for
the socket to become writable - a park on a loop, `poll` anywhere else.

The socket stays non-blocking for the rest of the session. Every read and write
on it goes through `loop`'s socket calls or `tlsx`, both of which wait where a
blocking socket would have, for as long as its SO_RCVTIMEO or SO_SNDTIMEO says.

The connect waits to `deadline`, through `dial_wait`; a zero `deadline` is none.
*/
@(private)
dial_tcp_until :: proc(endpoint: net.Endpoint, deadline: time.Tick) -> (socket: net.TCP_Socket, err: Error) {
	domain: linux.Address_Family
	switch _ in endpoint.address {
	case net.IP4_Address:
		domain = .INET
	case net.IP6_Address:
		domain = .INET6
	case:
		return 0, .Dial_Failed
	}

	// Close-on-exec, as every other descriptor this server opens is.
	lfd, serr := linux.socket(domain, .STREAM, {.CLOEXEC, .NONBLOCK}, .TCP)
	if serr != .NONE {
		return 0, .Dial_Failed
	}
	fd := posix.FD(lfd)
	ok := false
	defer if !ok {
		posix.close(fd)
	}

	addr, _, addr_ok := loop.sock_addr(endpoint)
	if !addr_ok {
		return 0, .Dial_Failed
	}
	if cerr := linux.connect(lfd, &addr); cerr != .NONE {
		if cerr != .EINPROGRESS {
			return 0, .Dial_Failed
		}
		_, until := dial_wait(deadline)
		switch loop.wait_fd(linux.Fd(fd), {.Out}, until) {
		case .Ready:
		case .Timeout, .Cancelled, .Interrupted:
			return 0, .Timeout
		case .Failed:
			return 0, .Dial_Failed
		}
		so_err: c.int
		so_len := posix.socklen_t(size_of(so_err))
		if posix.getsockopt(fd, posix.SOL_SOCKET, .ERROR, &so_err, &so_len) != .OK {
			return 0, .Dial_Failed
		}
		if so_err != 0 {
			// A RST can land here instead of during the handshake purely on
			// scheduling luck - the peer had already reset by the time this
			// side got around to reading SO_ERROR. Reported the same as a
			// mid-handshake reset so the caller retries it the same way.
			if posix.Errno(so_err) == .ECONNRESET {
				return 0, .Dial_Reset
			}
			return 0, .Dial_Failed
		}
	}

	ok = true
	return net.TCP_Socket(fd), .None
}

/*
What a failed TLS handshake means to the group above.

A certificate that did not check out is a trust problem and stays distinct. A
handshake that ran out of time is a slow server, not a broken one, and reporting
it as `Timeout` keeps it alongside every other kind of upstream that was too
slow. A session this server had no memory for is `Out_Of_Memory`, which
`charges_member` does not hold against the upstream. Everything else - including
a peer that reset the connection partway through - is a TLS failure.
*/
@(private)
handshake_failure :: proc(terr: tlsx.Error) -> Error {
	#partial switch terr {
	case .Verify_Failed:
		return .Verify_Failed
	case .Timeout:
		return .Timeout
	case .Out_Of_Memory:
		return .Out_Of_Memory
	}
	return .TLS_Failed
}

/*
What a dial or a TLS handshake held to `deadline` waits for, and the deadline it
waits to, from one clock read and noted for the tests (`note_stream_wait`):
`deadline` itself, or `MIN_SOCKET_WAIT` from now once less than that is left, so
a step begun with its caller's deadline gone or going still makes one bounded
attempt rather than handing the socket a zero, which is no timeout at all
(#499). A zero `deadline` is none: both results are zero.

A connect waits to `until` itself. A TLS handshake is handed `wait` as the
socket's receive timeout, from which `tlsx.handshake_loop` takes a deadline of
its own, so it may end after `until` by the time between the two clock reads;
the note is the bound the caller meant.
*/
@(private)
dial_wait :: proc(deadline: time.Tick) -> (wait: time.Duration, until: time.Tick) {
	if deadline == {} {
		return 0, {}
	}
	now := loop.tick_now()
	wait = max(time.tick_diff(now, deadline), MIN_SOCKET_WAIT)
	until = time.tick_add(now, wait)
	note_stream_wait(now, until)
	return wait, until
}

/*
Wait on `u.conn_cond`, with `u.mu` held, for another caller's dial, until
`deadline`, noted for the tests as a stream wait is: the wait is part of the
caller's exchange, and held to the same deadline as the rest of it.
*/
@(private)
wait_for_dial_locked :: proc(u: ^Upstream, deadline: time.Tick) {
	when ODIN_TEST {
		note_stream_wait(loop.tick_now(), deadline)
	}
	_ = loop.cond_wait_until(&u.conn_cond, &u.mu, deadline) // lint:allow the wait the rule sends every other one through
}

// Apply read and write deadlines to a connected socket. A non-zero timeout is
// never under `MIN_SOCKET_WAIT` - a sliver of a deadline rounds to a zero
// `timeval`, and a negative one, a deadline already gone, reads back as zero,
// both of which the socket and `tlsx` take as no timeout at all - while zero
// stays zero, which is no timeout - a figure no configuration reaches, since the
// loader refuses an `upstream.timeout` under a millisecond (#499).
@(private)
set_socket_timeouts :: proc(socket: net.Any_Socket, timeout: time.Duration) {
	bounded := max(timeout, MIN_SOCKET_WAIT) if timeout != 0 else 0
	_ = net.set_option(socket, .Receive_Timeout, bounded) // lint:allow the connection's own figure, which per-wait deadlines override
	_ = net.set_option(socket, .Send_Timeout, bounded) // lint:allow the connection's own figure, which per-wait deadlines override
}
