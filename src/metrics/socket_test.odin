package metrics

import "core:net"
import "core:os"
import "core:sys/posix"
import "core:testing"
import "elodin:netx"

/*
The counter is the kernel's count of what it would not queue, exactly.

A receive queue made as small as the kernel allows, sent more than it holds on
loopback, where nothing else loses a datagram: every one the socket did not
queue is a drop, so what was sent less what can be read back is the figure the
counter must give, and not merely a figure above zero.
*/
@(test)
test_socket_drops_counts_what_the_kernel_would_not_queue :: proc(t: ^testing.T) {
	receiver, rerr := netx.bound_udp_socket(net.IP4_Loopback, 0)
	if !testing.expectf(t, rerr == nil, "cannot bind a loopback socket: %v", rerr) {
		return
	}
	defer net.close(receiver)
	small: i32 = 1
	if !testing.expect(
		t,
		posix.setsockopt(posix.FD(receiver), posix.SOL_SOCKET, .RCVBUF, &small, size_of(small)) == .OK,
		"cannot shrink the receive queue",
	) {
		return
	}
	at, berr := net.bound_endpoint(receiver)
	if !testing.expectf(t, berr == nil, "cannot read the bound port: %v", berr) {
		return
	}

	before, ok := socket_drops(int(receiver))
	if !testing.expect(t, ok, "a socket this process holds has no drop counter") {
		return
	}
	testing.expect_value(t, before, 0)

	sender, serr := net.make_unbound_udp_socket(.IP4)
	if !testing.expectf(t, serr == nil, "cannot open a sending socket: %v", serr) {
		return
	}
	defer net.close(sender)
	SENT :: 200
	PAYLOAD :: 200
	payload: [PAYLOAD]u8
	for _ in 0 ..< SENT {
		_, werr := net.send_udp(sender, payload[:], at)
		if !testing.expectf(t, werr == nil, "cannot send: %v", werr) {
			return
		}
	}

	if !testing.expect(t, net.set_blocking(receiver, false) == nil, "cannot make the receiver non-blocking") {
		return
	}
	read := 0
	buf: [PAYLOAD]u8
	for {
		_, _, err := net.recv_udp(receiver, buf[:])
		if err != nil {
			break
		}
		read += 1
	}
	dropped, after_ok := socket_drops(int(receiver))
	if !testing.expect(t, after_ok, "the drop counter could not be read after the flood") {
		return
	}
	// The premise: the queue really overflowed, so the figure below is not 0 = 0.
	testing.expectf(t, read < SENT, "all %d datagrams fit the queue, so nothing was dropped to count", SENT)
	testing.expect_value(t, dropped, u64(SENT - read))
}

// A descriptor that is not a socket has no counter to report, and neither has
// one that is not open.
@(test)
test_socket_drops_says_nothing_about_what_is_not_a_socket :: proc(t: ^testing.T) {
	_, closed := socket_drops(-1)
	testing.expect(t, !closed, "a descriptor that is not open reported a drop count")

	/*
	A descriptor this test opened, rather than one it inherited.

	Standard input would be the obvious open non-socket, and usually is - but
	whoever started the process decides that, and a runner using socket
	activation or an inetd-style supervisor hands its child a socket on fd 0.
	*/
	f, err := os.open("/dev/null")
	if !testing.expectf(t, err == nil, "cannot open /dev/null: %v", err) {
		return
	}
	defer os.close(f)
	_, file := socket_drops(int(os.fd(f)))
	testing.expect(t, !file, "a file that is not a socket reported a drop count")
}
