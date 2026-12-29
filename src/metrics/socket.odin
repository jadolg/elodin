package metrics

import "core:sys/posix"

/*
What the kernel threw away before this process could read it.

A datagram that overflows a socket's receive queue is dropped by the socket,
which is to say by nobody this program can ask: it never reaches a read, so no
counter on the query path can see it and its absence looks exactly like a client
that did not send. The kernel does count them, per socket, as `sk_drops`.

Read from the socket itself with `SO_MEMINFO` (Linux 4.12), not from
`/proc/net/udp`, whose last column is the same counter. That table is a
`seq_file` handed out a page per `read`, and a socket opened or closed anywhere
on the host between two reads shifts where the next page starts, so a line can
be skipped: with 300 sockets reopened in a loop, one scrape in ten missed a
socket that was there (#942). The descriptor names its socket and no other, so
`SO_REUSEPORT` readers sharing an address and port are told apart without
matching on anything.

Nothing here is required for the server to run, and every failure is reported as
"could not say" rather than as a zero. A zero is a real answer - it means
nothing was dropped - and a counter that could not be read must not be
published as one.
*/

// `SO_MEMINFO` and the slot of its answer that holds `sk_drops`, from
// `<linux/sock_diag.h>`; neither is in `core:sys/posix`.
@(private)
SO_MEMINFO :: 55
@(private)
SK_MEMINFO_DROPS :: 8

/*
What the kernel dropped on the socket open at `fd`.

`ok` is false where the counter could not be read: `fd` not a socket, not
open, or a kernel without `SO_MEMINFO`. The caller keeps `fd` open across the
call; a number closed and reused would be read as whatever socket holds it now.
*/
socket_drops :: proc(fd: int) -> (drops: u64, ok: bool) {
	// Room past the kernel's `SK_MEMINFO_VARS`, which grows at the end; the
	// length it reports back says how much was filled.
	info: [16]u32
	size := posix.socklen_t(size_of(info))
	if posix.getsockopt(posix.FD(fd), posix.SOL_SOCKET, posix.Sock_Option(SO_MEMINFO), &info, &size) != .OK {
		return 0, false
	}
	if int(size) < (SK_MEMINFO_DROPS + 1) * size_of(u32) {
		return 0, false
	}
	return u64(info[SK_MEMINFO_DROPS]), true
}
