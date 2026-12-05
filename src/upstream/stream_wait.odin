package upstream

import "core:time"

/*
The deadline each wait of a TCP or TLS exchange in this package was handed, for
the tests, as `note_udp_wait` keeps for UDP: `stream_wait_left` notes every bound
`stream_set_read_deadline` and `stream_set_write_deadline` put on a stream,
`dial_wait` each connect and handshake, and `wait_for_dial_locked` each wait for
another caller's dial. A test then compares deadlines where judging how long an
exchange took against a margin is one a scheduler stall can cross (issue #556).
Kept per thread, written only in tests, and declared in every build for the same
reasons as `udp_waits`. The `stream-wait` rule in `scripts/lint.py` keeps every
other call in the package off the socket and `tlsx` timeout setters, bar the
connection-wide figures it marks `lint:allow`, and the `dial-wait` rule every
wait on `conn_cond` off any other path, so a new bound cannot go round the record
unremarked. A read or write that sets no bound at all runs on whatever the last
one left on the socket and is not noted; only the tests' counts of waits would
miss it.
*/
@(private, thread_local)
stream_waits: [16]Noted_Wait

// How many waits there were since the test reset it, past those kept too.
@(private, thread_local)
stream_wait_count: int

@(private)
note_stream_wait :: #force_inline proc(at, deadline: time.Tick) {
	when ODIN_TEST {
		if stream_wait_count < len(stream_waits) {
			stream_waits[stream_wait_count] = {at, deadline}
		}
		stream_wait_count += 1
	}
}
