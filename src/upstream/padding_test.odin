package upstream

import "core:net"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import "elodin:config"
import "elodin:dns"
import "elodin:tlsx"

/*
EDNS(0) padding on the way out to an upstream (RFC 8467 section 4.1).

The claim is about bytes on a wire, so the wire is where it is read: a real DoT
server, holding a real certificate, reporting the length of what actually
arrived. A test that asked `pad_query` the same question would only be checking
that the padding procedure pads - it would not notice `exchange` never calling
it.

The mock answers with a padded reply of its own, which is what a padding-aware
upstream does with a padded query, so the same exchange also pins the other half:
the padding stops here rather than travelling on into the cache.
*/

@(private = "file")
Dot_Padding_Mock :: struct {
	listener: net.TCP_Socket,
	ctx:      ^tlsx.Context,
	// Length of the query as it arrived, and whether it carried the option.
	asked:    int,
	option:   bool,
	served:   int,
}

@(private = "file")
dot_padding_serve :: proc(m: ^Dot_Padding_Mock) {
	sock, _, aerr := net.accept_tcp(m.listener)
	if aerr != nil {
		return
	}
	if !mock_bound(sock, 3 * time.Second, send = true) {
		net.close(sock)
		return
	}
	conn, terr := tlsx.server_accept(m.ctx, sock)
	if terr != .None {
		net.close(sock)
		return
	}
	defer tlsx.close(conn)

	length: [2]u8
	if tlsx.read_full(conn, length[:]) != .None {
		return
	}
	// A prefix cannot count past `dns.MAX_MESSAGE`.
	n := tcp_length(length[:])
	if n < dns.HEADER_SIZE {
		return
	}
	buf: [dns.MAX_MESSAGE]u8
	if tlsx.read_full(conn, buf[:n]) != .None {
		return
	}
	sync.atomic_store(&m.asked, n)
	_, found := dns.peek_edns_option(buf[:n], .Padding)
	sync.atomic_store(&m.option, found)

	/*
	The query echoed back with QR set, which is all `response_matches` asks of a
	reply, and padded the way RFC 8467 section 4.2 has a responder pad one.
	Whatever the query carried is replaced rather than added to, so the reply is
	padded exactly once.
	*/
	buf[2] |= 0x80
	reply, padded := dns.pad_response(
		buf[:n],
		dns.PAD_RESPONSE_BLOCK,
		dns.MAX_MESSAGE,
		dns.EDNS_UDP_SIZE,
		context.temp_allocator,
	)
	if !padded {
		return
	}
	framed := frame_tcp(reply)
	/*
	Counted before the write rather than after it, because after it is a race the
	case can lose: `exchange` returns as soon as the client has read this reply,
	and the case asserts on the counter straight away, while the join that would
	have ordered the two is deferred to the end. The mock had read the query and
	built the answer by here, which is what the counter is asked about; a write
	that then fails is the exchange failing, which the case checks first and stops
	on. `asked` and `option` are stored ahead of the write for the same reason.
	*/
	sync.atomic_add(&m.served, 1)
	if _, werr := tlsx.write(conn, framed); werr != .None {
		return
	}
	free_all(context.temp_allocator)
}

@(test)
test_a_dot_query_goes_out_padded_and_its_reply_comes_back_stripped :: proc(t: ^testing.T) {
	f, fixture_ok := dot_fixture(t)
	if !fixture_ok {
		return
	}
	defer dot_fixture_destroy(&f)
	listener, bound, sctx := f.listener, f.bound, f.sctx
	// So a query that never arrives ends the accept rather than hanging the suite.
	set_or_fail(t, listener, .Receive_Timeout, 3 * time.Second)

	m := Dot_Padding_Mock {
		listener = listener,
		ctx      = sctx,
	}
	mock_thread := must_start(t, thread.create_and_start_with_poly_data(&m, dot_padding_serve))
	defer {
		thread.join(mock_thread)
		thread.destroy(mock_thread)
	}

	u, uerr := make_upstream(
		// Unverified: the mock's certificate is self-signed, and what is under
		// test is the padding rather than the trust decision.
		config.Upstream_Spec{name = "mock", kind = .TLS, address = "127.0.0.1", port = bound.port},
		0,
		2 * time.Second,
		context.allocator,
	)
	testing.expectf(t, uerr == .None, "cannot build the upstream: %v", uerr)
	if uerr != .None {
		return
	}
	defer destroy(u)

	wire := example_query(0x5151)

	resp, xerr := exchange(u, wire, 2 * time.Second, context.temp_allocator)
	if !testing.expectf(t, xerr == .None, "the exchange failed: %v", xerr) {
		return
	}
	testing.expect_value(t, sync.atomic_load(&m.served), 1)

	asked := sync.atomic_load(&m.asked)
	testing.expect(t, sync.atomic_load(&m.option), "the query reached the upstream without a padding option")
	testing.expectf(
		t,
		asked % dns.PAD_QUERY_BLOCK == 0,
		"a %d-byte query arrived %d bytes past a %d-octet block",
		asked,
		asked % dns.PAD_QUERY_BLOCK,
		dns.PAD_QUERY_BLOCK,
	)
	testing.expectf(t, asked > len(wire), "the query arrived at its natural %d bytes", len(wire))

	/*
	And the reply's padding stops here. The mock padded to
	`dns.PAD_RESPONSE_BLOCK`; what this server keeps is the answer, because the
	copy it keeps goes into a cache that is shared with clients on transports
	where those bytes are a cost and not a mitigation.
	*/
	_, carried := dns.peek_edns_option(resp, .Padding)
	testing.expect(t, !carried, "the upstream's padding was passed on rather than stripped")
	testing.expectf(
		t,
		len(resp) < dns.PAD_RESPONSE_BLOCK,
		"the stripped reply is still %d bytes",
		len(resp),
	)
	testing.expect(t, response_matches(wire, resp), "the stripped reply no longer answers the query")

	free_all(context.temp_allocator)
}

/*
DoT and DoH pad (RFC 8467 section 5) and send no cookies; UDP and TCP do the
reverse. On UDP the padding would be added to the datagrams an amplifier
reflects, buying nothing back: anyone able to measure a cleartext query can read
it. DoT and DoH authenticate the server with a certificate, which settles more
than a cookie would.

Read through `padding_wanted` and `cookies_wanted` rather than by exchanging
over each transport, because what it pins is the rule and not one query's
length - and the same disjointness is what lets `exchange` treat cookies and
padding as a choice between two.
*/
@(test)
test_a_transport_pads_or_sends_cookies_and_never_both :: proc(t: ^testing.T) {
	Case :: struct {
		kind:    config.Upstream_Kind,
		pads:    bool,
		cookies: bool,
	}
	cases := []Case {
		{kind = .UDP, pads = false, cookies = true},
		{kind = .TCP, pads = false, cookies = true},
		{kind = .TLS, pads = true, cookies = false},
		{kind = .HTTPS, pads = true, cookies = false},
	}
	for c in cases {
		u := Upstream {
			spec    = config.Upstream_Spec{name = "mock", kind = c.kind},
			// Cookies are configured on, so a kind that wanted both would show
			// up here rather than in whichever branch `exchange` reached first.
			cookies = true,
		}
		testing.expectf(t, padding_wanted(&u) == c.pads, "%v: padding_wanted is not %v", c.kind, c.pads)
		testing.expectf(t, cookies_wanted(&u) == c.cookies, "%v: cookies_wanted is not %v", c.kind, c.cookies)

		off := Upstream {
			spec = config.Upstream_Spec{name = "mock", kind = c.kind},
		}
		testing.expectf(t, !cookies_wanted(&off), "%v: cookies sent with the setting off", c.kind)
	}
}
