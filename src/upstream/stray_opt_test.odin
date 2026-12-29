package upstream

import "core:net"
import "core:sync"
import "core:testing"
import "elodin:dns"

/*
Issue #353: a reply carrying an OPT record outside the additional section is
malformed (RFC 6891 section 6.1.1), and so is one whose OPT is owned by a name
other than the root (section 6.1.2, issue #301). The group goes on to a member
that answers properly - the reading Unbound and BIND give both.
*/

@(private = "file")
Opt_Mock :: struct {
	socket: net.UDP_Socket,
	stop:   bool,
	hits:   int,
	stray:  bool,
	// Where set, the reply's OPT record in the additional section is owned by
	// this name rather than the root.
	owner:  string,
	// Where set, the reply carries two OPT records, the first holding the
	// query's client cookie back with a server cookie behind it.
	doubled: bool,
}

// Answers with an A record, with an OPT record in the answer section beside it
// where `stray` is set, and with one owned by `owner` where that is set.
@(private = "file")
opt_loop :: proc(m: ^Opt_Mock) {
	buf: [dns.MAX_UDP_SIZE]u8
	for !sync.atomic_load(&m.stop) {
		n, client, err := net.recv_udp(m.socket, buf[:])
		if err != nil || n < dns.HEADER_SIZE {
			continue
		}
		q, derr := dns.decode_message(buf[:n], context.temp_allocator)
		if derr != .None || len(q.question) != 1 {
			continue
		}
		sync.atomic_add(&m.hits, 1)
		answer := make([dynamic]dns.Record, context.temp_allocator)
		append(&answer, dns.Record{name = q.question[0].name, type = .A, class = .IN, ttl = 300, data = dns.Rdata_A{addr = {192, 0, 2, 1}}})
		if m.stray {
			append(&answer, dns.make_opt(dns.MAX_EDNS_UDP_SIZE, false))
		}
		additional: []dns.Record
		if m.owner != "" {
			additional = make([]dns.Record, 1, context.temp_allocator)
			additional[0] = dns.make_opt(dns.MAX_EDNS_UDP_SIZE, false)
			additional[0].name = m.owner
		}
		reply := dns.Message {
			id         = q.id,
			question   = q.question,
			answer     = answer[:],
			additional = additional,
		}
		reply.flags.qr = true
		reply.flags.rd = q.flags.rd
		reply.flags.ra = true
		if m.doubled {
			reply.additional = doubled_cookie_opts(buf[:n])
		}
		// A reply that does not encode goes unsent, which fails the test that asked.
		if wire, _, enc := dns.encode_with_every_opt(reply, context.temp_allocator); enc == .None {
			_, _ = net.send_udp(m.socket, wire, client) // lint:allow a reply lost here fails the exchange under test
		}
		free_all(context.temp_allocator)
	}
}

// The query's client cookie with a server cookie behind it, in the first of two
// OPT records.
@(private = "file")
doubled_cookie_opts :: proc(query: []u8) -> []dns.Record {
	client, asked := dns.peek_edns_option(query, .Cookie)
	cookie := make([]u8, dns.COOKIE_CLIENT_LEN + dns.COOKIE_SERVER_MIN, context.temp_allocator)
	if asked && len(client) >= dns.COOKIE_CLIENT_LEN {
		copy(cookie, client[:dns.COOKIE_CLIENT_LEN])
	}
	options := make([]dns.EDNS_Option, 1, context.temp_allocator)
	options[0] = dns.EDNS_Option{code = u16(dns.EDNS_Option_Code.Cookie), data = cookie}
	first := dns.make_opt(dns.MAX_EDNS_UDP_SIZE, false)
	first.data = dns.Rdata_OPT{options = options}
	opts := make([]dns.Record, 2, context.temp_allocator)
	opts[0] = first
	opts[1] = dns.make_opt(dns.MAX_EDNS_UDP_SIZE, false)
	return opts
}

@(test)
test_a_stray_opt_record_is_swept_past :: proc(t: ^testing.T) {
	stray := Opt_Mock {
		stray = true,
	}
	expect_swept_past(t, &stray)
}

@(test)
test_an_opt_owned_by_a_name_other_than_root_is_swept_past :: proc(t: ^testing.T) {
	owned := Opt_Mock {
		owner = "example.",
	}
	expect_swept_past(t, &owned)
}

/*
A reply with a cookie in the first of two OPT records is swept past like any
other second OPT record: the cookie strip has to rebuild the message to take the
cookie out, and the rebuild keeps both records, so the group still sees the
shape it refuses - rather than accepting a reply cleaned of it, or failing the
exchange and charging the member for it.
*/
@(test)
test_a_second_opt_record_survives_the_cookie_strip :: proc(t: ^testing.T) {
	doubled := Opt_Mock {
		doubled = true,
	}
	expect_swept_past(t, &doubled, cookies = true)
}

// A group of `stray`'s member first and a plain one behind it settles on the
// plain one, for a client's question and for the chain walk.
@(private = "file")
expect_swept_past :: proc(t: ^testing.T, stray: ^Opt_Mock, cookies := false) {
	plain: Opt_Mock
	// Neither started means neither closed: a zero socket here is fd 0, which
	// under `odin test` is another test's.
	bad, bad_thread, bad_ok := start_udp_mock(t, stray, opt_loop, "stray", cookies = cookies)
	if !bad_ok {
		return
	}
	defer stop_udp_mock(stray, bad_thread, bad)
	good, good_thread, good_ok := start_udp_mock(t, &plain, opt_loop, "plain")
	if !good_ok {
		return
	}
	defer stop_udp_mock(&plain, good_thread, good)

	servers := []^Upstream{bad, good}
	g := failover_group(servers)
	// An OPT record for the cookie to be attached to, where one is.
	wire := example_query(0x3530, name = "www.example.com.", edns = cookies)

	// A client's own question.
	resp, winner, err := resolve_readable(&g, wire, context.allocator)
	testing.expect_value(t, err, Error.None)
	testing.expect(t, winner == good, "resolve_readable took the reply with the stray OPT record")
	testing.expect(t, !dns.peek_opt_unreadable(resp), "the reply handed back carries the stray OPT record")
	delete(resp, context.allocator)

	// The chain walk's sweep.
	chain, chain_winner, chain_err := resolve_answerable(&g, wire, context.allocator)
	testing.expect_value(t, chain_err, Error.None)
	testing.expect(t, chain_winner == good, "resolve_answerable took the reply with the stray OPT record")
	delete(chain, context.allocator)

	testing.expect(t, sync.atomic_load(&stray.hits) >= 2, "the stray member was not asked first each time")
	// Swept past by the group, not failed by the exchange: the reply is
	// malformed, the member is not down, and a failure here would park it.
	sync.mutex_lock(&bad.mu)
	failures := bad.failures
	sync.mutex_unlock(&bad.mu)
	testing.expect_value(t, failures, u32(0))
	free_all(context.temp_allocator)
}
