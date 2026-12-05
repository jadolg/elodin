package itest

import "core:encoding/endian"
import "core:fmt"
import "core:net"
import "core:slice"
import "core:time"
import "elodin:config"
import "elodin:dns"
import "elodin:server"
import "elodin:upstream"

/*
DNS cookies on the client-facing path (RFC 7873, RFC 9018).

What the client sees is checked against a live server rather than against the
cookie code, so these cases say something the unit tests cannot: that a cookie
survives the whole path a query takes, that it never reaches the upstream, and
that a client turned away with BADCOOKIE can get past it with what it was given.
*/

@(private = "file")
config_cookies :: proc(
	udp_port, upstream_port: int,
	require: bool,
	// The `server.rate_limit` mapping, for the case that needs the budget small.
	// On by default, as shipped, so every case runs through the read loop's
	// cookie check ahead of the limiter.
	rate_limit := "enabled: true",
	secret := "e5e973e5a6b2a43f48e7dc849e37bfcf",
) -> string {
	return base_config(
		udp_port,
		upstream_at(upstream_port),
		// Info, for the line that says a reload is over.
		log = "{ level: info }",
		tcp = tcp_at(udp_port),
		timeout = "3s",
		extra = fmt.tprintf("server:\n  rate_limit: {{ %s }}\ncookies:\n  enabled: true\n  require: %v\n  secret: %s", rate_limit, require, secret),
	)
}

@(private = "file")
CLIENT_COOKIE := []u8{0x24, 0x64, 0xc4, 0xab, 0xcf, 0x10, 0xc9, 0x57}

/*
The RFC 7873 section 5.4 priming shape: a QUERY with no question and an OPT
record carrying nothing but a COOKIE option.
*/
@(private = "file")
priming_query :: proc(cookie: []u8, id: u16 = 0x5151) -> []u8 {
	options := make([]dns.EDNS_Option, 1, context.temp_allocator)
	options[0] = dns.EDNS_Option {
		code = u16(dns.EDNS_Option_Code.Cookie),
		data = cookie,
	}
	opt := dns.make_opt(config.DEFAULT_MAX_UDP_RESPONSE, false)
	opt.data = dns.Rdata_OPT{options = options}
	additional := make([]dns.Record, 1, context.temp_allocator)
	additional[0] = opt
	m := dns.Message{id = id, additional = additional}
	m.flags.rd = true
	wire, _, err := dns.encode_message(m, context.temp_allocator)
	if err != .None {
		// Nil fails the caller's query, and the case with it, not the run.
		return nil
	}
	return wire
}

// The answer to a priming query: `rcode`, nothing in it, and a cookie that is
// the client's eight bytes and a server cookie behind them.
@(private = "file")
check_primed :: proc(r: ^Runner, res: Query_Result, rcode: dns.Rcode) -> (issued: []u8) {
	if !check(r, res.ok, "no response") {
		return nil
	}
	// Decoded rather than read off the header: BADCOOKIE's top bits are in the
	// OPT record.
	msg, decoded := decode_reply(r, res.wire)
	if !decoded {
		return nil
	}
	check_eq_int(r, int(dns.rcode_of(msg)), int(rcode), "rcode")
	check_eq_int(r, len(msg.question) + len(msg.answer) + len(msg.authority), 0, "question, answer and authority records")
	got, found := dns.find_edns_option(msg, .Cookie)
	if !check(r, found, "the priming answer carries no COOKIE option") || !check_eq_int(r, len(got), server.COOKIE_REPLY_LEN, "cookie length") {
		return nil
	}
	check(r, slice.equal(got[:server.COOKIE_CLIENT_LEN], CLIENT_COOKIE), "the client cookie was not echoed")
	return got
}

run_cookie_cases :: proc(r: ^Runner) {
	f := fixture("a")
	mock := fixture_mock(r, "cookie", {f})
	upstream_port := mock.port
	if !mock_start_or_skip(r, mock, "cookies") {
		return
	}
	defer mock_stop(mock)

	udp_port := next_port(r)
	srv, ok := start_server(r, Server_Options{config = config_cookies(udp_port, upstream_port, false), udp_port = udp_port, tcp_port = udp_port})
	if !ok {
		return
	}
	defer stop_server(&srv)

	start_case(r, "cookies: a client cookie comes back with a server cookie behind it")
	{
		query := build_query(f.qname, f.qtype, edns_size = config.DEFAULT_MAX_UDP_RESPONSE, cookie = CLIENT_COOKIE)
		res := query_udp(udp_port, query)
		if check(r, res.ok, "no response") {
			got, found := find_cookie(r, res.wire)
			if check(r, found, "the answer carries no COOKIE option") {
				check_eq_int(r, len(got), server.COOKIE_REPLY_LEN, "cookie length")
				check(r, slice.equal(got[:server.COOKIE_CLIENT_LEN], CLIENT_COOKIE), "the client cookie was not echoed")
			}
		}
	}
	end_case(r)

	start_case(r, "cookies: the same client gets a cookie it can use again")
	{
		first := build_query(f.qname, f.qtype, edns_size = config.DEFAULT_MAX_UDP_RESPONSE, cookie = CLIENT_COOKIE)
		res := query_udp(udp_port, first)
		if check(r, res.ok, "no response") {
			issued, found := find_cookie(r, res.wire)
			if check(r, found, "the answer carries no COOKIE option") {
				second := build_query(f.qname, f.qtype, id = 0x4243, edns_size = config.DEFAULT_MAX_UDP_RESPONSE, cookie = issued)
				again := query_udp(udp_port, second)
				if check(r, again.ok, "no response to the second query") {
					h := parse_header(r, again.wire)
					check_eq_int(r, h.rcode, int(dns.Rcode.No_Error), "rcode for a query with a valid cookie")
					_, renewed := find_cookie(r, again.wire)
					check(r, renewed, "the second answer carries no COOKIE option")
				}
			}
		}
	}
	end_case(r)

	start_case(r, "cookies: the client's cookie is not forwarded to the upstream")
	{
		// It is a secret between the client and this server. An upstream that
		// implements cookies would hash it against its own key, call it a
		// forgery and answer BADCOOKIE instead of the question. What the
		// upstream sees is elodin's own cookie for it, which is a different
		// value entirely.
		query := build_query(f.qname, f.qtype, edns_size = config.DEFAULT_MAX_UDP_RESPONSE, cookie = CLIENT_COOKIE)
		res := query_udp(udp_port, query)
		if check(r, res.ok, "no response") {
			seen := mock_last_query(mock)
			if check(r, seen != nil, "the upstream saw no query") {
				forwarded, has_cookie := find_cookie(r, seen)
				if check(r, has_cookie, "elodin's own cookie did not go upstream") {
					check(
						r,
						!forwarded_client_cookie(forwarded),
						"the client's cookie was forwarded upstream",
					)
				}
				msg, decoded := decode_reply(r, seen)
				if decoded {
					// Only the cookie goes; the rest of EDNS is still negotiated
					// end to end.
					check(r, dns.edns_present(msg), "the OPT record went with it")
					check_eq_int(r, int(dns.edns_udp_size(msg)), config.DEFAULT_MAX_UDP_RESPONSE, "advertised buffer size")
				}
			}
		}
	}
	end_case(r)

	start_case(r, "cookies: a client that sends none gets none back")
	{
		query := build_query(f.qname, f.qtype, edns_size = config.DEFAULT_MAX_UDP_RESPONSE)
		res := query_udp(udp_port, query)
		if check(r, res.ok, "no response") {
			_, found := find_cookie(r, res.wire)
			check(r, !found, "a client that asked for no cookie was given one")
		}
	}
	end_case(r)

	start_case(r, "cookies: an impossible length yields FORMERR")
	{
		// Nine bytes is neither a client cookie nor a client cookie with a
		// server cookie behind it (RFC 7873 section 5.2.2).
		query := build_query(f.qname, f.qtype, edns_size = config.DEFAULT_MAX_UDP_RESPONSE, cookie = make([]u8, 9, context.temp_allocator))
		res := query_udp(udp_port, query)
		if check(r, res.ok, "no response") {
			h := parse_header(r, res.wire)
			check_eq_int(r, h.rcode, int(dns.Rcode.Form_Err), "rcode for a malformed cookie")
		}
	}
	end_case(r)

	start_case(r, "cookies: a query with no question primes a server cookie")
	{
		// RFC 7873 section 5.4: NOERROR for a client cookie alone or a valid
		// server cookie, BADCOOKIE for one that does not check out.
		issued := check_primed(r, query_udp(udp_port, priming_query(CLIENT_COOKIE)), .No_Error)
		if issued != nil {
			check_primed(r, query_udp(udp_port, priming_query(issued, id = 0x5152)), .No_Error)
			forged := slice.clone(issued, context.temp_allocator)
			forged[23] ~= 0xff
			check_primed(r, query_udp(udp_port, priming_query(forged, id = 0x5153)), .Bad_Cookie)
		}
		// Over TCP as well; the transport makes no difference to section 5.4.
		check_primed(r, query_tcp(udp_port, priming_query(CLIENT_COOKIE, id = 0x5154)), .No_Error)
	}
	end_case(r)

	run_cookie_require_cases(r, upstream_port)
	run_cookie_rate_limit_cases(r, upstream_port)
}

/*
A client holding a valid server cookie has proven it receives at its address, so
once its prefix's datagram pool is empty it is charged to a rescue pool of its
own, and a flood emptying the datagram pool does not take it down too (issue
#296). The flood here is from the client's own address, which is the prefix's
datagram pool emptied all the same.
*/
@(private = "file")
run_cookie_rate_limit_cases :: proc(r: ^Runner, upstream_port: int) {
	// One a second, and a flood drained for a twentieth of one, so nothing
	// refills between the flood and the plain probe to let it through by luck.
	RATE :: 1
	udp_port := next_port(r)
	cfg := config_cookies(udp_port, upstream_port, false, fmt.tprintf("enabled: true, responses_per_second: %d, slip: 0", RATE))
	srv, ok := start_server(r, Server_Options{config = cfg, udp_port = udp_port, tcp_port = udp_port})
	if !ok {
		return
	}
	defer stop_server(&srv)

	f := fixture("a")

	start_case(r, "cookies: a client with a valid server cookie is answered while its prefix is over the budget")
	{
		// Over TCP, so the cookie costs no datagram token: at a capacity of two,
		// readiness probes the harness had to retry could already have spent
		// both, and a dropped first query would fail the case for nothing.
		first := query_tcp(udp_port, build_query(f.qname, f.qtype, edns_size = config.DEFAULT_MAX_UDP_RESPONSE, cookie = CLIENT_COOKIE))
		issued: []u8
		found: bool
		if check(r, first.ok, "no response to the first query") {
			issued, found = find_cookie(r, first.wire)
		}
		if check(r, found, "the first answer carries no cookie") {
			udp_flood(udp_port, build_query(f.qname, f.qtype, edns_size = config.DEFAULT_MAX_UDP_RESPONSE), 20, drain = 50 * time.Millisecond)

			/*
			Both straight after the flood, the plain one first, so the datagram
			pool has refilled by a twentieth of a token and only the cookie's own
			pool can pay. The plain one is the premise: answered with nothing, it
			says the datagram pool was empty when the cookie query arrived,
			however long the answer then takes. From one socket, so `SO_REUSEPORT`
			hands both to the same reader in the order they were sent.
			*/
			probe, serr := net.make_unbound_udp_socket(.IP4)
			if !check(r, serr == nil, "cannot open the probe socket") {
				end_case(r)
				return
			}
			defer net.close(probe)
			if !check(r, net.set_option(probe, .Receive_Timeout, 400 * time.Millisecond) == nil, "cannot bound the probe's wait") {
				end_case(r)
				return
			}
			to := net.Endpoint{address = net.IP4_Loopback, port = udp_port}
			_, plain_err := net.send_udp(probe, build_query(f.qname, f.qtype, id = 0x4245, edns_size = config.DEFAULT_MAX_UDP_RESPONSE), to)
			_, cookie_err := net.send_udp(probe, build_query(f.qname, f.qtype, id = 0x4246, edns_size = config.DEFAULT_MAX_UDP_RESPONSE, cookie = issued), to)
			if !check(r, plain_err == nil && cookie_err == nil, "cannot send the probes: %v, %v", plain_err, cookie_err) {
				end_case(r)
				return
			}

			// Until the cookie query is answered and the socket has gone quiet
			// after it, so a plain answer arriving either side of it is seen.
			answer: []u8
			plain_answered := false
			buf: [4096]u8
			deadline := time.tick_add(time.tick_now(), 2 * time.Second)
			for time.tick_diff(time.tick_now(), deadline) > 0 {
				n, _, rerr := net.recv_udp(probe, buf[:])
				if rerr != nil {
					if answer != nil {
						break
					}
					continue
				}
				if n < dns.HEADER_SIZE {
					continue
				}
				switch endian.unchecked_get_u16be(buf[:n]) {
				case 0x4245:
					plain_answered = true
				case 0x4246:
					answer = slice.clone(buf[:n], context.temp_allocator)
				}
			}
			if check(r, answer != nil, "a client with a valid server cookie was dropped with the flood") {
				h := parse_header(r, answer)
				check_eq_int(r, h.rcode, int(dns.Rcode.No_Error), "rcode")
				check(r, h.ancount > 0, "the cookie client was not answered")
			}
			check(r, !plain_answered, "a query without a cookie was answered, so the budget is not spent")
		}
	}
	end_case(r)
}

// Whether a forwarded cookie starts with the client's own.
@(private = "file")
forwarded_client_cookie :: proc(forwarded: []u8) -> bool {
	return slice.equal(forwarded[:min(upstream.COOKIE_CLIENT_LEN, len(forwarded))], CLIENT_COOKIE)
}

/*
A mock upstream answering fixture "a" with cookie behaviour `mode`, and a server
forwarding to it with `upstream_cookies` and `client_cookies` set. `ok` is false
when either did not start - a mock that would not is skipped as `group`, a server
that would not has failed - and nothing is left running then.
*/
@(private = "file")
start_cookie_pair :: proc(
	r: ^Runner,
	name, group: string,
	mode: Mock_Cookies,
	upstream_cookies: bool,
	client_cookies := true,
) -> (
	mock: ^Mock,
	srv: Server,
	udp_port: int,
	ok: bool,
) {
	f := fixture("a")
	mock = fixture_mock(r, name, {f})
	upstream_port := mock.port
	mock.cookies = mode
	if !mock_start_or_skip(r, mock, group) {
		return nil, {}, 0, false
	}
	udp_port = next_port(r)
	srv, ok = start_server(
		r,
		Server_Options{config = config_upstream_cookies(udp_port, upstream_port, upstream_cookies, client_cookies), udp_port = udp_port},
	)
	if !ok {
		mock_stop(mock)
		return nil, {}, 0, false
	}
	return mock, srv, udp_port, true
}

@(private = "file")
config_upstream_cookies :: proc(udp_port, upstream_port: int, upstream_cookies: bool, client_cookies := true) -> string {
	return base_config(
		udp_port,
		upstream_at(upstream_port),
		tcp = tcp_at(udp_port),
		timeout = "3s",
		extra = fmt.tprintf("cookies:\n  enabled: %v\n  upstream: %v", client_cookies, upstream_cookies),
	)
}

/*
The other direction: what elodin sends to the servers it asks.

The mock plays a cookie-aware resolver, so the conversation is observable from
the far side — which cookie went out, whether the server cookie came back on the
next query, and what a BADCOOKIE does.
*/
run_upstream_cookie_cases :: proc(r: ^Runner) {
	f := fixture("a")

	{
		mock, srv, udp_port, ok := start_cookie_pair(r, "upstream-cookie", "cookies: upstream", .Echo, true)
		if !ok {
			return
		}
		defer mock_stop(mock)
		defer stop_server(&srv)

		start_case(r, "cookies: the upstream is asked with a cookie, and the answer teaches us one")
		{
			res := query_udp(udp_port, build_query(f.qname, f.qtype, edns_size = config.DEFAULT_MAX_UDP_RESPONSE))
			if check(r, res.ok, "no response") {
				sent, found := find_cookie(r, mock_last_query(mock))
				if check(r, found, "the upstream saw no cookie") {
					// Nothing learned yet, so this is a client cookie alone.
					check_eq_int(r, len(sent), upstream.COOKIE_CLIENT_LEN, "cookie length on the first query")
				}

				// The second query should carry what the first one learned.
				second := query_udp(udp_port, build_query("second.example.", u16(dns.Type.A), id = 0x4245, edns_size = config.DEFAULT_MAX_UDP_RESPONSE))
				if check(r, second.ok, "no response to the second query") {
					again, had := find_cookie(r, mock_last_query(mock))
					if check(r, had, "the second query carried no cookie") {
						// The client's own and the mock's server cookie.
						check_eq_int(r, len(again), upstream.COOKIE_CLIENT_LEN + len(MOCK_SERVER_COOKIE), "cookie length on the second query")
						check(r, slice.equal(again[:upstream.COOKIE_CLIENT_LEN], sent), "the client cookie changed between queries")
					}
				}
			}
		}
		end_case(r)

		start_case(r, "cookies: the upstream's cookie is not passed on to the client")
		{
			// The client asked for no cookie, so it must get none - least of all
			// one belonging to the conversation between us and the upstream.
			res := query_udp(udp_port, build_query(f.qname, f.qtype, id = 0x4246, edns_size = config.DEFAULT_MAX_UDP_RESPONSE))
			if check(r, res.ok, "no response") {
				_, leaked := find_cookie(r, res.wire)
				check(r, !leaked, "the upstream's cookie reached the client")
			}
		}
		end_case(r)

		start_case(r, "cookies: a query with no EDNS goes upstream with one, and the client gets no OPT")
		{
			// The query upstream is elodin's own, with an OPT record whatever the
			// client sent (issue #423), so it carries elodin's cookie; the
			// answer is fitted back to a client that asked without EDNS.
			res := query_udp(udp_port, build_query("plain.example.", u16(dns.Type.A), id = 0x4247))
			if check(r, res.ok, "no response") {
				_, found := find_cookie(r, mock_last_query(mock))
				check(r, found, "the query upstream carried no cookie")
				msg, decoded := decode_reply(r, res.wire)
				if decoded {
					check(r, !dns.edns_present(msg), "a client that asked without EDNS was answered with an OPT record")
				}
			}
		}
		end_case(r)

		start_case(r, "cookies: and the answer to it still arrives")
		{
			/*
			The other half of the case above.

			Sending the query without a cookie is only correct if the reply that
			comes back without one is then accepted. A cookie-aware server
			answers a query that carried no cookie with no cookie of its own
			(RFC 7873 section 5.2.1), so a resolver that demands one on every
			reply once it has been issued one turns its own correct behaviour
			into a timeout - and the client gets SERVFAIL for a name that
			resolves perfectly well.

			Checking that a datagram came back is not enough to catch that: a
			timeout produces a datagram too. So this checks the rcode, and that
			it did not take an upstream timeout to produce it.
			*/
			started := time.tick_now()
			res := query_udp(udp_port, build_query("plain.example.", u16(dns.Type.A), id = 0x4248))
			elapsed := time.tick_since(started)
			if check(r, res.ok, "no response") {
				h := parse_header(r, res.wire)
				check(
					r,
					h.rcode != int(dns.Rcode.Serv_Fail),
					"servfail for a name the upstream answered; the reply carried no cookie and was turned away",
				)
				check(
					r,
					elapsed < 2 * time.Second,
					"the answer took %v, which is an upstream timeout rather than an answer",
					elapsed,
				)
			}
		}
		end_case(r)
	}

	{
		// A server that will not answer until it sees its own cookie.
		mock, srv, udp_port, ok := start_cookie_pair(r, "upstream-badcookie", "cookies: upstream badcookie", .Require, true)
		if !ok {
			return
		}
		defer mock_stop(mock)
		defer stop_server(&srv)

		start_case(r, "cookies: BADCOOKIE from the upstream is retried, and the client never sees it")
		{
			res := query_udp(udp_port, build_query(f.qname, f.qtype, edns_size = config.DEFAULT_MAX_UDP_RESPONSE))
			if check(r, res.ok, "no response") {
				h := parse_header(r, res.wire)
				check_eq_int(r, h.rcode, int(dns.Rcode.No_Error), "rcode")
				check(r, h.ancount > 0, "the answer never arrived")
				check_eq_int(r, mock_total(mock), 2, "queries the upstream saw")
			}
		}
		end_case(r)
	}

	{
		mock, srv, udp_port, ok := start_cookie_pair(r, "upstream-refuse-udp", "cookies: upstream refuses udp", .Refuse_Udp, true)
		if !ok {
			return
		}
		defer mock_stop(mock)
		defer stop_server(&srv)

		start_case(r, "cookies: a second BADCOOKIE from a UDP upstream is asked again over TCP")
		{
			// RFC 7873 section 5.3: the retry with a fresh server cookie refused
			// too, the client SHOULD retry using TCP.
			res := query_udp(udp_port, build_query(f.qname, f.qtype, edns_size = config.DEFAULT_MAX_UDP_RESPONSE))
			if check(r, res.ok, "no response") {
				h := parse_header(r, res.wire)
				check_eq_int(r, h.rcode, int(dns.Rcode.No_Error), "rcode")
				check(r, h.ancount > 0, "the answer never arrived")
				udp, tcp, tls := mock_counts(mock)
				check_eq_int(r, udp, 2, "UDP queries the upstream saw")
				check_eq_int(r, tcp, 1, "TCP queries the upstream saw")
				check_eq_int(r, tls, 0, "TLS queries the upstream saw")
			}
		}
		end_case(r)
	}

	{
		// The two settings are independent. This is the combination where the
		// client's cookie is not taken out on the way in, so what keeps it off
		// the wire is our own cookie for this upstream replacing it.
		mock, srv, udp_port, ok := start_cookie_pair(r, "upstream-only", "cookies: upstream only", .Echo, true, client_cookies = false)
		if !ok {
			return
		}
		defer mock_stop(mock)
		defer stop_server(&srv)

		start_case(r, "cookies: a client's cookie is replaced even with the client-facing side off")
		{
			res := query_udp(udp_port, build_query(f.qname, f.qtype, edns_size = config.DEFAULT_MAX_UDP_RESPONSE, cookie = CLIENT_COOKIE))
			if check(r, res.ok, "no response") {
				forwarded, has_cookie := find_cookie(r, mock_last_query(mock))
				if check(r, has_cookie, "elodin's own cookie did not go upstream") {
					check(
						r,
						!forwarded_client_cookie(forwarded),
						"the client's cookie reached the upstream",
					)
				}
				// And with the client-facing side off, the client gets nothing back.
				_, given := find_cookie(r, res.wire)
				check(r, !given, "a cookie was issued with the client-facing side off")
			}
		}
		end_case(r)
	}

	{
		mock, srv, udp_port, ok := start_cookie_pair(r, "upstream-nocookie", "cookies: upstream off", .Echo, false)
		if !ok {
			return
		}
		defer mock_stop(mock)
		defer stop_server(&srv)

		start_case(r, "cookies: upstream cookies can be turned off")
		{
			res := query_udp(udp_port, build_query(f.qname, f.qtype, edns_size = config.DEFAULT_MAX_UDP_RESPONSE))
			if check(r, res.ok, "no response") {
				_, found := find_cookie(r, mock_last_query(mock))
				check(r, !found, "a cookie went upstream with the setting off")
			}
		}
		end_case(r)
	}

	{
		// Both sides off, which is the combination where nothing replaces the
		// client's cookie on its way out. It still must not travel: it is a
		// stable identifier for that client, and its server half was minted here,
		// so an upstream that implements cookies reads it as a forgery.
		mock, srv, udp_port, ok := start_cookie_pair(r, "cookies-all-off", "cookies: both off", .Echo, false, client_cookies = false)
		if !ok {
			return
		}
		defer mock_stop(mock)
		defer stop_server(&srv)

		start_case(r, "cookies: a client's cookie is dropped even with both sides off")
		{
			res := query_udp(udp_port, build_query(f.qname, f.qtype, edns_size = config.DEFAULT_MAX_UDP_RESPONSE, cookie = CLIENT_COOKIE))
			if check(r, res.ok, "no response") {
				forwarded, found := find_cookie(r, mock_last_query(mock))
				check(r, !found, "the client's cookie reached the upstream with both sides off")
				if found {
					check(
						r,
						!forwarded_client_cookie(forwarded),
						"the client's own cookie was the one forwarded",
					)
				}
			}
		}
		end_case(r)
	}
}

@(private = "file")
run_cookie_require_cases :: proc(r: ^Runner, upstream_port: int) {
	udp_port := next_port(r)
	srv, ok := start_server(r, Server_Options{config = config_cookies(udp_port, upstream_port, true), udp_port = udp_port, tcp_port = udp_port})
	if !ok {
		return
	}
	defer stop_server(&srv)

	f := fixture("a")

	start_case(r, "cookies: require turns an unproven UDP client away with BADCOOKIE")
	{
		query := build_query(f.qname, f.qtype, edns_size = config.DEFAULT_MAX_UDP_RESPONSE, cookie = CLIENT_COOKIE)
		res := query_udp(udp_port, query)
		if check(r, res.ok, "no response") {
			msg, decoded := decode_reply(r, res.wire)
			if decoded {
				check_eq_int(r, int(dns.rcode_of(msg)), int(dns.Rcode.Bad_Cookie), "rcode")
				check_eq_int(r, len(msg.answer), 0, "answer records in a refusal")
			}

			// And the refusal has to carry the cookie to come back with, or the
			// client has no way past it.
			issued, found := find_cookie(r, res.wire)
			if check(r, found, "BADCOOKIE without a cookie leaves the client stuck") {
				retry := build_query(f.qname, f.qtype, id = 0x4244, edns_size = config.DEFAULT_MAX_UDP_RESPONSE, cookie = issued)
				again := query_udp(udp_port, retry)
				if check(r, again.ok, "no response to the retry") {
					h := parse_header(r, again.wire)
					check_eq_int(r, h.rcode, int(dns.Rcode.No_Error), "rcode for the retry")
					check(r, h.ancount > 0, "the retry was not answered")
				}
			}
		}
	}
	end_case(r)

	start_case(r, "cookies: require leaves clients that send no cookie alone")
	{
		query := build_query(f.qname, f.qtype, edns_size = config.DEFAULT_MAX_UDP_RESPONSE)
		res := query_udp(udp_port, query)
		if check(r, res.ok, "no response") {
			h := parse_header(r, res.wire)
			check_eq_int(r, h.rcode, int(dns.Rcode.No_Error), "rcode")
			check(r, h.ancount > 0, "a client without cookies was not answered")
		}
	}
	end_case(r)

	start_case(r, "cookies: require still primes a cookie for a query with no question")
	{
		// Nothing is looked up, so `require` has nothing to protect, and section
		// 5.4 answers a client cookie alone NOERROR.
		check_primed(r, query_udp(udp_port, priming_query(CLIENT_COOKIE)), .No_Error)
	}
	end_case(r)

	start_case(r, "cookies: require does not apply over TCP")
	{
		// The connection already proved the client can receive at the address
		// it is claiming, which is all the cookie was there to establish.
		query := build_query(f.qname, f.qtype, edns_size = config.DEFAULT_MAX_UDP_RESPONSE, cookie = CLIENT_COOKIE)
		res := query_tcp(udp_port, query)
		if check(r, res.ok, "no response") {
			h := parse_header(r, res.wire)
			check_eq_int(r, h.rcode, int(dns.Rcode.No_Error), "rcode")
			check(r, h.ancount > 0, "a TCP client was refused")
		}
	}
	end_case(r)

	start_case(r, "cookies: a reload that changes the secret still accepts the cookie issued under the old one")
	{
		// RFC 7873 section 7.1's grace after a rollover: `require` does not
		// turn away a client that was issued a cookie a moment ago.
		issued := check_primed(r, query_udp(udp_port, priming_query(CLIENT_COOKIE)), .No_Error)
		changed := config_cookies(udp_port, upstream_port, true, secret = "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
		if issued != nil && check(r, reload_to(r, &srv, changed, "msg=reloaded"), "the reload was not applied") {
			query := build_query(f.qname, f.qtype, id = 0x4245, edns_size = config.DEFAULT_MAX_UDP_RESPONSE, cookie = issued)
			res := query_udp(udp_port, query)
			if check(r, res.ok, "no response") {
				msg, decoded := decode_reply(r, res.wire)
				if decoded {
					check_eq_int(r, int(dns.rcode_of(msg)), int(dns.Rcode.No_Error), "rcode for the cookie under the old secret")
					check(r, len(msg.answer) > 0, "the client holding the old secret's cookie was not answered")
				}
			}
		}
	}
	end_case(r)
}
