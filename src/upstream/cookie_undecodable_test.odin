package upstream

import "core:mem"
import "core:sync"
import "core:testing"
import "core:time"
import "elodin:config"
import "elodin:dns"

/*
The cookie check must not be one a reply can shape its way out of.

`response_matches` reads the header and the first question and stops, so the set
of replies this server accepts is wider than the set that decodes. Every message
below sits in the gap: well formed as far as the matcher looks, unreadable after
that. If the cookie check only judges what decodes, an attacker that has guessed
the transaction ID and the source port truncates the body and is never asked for
the 64 bits the cookie was added to demand.

Built byte by byte rather than encoded, because what is under test is exactly the
messages an encoder will not produce.
*/

@(private = "file")
QNAME :: []u8{7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0}

@(private = "file")
CLIENT_COOKIE :: []u8{0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7}

@(private = "file")
SERVER_COOKIE :: []u8{0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7}

// A reply to "example.com. A IN", with whatever the caller wants behind the
// question and whatever section counts it wants to claim.
@(private = "file")
crafted :: proc(qdcount, ancount, arcount: u16, tail: ..[]u8) -> []u8 {
	b := make([dynamic]u8, 0, 128, context.temp_allocator)
	append(&b, 0x2a, 0x2a) // id, the one `probe_query` sends
	append(&b, 0x81, 0x80) // QR RD RA
	append(&b, u8(qdcount >> 8), u8(qdcount))
	append(&b, u8(ancount >> 8), u8(ancount))
	append(&b, 0x00, 0x00) // nscount
	append(&b, u8(arcount >> 8), u8(arcount))
	append(&b, ..QNAME)
	append(&b, 0x00, 0x01, 0x00, 0x01) // A IN
	for part in tail {
		append(&b, ..part)
	}
	return b[:]
}

// An A record answering the question, with the RDLENGTH the caller asks for in
// front of its four bytes of address.
@(private = "file")
crafted_a :: proc(rdlength: u16) -> []u8 {
	b := make([dynamic]u8, 0, 32, context.temp_allocator)
	append(&b, 0xc0, 0x0c)             // owner: a pointer at the question
	append(&b, 0x00, 0x01, 0x00, 0x01) // A IN
	append(&b, 0x00, 0x00, 0x00, 0x3c) // ttl 60
	append(&b, u8(rdlength >> 8), u8(rdlength))
	append(&b, 192, 0, 2, 1)
	return b[:]
}

/*
The same record with an owner name that is a compression pointer aimed forwards.

RFC 1035 4.1.4 pointers go backwards, so the decoder refuses it - while a walk
over the record boundaries steps across the two bytes without following them.
The message is therefore readable to everything that matches a reply and
unreadable to everything that decodes one, which is the gap itself.
*/
@(private = "file")
crafted_forward_pointer :: proc() -> []u8 {
	b := make([dynamic]u8, 0, 32, context.temp_allocator)
	append(&b, 0xc0, 0xff)             // owner: a pointer past its own position
	append(&b, 0x00, 0x01, 0x00, 0x01) // A IN
	append(&b, 0x00, 0x00, 0x00, 0x3c) // ttl 60
	append(&b, 0x00, 0x04)
	append(&b, 192, 0, 2, 1)
	return b[:]
}

// An OPT record whose RDATA is exactly the bytes given, so an option list that
// does not tile can be written on purpose.
@(private = "file")
crafted_opt :: proc(rdlength: Maybe(u16), options: ..[]u8) -> []u8 {
	b := make([dynamic]u8, 0, 48, context.temp_allocator)
	append(&b, 0)                      // root owner name
	append(&b, 0x00, 0x29)             // OPT
	append(&b, u8(dns.EDNS_UDP_SIZE >> 8), u8(dns.EDNS_UDP_SIZE & 0xff)) // UDP payload size
	append(&b, 0x00, 0x00, 0x00, 0x00) // extended rcode, version, flags
	n := 0
	for part in options {
		n += len(part)
	}
	claimed := rdlength.? or_else u16(n)
	append(&b, u8(claimed >> 8), u8(claimed))
	for part in options {
		append(&b, ..part)
	}
	return b[:]
}

@(private = "file")
crafted_cookie_option :: proc(parts: ..[]u8) -> []u8 {
	b := make([dynamic]u8, 0, 48, context.temp_allocator)
	n := 0
	for part in parts {
		n += len(part)
	}
	append(&b, 0x00, 0x0a) // COOKIE
	append(&b, u8(n >> 8), u8(n))
	for part in parts {
		append(&b, ..part)
	}
	return b[:]
}

// The query these replies are answers to: "example.com. A IN" with an OPT
// record, which is what a cookie needs somewhere to live.
@(private = "file")
probe_query :: proc(with_cookie := true) -> []u8 {
	wire := example_query(0x2A2A)
	if !with_cookie {
		return wire
	}
	// What this resolver sends to an upstream it holds a server cookie for.
	// The checks below are about a reply to such a query, so the query has
	// to be one: a cookie is only owed back when one went out.
	sent: [dns.COOKIE_CLIENT_LEN + dns.COOKIE_SERVER_MIN]u8
	copy(sent[:dns.COOKIE_CLIENT_LEN], CLIENT_COOKIE)
	copy(sent[dns.COOKIE_CLIENT_LEN:], SERVER_COOKIE)
	out, ok := dns.set_edns_option(wire, .Cookie, sent[:], context.temp_allocator)
	if !ok {
		panic("cannot attach the probe query's cookie")
	}
	return out
}

// An upstream that has already been issued a server cookie, so every reply after
// it owes one.
@(private = "file")
probe_upstream :: proc() -> Upstream {
	u := Upstream {
		cookies = true,
		spec    = config.Upstream_Spec{kind = .UDP},
	}
	copy(u.cookie.client[:], CLIENT_COOKIE)
	u.cookie.server_len = copy(u.cookie.server[:], SERVER_COOKIE)
	return u
}

@(private = "file")
Shape :: struct {
	what: string,
	wire: []u8,
}

/*
Every way of being unreadable after the question that is still a reply this
server accepts.

Each is checked twice over: that the premise holds - the matcher takes it and a
decode does not - and then that the cookie check turns it away regardless.
*/
@(private = "file")
undecodable_shapes :: proc() -> []Shape {
	shapes := make([dynamic]Shape, 0, 8, context.temp_allocator)
	append(
		&shapes,
		Shape{"an RDLENGTH that runs off the end of the message", crafted(1, 1, 0, crafted_a(0xffff))},
		Shape{"an answer count promising a record that is not there", crafted(1, 1, 0)},
		Shape{"an owner name that is a compression pointer aimed forwards", crafted(1, 1, 0, crafted_forward_pointer())},
		Shape{"a question count promising a second question that is not there", crafted(2, 0, 0)},
		Shape{"an owner name whose label runs off the end", crafted(1, 1, 0, []u8{63, 'x', 'y'})},
		Shape{"an OPT record whose RDLENGTH runs off the end", crafted(1, 0, 1, crafted_opt(0xffff))},
		Shape {
			"an answer record that stops in the middle of its fixed fields",
			crafted(1, 1, 0, []u8{0xc0, 0x0c, 0x00, 0x01, 0x00}),
		},
	)
	return shapes[:]
}

/*
The reported issue, over every shape of it.

A reply the matcher accepts and a decode refuses is still judged on its cookie.
Declining to judge it would mean accepting it, and put the whole mechanism
behind a property the sender chooses: truncate the body after the question, and
64 bits that were never on the attacker's path stop being asked for.
*/
@(test)
test_upstream_cookie_check_is_not_skipped_on_a_reply_that_does_not_decode :: proc(t: ^testing.T) {
	u := probe_upstream()
	query := probe_query()

	for shape in undecodable_shapes() {
		// The premise: this really is a reply the server would otherwise take.
		testing.expectf(t, response_matches(query, shape.wire), "%s: the matcher rejected it, so it proves nothing", shape.what)
		_, derr := dns.decode_message(shape.wire, context.temp_allocator)
		testing.expectf(t, derr != .None, "%s: it decoded after all, so it proves nothing", shape.what)

		// And the judgement, at both the check itself and the gate around it.
		testing.expectf(t, !cookie_matches(&u, query, shape.wire), "%s: accepted with no cookie, bypassing the check", shape.what)
		testing.expectf(t, !response_accepted(&u, query, shape.wire), "%s: the gate let it through", shape.what)
	}
	free_all(context.temp_allocator)
}

/*
The control: the same check on a reply that does decode.

Without this, a check that rejected everything would pass the test above while
turning away every genuine answer.
*/
@(test)
test_upstream_cookie_check_still_reads_a_reply_that_decodes :: proc(t: ^testing.T) {
	u := probe_upstream()
	query := probe_query()

	with_cookie := crafted(1, 1, 1, crafted_a(4), crafted_opt(nil, crafted_cookie_option(CLIENT_COOKIE, SERVER_COOKIE)))
	_, derr := dns.decode_message(with_cookie, context.temp_allocator)
	testing.expect_value(t, derr, dns.Decode_Error.None)
	testing.expect(t, cookie_matches(&u, query, with_cookie), "a well-formed reply carrying our cookie was rejected")
	testing.expect(t, response_accepted(&u, query, with_cookie), "the gate turned away a good reply")

	without := crafted(1, 1, 1, crafted_a(4), crafted_opt(nil))
	_, werr := dns.decode_message(without, context.temp_allocator)
	testing.expect_value(t, werr, dns.Decode_Error.None)
	testing.expect(t, !cookie_matches(&u, query, without), "a well-formed reply with no cookie was accepted")
	free_all(context.temp_allocator)
}

/*
A reply that does not decode is judged on its cookie, not turned away for not
decoding.

The two are easy to confuse, and only the first is the rule. A server whose
reply this resolver cannot parse - a record type it models badly, a name it
refuses - still authenticated itself with the 64 bits it was asked for, and
discarding its answer would be the check inventing a second reason to fail.
*/
@(test)
test_upstream_cookie_in_a_reply_that_does_not_decode_is_honoured :: proc(t: ^testing.T) {
	u := probe_upstream()
	query := probe_query()

	ours := crafted(
		1,
		1,
		1,
		crafted_forward_pointer(),
		crafted_opt(nil, crafted_cookie_option(CLIENT_COOKIE, SERVER_COOKIE)),
	)
	_, derr := dns.decode_message(ours, context.temp_allocator)
	testing.expect(t, derr != .None, "the fixture decoded, so it tests nothing")
	testing.expect(t, response_matches(query, ours), "the matcher rejected the fixture")
	testing.expect(t, cookie_matches(&u, query, ours), "a reply carrying our cookie was rejected for not decoding")
	testing.expect(t, response_accepted(&u, query, ours), "the gate turned it away")

	// The same message with somebody else's client cookie, which is what a
	// forgery would have to echo.
	forged := crafted(
		1,
		1,
		1,
		crafted_forward_pointer(),
		crafted_opt(nil, crafted_cookie_option([]u8{0, 1, 2, 3, 4, 5, 6, 7}, SERVER_COOKIE)),
	)
	testing.expect(t, !cookie_matches(&u, query, forged), "a forged client cookie was accepted")

	// And with a cookie that is not a legal length (RFC 7873 section 5.3).
	short := crafted(
		1,
		1,
		1,
		crafted_forward_pointer(),
		crafted_opt(nil, crafted_cookie_option(CLIENT_COOKIE, []u8{0xb0, 0xb1, 0xb2})),
	)
	testing.expect(t, !cookie_matches(&u, query, short), "an illegal cookie length was accepted")
	free_all(context.temp_allocator)
}

/*
An OPT record the walk cannot make sense of carries no cookie.

The option list below claims more bytes than the RDATA holds, so there is no
"first option" to read and stop at - which of the bytes behind it a reader lands
on would be the sender's choice. Reported as absent, and absent is refused once a
cookie is owed.
*/
@(test)
test_upstream_cookie_unreadable_option_list_carries_no_cookie :: proc(t: ^testing.T) {
	u := probe_upstream()
	query := probe_query()

	// A cookie option whose length says eight bytes more than are there.
	overlong := crafted(1, 0, 1, crafted_opt(nil, crafted_cookie_option(CLIENT_COOKIE)[:2], []u8{0x00, 0x10}, CLIENT_COOKIE))
	testing.expect(t, !cookie_matches(&u, query, overlong), "a cookie was read out of an option list that does not tile")

	// Three bytes after a good cookie: the start of an option header and not an
	// option.
	trailing := crafted(
		1,
		0,
		1,
		crafted_opt(nil, crafted_cookie_option(CLIENT_COOKIE, SERVER_COOKIE), []u8{0x00, 0x0a, 0x00}),
	)
	testing.expect(t, !cookie_matches(&u, query, trailing), "a cookie was read out of a list with a trailing stub")
	free_all(context.temp_allocator)
}

/*
A server that has never issued a cookie is one that does not implement them, and
RFC 7873 has the exchange carry on without.

Failing closed on a reply that does not decode must not become failing closed on
every such reply from every server: nothing is owed until the server has shown it
does cookies, and a check that forgot that would refuse the answers of every
cookie-less upstream this resolver talks to.
*/
@(test)
test_upstream_cookie_undecodable_reply_is_tolerated_before_a_cookie_is_owed :: proc(t: ^testing.T) {
	u := probe_upstream()
	u.cookie.server_len = 0
	query := probe_query()

	for shape in undecodable_shapes() {
		testing.expectf(t, cookie_matches(&u, query, shape.wire), "%s: refused by a check that is owed nothing yet", shape.what)
		testing.expectf(t, response_accepted(&u, query, shape.wire), "%s: the gate refused it", shape.what)
	}

	// And with cookies switched off entirely, the check has no opinion at all.
	off := probe_upstream()
	off.cookies = false
	for shape in undecodable_shapes() {
		testing.expectf(t, cookie_matches(&off, query, shape.wire), "%s: refused with cookies disabled", shape.what)
	}
	free_all(context.temp_allocator)
}

/*
The cookie in a reply that does not decode still has to be taken back out.

`exchange_with_cookie` asks `reply_cookie` whether there is one to strip, and a
reply that got past the matcher without decoding is one this server is about to
hand to a client. Answering "no cookie here" for it would send the cookie on -
the one thing the strip exists to prevent.
*/
@(test)
test_upstream_reply_cookie_reads_a_reply_that_does_not_decode :: proc(t: ^testing.T) {
	wire := crafted(
		1,
		1,
		1,
		crafted_forward_pointer(),
		crafted_opt(nil, crafted_cookie_option(CLIENT_COOKIE, SERVER_COOKIE)),
	)
	_, derr := dns.decode_message(wire, context.temp_allocator)
	testing.expect(t, derr != .None, "the fixture decoded, so it tests nothing")

	raw, found := reply_cookie(wire)
	testing.expect(t, found, "the cookie in an undecodable reply was not found, so it would be passed on")
	if found {
		testing.expect_value(t, len(raw), dns.COOKIE_CLIENT_LEN + len(SERVER_COOKIE))
		testing.expect(t, mem.compare(raw[dns.COOKIE_CLIENT_LEN:], SERVER_COOKIE) == 0, "the wrong bytes were read")
	}

	// And `remove_edns_option` agrees there is one to take out, so the guard and
	// the strip cannot disagree about which replies get stripped.
	stripped, ok := dns.remove_edns_option(wire, .Cookie, context.temp_allocator)
	testing.expect(t, ok, "the cookie the guard found could not be stripped")
	if ok {
		_, still := reply_cookie(stripped)
		testing.expect(t, !still, "the cookie survived the strip")
	}

	// The same walk feeds `learn_cookie`, so the server cookie such a reply
	// carries is kept for the next query.
	u := probe_upstream()
	u.cookie.server_len = 0
	learn_cookie(&u, wire)
	testing.expect_value(t, u.cookie.server_len, len(SERVER_COOKIE))
	testing.expect(t, mem.compare(u.cookie.server[:u.cookie.server_len], SERVER_COOKIE) == 0, "the wrong server cookie was kept")
	free_all(context.temp_allocator)
}

@(private = "file")
mock_queries :: proc(m: ^Cookie_Mock) -> int {
	sync.mutex_lock(&m.mu)
	defer sync.mutex_unlock(&m.mu)
	return m.queries
}

/*
The attack, end to end.

The first exchange teaches the upstream a server cookie, so from then on a reply
without one is a forgery. The second is answered by a datagram that carries no
cookie and stops making sense after the question, a shape the cookie check has
to judge rather than skip. `exchange_udp` has to pass it over and keep waiting
for the genuine reply, which never comes here, so the exchange times out. What it
must not do is hand those bytes back as the answer.
*/
@(test)
test_upstream_cookie_undecodable_forgery_is_not_taken_as_an_answer :: proc(t: ^testing.T) {
	m := Cookie_Mock {
		forged   = crafted(1, 1, 0, crafted_a(0xffff)),
		forge_at = 2,
	}
	copy(m.server[:], SERVER_COOKIE)

	u, worker, ok := start_cookie_mock(t, &m)
	if !ok {
		return
	}
	// `forged` is on the temporary allocator: freed only once the mock is stopped.
	defer free_all(context.temp_allocator)
	defer stop_udp_mock(&m, worker, u)

	_, err := exchange(u, probe_query(), time.Second, context.temp_allocator)
	testing.expectf(t, err == .None, "the first exchange failed: %v", err)
	sync.mutex_lock(&u.mu)
	learned := u.cookie.server_len
	sync.mutex_unlock(&u.mu)
	testing.expect(t, learned > 0, "no server cookie was learned, so nothing is owed and the test proves nothing")

	response, err2 := exchange(u, probe_query(), 300 * time.Millisecond, context.temp_allocator)
	testing.expectf(t, err2 == .Bad_Response, "an undecodable forgery was taken as the answer (%v)", err2)
	testing.expect(t, response == nil, "the forged bytes were handed back")

	// It really did answer; the datagram was passed over rather than never sent.
	testing.expect(t, mock_queries(&m) > 1, "the responder never saw the second query")
}

/*
The control: the same datagram, from a server that has never issued a cookie.

Nothing is owed there, so the reply is accepted - which is what makes the refusal
above the cookie check doing its work rather than the crafted bytes failing to be
a plausible reply at all.
*/
@(test)
test_upstream_cookie_undecodable_reply_is_accepted_when_none_is_owed :: proc(t: ^testing.T) {
	forged := crafted(1, 1, 0, crafted_a(0xffff))
	m := Cookie_Mock {
		drop_after = 0,
		forged     = forged,
		forge_at   = 1,
	}

	u, worker, ok := start_cookie_mock(t, &m)
	if !ok {
		return
	}
	// `forged` is on the temporary allocator: freed only once the mock is stopped.
	defer free_all(context.temp_allocator)
	defer stop_udp_mock(&m, worker, u)

	response, err := exchange(u, probe_query(), time.Second, context.temp_allocator)
	testing.expectf(t, err == .None, "a cookie-less server's reply was refused: %v", err)
	testing.expect(t, response != nil, "nothing came back")
	if response != nil {
		testing.expect(t, mem.compare(response[2:], forged[2:]) == 0, "the bytes that came back are not the ones sent")
	}
}

/*
A reply with no cookie, to a query that carried none.

This is what a client asking without EDNS produces: `attach_cookie` will not add
an OPT record on its behalf, so the query goes out bare, and a cookie-aware
upstream answers it bare in turn (RFC 7873 section 5.2.1). The reply has to be
accepted. Requiring one here rejected the only answer that could ever arrive, and
turned a name that resolves into an upstream timeout and a servfail.

The upstream still holds a server cookie throughout - that is the whole point.
What decides it is the query, not what has been learned.
*/
@(test)
test_upstream_cookie_is_not_owed_on_a_reply_to_a_query_that_carried_none :: proc(t: ^testing.T) {
	u := probe_upstream()
	testing.expect(t, u.cookie.server_len > 0, "the premise: this upstream has issued us a cookie")

	bare := probe_query(with_cookie = false)
	_, sent := dns.peek_edns_option(bare, .Cookie)
	testing.expect(t, !sent, "the premise: the query carries no cookie")

	without := crafted(1, 1, 1, crafted_a(4), crafted_opt(nil))
	testing.expect(
		t,
		cookie_matches(&u, bare, without),
		"a reply with no cookie, to a query that sent none, was turned away",
	)
	testing.expect(
		t,
		response_accepted(&u, bare, without),
		"the gate turned away the only reply such a query could get",
	)

	// And the reverse still holds: a query that did carry one is owed one back.
	asked := probe_query()
	testing.expect(
		t,
		!cookie_matches(&u, asked, without),
		"a reply with no cookie, to a query that sent one, was accepted",
	)
	free_all(context.temp_allocator)
}
