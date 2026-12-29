package server

import "core:testing"
import "elodin:config"
import "elodin:dns"

/*
An OPT record minted onto an answer that fits, where the eleven appended bytes
do not and the same answer compressed has room for them (issue #598).

`dns.ensure_opt` appends the record to the bytes as they arrived, so an upstream
that writes its names in full hands over an answer the encoder would make
shorter. Abandoning the mint there leaves an EDNS client without an OPT record
for want of bytes the answer did not need; `match_client_opt` rebuilds it
compressed instead, and abandons the mint only when that does not fit either.
*/

@(private = "file")
QNAME :: "a-fairly-long-owner-name.example.com."

@(private = "file")
loose_answer :: proc() -> []u8 {
	answer := make([]dns.Record, 20, context.temp_allocator)
	for &rec, i in answer {
		rec = dns.Record{name = QNAME, type = .A, class = .IN, ttl = 300, data = dns.Rdata_A{addr = {192, 0, 2, u8(i)}}}
	}
	question := make([]dns.Question, 1, context.temp_allocator)
	question[0] = dns.Question{name = QNAME, type = .A, class = .IN}
	m := dns.Message{id = 7, question = question, answer = answer}
	m.flags.qr = true
	wire, _, err := dns.encode_message(m, context.temp_allocator, compress = false)
	if err != .None {
		panic("the loose answer does not encode")
	}
	return wire
}

// `wire` decoded and encoded again, with its names compressed; false, with the
// test failed, where either step fails.
@(private = "file")
compressed :: proc(t: ^testing.T, wire: []u8) -> (out: []u8, ok: bool) {
	m, derr := dns.decode_message(wire, context.temp_allocator)
	if !testing.expect_value(t, derr, dns.Decode_Error.None) {
		return nil, false
	}
	enc: dns.Encode_Error
	out, _, enc = dns.encode_message(m, context.temp_allocator)
	return out, testing.expect_value(t, enc, dns.Encode_Error.None)
}

@(private = "file")
edns_query :: proc() -> dns.Message {
	question := make([]dns.Question, 1, context.temp_allocator)
	question[0] = dns.Question{name = QNAME, type = .A, class = .IN}
	additional := make([]dns.Record, 1, context.temp_allocator)
	additional[0] = opt_record()
	return dns.Message{id = 7, question = question, additional = additional}
}

@(test)
test_a_mint_that_only_fits_compressed_is_rebuilt :: proc(t: ^testing.T) {
	wire := loose_answer()
	// The answer fits; the answer plus an appended record does not.
	limit := len(wire) + 5
	spent := 0
	out := match_client_opt(wire, edns_query(), config.DEFAULT_MAX_UDP_RESPONSE, limit, .Cached, &spent, context.temp_allocator)

	testing.expect(t, len(out) <= limit, "the answer went out over the limit")
	m, err := dns.decode_message(out, context.temp_allocator)
	testing.expect_value(t, err, dns.Decode_Error.None)
	testing.expect(t, dns.edns_present(m), "an EDNS client got no OPT record for an answer that fits compressed")
	testing.expect_value(t, len(m.answer), 20)
	testing.expect(t, !m.flags.tc, "TC was set on an answer that fits")
	free_all(context.temp_allocator)
}

// Where not even the compressed answer has room, the mint is abandoned and the
// answer goes whole, without one.
@(test)
test_a_mint_that_fits_no_way_is_abandoned :: proc(t: ^testing.T) {
	wire := loose_answer()
	compact, compacted := compressed(t, wire)
	if !compacted {
		return
	}
	// The answer fits; even compressed, the answer plus a record does not.
	limit := len(compact) + 5
	spent := 0
	out := match_client_opt(compact, edns_query(), config.DEFAULT_MAX_UDP_RESPONSE, limit, .Cached, &spent, context.temp_allocator)

	m, err := dns.decode_message(out, context.temp_allocator)
	testing.expect_value(t, err, dns.Decode_Error.None)
	testing.expect(t, !dns.edns_present(m), "a record that does not fit was minted")
	testing.expect_value(t, len(m.answer), 20)
	testing.expect(t, !m.flags.tc, "TC was set on an answer that fits")
	free_all(context.temp_allocator)
}

// An answer over the limit before the mint keeps the record, and an answer that
// fits once compressed is not cut for the bytes the upstream spent on its names.
@(test)
test_an_answer_over_the_limit_that_fits_compressed_keeps_its_record :: proc(t: ^testing.T) {
	wire := loose_answer()
	compact, compacted := compressed(t, wire)
	if !compacted {
		return
	}
	limit := len(compact) + 20
	testing.expect(t, len(wire) > limit, "the fixture does not start over the limit")
	spent := 0
	out := match_client_opt(wire, edns_query(), config.DEFAULT_MAX_UDP_RESPONSE, limit, .Cached, &spent, context.temp_allocator)

	testing.expect(t, len(out) <= limit, "the answer went out over the limit")
	m, err := dns.decode_message(out, context.temp_allocator)
	testing.expect_value(t, err, dns.Decode_Error.None)
	testing.expect(t, dns.edns_present(m), "the record was lost")
	testing.expect_value(t, len(m.answer), 20)
	testing.expect(t, !m.flags.tc, "an answer that fits compressed was cut")
	free_all(context.temp_allocator)
}

// An answer that carries its own OPT record has nothing to mint, so an answer
// of that kind over the limit is read once, for the cut, and not again for a
// compressed mint that has no record to add.
@(test)
test_an_answer_with_its_own_record_is_not_rebuilt_for_a_mint :: proc(t: ^testing.T) {
	wire := loose_answer()
	m, derr := dns.decode_message(wire, context.temp_allocator)
	if !testing.expect_value(t, derr, dns.Decode_Error.None) {
		return
	}
	additional := make([]dns.Record, 1, context.temp_allocator)
	additional[0] = opt_record()
	m.additional = additional
	with_opt, _, enc := dns.encode_message(m, context.temp_allocator)
	if !testing.expect_value(t, enc, dns.Encode_Error.None) {
		return
	}
	limit := len(with_opt) - 20

	once := 0
	_, read_err := dns.decode_message(with_opt, context.temp_allocator, &once)
	dns.request_release(&once)
	if !testing.expect_value(t, read_err, dns.Decode_Error.None) {
		return
	}

	spent := 0
	out := match_client_opt(with_opt, edns_query(), config.DEFAULT_MAX_UDP_RESPONSE, limit, .Cached, &spent, context.temp_allocator)
	testing.expect_value(t, spent, once)
	dns.request_release(&spent)
	testing.expect(t, len(out) <= limit, "the answer went out over the limit")
	free_all(context.temp_allocator)
}
