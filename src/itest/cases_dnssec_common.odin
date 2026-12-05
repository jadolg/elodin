package itest

import "core:fmt"
import "elodin:config"
import "elodin:dns"
import "elodin:server"

/*
Start `mock` and, in front of it, a validating server that trusts `anchor` alone,
logging at info, with its cache on where `cache` says. A mock that cannot start
skips `group`, and a server that cannot start fails it: either way `ok` is false
and nothing is left running. Otherwise the caller stops both, the server first.
*/
start_signed_pair :: proc(r: ^Runner, mock: ^Mock, anchor, group: string, cache := false) -> (srv: Server, udp_port: int, ok: bool) {
	if !mock_start_or_skip(r, mock, group) {
		return
	}
	udp_port = next_port(r)
	anchors := [1]string{anchor}
	config := dnssec_config(udp_port, mock.port, anchors[:], log = "{ level: info }", cache = "{ enabled: true }" if cache else "{ enabled: false }")
	if srv, ok = start_server(r, Server_Options{config = config, udp_port = udp_port}); !ok {
		mock_stop(mock)
	}
	return
}

// A case asking `qname` A with DO set, and the rcode its answer must carry.
Signed_Verdict :: struct {
	name:  string,
	qname: string,
	rcode: dns.Rcode,
}

// A row of `check_verdict_rows`: `qname`, what the case is about (the qname
// when empty), and the rcode its answer must carry.
Verdict_Row :: struct {
	qname: string,
	what:  string,
	rcode: dns.Rcode,
}

// `check_signed_verdicts` over `rows`, each case named "dnssec: <prefix><what><suffix>
// is secure" or "... is bogus", by its rcode.
check_verdict_rows :: proc(r: ^Runner, udp_port: int, rows: []Verdict_Row, prefix := "", suffix := "") {
	// On the heap, names and all: `end_case` frees the temporary allocator after
	// every case.
	cases, merr := make([]Signed_Verdict, len(rows))
	if !check(r, merr == nil, "cannot allocate the verdict cases: %v", merr) {
		return
	}
	defer delete(cases)
	for v, i in rows {
		cases[i] = Signed_Verdict {
			name  = fmt.aprintf("dnssec: %s%s%s is %s", prefix, v.what if v.what != "" else v.qname, suffix, "secure" if v.rcode == .No_Error else "bogus"),
			qname = v.qname,
			rcode = v.rcode,
		}
	}
	defer for c in cases {
		delete(c.name)
	}
	check_signed_verdicts(r, udp_port, cases)
}

/*
Ask each of `verdicts` as a case of its own: NOERROR must carry AD, and SERVFAIL
must not, and must say why with extended error 6 (DNSSEC Bogus, RFC 8914 section
4.7).
*/
check_signed_verdicts :: proc(r: ^Runner, udp_port: int, verdicts: []Signed_Verdict) {
	for c in verdicts {
		start_case(r, c.name)
		res := query_udp(udp_port, build_query(c.qname, u16(dns.Type.A), edns_size = config.DEFAULT_MAX_UDP_RESPONSE, dnssec_ok = true))
		if check(r, res.ok, "no response") {
			h := parse_header(r, res.wire)
			check_eq_int(r, h.rcode, int(c.rcode), "rcode")
			check(r, h.ad == (c.rcode == .No_Error), "AD is %v", h.ad)
			if c.rcode == .Serv_Fail {
				check_eq_int(r, extended_error(r, res.wire), server.EDE_DNSSEC_BOGUS, "extended DNS error")
			}
		}
		end_case(r)
	}
}
