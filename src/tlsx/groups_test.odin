package tlsx

import "core:c"
import "core:fmt"
import "core:net"
import "core:strings"
import "core:sys/posix"
import "core:testing"
import "core:thread"
import "core:time"

foreign import groups_ssl "system:ssl"

@(default_calling_convention = "c")
foreign groups_ssl {
	SSL_group_to_name :: proc(ssl: ^SSL, id: c.int) -> cstring ---
}

@(private = "file")
SSL_CTRL_GET_NEGOTIATED_GROUP :: 134

/*
Handshake a client from `cctx` with a server from `sctx` over loopback: the
group they agreed, or "" and the client's error. `ran` is false when the
fixture itself could not be set up, which has already failed the test.
*/
@(private = "file")
group_handshake :: proc(t: ^testing.T, sctx, cctx: ^Context) -> (group: string, err: Error, ran: bool) {
	listener, bound, listening := listen_loopback(t)
	if !listening {
		return "", .None, false
	}
	defer net.close(listener)
	// Bounds the accept, so a dial that fails below does not leave the join
	// waiting on it for ever.
	if lerr := net.set_option(listener, .Receive_Timeout, 10 * time.Second); !testing.expectf(t, lerr == nil, "listener timeout: %v", lerr) {
		return "", .None, false
	}

	actx := new(Accept_Ctx)
	defer free(actx)
	actx.listener = listener
	actx.ctx = sctx
	accept := thread.create_and_start_with_poly_data(actx, accept_worker)
	defer {
		thread.join(accept)
		thread.destroy(accept)
		if actx.conn != nil {
			close(actx.conn)
		}
	}

	sock, derr := net.dial_tcp_from_endpoint(bound)
	if !testing.expectf(t, derr == nil, "cannot dial: %v", derr) {
		return "", .None, false
	}
	for opt in ([]net.Socket_Option{.Receive_Timeout, .Send_Timeout}) {
		if serr := net.set_option(sock, opt, 10 * time.Second); !testing.expectf(t, serr == nil, "%v: %v", opt, serr) {
			net.close(sock)
			return "", .None, false
		}
	}
	conn, cerr := client_connect(cctx, sock, "localhost")
	if cerr != .None {
		net.close(sock)
		return "", cerr, true
	}
	defer close(conn)
	id := SSL_ctrl(conn.ssl, SSL_CTRL_GET_NEGOTIATED_GROUP, 0, nil)
	return fmt.tprint(SSL_group_to_name(conn.ssl, c.int(id))), .None, true
}

// A server context, or a client one when `cert` is "", whose groups are
// exactly `groups`; nil, the test failed, when OpenSSL takes neither.
@(private = "file")
context_offering :: proc(t: ^testing.T, groups: cstring, cert, key: string) -> ^Context {
	ctx: ^Context
	err: Error
	if cert != "" {
		ctx, err = server_context(cert, key)
	} else {
		ctx, err = client_context(verify = false)
	}
	if !testing.expectf(t, err == .None, "context: %v", err) {
		return nil
	}
	if !testing.expectf(t, ssl_ctx_set1_groups_list(ctx.ptr, groups), "OpenSSL cannot offer %s", groups) {
		context_destroy(ctx)
		return nil
	}
	return ctx
}

/*
#800: a server agrees no key-exchange group outside `GROUP_LISTS`, whose
members RFC 8446 section 9.1 asks of every peer. A client offering only a
group that costs the server more (finite-field, secp384r1, secp521r1, X448) is
refused; one offering a cheap group as well, even without a key share for it,
gets that group by a HelloRetryRequest. TLS 1.2, where a P-256 certificate
already needs secp256r1 offered (RFC 8422 section 4), is the itest's
`run_tls_cipher_cases`, whose listeners serve RSA.
*/
@(test)
test_only_cheap_key_exchange_groups_are_agreed :: proc(t: ^testing.T) {
	// A refused handshake leaves one end writing to a socket the other has
	// closed. The server ignores SIGPIPE (see main.odin); so must the test.
	posix.sigignore(.SIGPIPE)
	cert, key, have := ensure_certs()
	if !testing.expect(t, have, "no test certificate") {
		return
	}
	server, serr := server_context(cert, key)
	if !testing.expectf(t, serr == .None, "server context: %v", serr) {
		return
	}
	defer context_destroy(server)

	// Each is agreed first with a server forced to offer it, so the refusal is
	// the server's list and not a group this OpenSSL lacks.
	for refused in ([]cstring{"ffdhe2048", "ffdhe3072", "ffdhe8192", "secp384r1", "secp521r1", "x448"}) {
		client := context_offering(t, refused, "", "")
		if client == nil {
			return
		}
		defer context_destroy(client)
		forced := context_offering(t, refused, cert, key)
		if forced == nil {
			return
		}
		defer context_destroy(forced)
		group, err, ran := group_handshake(t, forced, client)
		if !ran {
			return
		}
		if !testing.expectf(t, err == .None && group == string(refused), "%s with a server offering it: %q, %v", refused, group, err) {
			continue
		}
		group, err, ran = group_handshake(t, server, client)
		if !ran {
			return
		}
		testing.expectf(t, err == .Handshake_Failed, "%s: agreed %q, %v", refused, group, err)
	}

	agreed := []struct {
		offered: cstring,
		group:   string,
	} {
		{offered = "X25519", group = "x25519"},
		{offered = "secp256r1", group = "secp256r1"},
		// The client's key share is for the first; the server asks again.
		{offered = "ffdhe3072:X25519", group = "x25519"},
		{offered = "secp521r1:secp256r1", group = "secp256r1"},
	}
	for row in agreed {
		client := context_offering(t, row.offered, "", "")
		if client == nil {
			return
		}
		defer context_destroy(client)
		group, err, ran := group_handshake(t, server, client)
		if !ran {
			return
		}
		testing.expectf(t, err == .None && group == row.group, "%s: agreed %q, %v, want %s", row.offered, group, err, row.group)
	}
}

/*
Every list in `GROUP_LISTS` this OpenSSL parses refuses a client offering only
ffdhe3072 and agrees each group it names with a client offering that group
alone, so a host that falls back to a later list is held as tightly as this one,
and a list OpenSSL reads as fewer groups than it names (OpenSSL 3.3 skipping a
`?` name with a `/` in it) fails rather than shrinks.
*/
@(test)
test_every_group_list_refuses_finite_field_groups :: proc(t: ^testing.T) {
	// A refused handshake leaves one end writing to a socket the other has
	// closed. The server ignores SIGPIPE (see main.odin); so must the test.
	posix.sigignore(.SIGPIPE)
	cert, key, have := ensure_certs()
	if !testing.expect(t, have, "no test certificate") {
		return
	}
	parsed := 0
	for list in GROUP_LISTS {
		server, serr := server_context(cert, key)
		if !testing.expectf(t, serr == .None, "server context: %v", serr) {
			return
		}
		defer context_destroy(server)
		if !ssl_ctx_set1_groups_list(server.ptr, list) {
			continue
		}
		parsed += 1
		// The refused group, then each the list names, which is agreed.
		offers := make([dynamic]string, context.temp_allocator)
		append(&offers, "ffdhe3072")
		names := string(list)
		for name in strings.split_multi_iterate(&names, {":", "/"}) {
			append(&offers, name)
		}
		for offered, i in offers {
			client := context_offering(t, strings.clone_to_cstring(offered, context.temp_allocator), "", "")
			if client == nil {
				return
			}
			defer context_destroy(client)
			group, err, ran := group_handshake(t, server, client)
			if !ran {
				return
			}
			if i == 0 {
				testing.expectf(t, err == .Handshake_Failed, "%s offering %s: agreed %q, %v", list, offered, group, err)
			} else {
				testing.expectf(t, err == .None && strings.equal_fold(group, offered), "%s offering %s: agreed %q, %v", list, offered, group, err)
			}
		}
	}
	// Every OpenSSL 3 parses the last, plain list.
	testing.expectf(t, parsed > 0, "this OpenSSL parses none of %v", GROUP_LISTS)
}

/*
A server with a P-384 key, which the groups of `GROUP_LISTS` leave out, still
completes TLS 1.2 and 1.3 with a client, and a client from `client_context` still
reaches one over TLS 1.2, where its groups bound the certificate's curve (RFC
8422 section 4): only the server's groups are narrowed.
*/
@(test)
test_a_p384_certificate_still_handshakes :: proc(t: ^testing.T) {
	// A refused handshake leaves one end writing to a socket the other has
	// closed. The server ignores SIGPIPE (see main.odin); so must the test.
	posix.sigignore(.SIGPIPE)
	dir := sign_dir()
	cert, key := in_dir(dir, "p384.pem"), in_dir(dir, "p384-key.pem")
	if !testing.expect(t, self_signed(dir, cert, key, "2", "/CN=elodin.local", ELODIN_SAN, curve = "secp384r1"), "openssl could not make a P-384 certificate") {
		return
	}
	server, serr := server_context(cert, key)
	if !testing.expectf(t, serr == .None, "server context: %v", serr) {
		return
	}
	defer context_destroy(server)
	for version in ([]c.long{TLS1_2_VERSION, TLS1_3_VERSION}) {
		client, cerr := client_context(verify = false)
		if !testing.expectf(t, cerr == .None, "client context: %v", cerr) {
			return
		}
		defer context_destroy(client)
		if !testing.expect(t, ssl_ctx_set_max_proto_version(client.ptr, version), "cannot cap the client's version") {
			return
		}
		group, err, ran := group_handshake(t, server, client)
		if !ran {
			return
		}
		testing.expectf(t, err == .None && group != "", "TLS %x with a P-384 server: agreed %q, %v", version, group, err)
	}
}
