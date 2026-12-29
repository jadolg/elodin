package tlsx

import "base:runtime"
import "core:bytes"
import "core:c"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:os"
import "core:slice"
import "core:strings"
import "core:sync"
import "core:sys/linux"
import "core:sys/posix"
import "core:testing"
import "core:thread"
import "core:time"
import "elodin:loop"
import "elodin:testkit"

/*
Tests run a real TLS session over loopback against a self-signed pair. Nothing
here mocks OpenSSL: the property under test is how this package drives it from
more than one thread at a time, and a mock would define that away.
*/

@(private = "file")
SSL_CTRL_SESS_NUMBER :: 20

SSL_OP_NO_TICKET :: u64(1) << 14
SSL_SESS_CACHE_SERVER :: 0x0002

// Bindings only the tests call; the server never asks OpenSSL for these.
foreign import test_ssl "system:ssl"

@(default_calling_convention = "c")
foreign test_ssl {
	SSL_CTX_get_timeout :: proc(ctx: ^SSL_CTX) -> c.long ---
	SSL_CTX_get_options :: proc(ctx: ^SSL_CTX) -> u64 ---
	SSL_CTX_clear_options :: proc(ctx: ^SSL_CTX, op: u64) -> u64 ---
	SSL_SESSION_get0_ticket :: proc(s: ^SSL_SESSION, tick: ^[^]u8, len: ^c.size_t) ---
	SSL_group_to_name :: proc(ssl: ^SSL, id: c.int) -> cstring ---
	SSL_CIPHER_get_kx_nid :: proc(cipher: ^SSL_CIPHER) -> c.int ---
	SSL_CIPHER_is_aead :: proc(cipher: ^SSL_CIPHER) -> c.int ---
	SSL_renegotiate :: proc(ssl: ^SSL) -> c.int ---
}

// The mode bits of one connection; `SSL_get_mode` is a macro for this.
@(private = "file")
ssl_get_mode :: proc(ssl: ^SSL) -> c.long {
	return SSL_ctrl(ssl, SSL_CTRL_MODE, 0, nil)
}

// How many sessions the context's internal cache holds right now.
@(private = "file")
ssl_ctx_sess_number :: proc(ctx: ^SSL_CTX) -> int {
	return int(SSL_CTX_ctrl(ctx, SSL_CTRL_SESS_NUMBER, 0, nil))
}

/*
Provide a certificate, the same way the integration suite does.

`certs/` is gitignored, so a developer usually has one and CI never does. When
it is missing, each run makes its own pair in a `testkit.private_dir` under
this prefix: no run reads a directory another is writing, and the sweep takes
the pairs of runs that have ended.
*/
@(private = "file")
CERT_DIR_PREFIX :: "/tmp/elodin-tlsx-test-"

/*
How long a generated certificate lives.

Thirty days: each run makes its own, so the length only has to outlast the run,
and a key a sweep has not yet taken is not a permanent one.
*/
@(private = "file")
CERT_DAYS :: "30"

@(private = "file")
cert_once: sync.Once
@(private = "file")
cert_path: string
@(private = "file")
key_path: string
@(private = "file")
cert_ok: bool

/*
Whether a certificate on disk can still be handshaken with: a developer's own
`certs/` pair, which may have expired since it was made, and the fresh one.
An expired pair would fail `test_verifying_context_refuses_a_name_it_cannot_bind`
on its *control* case - the name the certificate carries, refused.

`-checkend` asks the question directly, and asks it about an hour from now rather
than about this instant, so a certificate cannot expire between this check and
the handshakes that follow it.

A certificate is only rejected when openssl runs and says so. If it cannot be run
at all the certificate is kept: this suite needs openssl to *make* one, so a host
without it has nothing to gain from throwing away the one it has, and a
developer's own `certs/` pair should not be discarded over a missing tool.
*/
@(private = "file")
cert_still_valid :: proc(path: string) -> bool {
	code, ran := run_openssl({"x509", "-in", path, "-noout", "-checkend", "3600"})
	return !ran || code == 0
}

@(private = "file")
usable_pair :: proc(cert, key: string) -> bool {
	return os.exists(cert) && os.exists(key) && cert_still_valid(cert)
}

@(private = "file")
generate_certs :: proc() {
	if usable_pair("certs/cert.pem", "certs/key.pem") {
		cert_path, key_path, cert_ok = "certs/cert.pem", "certs/key.pem", true
		return
	}

	testkit.sweep_private_dirs(CERT_DIR_PREFIX)
	dir, made := testkit.private_dir(CERT_DIR_PREFIX)
	if !made {
		return
	}
	cert_path = fmt.aprintf("%s/cert.pem", dir, allocator = runtime.heap_allocator())
	key_path = fmt.aprintf("%s/key.pem", dir, allocator = runtime.heap_allocator())
	cert_ok = self_signed(dir, cert_path, key_path, CERT_DAYS, "/CN=elodin.local", ELODIN_SAN) && usable_pair(cert_path, key_path)
}

@(private)
ensure_certs :: proc() -> (cert, key: string, ok: bool) {
	sync.once_do(&cert_once, generate_certs)
	return cert_path, key_path, cert_ok
}

// The receive and send timeout on each end of a fixture's connection, and the
// bound on its accept.
@(private = "file")
FIXTURE_TIMEOUT :: 10 * time.Second

@(private = "file")
Accept_Ctx :: struct {
	listener: net.TCP_Socket,
	ctx:      ^Context,
	conn:     ^Conn,
}

// Accepts one client on `a.listener` and shakes hands with it, leaving the
// connection in `a.conn`, or nil when any step fails.
@(private = "file")
accept_worker :: proc(a: ^Accept_Ctx) {
	sock, _, err := net.accept_tcp(a.listener)
	if err != nil {
		return
	}
	if !set_fixture_timeouts(sock) {
		net.close(sock)
		return
	}
	conn, terr := server_accept(a.ctx, sock)
	if terr != .None {
		net.close(sock)
		return
	}
	a.conn = conn
}

// Give `sock` the fixture's receive and send timeouts; false when either is
// refused.
@(private = "file")
set_fixture_timeouts :: proc(sock: net.TCP_Socket) -> bool {
	return net.set_option(sock, .Receive_Timeout, FIXTURE_TIMEOUT) == nil && net.set_option(sock, .Send_Timeout, FIXTURE_TIMEOUT) == nil
}

/*
Handshake a client from `cctx`, naming `hostname`, with a server from `sctx`
over loopback. Both ends' connections when it completes, the caller's to
`close`; nil for both and the client's error when it fails. `ran` is false when
the fixture itself could not be set up, which has already failed the test.
`refuse_client_scratch` gives `client_connect` a temp allocator that refuses
every request.
*/
@(private)
handshake_with :: proc(t: ^testing.T, sctx, cctx: ^Context, hostname: string, refuse_client_scratch := false) -> (client, server: ^Conn, err: Error, ran: bool) {
	listener, bound, listening := testkit.listen_loopback(t)
	if !listening {
		return nil, nil, .None, false
	}
	defer net.close(listener)
	// Bounds the accept, so a dial that fails below does not leave the join
	// waiting on it for ever.
	if lerr := net.set_option(listener, .Receive_Timeout, FIXTURE_TIMEOUT); !testing.expectf(t, lerr == nil, "listener timeout: %v", lerr) {
		return nil, nil, .None, false
	}

	// The two handshakes have to run at the same time, so the accept side
	// gets its own thread.
	actx := Accept_Ctx {
		listener = listener,
		ctx      = sctx,
	}
	accept := thread.create_and_start_with_poly_data(&actx, accept_worker)
	defer {
		thread.join(accept)
		thread.destroy(accept)
		if actx.conn != nil {
			close(actx.conn)
		}
	}

	sock, derr := net.dial_tcp_from_endpoint(bound)
	if !testing.expectf(t, derr == nil, "cannot dial: %v", derr) {
		return nil, nil, .None, false
	}
	if !testing.expect(t, set_fixture_timeouts(sock), "the client socket refused its timeouts") {
		net.close(sock)
		return nil, nil, .None, false
	}
	refusing := testkit.Fail_Nth{fail_at = 1, fail_for = max(int)}
	context.temp_allocator = testkit.fail_nth(&refusing) if refuse_client_scratch else context.temp_allocator
	client, err = client_connect(cctx, sock, hostname)
	if err != .None {
		net.close(sock)
		return nil, nil, err, true
	}
	thread.join(accept)
	server, actx.conn = actx.conn, nil
	if !testing.expect(t, server != nil, "the server never completed its handshake") {
		close(client)
		return nil, nil, .None, false
	}
	return client, server, .None, true
}

@(private = "file")
Pair :: struct {
	server_ctx: ^Context,
	client_ctx: ^Context,
	server:     ^Conn,
	client:     ^Conn,
}

// A connected, handshaken TLS pair, for `destroy_pair` to release.
@(private = "file")
make_pair :: proc(t: ^testing.T) -> (p: Pair, ok: bool) {
	cert, key, have := ensure_certs()
	if !testing.expect(t, have, "no certificate available and openssl could not make one") {
		return {}, false
	}
	serr, cerr, herr: Error
	p.server_ctx, serr = server_context(cert, key)
	if !testing.expectf(t, serr == .None, "server_context: %v", serr) {
		return {}, false
	}
	defer if !ok {
		context_destroy(p.server_ctx)
	}
	p.client_ctx, cerr = client_context(false)
	if !testing.expectf(t, cerr == .None, "client_context: %v", cerr) {
		return p, false
	}
	defer if !ok {
		context_destroy(p.client_ctx)
	}
	ran: bool
	p.client, p.server, herr, ran = handshake_with(t, p.server_ctx, p.client_ctx, "localhost")
	if !ran || !testing.expectf(t, herr == .None, "handshake: %v", herr) {
		return p, false
	}
	return p, true
}

@(private = "file")
destroy_pair :: proc(p: ^Pair) {
	close(p.client)
	close(p.server)
	context_destroy(p.server_ctx)
	context_destroy(p.client_ctx)
}

// ---------------------------------------------------------------------------
// Concurrent use of one connection
// ---------------------------------------------------------------------------

@(private = "file")
CHUNK :: 512
@(private = "file")
ROUNDS :: 400

@(private = "file")
Echo_Ctx :: struct {
	conn:    ^Conn,
	total:   int,
	stopped: bool,
}

// Reads and writes the same bytes straight back, so the client below has both
// directions of its connection busy at once.
@(private = "file")
echo_worker :: proc(e: ^Echo_Ctx) {
	defer sync.atomic_store(&e.stopped, true)
	buf: [CHUNK]u8
	sent := 0
	for sent < e.total {
		n, err := read(e.conn, buf[:])
		if err != .None || n <= 0 {
			return
		}
		if _, werr := write(e.conn, buf[:n]); werr != .None {
			return
		}
		sent += n
	}
}

@(private = "file")
Writer_Ctx :: struct {
	conn:   ^Conn,
	failed: bool,
	done:   bool,
}

@(private = "file")
writer_worker :: proc(w: ^Writer_Ctx) {
	defer sync.atomic_store(&w.done, true)
	payload: [CHUNK]u8
	for i in 0 ..< CHUNK {
		payload[i] = u8(i)
	}
	for _ in 0 ..< ROUNDS {
		if _, err := write(w.conn, payload[:]); err != .None {
			sync.atomic_store(&w.failed, true)
			return
		}
	}
}

@(test)
test_concurrent_read_and_write_on_one_connection :: proc(t: ^testing.T) {
	/*
	One thread writing while another reads, on a single `Conn`.

	This is what HTTP/2 does to every connection it owns: `h2.serve` reads
	frames on the connection's own fiber while responses are written from the
	handlers' fibers, on any loop. OpenSSL does not allow one `SSL` object to be
	driven by two threads at once, so without serialisation inside this package
	the two corrupt each other's view of the session.

	The bytes are checked on the way back, so a session that comes apart shows
	up as a failed read or as data that does not match what was sent.
	*/
	p, ok := make_pair(t)
	if !ok {
		return
	}
	defer destroy_pair(&p)

	echo := Echo_Ctx {
		conn  = p.server,
		total = CHUNK * ROUNDS,
	}
	echo_thread := thread.create_and_start_with_poly_data(&echo, echo_worker)
	defer {
		thread.join(echo_thread)
		thread.destroy(echo_thread)
	}

	writer := Writer_Ctx {
		conn = p.client,
	}
	writer_thread := thread.create_and_start_with_poly_data(&writer, writer_worker)
	defer {
		thread.join(writer_thread)
		thread.destroy(writer_thread)
	}

	// Reading here, on this thread, while `writer_thread` writes to the same
	// connection.
	got := 0
	buf: [CHUNK]u8
	corrupt := false
	for got < CHUNK * ROUNDS {
		n, err := read(p.client, buf[:])
		if err != .None || n <= 0 {
			testing.expectf(t, false, "read failed after %d of %d bytes: %v", got, CHUNK * ROUNDS, err)
			break
		}
		for i in 0 ..< n {
			if buf[i] != u8((got + i) % CHUNK) {
				corrupt = true
				break
			}
		}
		if corrupt {
			break
		}
		got += n
	}

	testing.expect(t, !corrupt, "the echoed bytes did not match what was sent")
	testing.expect_value(t, got, CHUNK * ROUNDS)
	testing.expect(t, !sync.atomic_load(&writer.failed), "the writer thread hit an error")

	/*
	The real assertion. Corrupted bytes would be one symptom, but OpenSSL
	misused this way usually does something subtler and rarer than that, so the
	test watches the misuse itself rather than hoping for a visible outcome:
	two threads inside an OpenSSL call on one connection at the same time.
	*/
	peak := sync.atomic_load(&p.client.ssl_peak)
	testing.expectf(t, peak <= 1, "%d threads were inside an OpenSSL call on one connection at once", peak)
}

@(test)
test_idle_reader_does_not_block_a_writer :: proc(t: ^testing.T) {
	/*
	Guards against the obvious wrong fix for the above.

	A reader parked on a quiet connection is the normal state of an HTTP/2
	server: `h2.serve` sits in a read waiting for the peer's next request, for
	as long as the socket receive timeout allows - ten seconds, by default.
	Serialising reads against writes with a plain mutex would leave every
	response queued behind that wait.

	So the lock must not span the wait, only the calls into OpenSSL either side
	of it. A write issued while a read is parked has to go out immediately.
	*/
	p, ok := make_pair(t)
	if !ok {
		return
	}
	defer destroy_pair(&p)

	// The client reads from a server that says nothing, so this parks until the
	// server echoes the write below, or until the ten-second receive timeout.
	idle := Idle_Ctx {
		conn = p.client,
	}
	idle_thread := thread.create_and_start_with_poly_data(&idle, idle_worker)
	defer {
		thread.join(idle_thread)
		thread.destroy(idle_thread)
	}

	testing.expect(t, sync.sema_wait_with_timeout(&idle.reading, 5 * time.Second), "the reader never started")
	testing.expect(t, testkit.wait_until_asleep(idle.tid, testkit.ASLEEP_WAIT), "the reader never parked in its wait")

	payload := [8]u8{1, 2, 3, 4, 5, 6, 7, 8}
	_, werr := write(p.client, payload[:])
	testing.expect_value(t, werr, Error.None)

	// The echo is what ends the parked read. A write serialised behind that
	// read goes out only once the read has timed out, and the echo then
	// arrives for nobody.
	echoed: [8]u8
	got, rerr := read(p.server, echoed[:])
	testing.expect_value(t, rerr, Error.None)
	_, werr = write(p.server, echoed[:got])
	testing.expect_value(t, werr, Error.None)
	thread.join(idle_thread)
	testing.expect_value(t, idle.err, Error.None)
	testing.expect_value(t, idle.n, len(payload))
}

@(private = "file")
Idle_Ctx :: struct {
	conn:    ^Conn,
	tid:     linux.Pid,
	reading: sync.Sema,
	n:       int,
	err:     Error,
}

@(private = "file")
idle_worker :: proc(i: ^Idle_Ctx) {
	i.tid = linux.gettid()
	sync.sema_post(&i.reading)
	buf: [64]u8
	i.n, i.err = read(i.conn, buf[:])
}

/*
Dial the loopback server once and hand back what the handshake made of it.

The client context verifies against the server's own certificate, so the chain
always checks out and the only thing left to decide the outcome is whether the
name was checked.
*/
@(private = "file")
verified_handshake :: proc(t: ^testing.T, hostname: string, refuse_client_scratch := false) -> (err: Error, ran: bool) {
	cert, key, have := ensure_certs()
	if !testing.expect(t, have, "no certificate available and openssl could not make one") {
		return .None, false
	}
	sctx, serr := server_context(cert, key)
	if !testing.expectf(t, serr == .None, "server_context: %v", serr) {
		return .None, false
	}
	defer context_destroy(sctx)
	// The server's own certificate as the trust store: the chain is beyond
	// question, which leaves the name as the only thing under test.
	cctx, cerr := client_context(true, cert)
	if !testing.expectf(t, cerr == .None, "client_context: %v", cerr) {
		return .None, false
	}
	defer context_destroy(cctx)

	client, server: ^Conn
	client, server, err, ran = handshake_with(t, sctx, cctx, hostname, refuse_client_scratch = refuse_client_scratch)
	if ran && err == .None {
		close(client)
		close(server)
	}
	return err, ran
}

@(private = "file")
Reset_Ctx :: struct {
	listener: net.TCP_Socket,
	done:     bool,
	// Whether SO_LINGER took, so that the close went out as a reset.
	reset:    bool,
}

// Accept, wait for the handshake to actually start, then hang up hard:
// SO_LINGER with a zero timeout makes close() send a RST rather than a FIN,
// which is what a peer that drops handshakes mid-flight looks like on the
// wire.
@(private = "file")
reset_worker :: proc(r: ^Reset_Ctx) {
	defer sync.atomic_store(&r.done, true)
	sock, _, err := net.accept_tcp(r.listener)
	if err != nil {
		return
	}
	// Bounded so a client that never sends anything (a future change to this
	// test, say) fails this worker fast instead of hanging it - and the test's
	// own thread.join with it - forever. Refused, the worker resets nothing,
	// which the test reports.
	if net.set_option(sock, .Receive_Timeout, FIXTURE_TIMEOUT) != nil {
		net.close(sock)
		return
	}
	// Block for at least one byte of ClientHello before resetting. Without
	// this, close() races the client's own connect(): under CI load the RST
	// can land while dial_tcp_from_endpoint is still reading connect()'s
	// SO_ERROR, so the client sees a reset dial rather than a reset
	// handshake (see fix(upstream) 795492b for the same race elsewhere).
	// Reading first guarantees the client's dial already succeeded and the
	// handshake is underway by the time the RST goes out.
	buf: [1]u8
	_, _ = net.recv_tcp(sock, buf[:])
	r.reset = testkit.reset_close(sock)
}

/*
A handshake killed by the transport must say so.

An upstream that resets the connection mid-handshake - Quad9 does it to a
noticeable share of connections from some networks - leaves OpenSSL's error
queue empty, because nothing about the protocol went wrong: the failure was the
socket's. Reporting that as `Handshake_Failed` with "no OpenSSL error recorded"
tells the operator nothing, and in particular does not tell them the problem is
not theirs. The errno is the whole of the diagnosis, so it has to be picked up
at the point of failure and carried out.
*/
@(test)
test_handshake_reset_by_peer_reports_the_transport_error :: proc(t: ^testing.T) {
	listener, bound, listening := testkit.listen_loopback(t)
	if !listening {
		return
	}
	defer net.close(listener)

	cctx, cerr := client_context(false)
	if cerr != .None {
		testing.expectf(t, false, "client_context: %v", cerr)
		return
	}
	defer context_destroy(cctx)

	rctx := new(Reset_Ctx)
	defer free(rctx)
	rctx.listener = listener
	reset := thread.create_and_start_with_poly_data(rctx, reset_worker)
	defer {
		thread.join(reset)
		thread.destroy(reset)
		testing.expect(t, rctx.reset, "the peer could not bound its read or set SO_LINGER, so its close was no reset")
	}

	sock, derr := net.dial_tcp_from_endpoint(bound)
	if derr != nil {
		testing.expectf(t, false, "cannot dial: %v", derr)
		return
	}
	if !testing.expect(t, set_fixture_timeouts(sock), "cannot bound the client's socket") {
		net.close(sock)
		return
	}

	conn, herr := client_connect(cctx, sock, "elodin.local")
	if herr == .None {
		close(conn)
		testing.expect(t, false, "the handshake succeeded against a peer that reset it")
		return
	}
	net.close(sock)

	testing.expect_value(t, herr, Error.Closed)

	detail := describe_error(herr, context.temp_allocator)
	testing.expectf(
		t,
		strings.contains(detail, "reset"),
		"the reported cause was %q, which does not name the transport error behind it",
		detail,
	)
}

/*
A verifying context must not accept a peer whose name it never checked.

`SSL_set1_host` is the only thing that ties a certificate to the name we meant
to reach; `SSL_VERIFY_PEER` on its own only asks that the chain end somewhere
trusted. Skipping the call for an empty hostname therefore accepts any
certificate from any trusted CA, which is the whole of a DoT upstream's
protection. The configuration reaches this: a `tls://` upstream given as an IP
literal leaves the hostname empty while `verify` defaults on.
*/
@(test)
test_verifying_context_refuses_a_nameless_peer :: proc(t: ^testing.T) {
	// A name the certificate does not carry is refused, which is what shows the
	// checking is on at all. OpenSSL fails the handshake itself over it, so the
	// error names that rather than the verification behind it.
	wrong, ran := verified_handshake(t, "wrong.example")
	if !ran {
		return
	}
	testing.expectf(t, wrong != .None, "a certificate for another name was accepted")

	// No name at all must not be the way around it.
	nameless, ran2 := verified_handshake(t, "")
	if !ran2 {
		return
	}
	testing.expect_value(t, nameless, Error.Verify_Failed)
}

/*
A name that cannot be bound as written must not be bound as something else.

`SSL_set1_host` is reached through `strings.clone_to_cstring`, which ends the
string at the first NUL byte. A configured name with one in it therefore
verifies against a prefix of itself: "localhost\0wrong.example" is checked as
"localhost", matches a certificate that carries that name, and the session comes
back looking verified against a name nobody asked for. OpenSSL refuses embedded
NULs itself - `X509_VERIFY_PARAM_set1_host` will not take one - but it only ever
sees what survived the conversion, so the refusal has to happen on this side of
it.

The other end of the same problem is `SSL_set1_host` failing outright, which is
not reproducible here: past the NUL case its only remaining failure is
allocation. The check on its return value is in the code regardless, because
what a missed failure produces is a chain-only handshake that
`SSL_get_verify_result` still calls X509_V_OK - a session the caller believes is
tied to a name and is not.
*/
@(test)
test_verifying_context_refuses_a_name_it_cannot_bind :: proc(t: ^testing.T) {
	long := strings.repeat("a", 300, context.temp_allocator)
	defer free_all(context.temp_allocator)

	Case :: struct {
		hostname: string,
		accepted: bool,
		what:     string,
	}

	CASES := []Case {
		// The certificate carries DNS:localhost, so this is the control: the
		// refusals below are about the names, not about refusing everything.
		{"localhost", true, "a name the certificate carries"},
		// Truncates to a name the certificate does carry, which is what makes
		// this the dangerous one: the handshake succeeds and the name that was
		// checked is not the name that was configured.
		{"localhost\x00wrong.example", false, "a NUL with a matching prefix"},
		{"wrong.example\x00localhost", false, "a NUL with a matching suffix"},
		// Past what SNI can carry (255 bytes), so the extension cannot be set.
		{long, false, "a name too long to send"},
	}

	for c in CASES {
		err, ran := verified_handshake(t, c.hostname)
		if !ran {
			return
		}
		if c.accepted {
			testing.expectf(t, err == .None, "%s was refused: %v", c.what, err)
		} else {
			testing.expectf(t, err != .None, "%s was accepted", c.what)
		}
	}
}

// ---------------------------------------------------------------------------
// The ALPN list against a context that has been destroyed
// ---------------------------------------------------------------------------

@(private = "file")
Held_Block :: struct {
	ptr:  rawptr,
	size: int,
}

/*
An allocator that scribbles over what it is asked to free and keeps the block.

"Returned to the allocator" is not otherwise observable: freed bytes may still
read back correctly for as long as nothing else asks for that size, so a test
that only frees and looks proves nothing about a machine other than the one it
ran on. This makes the release itself the signal - the contents are destroyed at
the moment of the free, deterministically - while holding the block back so
nothing is written through a dangling pointer to memory the heap has reissued.

`release` hands everything over for real, because `odin test` fails a test that
still owes the allocator anything when it returns.
*/
@(private = "file")
Scribbler :: struct {
	under: mem.Allocator,
	held:  [dynamic]Held_Block,
}

@(private = "file")
scribbler_proc :: proc(
	allocator_data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	loc := #caller_location,
) -> (
	[]byte,
	mem.Allocator_Error,
) {
	s := (^Scribbler)(allocator_data)
	// Only a sized free can be scribbled over; `free` on a bare pointer passes
	// no size, and those are handed straight through.
	if mode == .Free && old_memory != nil && old_size > 0 {
		mem.set(old_memory, 0xAA, old_size)
		append(&s.held, Held_Block{ptr = old_memory, size = old_size})
		return nil, .None
	}
	return s.under.procedure(s.under.data, mode, size, alignment, old_memory, old_size, loc)
}

@(private = "file")
scribbler_init :: proc(s: ^Scribbler) -> mem.Allocator {
	s.under = context.allocator
	s.held.allocator = s.under
	return mem.Allocator{procedure = scribbler_proc, data = s}
}

@(private = "file")
scribbler_release :: proc(s: ^Scribbler) {
	for b in s.held {
		_, _ = s.under.procedure(s.under.data, .Free, 0, 0, b.ptr, b.size)
	}
	delete(s.held)
}

@(private = "file")
Alpn_Client :: struct {
	endpoint:     net.Endpoint,
	ctx:          ^Context,
	conn:         ^Conn,
	err:          Error,
	// Copied rather than cloned: this runs on its own thread, and a string
	// allocated there and freed on the test's thread crosses allocators.
	protocol:     [64]u8,
	protocol_len: int,
}

@(private = "file")
alpn_client_worker :: proc(a: ^Alpn_Client) {
	sock, derr := net.dial_tcp_from_endpoint(a.endpoint)
	if derr != nil {
		a.err = .IO_Error
		return
	}
	if !set_fixture_timeouts(sock) {
		net.close(sock)
		a.err = .IO_Error
		return
	}
	conn, cerr := client_connect(a.ctx, sock, "")
	if cerr != .None {
		net.close(sock)
		a.err = cerr
		return
	}
	a.conn = conn
	a.protocol_len = copy(a.protocol[:], alpn_protocol(conn))
	a.err = .None
}

/*
The ALPN list must outlive the `Context` that installed it.

`server_context` hands OpenSSL a raw pointer to the list, which `SSL_CTX` keeps
and the selection callback dereferences on every handshake. The `SSL_CTX` is
reference counted and an accepted connection holds one from `SSL_new` on, so it
survives a certificate reload freeing the `Context` that built it - but the list
had the `Context`'s lifetime instead, and `context_destroy` handed it back while
handshakes that would still read it were in flight.

That window is as wide as a peer cares to make it: `server.reload_tls` takes the
reference under its lock and leaves the handshake outside it on purpose, so a
client that connects and then stalls before its ClientHello decides when
`alpn_select` runs. What it read afterwards was memory the allocator had
reissued, and OpenSSL copies whatever the callback names into the ServerHello -
up to 255 bytes of it, back to an unauthenticated peer.

So this is the reload, in the order the server does it: take the session, free
the context, and only then shake hands. The client offers "http/1.1" first and
must still be answered "h2", which is the server's own list read in the server's
own order - nothing a scribbled-over buffer could produce.
*/
@(test)
test_alpn_outlives_the_context_that_installed_it :: proc(t: ^testing.T) {
	cert, key, have := ensure_certs()
	if !have {
		testing.expect(t, false, "no certificate available and openssl could not make one")
		return
	}

	scribbler: Scribbler
	alloc := scribbler_init(&scribbler)
	defer scribbler_release(&scribbler)

	listener, bound, listening := testkit.listen_loopback(t)
	if !listening {
		return
	}
	defer net.close(listener)

	sctx, serr := server_context(cert, key, []string{"h2", "http/1.1"}, alloc)
	if serr != .None {
		testing.expectf(t, false, "server_context: %v", serr)
		return
	}
	// Offered in the opposite order to the server's preference, so the protocol
	// that comes back says whose list decided it.
	cctx, cerr := client_context(false, "", []string{"http/1.1", "h2"})
	if cerr != .None {
		context_destroy(sctx)
		testing.expectf(t, false, "client_context: %v", cerr)
		return
	}
	defer context_destroy(cctx)

	client := new(Alpn_Client)
	defer free(client)
	client.endpoint = bound
	client.ctx = cctx
	client.err = .Handshake_Failed
	worker := thread.create_and_start_with_poly_data(client, alpn_client_worker)
	defer {
		thread.join(worker)
		thread.destroy(worker)
		if client.conn != nil {
			close(client.conn)
		}
	}

	sock, _, aerr := net.accept_tcp(listener)
	if aerr != nil {
		context_destroy(sctx)
		testing.expectf(t, false, "cannot accept: %v", aerr)
		return
	}
	if !testing.expect(t, set_fixture_timeouts(sock), "cannot bound the accepted socket") {
		context_destroy(sctx)
		net.close(sock)
		return
	}

	// The half of accepting that reads the context, and the only half the
	// reload's lock covers.
	session, sserr := server_session(sctx, sock)
	if sserr != .None {
		context_destroy(sctx)
		net.close(sock)
		testing.expectf(t, false, "server_session: %v", sserr)
		return
	}

	// The reload: the listener's slot now holds a fresh context and this one is
	// released. The `SSL` above keeps the `SSL_CTX` alive; nothing on this side
	// keeps anything else alive.
	context_destroy(sctx)

	/*
	And the process goes on allocating between the release and the handshake
	that reads the list, the way a server still answering queries would.

	The scribbler is what makes the release observable for a list on the
	allocator the context was built with. This covers a list released anywhere
	else the heap can hand back: the sizes bracket the encoded list's and come
	from the allocator underneath the scribbler, so a block genuinely returned
	is one of the blocks reissued here, written over before the handshake reads
	it.
	*/
	churn: [64][]u8
	for i in 0 ..< len(churn) {
		churn[i] = make([]u8, 4 + i)
		mem.set(raw_data(churn[i]), 0xAA, len(churn[i]))
	}
	defer for c in churn {
		delete(c)
	}

	server_conn, herr := server_handshake(session)
	if herr != .None {
		net.close(sock)
		testing.expectf(t, false, "the handshake failed after the context was released: %v", herr)
		return
	}
	defer close(server_conn)

	testing.expect_value(t, alpn_protocol(server_conn), "h2")

	thread.join(worker)
	testing.expect_value(t, client.err, Error.None)
	testing.expect_value(t, string(client.protocol[:client.protocol_len]), "h2")
}

@(private = "file")
Drip_Ctx :: struct {
	socket: net.TCP_Socket,
	stop:   bool,
}

// A byte every `DRIP_INTERVAL`, for `DRIP_BYTES` of them or until the test says
// to stop - whichever comes first. A handshake bounded per read outlasts the whole
// of it, so the trickle has to be long enough that doing so is unmistakable, and
// the stop flag is what keeps the case that passes from paying for its length.
@(private = "file")
DRIP_INTERVAL :: 150 * time.Millisecond
@(private = "file")
DRIP_BYTES :: 40

@(private = "file")
drip_worker :: proc(d: ^Drip_Ctx) {
	/*
	A handshake record carrying the TLS 1.0 version a ClientHello does, declaring
	a body of 512 bytes that nothing after it ever reaches. OpenSSL has a record
	in progress and waits for the rest of it, so what is under test is a handshake
	that is going somewhere rather than one refused for being malformed; past the
	first five bytes the contents do not matter, because the record they are in
	never ends.
	*/
	hello: [DRIP_BYTES]u8
	copy(hello[:], []u8{0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc, 0x03, 0x03})
	for i in 0 ..< len(hello) {
		if sync.atomic_load(&d.stop) {
			return
		}
		n, err := net.send_tcp(d.socket, hello[i:][:1])
		if err != nil || n != 1 {
			return
		}
		time.sleep(DRIP_INTERVAL)
	}
}

/*
A handshake trickled a byte at a time is given up on at the socket's timeout, not
held for as long as the peer keeps trickling.

SO_RCVTIMEO bounds one read and is restarted by every byte that arrives, so a
handshake run on a blocking socket had no bound across the whole of it: a peer
sending a byte inside every wait held the connection, its thread and one of the
server's connection slots indefinitely, and did it before the handshake completed
- so before anything the server counts per connection or per query could see it.
`handshake_loop` takes one deadline instead; see it, and `Read_Budget` on the
server side, where the data phase has the same shape.

The drip is shorter than the timeout, which is what makes it a drip.
`DRIP_BYTES` at `DRIP_INTERVAL` is a trickle many times the handshake's
`BUDGET`, so what is asserted is that the handshake gave up long before the
trickle ran out - a handshake bounded per read instead would still have been
waiting.
*/
@(test)
test_a_drip_fed_handshake_is_given_up_on_at_the_deadline :: proc(t: ^testing.T) {
	cert, key, have := ensure_certs()
	if !testing.expect(t, have, "no certificate available and openssl could not make one") {
		return
	}
	listener, bound, listening := testkit.listen_loopback(t)
	if !listening {
		return
	}
	defer net.close(listener)

	sctx, serr := server_context(cert, key)
	if !testing.expectf(t, serr == .None, "server_context: %v", serr) {
		return
	}
	defer context_destroy(sctx)

	client, derr := net.dial_tcp_from_endpoint(bound)
	if !testing.expectf(t, derr == nil, "cannot dial: %v", derr) {
		return
	}
	defer net.close(client)

	accepted, _, aerr := net.accept_tcp(listener)
	if !testing.expectf(t, aerr == nil, "nothing connected: %v", aerr) {
		return
	}
	// Closed here only while the handshake has not taken the socket over. A
	// handshake that succeeded owns it, `close` below closes it, and closing the
	// same descriptor twice in a test binary whose cases run in parallel is how
	// another case loses a socket it still holds.
	handshaken := false
	defer if !handshaken {
		net.close(accepted)
	}
	// What `stream_job` puts on an accepted socket, shortened so the case is
	// quick: the figure the handshake is bounded by.
	BUDGET :: 400 * time.Millisecond
	_ = net.set_option(accepted, .Receive_Timeout, BUDGET)
	_ = net.set_option(accepted, .Send_Timeout, BUDGET)

	drip := Drip_Ctx {
		socket = client,
	}
	dripper := thread.create_and_start_with_poly_data(&drip, drip_worker)
	defer {
		sync.atomic_store(&drip.stop, true)
		thread.join(dripper)
		thread.destroy(dripper)
	}

	session, sserr := server_session(sctx, accepted)
	if !testing.expectf(t, sserr == .None, "server_session: %v", sserr) {
		return
	}

	start := time.tick_now()
	conn, herr := server_handshake(session)
	elapsed := time.tick_since(start)
	if conn != nil {
		handshaken = true
		close(conn)
		testing.expect(t, false, "a handshake completed out of a trickle that never sent a ClientHello")
		return
	}

	testing.expectf(t, herr == .Timeout, "the handshake ended as %v rather than a timeout", herr)
	// Generously above the budget and well below the trickle, so a slow machine
	// does not fail the case and a handshake bounded per read cannot pass it.
	testing.expectf(
		t,
		elapsed < 2 * time.Second,
		"the handshake was held for %v by a byte every %v, against a %v budget",
		elapsed,
		DRIP_INTERVAL,
		time.Duration(BUDGET),
	)
}

/*
The client half of the same: an upstream trickling its ServerHello is given up on
at the dialler's timeout, not held for as long as it keeps trickling (#346).

`open_stream` dials DoT and DoH upstreams with SO_RCVTIMEO set to the query's
timeout, and that is the figure the whole handshake is held to. Bounded per read
instead, a peer - or anything on the path to it - sending a byte inside every
wait held the worker that dialled it for as long as it cared to.
*/
@(test)
test_a_drip_fed_server_hello_is_given_up_on_at_the_deadline :: proc(t: ^testing.T) {
	listener, bound, listening := testkit.listen_loopback(t)
	if !listening {
		return
	}
	defer net.close(listener)

	cctx, cerr := client_context(false)
	if !testing.expectf(t, cerr == .None, "client_context: %v", cerr) {
		return
	}
	defer context_destroy(cctx)

	sock, derr := net.dial_tcp_from_endpoint(bound)
	if !testing.expectf(t, derr == nil, "cannot dial: %v", derr) {
		return
	}
	accepted, _, aerr := net.accept_tcp(listener)
	if !testing.expectf(t, aerr == nil, "nothing connected: %v", aerr) {
		net.close(sock)
		return
	}
	defer net.close(accepted)

	// What `open_stream` puts on the socket it dials, shortened so the case is
	// quick.
	BUDGET :: 400 * time.Millisecond
	_ = net.set_option(sock, .Receive_Timeout, BUDGET)
	_ = net.set_option(sock, .Send_Timeout, BUDGET)

	drip := Drip_Ctx {
		socket = accepted,
	}
	dripper := thread.create_and_start_with_poly_data(&drip, drip_worker)
	defer {
		sync.atomic_store(&drip.stop, true)
		thread.join(dripper)
		thread.destroy(dripper)
	}

	start := time.tick_now()
	conn, herr := client_connect(cctx, sock, "")
	elapsed := time.tick_since(start)
	if conn != nil {
		close(conn)
		testing.expect(t, false, "a handshake completed out of a trickle that never sent a ServerHello")
		return
	}
	net.close(sock)

	testing.expectf(t, herr == .Timeout, "the handshake ended as %v rather than a timeout", herr)
	testing.expectf(
		t,
		elapsed < 2 * time.Second,
		"the handshake was held for %v by a byte every %v, against a %v budget",
		elapsed,
		DRIP_INTERVAL,
		time.Duration(BUDGET),
	)
}

// ---------------------------------------------------------------------------
// Session cache
// ---------------------------------------------------------------------------

@(private = "file")
Resume_Server :: struct {
	listener: net.TCP_Socket,
	ctx:      ^Context,
	rounds:   int,
}

// Accepts `rounds` connections one after another and writes a byte on each: a
// TLS 1.3 server sends its tickets after the handshake, so the client has them
// once it has read past them.
@(private = "file")
resume_server_worker :: proc(r: ^Resume_Server) {
	for _ in 0 ..< r.rounds {
		sock, _, err := net.accept_tcp(r.listener)
		if err != nil {
			return
		}
		if !set_fixture_timeouts(sock) {
			net.close(sock)
			continue
		}
		conn, terr := server_accept(r.ctx, sock)
		if terr != .None {
			net.close(sock)
			continue
		}
		b := [1]u8{'x'}
		_, _ = write(conn, b[:])
		// Until the client's close_notify, so this end's close cannot race it.
		_, _ = read(conn, b[:])
		close(conn)
	}
}

/*
A server context with a `Resume_Server` taking `rounds` handshakes on a loopback
port, and a client context capped at `version`.

`resume_fixture_done` stops the worker before the join: a client that never
dialled would otherwise leave it in accept, and the test hung rather than failed.
*/
@(private = "file")
Resume_Fixture :: struct {
	srv:       Resume_Server,
	ep:        net.Endpoint,
	cctx:      ^Context,
	worker:    ^thread.Thread,
	listening: bool,
}

@(private = "file")
resume_fixture :: proc(t: ^testing.T, f: ^Resume_Fixture, version: c.long, rounds: int, loc := #caller_location) -> (ok: bool) {
	defer if !ok {
		resume_fixture_done(f)
	}
	cert, key, have := ensure_certs()
	if !testing.expect(t, have, "no certificate available and openssl could not make one", loc = loc) {
		return
	}
	f.srv.listener, f.ep, f.listening = testkit.listen_loopback(t, loc)
	if !f.listening {
		return
	}
	serr, cerr: Error
	f.srv.ctx, serr = server_context(cert, key)
	if !testing.expectf(t, serr == .None, "server_context: %v", serr, loc = loc) {
		return
	}
	f.cctx, cerr = client_context(false)
	if !testing.expectf(t, cerr == .None, "client_context: %v", cerr, loc = loc) {
		return
	}
	if !testing.expectf(t, ssl_ctx_set_max_proto_version(f.cctx.ptr, version), "cannot cap the client at %x", version, loc = loc) {
		return
	}
	f.srv.rounds = rounds
	f.worker = thread.create_and_start_with_poly_data(&f.srv, resume_server_worker)
	// Without one, every handshake would sit out the client's 10s timeout.
	return testing.expect(t, f.worker != nil, "cannot start the resumption server", loc = loc)
}

// Wakes the worker from an accept no client reached, and waits for it.
@(private = "file")
resume_fixture_stop :: proc(f: ^Resume_Fixture) {
	if f.worker != nil {
		posix.shutdown(posix.FD(net.Socket(f.srv.listener)), .RDWR)
		thread.join(f.worker)
	}
}

@(private = "file")
resume_fixture_done :: proc(f: ^Resume_Fixture) {
	resume_fixture_stop(f)
	if f.worker != nil {
		thread.destroy(f.worker)
	}
	if f.cctx != nil {
		context_destroy(f.cctx)
	}
	if f.srv.ctx != nil {
		context_destroy(f.srv.ctx)
	}
	if f.listening {
		net.close(f.srv.listener)
	}
}

// One client handshake, offering `offer` for resumption when it is not nil.
// Driven on the raw `SSL` because `client_connect` never resumes.
@(private = "file")
resume_client :: proc(
	t: ^testing.T,
	cctx: ^SSL_CTX,
	ep: net.Endpoint,
	offer: ^SSL_SESSION,
) -> (
	reused: bool,
	got: ^SSL_SESSION,
	ok: bool,
) {
	sock, derr := net.dial_tcp_from_endpoint(ep)
	if derr != nil {
		testing.expectf(t, false, "cannot dial: %v", derr)
		return
	}
	defer net.close(sock)
	if !testing.expect(t, set_fixture_timeouts(sock), "cannot bound the client's socket") {
		return
	}
	ssl := SSL_new(cctx)
	if ssl == nil {
		testing.expect(t, false, "SSL_new failed")
		return
	}
	defer SSL_free(ssl)
	if SSL_set_fd(ssl, socket_fd(sock)) != 1 {
		testing.expect(t, false, "SSL_set_fd failed")
		return
	}
	if offer != nil && SSL_set_session(ssl, offer) != 1 {
		testing.expect(t, false, "the client cannot offer the first session")
		return
	}
	if SSL_connect(ssl) != 1 {
		testing.expect(t, false, "the client handshake failed")
		return
	}
	b: [1]u8
	if SSL_read(ssl, &b, 1) != 1 {
		testing.expect(t, false, "the server's byte never arrived")
		return
	}
	reused = SSL_session_reused(ssl) == 1
	got = SSL_get1_session(ssl)
	SSL_shutdown(ssl)
	return reused, got, true
}

// Two handshakes against one `server_context` at `version`, the second offering
// the first's session. A `no_ticket` client refuses tickets, as `openssl s_client
// -no_ticket` does. `mode`, when not nil, replaces the context's cache mode.
@(private = "file")
resume_twice :: proc(
	t: ^testing.T,
	version: c.long,
	no_ticket: bool,
	mode: Maybe(c.long),
) -> (
	cached: int,
	reused: bool,
	ok: bool,
) {
	f: Resume_Fixture
	if !resume_fixture(t, &f, version, 2) {
		return
	}
	defer resume_fixture_done(&f)
	if m, set := mode.?; set {
		ssl_ctx_set_session_cache_mode(f.srv.ctx.ptr, m)
	}
	if no_ticket {
		SSL_CTX_set_options(f.cctx.ptr, SSL_OP_NO_TICKET)
	}

	_, first, fok := resume_client(t, f.cctx.ptr, f.ep, nil)
	defer if first != nil {
		SSL_SESSION_free(first)
	}
	second: ^SSL_SESSION
	if fok {
		reused, second, ok = resume_client(t, f.cctx.ptr, f.ep, first)
	}
	if second != nil {
		SSL_SESSION_free(second)
	}
	// Every handshake the server counts has finished once its worker is gone.
	resume_fixture_stop(&f)
	return ssl_ctx_sess_number(f.srv.ctx.ptr), reused, ok
}

/*
A server context keeps no session of its own, and a client with a ticket still
resumes.

OpenSSL's server default caches the session of every TLS 1.2 full handshake that
gets no ticket, 20,480 to a context, so a client refusing tickets and never
coming back fills it. RFC 7858 §3.4 asks for resumption by RFC 5077 tickets,
which needs none of that state. The ticketed cases pin resumption; they would
cache nothing even in OpenSSL's default mode. The ticketless case pins the mode,
and its control is the same client against OpenSSL's default: its session is
cached and resumed, so the count of nothing is the mode and not a handshake that
never reached the cache.
*/
@(test)
test_the_server_keeps_no_session_and_clients_still_resume :: proc(t: ^testing.T) {
	for version in ([]c.long{TLS1_2_VERSION, TLS1_3_VERSION}) {
		cached, reused, ok := resume_twice(t, version, false, nil)
		if !ok {
			return
		}
		testing.expectf(t, cached == 0, "%x: the server context cached %d sessions", version, cached)
		testing.expectf(t, reused, "%x: the client did not resume its ticket", version)
	}

	cached, reused, ok := resume_twice(t, TLS1_2_VERSION, true, nil)
	if !ok {
		return
	}
	testing.expectf(t, cached == 0, "a ticketless TLS 1.2 client left %d sessions in the server context", cached)
	testing.expect(t, !reused, "a ticketless TLS 1.2 client resumed against a context with no cache")

	control, creused, cok := resume_twice(t, TLS1_2_VERSION, true, c.long(SSL_SESS_CACHE_SERVER))
	if cok {
		testing.expectf(t, control > 0 && creused, "OpenSSL's default cache mode held %d sessions, resumed: %v", control, creused)
	}
}

// The name of the key that sealed `s`'s ticket: the first 16 bytes of an
// OpenSSL ticket. Empty when the session carries none.
@(private = "file")
ticket_name :: proc(s: ^SSL_SESSION) -> (name: [TLSEXT_KEYNAME_LENGTH]u8, ok: bool) {
	if s == nil {
		return
	}
	tick: [^]u8
	n: c.size_t
	SSL_SESSION_get0_ticket(s, &tick, &n)
	if tick == nil || n < TLSEXT_KEYNAME_LENGTH {
		return
	}
	copy(name[:], tick[:TLSEXT_KEYNAME_LENGTH])
	return name, true
}

/*
A server context's ticket keys rotate (RFC 9325 §3.4), and a ticket resumes for
one interval past its key's retirement and not after.

The first ticket is sealed under the context's own key, which is the premise:
OpenSSL's built-in key would carry another name and never change. After one
interval the client still resumes on it and is handed a ticket under the new
key; after two more, the key that sealed that one is gone and the client does a
full handshake. The rotation is driven by the maintenance tick's entry point on
a clock moved ahead, as an idle listener's would be.
*/
@(test)
test_ticket_keys_rotate_and_old_tickets_stop_resuming :: proc(t: ^testing.T) {
	for version in ([]c.long{TLS1_2_VERSION, TLS1_3_VERSION}) {
		f: Resume_Fixture
		if !resume_fixture(t, &f, version, 4) {
			return
		}
		defer resume_fixture_done(&f)
		sctx, cctx, ep := f.srv.ctx, f.cctx, f.ep
		k := ticket_keys_of(sctx.ptr)
		if !testing.expect(t, k != nil, "the server context has no ticket keys of its own") {
			return
		}
		testing.expectf(
			t,
			SSL_CTX_get_timeout(sctx.ptr) == c.long(TICKET_KEY_INTERVAL / time.Second),
			"a ticket lasts %ds, not one key interval",
			SSL_CTX_get_timeout(sctx.ptr),
		)
		start := loop.moment_now()

		_, first, ok := resume_client(t, cctx.ptr, ep, nil)
		defer if first != nil {SSL_SESSION_free(first)}
		sealed, _ := ticket_key_name(sctx)
		name, has := ticket_name(first)
		testing.expectf(t, ok && has && name == sealed, "%x: the first ticket is not under the context's key", version)

		rotate_ticket_keys(sctx, loop.moment_add(start, TICKET_KEY_INTERVAL))
		renewed, _ := ticket_key_name(sctx)
		testing.expectf(t, renewed != sealed, "%x: the key did not rotate after an interval", version)
		reused, second, ok2 := resume_client(t, cctx.ptr, ep, first)
		defer if second != nil {SSL_SESSION_free(second)}
		testing.expectf(t, ok2 && reused, "%x: a ticket under the retired key did not resume", version)
		name, has = ticket_name(second)
		testing.expectf(t, has && name == renewed, "%x: resuming on the retired key brought no ticket under the new one", version)

		rotate_ticket_keys(sctx, loop.moment_add(start, 3 * TICKET_KEY_INTERVAL))
		resumed, expired, ok4 := resume_client(t, cctx.ptr, ep, second)
		defer if expired != nil {SSL_SESSION_free(expired)}
		testing.expectf(t, ok4 && !resumed, "%x: a ticket resumed two intervals after its key was retired", version)

		// No tick this time: the sealing key is made an interval old where it
		// is, and the handshake itself must retire it before sealing.
		sync.mutex_lock(&k.mu)
		k.current.born = loop.moment_add(loop.moment_now(), -TICKET_KEY_INTERVAL)
		stale := k.current.name
		sync.mutex_unlock(&k.mu)
		_, third, ok3 := resume_client(t, cctx.ptr, ep, nil)
		defer if third != nil {SSL_SESSION_free(third)}
		name, has = ticket_name(third)
		testing.expectf(t, ok3 && has && name != stale, "%x: a handshake sealed under a key past its interval", version)
	}
}

// When each key seals, opens and is erased, on a clock the test moves.
@(test)
test_ticket_keys_advance_on_their_interval :: proc(t: ^testing.T) {
	init()
	I :: TICKET_KEY_INTERVAL
	// The interval keeps the session timeout OpenSSL gives a server by default,
	// so rotating shortens no ticket's life.
	plain := SSL_CTX_new(TLS_server_method())
	if !testing.expect(t, plain != nil, "SSL_CTX_new failed") {
		return
	}
	testing.expectf(t, SSL_CTX_get_timeout(plain) == c.long(I / time.Second), "OpenSSL's default session timeout is %ds", SSL_CTX_get_timeout(plain))
	SSL_CTX_free(plain)
	t0 := loop.moment_now()
	k: Ticket_Keys
	advance_ticket_keys(&k, t0)
	testing.expect(t, k.current.live && !k.previous.live, "no sealing key was drawn")
	first := k.current

	advance_ticket_keys(&k, loop.moment_add(t0, I - 1))
	testing.expect(t, k.current.name == first.name, "the key rotated before its interval was up")

	// Retired by a tick that ran late: the key it retires still dies two
	// intervals after it was drawn, not two after the late tick.
	late :: I / 2
	advance_ticket_keys(&k, loop.moment_add(t0, I + late))
	testing.expect(t, k.current.live && k.current.name != first.name, "the key did not rotate at its interval")
	testing.expect(t, k.previous.live && k.previous.name == first.name, "the retired key cannot open its tickets")
	second := k.current

	advance_ticket_keys(&k, loop.moment_add(t0, 2 * I - 1))
	testing.expect(t, k.previous.live && k.previous.name == first.name, "the retired key was erased early")

	advance_ticket_keys(&k, loop.moment_add(t0, 2 * I))
	testing.expect(t, !k.previous.live && k.previous.name == {}, "a key outlived two intervals")
	testing.expect(t, k.current.name == second.name, "the sealing key rotated before its interval was up")

	// A listener left idle for longer than both lifetimes keeps neither.
	advance_ticket_keys(&k, loop.moment_add(t0, 10 * I))
	testing.expect(t, k.current.live && k.current.name != second.name, "an idle context kept sealing under an old key")
	testing.expect(t, !k.previous.live && k.previous.name == {}, "an idle context kept a key past two intervals")
}

/*
A context a reload displaced keeps no ticket key, however long a connection
keeps it alive: retiring it erases both keys and no handshake draws one again.
A handshake still running on it completes without a ticket, which is how OpenSSL
answers a callback that seals nothing, in TLS 1.2 and 1.3 alike.
*/
@(test)
test_retired_ticket_keys_are_erased_and_never_redrawn :: proc(t: ^testing.T) {
	for version in ([]c.long{TLS1_2_VERSION, TLS1_3_VERSION}) {
		f: Resume_Fixture
		if !resume_fixture(t, &f, version, 3) {
			return
		}
		defer resume_fixture_done(&f)
		sctx, cctx, ep := f.srv.ctx, f.cctx, f.ep
		k := ticket_keys_of(sctx.ptr)
		if !testing.expect(t, k != nil, "the server context has no ticket keys of its own") {
			return
		}

		_, first, ok := resume_client(t, cctx.ptr, ep, nil)
		defer if first != nil {SSL_SESSION_free(first)}
		testing.expectf(t, ok && first != nil, "%x: the first handshake failed", version)

		retire_ticket_keys(sctx)
		sync.mutex_lock(&k.mu)
		erased := !k.current.live && !k.previous.live && k.current.name == {} && k.previous.name == {}
		sync.mutex_unlock(&k.mu)
		testing.expectf(t, erased, "%x: retiring left a ticket key in memory", version)

		_, second, ok2 := resume_client(t, cctx.ptr, ep, nil)
		defer if second != nil {SSL_SESSION_free(second)}
		_, has := ticket_name(second)
		testing.expectf(t, ok2 && !has, "%x: a handshake on a retired context completed %v, got a ticket %v", version, ok2, has)

		reused, third, ok3 := resume_client(t, cctx.ptr, ep, first)
		defer if third != nil {SSL_SESSION_free(third)}
		testing.expectf(t, ok3 && !reused, "%x: a ticket resumed on a retired context", version)

		rotate_ticket_keys(sctx, loop.moment_add(loop.moment_now(), 10 * TICKET_KEY_INTERVAL))
		sync.mutex_lock(&k.mu)
		redrawn := k.current.live || k.previous.live
		sync.mutex_unlock(&k.mu)
		testing.expectf(t, !redrawn, "%x: a retired context drew a ticket key again", version)
	}
}

/*
Both ends of a handshaken connection release their record buffers when idle,
and a connection whose buffers were released still carries records both ways.

The mode is read from each live `SSL`, not from the context, since a context
bit that `SSL_new` did not copy would save nothing. Each round sends more than
one 16 KB record, so the buffers are reallocated at full size after the idle
gap the previous round left behind.
*/
@(test)
test_idle_connections_release_their_record_buffers :: proc(t: ^testing.T) {
	p, ok := make_pair(t)
	if !ok {
		return
	}
	defer destroy_pair(&p)

	testing.expect(t, ssl_get_mode(p.server.ssl) & SSL_MODE_RELEASE_BUFFERS != 0, "the server connection keeps its buffers")
	testing.expect(t, ssl_get_mode(p.client.ssl) & SSL_MODE_RELEASE_BUFFERS != 0, "the client connection keeps its buffers")

	SIZE :: 20_000
	out := make([]u8, SIZE)
	defer delete(out)
	back := make([]u8, SIZE)
	defer delete(back)
	for round in 0 ..< 3 {
		for i in 0 ..< SIZE {
			out[i] = u8(i + round)
		}
		from, to := p.client, p.server
		if round % 2 == 1 {
			from, to = p.server, p.client
		}
		n, werr := write(from, out)
		if !testing.expectf(t, werr == .None && n == SIZE, "round %d: wrote %d: %v", round, n, werr) {
			return
		}
		if rerr := read_full(to, back); !testing.expectf(t, rerr == .None, "round %d: read: %v", round, rerr) {
			return
		}
		testing.expectf(t, slice.equal(out, back), "round %d: the bytes did not come back intact", round)
	}
}

@(private = "file")
Hello_Capture :: struct {
	listener: net.TCP_Socket,
	hello:    [4096]u8,
	n:        int,
}

// Reads the first TLS record a client sends, its ClientHello, and hangs up.
@(private = "file")
capture_hello :: proc(c: ^Hello_Capture) {
	sock, _, err := net.accept_tcp(c.listener)
	if err != nil {
		return
	}
	defer net.close(sock)
	_ = net.set_option(sock, .Receive_Timeout, FIXTURE_TIMEOUT) // lint:allow discard: a failed timeout only lengthens a failing test
	for c.n < len(c.hello) {
		got, rerr := net.recv_tcp(sock, c.hello[c.n:])
		if rerr != nil || got == 0 {
			return
		}
		c.n += got
		// A record header is 5 bytes, its length in the last two.
		if c.n >= 5 && c.n >= 5 + (int(c.hello[3]) << 8 | int(c.hello[4])) {
			return
		}
	}
}

// Whether a ClientHello record carries the server_name extension (type 0,
// RFC 6066 section 3); `ok` false when the record does not parse that far.
@(private = "file")
has_server_name :: proc(record: []u8) -> (found, ok: bool) {
	u16_at :: proc(b: []u8, i: int) -> int {
		return int(b[i]) << 8 | int(b[i + 1])
	}
	// A ClientHello: handshake type 1 after the record header.
	if len(record) <= 5 || record[5] != 1 {
		return
	}
	// Record header 5, handshake header 4, version 2, random 32.
	i := 5 + 4 + 2 + 32
	if len(record) < i + 1 {
		return
	}
	i += 1 + int(record[i]) // session id
	if len(record) < i + 2 {
		return
	}
	i += 2 + u16_at(record, i) // cipher suites
	if len(record) < i + 1 {
		return
	}
	i += 1 + int(record[i]) // compression methods
	if len(record) < i + 2 {
		return
	}
	end := i + 2 + u16_at(record, i)
	i += 2
	if end > len(record) {
		return
	}
	for i + 4 <= end {
		if u16_at(record, i) == 0 {
			return true, true
		}
		i += 4 + u16_at(record, i + 2)
	}
	return false, i == end
}

// The ClientHello `client_connect` sends for `hostname`.
@(private = "file")
hello_for :: proc(t: ^testing.T, hostname: string) -> (hello: []u8, ok: bool) {
	listener, bound, listening := testkit.listen_loopback(t)
	if !listening {
		return nil, false
	}
	defer net.close(listener)
	cctx, cerr := client_context(false)
	if !testing.expectf(t, cerr == .None, "client_context: %v", cerr) {
		return nil, false
	}
	defer context_destroy(cctx)

	// So a dial that never arrives cannot hold the accept forever.
	if !testing.expect(t, net.set_option(listener, .Receive_Timeout, FIXTURE_TIMEOUT) == nil, "cannot bound the accept") {
		return nil, false
	}
	capture := new(Hello_Capture, context.temp_allocator)
	capture.listener = listener
	worker := thread.create_and_start_with_poly_data(capture, capture_hello)
	if !testing.expect(t, worker != nil, "no thread to capture the ClientHello") {
		return nil, false
	}
	sock, derr := net.dial_tcp_from_endpoint(bound)
	if !testing.expectf(t, derr == nil, "cannot dial: %v", derr) {
		thread.join(worker)
		thread.destroy(worker)
		return nil, false
	}
	_ = net.set_option(sock, .Receive_Timeout, FIXTURE_TIMEOUT) // lint:allow discard: a failed timeout only lengthens a failing test
	// The peer hangs up after the ClientHello, so the handshake fails; only
	// what was sent matters.
	if conn, err := client_connect(cctx, sock, hostname); err == .None {
		close(conn)
	} else {
		net.close(sock)
	}
	thread.join(worker)
	thread.destroy(worker)
	if !testing.expectf(t, capture.n > 5 && capture.hello[0] == 22, "%s: no ClientHello arrived (%d bytes)", hostname, capture.n) {
		return nil, false
	}
	return capture.hello[:capture.n], true
}

/*
RFC 6066 section 3: "Literal IPv4 and IPv6 addresses are not permitted in
"HostName"." A name goes out as SNI; an address does not, and is still checked
against the certificate's IP SAN.
*/
@(test)
test_an_address_is_sent_no_sni :: proc(t: ^testing.T) {
	Row :: struct {
		hostname: string,
		sni:      bool,
	}
	rows := []Row{{hostname = "localhost", sni = true}, {hostname = "127.0.0.1", sni = false}, {hostname = "::1", sni = false}}
	for row in rows {
		hello, ok := hello_for(t, row.hostname)
		if !ok {
			continue
		}
		sent, parsed := has_server_name(hello)
		if !testing.expectf(t, parsed, "%s: the ClientHello does not parse", row.hostname) {
			continue
		}
		testing.expectf(t, sent == row.sni, "%s: server_name sent %v, want %v", row.hostname, sent, row.sni)
		// And the control's extension is the name itself.
		if row.sni {
			testing.expectf(t, bytes.contains(hello, transmute([]u8)row.hostname), "%s: server_name sent without the name", row.hostname)
		}
	}
	free_all(context.temp_allocator)
}

// The certificate carries IP:127.0.0.1 (`ELODIN_SAN`): an address is still
// verified, and one the certificate does not carry is refused.
@(test)
test_an_address_is_still_verified_against_the_certificate :: proc(t: ^testing.T) {
	right, ran := verified_handshake(t, "127.0.0.1")
	if !ran {
		return
	}
	testing.expect_value(t, right, Error.None)
	wrong, ran2 := verified_handshake(t, "127.0.0.2")
	if !ran2 {
		return
	}
	testing.expectf(t, wrong != .None, "a certificate without 127.0.0.2 was accepted for it")
}

// A context with no room for its wrapper is refused, at either end, rather than
// written through nil.
@(test)
test_a_context_without_room_is_not_built :: proc(t: ^testing.T) {
	client, cerr := client_context(false, allocator = mem.nil_allocator())
	testing.expectf(t, client == nil && cerr == .Out_Of_Memory, "client_context with no room: %v, %v", client, cerr)

	cert, key, have := ensure_certs()
	if !testing.expect(t, have, "no certificate available and openssl could not make one") {
		return
	}
	server, serr := server_context(cert, key, allocator = mem.nil_allocator())
	testing.expectf(t, server == nil && serr == .Out_Of_Memory, "server_context with no room: %v, %v", server, serr)
}

// A session with no room for its wrapper is refused, at either end, rather than
// written through nil, and its `SSL` is released.
@(test)
test_a_session_without_room_is_not_built :: proc(t: ^testing.T) {
	cctx, cerr := client_context(false)
	if !testing.expectf(t, cerr == .None, "client_context: %v", cerr) {
		return
	}
	defer context_destroy(cctx)
	cert, key, have := ensure_certs()
	if !testing.expect(t, have, "no certificate available and openssl could not make one") {
		return
	}
	sctx, serr := server_context(cert, key)
	if !testing.expectf(t, serr == .None, "server_context: %v", serr) {
		return
	}
	defer context_destroy(sctx)
	fd, sockerr := linux.socket(.INET, .STREAM, {.CLOEXEC}, .TCP)
	if !testing.expectf(t, sockerr == .NONE, "socket: %v", sockerr) {
		return
	}
	socket := net.TCP_Socket(fd)
	defer net.close(socket)

	client, err := client_connect(cctx, socket, "", mem.nil_allocator())
	testing.expectf(t, client == nil && err == .Out_Of_Memory, "client_connect with no room: %v, %v", client, err)

	session, perr := server_session(sctx, socket)
	if !testing.expectf(t, perr == .None, "server_session: %v", perr) {
		return
	}
	server, herr := server_handshake(session, mem.nil_allocator())
	testing.expectf(t, server == nil && herr == .Out_Of_Memory, "server_handshake with no room: %v, %v", server, herr)
}

// A context with no scratch room for its ALPN list or file names is refused, at
// either end, rather than encoded into nil or loaded from no file.
@(test)
test_a_context_without_scratch_room_is_not_built :: proc(t: ^testing.T) {
	cert, key, have := ensure_certs()
	if !testing.expect(t, have, "no certificate available and openssl could not make one") {
		return
	}
	alpn, ca, server: ^Context
	aerr, cerr, serr: Error
	{
		// Only around the calls: the assertions below format their messages in
		// the temp allocator.
		f := testkit.Fail_Nth{fail_at = 1, fail_for = max(int)}
		context.temp_allocator = testkit.fail_nth(&f)
		alpn, aerr = client_context(false, alpn = []string{"h2", "http/1.1"})
		ca, cerr = client_context(true, ca_file = cert)
		server, serr = server_context(cert, key)
	}
	defer context_destroy(alpn)
	defer context_destroy(ca)
	defer context_destroy(server)
	testing.expectf(t, alpn == nil && aerr == .Out_Of_Memory, "client_context with no scratch for its ALPN list: %v, %v", alpn, aerr)
	testing.expectf(t, ca == nil && cerr == .Out_Of_Memory, "client_context with no scratch for ca_file: %v, %v", ca, cerr)
	testing.expectf(t, server == nil && serr == .Out_Of_Memory, "server_context with no scratch for its file names: %v, %v", server, serr)
}

@(private = "file")
NOT_ON_THE_CERTIFICATE :: "not-on-the-certificate.example"

// A verified client with no scratch room for the name it checks refuses the
// session. `SSL_set1_host` given nil checks no name at all, so a session that
// went ahead would accept a certificate for any name its CA vouches for.
@(test)
test_a_name_without_scratch_room_is_not_left_unchecked :: proc(t: ^testing.T) {
	checked, ran := verified_handshake(t, NOT_ON_THE_CERTIFICATE)
	if !ran {
		return
	}
	testing.expectf(t, checked != .None, "a certificate without %s was accepted for it", NOT_ON_THE_CERTIFICATE)
	unchecked, ran2 := verified_handshake(t, NOT_ON_THE_CERTIFICATE, refuse_client_scratch = true)
	if !ran2 {
		return
	}
	testing.expect_value(t, unchecked, Error.Out_Of_Memory)
}
