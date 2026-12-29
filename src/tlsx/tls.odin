package tlsx

import "core:c"
import "core:c/libc"
import "core:fmt"
import "core:mem"
import "core:net"
import "core:os"
import "core:strings"
import "core:sync"
import "core:sys/linux"
import "core:sys/posix"
import "core:time"
import "elodin:loop"
import "elodin:netx"

Error :: enum u8 {
	None,
	Context_Failed,
	Certificate_Failed,
	Handshake_Failed,
	Verify_Failed,
	Closed,
	Timeout,
	IO_Error,
	Alpn_Failed,
	// The host's OpenSSL policy leaves no version and suite this server will
	// use; see `hold_to_floor`.
	No_Suite,
	// An allocator had no room for the context, the session or their scratch.
	Out_Of_Memory,
}

Context :: struct {
	ptr:       ^SSL_CTX,
	is_server: bool,
	// Whether the peer certificate is checked. Recorded because OpenSSL still
	// reports a verification result when verification is switched off, and
	// acting on it would reject every self-signed peer we were told to accept.
	verify:    bool,
	/*
	The certificate and key this context serves, for callers that have to sign
	something with them - see `sign.odin`.

	Borrowed from `ptr` and empty on a client context, which has no certificate
	of its own. A caller that needs one for longer than it holds this context
	takes its own references with `signer_retain`.
	*/
	signer:    Signer,
	// Kept so the matching free uses the allocator the caller supplied.
	allocator: mem.Allocator,
}

/*
One TLS session.

A connection may be driven by two threads at once - a shared HTTP/2 upstream is
read on the loop that dialled it while queries on every other loop write to it -
and OpenSSL does not allow that: one `SSL` object belongs to one thread at a
time. `mu` is what makes it so.

The lock is never held across a wait. The socket is put into non-blocking mode
before the handshake, so a call into OpenSSL either makes progress or
asks to be retried, and the waiting happens in `wait_ready` with the lock released.
Holding it across a blocking read instead would park every writer behind a
reader sitting on a quiet connection, which on the DoH server is a ten-second
wait by default - trading a rare race for a constant stall.
*/
Conn :: struct {
	ssl:        ^SSL,
	socket:     net.TCP_Socket,
	allocator:  mem.Allocator,
	mu:         sync.Mutex,
	/*
	How long to wait for the socket, in nanoseconds; zero waits forever.

	Carried over from the SO_RCVTIMEO and SO_SNDTIMEO the caller set before the
	handshake, which stop applying once the socket goes non-blocking. Read and
	written atomically because `set_timeouts` may change them while the reader
	thread is using them.
	*/
	read_timeout_ns:  i64,
	write_timeout_ns: i64,
	/*
	How many threads are inside an OpenSSL call on this connection, and the
	highest that count ever reached.

	Only test builds maintain these - `ssl_enter` and `ssl_leave` compile to
	nothing otherwise - but the fields themselves are unconditional because
	`when` is not allowed in a struct body. Two integers per connection is not
	worth an awkward layout to avoid.

	They exist because the property this package owes OpenSSL, that one `SSL`
	is never driven by two threads at once, has no other observable symptom
	until the session quietly comes apart. `tlsx_test` asserts the peak never
	passes one.
	*/
	ssl_active: int,
	ssl_peak:   int,
}

// Bracket every call into OpenSSL on `conn`, so a test can see whether two
// threads were ever inside one at the same time. Compiled away outside tests.
@(private)
ssl_enter :: proc(conn: ^Conn) {
	when ODIN_TEST {
		active := sync.atomic_add(&conn.ssl_active, 1) + 1
		for {
			peak := sync.atomic_load(&conn.ssl_peak)
			if active <= peak {
				break
			}
			if _, swapped := sync.atomic_compare_exchange_strong(&conn.ssl_peak, peak, active); swapped {
				break
			}
		}
	}
}

@(private)
ssl_leave :: proc(conn: ^Conn) {
	when ODIN_TEST {
		sync.atomic_sub(&conn.ssl_active, 1)
	}
}

/*
Whether this binary carries its own OpenSSL, linked statically against musl
(`scripts/build-static.sh` sets it). Such a build does not read the host's
`openssl.cnf`: that file is written for the host's OpenSSL, and one this library
rejects - openSUSE's names a vendor-patched EVP property - fails OpenSSL's
one-time initialisation, and with it a context another thread creates at the
same moment.
*/
STATIC :: #config(ELODIN_STATIC, false)

// What `--version` puts after a static build's OpenSSL version, and what tells
// the integration suite which build it is driving.
STATIC_LABEL :: "static"

@(private)
INIT_FLAGS :: OPENSSL_INIT_LOAD_SSL_STRINGS | OPENSSL_INIT_LOAD_CRYPTO_STRINGS | (OPENSSL_INIT_NO_LOAD_CONFIG when STATIC else 0)

@(private)
init_once: sync.Once

// OpenSSL's reason, when its initialisation failed; `init_problem_len` 0 otherwise.
@(private)
init_problem_buf: [256]u8
@(private)
init_problem_len: int

@(private)
do_init :: proc() {
	if OPENSSL_init_ssl(INIT_FLAGS, nil) != 1 {
		// The first error is the cause; the rest are the layers that reported it.
		init_problem_len = copy(init_problem_buf[:], last_error(context.temp_allocator))
		// An empty copy would read as success: the start-up failed either way.
		if init_problem_len == 0 {
			init_problem_len = copy(init_problem_buf[:], "OpenSSL did not start, and no room was left to say why")
		}
		ERR_clear_error()
	}
	alpn_ex_index = CRYPTO_get_ex_new_index(CRYPTO_EX_INDEX_SSL_CTX, 0, nil, nil, nil, alpn_ex_free)
	tickets_ex_index = CRYPTO_get_ex_new_index(CRYPTO_EX_INDEX_SSL_CTX, 0, nil, nil, nil, tickets_ex_free)
}

/*
Initialise OpenSSL, once. Safe to call from any thread and any number of times.
`main` calls it before it starts a thread or reaches libcrypto any other way,
since libcrypto initialises itself with the host's configuration otherwise.

`problem` is OpenSSL's reason when initialisation failed - for a dynamic build,
the host's `openssl.cnf` refused - and "" when it succeeded. It is the same on
every call, and stays valid for the life of the process.
*/
init :: proc() -> (problem: string) {
	sync.once_do(&init_once, do_init)
	return string(init_problem_buf[:init_problem_len])
}

// The OpenSSL this binary runs with, as OpenSSL names itself.
openssl_version :: proc() -> string {
	return string(OpenSSL_version(OPENSSL_VERSION))
}

// The last OpenSSL error as text. Always call while the error is fresh; OpenSSL
// keeps errors on a per-thread queue.
last_error :: proc(allocator := context.allocator) -> string {
	code := ERR_get_error()
	if code == 0 {
		return strings.clone("no OpenSSL error recorded", allocator)
	}
	buf: [256]u8
	ERR_error_string_n(code, raw_data(buf[:]), len(buf))
	n := 0
	for n < len(buf) && buf[n] != 0 {
		n += 1
	}
	return strings.clone(string(buf[:n]), allocator)
}

/*
The errno behind the last handshake this thread gave up on, or `.NONE` when the
failure was OpenSSL's own.

A peer that resets or hangs up mid-handshake leaves the OpenSSL error queue
empty - nothing about the protocol went wrong - so `last_error` has nothing to
report and the operator is told only that the handshake failed. The errno is
the whole of the diagnosis in that case, and it is gone by the time the caller
logs, so it is recorded here as the handshake fails. Per thread, for the same
reason OpenSSL keeps its queue that way.
*/
@(private)
@(thread_local)
last_handshake_errno: posix.Errno

/*
Per fiber on a loop thread, where many handshakes take turns: one that fails and
parks before its caller logs would otherwise have its errno replaced by whichever
handshake failed next on the same thread.
*/
@(private, init)
register_handshake_errno :: proc "contextless" () {
	context = {}
	loop.register_local(
		proc "contextless" () -> rawptr {return &last_handshake_errno},
		size_of(last_handshake_errno),
	)
}

/*
Classify a handshake that did not complete for any reason but a would-block,
which `handshake_loop` waits out itself.

`SSL_get_error` has to be read before anything else touches the session, and
errno before anything else makes a system call, so the caller takes both in that
order, right where the failure happened, and passes them in. A syscall-level
error is the transport giving up rather than the peer refusing us. Telling those
apart is what lets a caller log the difference between "the upstream hung up on
us" and "the certificate did not check out".
*/
@(private)
classify_handshake :: proc(code: c.int, saved: posix.Errno) -> Error {
	last_handshake_errno = .NONE

	switch code {
	case SSL_ERROR_ZERO_RETURN:
		return .Closed
	case SSL_ERROR_SYSCALL:
		// errno zero here means the peer went away without a word: an EOF where
		// a handshake message was due.
		last_handshake_errno = saved
		return .Closed
	}
	return .Handshake_Failed
}

/*
Whether every name can be put on the wire as written.

The length prefix is one byte, so a longer name would be announced as its own
length modulo 256 and a different protocol would go out than the one that was
configured. An empty name has no encoding at all - and on the server side it
would also read as the terminator that ends `alpn_select`'s walk, cutting the
preference list short at whatever came before it.
*/
@(private)
alpn_encodable :: proc(protocols: []string) -> bool {
	for p in protocols {
		if len(p) == 0 || len(p) > 255 {
			return false
		}
	}
	return true
}

/*
Encode ALPN protocol names into OpenSSL's wire format at the front of `dst`:
each name prefixed by its one-byte length, all concatenated. Returns how many
bytes were written. `dst` must have room for them; see `alpn_wire_size`.

Every name must be one `alpn_encodable` accepts, which every caller checks
first. Without that check this silently produces something other than what it
was given: a name past 255 bytes is announced as its length modulo 256, and an
empty one writes a zero into the middle of the list, which on the server side
is the terminator `alpn_select` stops its walk at.
*/
@(private)
encode_alpn_into :: proc(dst: []u8, protocols: []string) -> int {
	n := 0
	for p in protocols {
		dst[n] = u8(len(p))
		n += 1
		copy(dst[n:], transmute([]u8)p)
		n += len(p)
	}
	return n
}

@(private)
alpn_wire_size :: proc(protocols: []string) -> int {
	total := 0
	for p in protocols {
		total += 1 + len(p)
	}
	return total
}

// The same encoding into a fresh buffer, for the client side, where OpenSSL
// copies the list for itself and no terminator is wanted. Same precondition:
// the caller has already put the names past `alpn_encodable`.
// Nil when `allocator` has no room.
@(private)
encode_alpn :: proc(protocols: []string, allocator := context.allocator) -> []u8 {
	total := alpn_wire_size(protocols)
	if total == 0 {
		return nil
	}
	out, err := make([]u8, total, allocator)
	if err != nil {
		return nil
	}
	encode_alpn_into(out, protocols)
	return out
}

/*
Where a server context's ALPN preference list lives, and what releases it.

The list has to outlive the `Context` that installed it. OpenSSL keeps the bare
pointer on the `SSL_CTX` and `alpn_select` dereferences it on every handshake,
while a certificate reload frees the `Context` the moment a replacement is in
the listener's slot. The `SSL_CTX` survives that - it is reference counted, and
every accepted connection holds one from `SSL_new` until it closes - so the
buffer is handed to the `SSL_CTX` as well, through ex_data, and dies with the
last reference rather than with the wrapper.

Owning it any other way is wrong across a reload: a peer that connects and then
stalls before its ClientHello decides when `alpn_select` runs, because the
handshake is deliberately outside the reload's lock. Freeing with the `Context`
would let a stalled handshake read the list back out of reclaimed memory - and
OpenSSL copies whatever the callback names straight into the ServerHello.

It is libc memory rather than Odin's because the free runs inside `SSL_CTX_free`
on whichever thread drops the last reference, with no Odin context to reach an
allocator through.
*/
@(private)
alpn_ex_index: c.int = -1

@(private)
alpn_ex_free :: proc "c" (parent: rawptr, ptr: rawptr, ad: rawptr, idx: c.int, argl: c.long, argp: rawptr) {
	// OpenSSL calls every registered index's free function for every SSL_CTX it
	// frees, so a context that never installed a list arrives here with nil.
	libc.free(ptr)
}

/*
Encode `protocols` and give the result to `ptr` to own.

The ex_data is attached before the callback is installed, so there is no moment
where the `SSL_CTX` names a buffer nothing will free.
*/
@(private)
install_alpn :: proc(ptr: ^SSL_CTX, protocols: []string) -> Error {
	// -1 means `CRYPTO_get_ex_new_index` failed during `init`, which leaves no
	// way to tie the buffer to the context; refusing beats installing a list
	// that dies with the `Context` rather than the `SSL_CTX`.
	if alpn_ex_index < 0 || !alpn_encodable(protocols) {
		return .Alpn_Failed
	}
	// One byte more than the names need: the trailing zero is what ends the
	// walk in `alpn_select`.
	total := alpn_wire_size(protocols) + 1
	raw := libc.malloc(libc.size_t(total))
	if raw == nil {
		return .Alpn_Failed
	}
	wire := mem.byte_slice(raw, total)
	wire[encode_alpn_into(wire, protocols)] = 0
	if SSL_CTX_set_ex_data(ptr, alpn_ex_index, raw) != 1 {
		libc.free(raw)
		return .Alpn_Failed
	}
	SSL_CTX_set_alpn_select_cb(ptr, alpn_select, raw)
	return .None
}

/*
Where `client_context` reads the system trust store from: OpenSSL's built-in
bundle file and certificate directory, or what `SSL_CERT_FILE` and
`SSL_CERT_DIR` name instead. The directory variable is a colon-separated list,
returned split. The slice, and what is read from the environment, are allocated
with `allocator`.
*/
default_ca_locations :: proc(allocator := context.allocator) -> []string {
	out := make([dynamic]string, allocator)
	file := os.get_env(string(X509_get_default_cert_file_env()), allocator)
	append(&out, file if file != "" else string(X509_get_default_cert_file()))
	dirs := os.get_env(string(X509_get_default_cert_dir_env()), allocator)
	if dirs == "" {
		append(&out, string(X509_get_default_cert_dir()))
	} else {
		for dir in strings.split_iterator(&dirs, ":") {
			if dir != "" {
				append(&out, dir)
			}
		}
	}
	return out[:]
}

/*
Create a client context.

`verify` turns on full chain and hostname verification against the system trust
store (or `ca_file` when given). Turning it off is only sensible when pinning to
an upstream by IP with a self-signed certificate. `Context_Failed` when OpenSSL
refuses a setting, `Out_Of_Memory` when `allocator` has no room for the context or
the temp allocator none for `ca_file` or the ALPN list.
*/
client_context :: proc(
	verify: bool,
	ca_file: string = "",
	alpn: []string = nil,
	allocator := context.allocator,
) -> (
	ctx: ^Context,
	err: Error,
) {
	ptr, perr := new_ssl_ctx(server = false)
	if perr != .None {
		return nil, perr
	}
	ok := false
	defer if !ok {
		SSL_CTX_free(ptr)
	}

	if verify {
		loaded: c.int
		if ca_file != "" {
			cpath, cerr := strings.clone_to_cstring(ca_file, context.temp_allocator)
			if cerr != nil {
				return nil, .Out_Of_Memory
			}
			loaded = SSL_CTX_load_verify_locations(ptr, cpath, nil)
		} else {
			loaded = SSL_CTX_set_default_verify_paths(ptr)
		}
		if loaded != 1 {
			return nil, .Certificate_Failed
		}
		SSL_CTX_set_verify(ptr, SSL_VERIFY_PEER, nil)
	} else {
		SSL_CTX_set_verify(ptr, SSL_VERIFY_NONE, nil)
	}

	if len(alpn) > 0 {
		if aerr := offer_alpn(ptr, alpn); aerr != .None {
			return nil, aerr
		}
	}

	ctx = new(Context, allocator)
	if ctx == nil {
		return nil, .Out_Of_Memory
	}
	ok = true
	ctx.ptr = ptr
	ctx.allocator = allocator
	ctx.verify = verify
	return ctx, .None
}

// Offer `alpn` from a client context: `Alpn_Failed` where the list cannot be
// encoded or OpenSSL refuses it, `Out_Of_Memory` where the temp allocator has no
// room to encode it.
@(private)
offer_alpn :: proc(ptr: ^SSL_CTX, alpn: []string) -> Error {
	if !alpn_encodable(alpn) {
		return .Alpn_Failed
	}
	wire := encode_alpn(alpn, context.temp_allocator)
	if wire == nil {
		return .Out_Of_Memory
	}
	if SSL_CTX_set_alpn_protos(ptr, raw_data(wire), c.uint(len(wire))) != 0 {
		return .Alpn_Failed
	}
	return .None
}

/*
A fresh `SSL_CTX` for either end, held to `hold_to_floor`, or the reason there
is none. A server picks the suite by its own order and offers the groups of
`GROUP_LISTS`, neither end renegotiates, and an idle connection hands its record
buffers back.
*/
@(private)
new_ssl_ctx :: proc(server: bool) -> (^SSL_CTX, Error) {
	init()
	ptr := SSL_CTX_new(TLS_server_method() if server else TLS_client_method())
	if ptr == nil {
		return nil, .Context_Failed
	}
	if err := hold_to_floor(ptr); err != .None {
		SSL_CTX_free(ptr)
		return nil, err
	}
	if err := order_tls13(ptr); err != .None {
		SSL_CTX_free(ptr)
		return nil, err
	}
	/*
	RFC 9113 9.2.1: "A deployment of HTTP/2 over TLS 1.2 MUST disable
	renegotiation". Set on every context, the server's as well as the
	client's: a client ignores a HelloRequest, answering it with a
	no_renegotiation alert, and a server refuses a client's ClientHello rather
	than relying on OpenSSL's default. Nothing elodin speaks needs one.
	*/
	SSL_CTX_set_options(ptr, SSL_OP_NO_RENEGOTIATION)
	if server {
		// RFC 9325 section 4.2 asks a server to prefer the suites above; a
		// client that puts ChaCha20 first, as one without AES instructions
		// does, keeps it.
		SSL_CTX_set_options(ptr, SSL_OP_CIPHER_SERVER_PREFERENCE | SSL_OP_PRIORITIZE_CHACHA)
		if !set_groups(ptr) {
			SSL_CTX_free(ptr)
			return nil, .Context_Failed
		}
	}
	/*
	Without the mode OpenSSL keeps its record buffers, ~17 KB each, for the
	connection's whole life; with it a buffer is freed once empty and
	reallocated when the next record arrives or is sent. Measured on 1,000 idle
	DoT and DoH/2 connections it saves ~20 KB each (#595). Per-query CPU is
	unchanged on TCP, UDP, DoT and DoH/1.1; DoH/2 reads 1 µs slower (17 to 18),
	the bench's resolution, in every round. dnsdist (its `releaseBuffers`
	default), nginx and HAProxy set it too; Unbound does not. Pooled upstream
	connections sit idle too, so the client sets it as well.
	*/
	ssl_ctx_set_mode(ptr, SSL_MODE_RELEASE_BUFFERS)
	return ptr, .None
}

/*
The key-exchange groups a server offers, as `SSL_CTX_set1_groups_list` reads
them: tried in order, and the first OpenSSL accepts is the context's. Each holds
only the groups RFC 8446 section 9.1 asks of every TLS 1.3 implementation,
secp256r1 (MUST) and X25519 (SHOULD), and the X25519MLKEM768 hybrid where
OpenSSL has it; none costs a server much over X25519 to answer. OpenSSL's own
list also has X448, secp384r1, secp521r1 and the finite-field groups, and a
client naming only `ffdhe3072` makes each handshake cost the server about three
times what X25519 does (#800). A client offering none of these is refused
with handshake_failure (RFC 8446 section 4.1.1); one offering one of them
without a key share for it gets a HelloRetryRequest (section 4.1.4).

The first is OpenSSL 3.5's own default with its expensive tuples dropped: `/`
ends a tuple, the server taking the first tuple the client shares a group with
and, within it, a group the client sent a key share for. OpenSSL before 3.5
parses no `/` and takes the second, or the third when its providers lack X25519
(FIPS). No list skips a group with `?`: OpenSSL 3.3 reads `?` but not `/`,
and would take the first list as secp256r1 alone rather than refuse it.

A host policy's `Groups` (openssl.cnf) is replaced, not narrowed: OpenSSL has
no call that reads a context's list back.

A client keeps OpenSSL's list. Over TLS 1.2 its groups also bound the curve of
the server's certificate (RFC 8422 section 4), so this list would refuse an
upstream or list host serving a P-384 key, and what it costs to reach one is
the operator's choice, not a client's.
*/
@(private)
GROUP_LISTS :: [?]cstring{"X25519MLKEM768/X25519:secp256r1", "X25519:secp256r1", "secp256r1"}

// Gives `ptr` the first of `GROUP_LISTS` OpenSSL accepts; false when it takes
// none.
@(private = "file")
set_groups :: proc(ptr: ^SSL_CTX) -> bool {
	for list in GROUP_LISTS {
		if ssl_ctx_set1_groups_list(ptr, list) {
			// A list refused before this one left its parse error queued,
			// which `last_error` would report for some later failure.
			ERR_clear_error()
			return true
		}
	}
	return false
}

/*
Hold a context to TLS 1.2 or later and, over TLS 1.2, to `TLS12_CIPHERS`, only
ever narrowing what it already allows: a host policy stricter than either (a
dynamic build's `openssl.cnf`, with `MinProtocol` or `CipherString`) stays as
strict. A policy that leaves none of the suites leaves TLS 1.3 alone.

A context left able to speak nothing - no TLS 1.2 suite of ours between its
floor and ceiling, and no TLS 1.3 suite below its ceiling - is `No_Suite`, so it
is refused where it is built rather than every handshake failing later. Read
before any certificate is loaded: a policy whose only suites need a key the
certificate does not have still fails at the handshake.
`Context_Failed` when OpenSSL refuses a setting.
*/
@(private)
hold_to_floor :: proc(ptr: ^SSL_CTX) -> Error {
	if ssl_ctx_get_min_proto_version(ptr) < TLS1_2_VERSION && !ssl_ctx_set_min_proto_version(ptr, TLS1_2_VERSION) {
		return .Context_Failed
	}
	allowed := SSL_CTX_get_ciphers(ptr)
	kept: [len(TLS12_CIPHERS) + 1]u8
	n := 0
	names := TLS12_CIPHERS
	for name in strings.split_iterator(&names, ":") {
		if cipher_listed(allowed, name) {
			fits := join_name(kept[:], &n, name)
			assert(fits, "`kept` holds every name of `TLS12_CIPHERS` and its NUL")
		}
	}
	// 0 is no ceiling.
	ceiling := ssl_ctx_get_max_proto_version(ptr)
	below := proc(ceiling, version: c.long) -> bool {
		return ceiling != 0 && ceiling < version
	}
	tls12 := n > 0 && ssl_ctx_get_min_proto_version(ptr) <= TLS1_2_VERSION && !below(ceiling, TLS1_2_VERSION)
	tls13 := !below(ceiling, TLS1_3_VERSION) && lists_tls13(allowed)
	if !tls12 && !tls13 {
		return .No_Suite
	}
	if n == 0 {
		return .None if ssl_ctx_set_min_proto_version(ptr, TLS1_3_VERSION) else .Context_Failed
	}
	return .None if SSL_CTX_set_cipher_list(ptr, cstring(&kept[0])) == 1 else .Context_Failed
}

// Whether `stack`, a context's cipher list, holds any TLS 1.3 suite.
@(private = "file")
lists_tls13 :: proc(stack: ^OPENSSL_STACK) -> bool {
	if stack == nil {
		return false
	}
	for i in 0 ..< OPENSSL_sk_num(stack) {
		if is_tls13_name(cipher_name(stack, i)) {
			return true
		}
	}
	return false
}

// OpenSSL names its TLS 1.3 suites by their RFC 8446 names, and only those
// start so.
@(private = "file")
is_tls13_name :: proc(name: string) -> bool {
	return strings.has_prefix(name, "TLS_")
}

/*
Put the TLS 1.3 suites a context allows in `TLS13_FIRST`'s order, then any
others it allows in their own, so a server picking by its order (`new_ssl_ctx`)
lands on AES-128-GCM as it does over TLS 1.2. Only reorders: a suite the
context does not allow, a host policy's `Ciphersuites` having left it out,
stays out. Nothing to do for a context with no TLS 1.3.
*/
@(private)
order_tls13 :: proc(ptr: ^SSL_CTX) -> Error {
	allowed := SSL_CTX_get_ciphers(ptr)
	// Room for every TLS 1.3 suite OpenSSL has and its separators.
	order: [256]u8
	n := 0
	names := TLS13_FIRST
	for name in strings.split_iterator(&names, ":") {
		if cipher_listed(allowed, name) && !join_name(order[:], &n, name) {
			return .Context_Failed
		}
	}
	if allowed != nil {
		for i in 0 ..< OPENSSL_sk_num(allowed) {
			name := cipher_name(allowed, i)
			if !is_tls13_name(name) || strings.contains(TLS13_FIRST, name) {
				continue
			}
			if !join_name(order[:], &n, name) {
				return .Context_Failed
			}
		}
	}
	if n == 0 {
		return .None
	}
	return .None if SSL_CTX_set_ciphersuites(ptr, cstring(&order[0])) == 1 else .Context_Failed
}

// Whether `stack`, a context's cipher list, holds the suite named `name`.
@(private = "file")
cipher_listed :: proc(stack: ^OPENSSL_STACK, name: string) -> bool {
	if stack == nil {
		return false
	}
	for i in 0 ..< OPENSSL_sk_num(stack) {
		if cipher_name(stack, i) == name {
			return true
		}
	}
	return false
}

// The name of the `i`th suite in `stack`, a context's cipher list.
@(private = "file")
cipher_name :: proc(stack: ^OPENSSL_STACK, i: c.int) -> string {
	return string(SSL_CIPHER_get_name((^SSL_CIPHER)(OPENSSL_sk_value(stack, i))))
}

/*
Append `name` to the colon-separated list in `buf[:n^]`, leaving a zero byte
after it for OpenSSL to read the list as a C string; false, with nothing
written, when that would not fit.
*/
@(private = "file")
join_name :: proc(buf: []u8, n: ^int, name: string) -> bool {
	if n^ + len(name) + 1 >= len(buf) {
		return false
	}
	if n^ > 0 {
		buf[n^] = ':'
		n^ += 1
	}
	n^ += copy(buf[n^:], name)
	return true
}

// The TLS 1.3 suites first in a context's order; see `order_tls13`.
@(private)
TLS13_FIRST :: "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256"

// Why a `No_Suite` context is refused, as `describe_error` says it.
@(private)
NO_SUITE_REASON :: "the host's OpenSSL policy (openssl.cnf) leaves no TLS this server will speak: none of its TLS 1.2 suites (ECDHE with AES-GCM or ChaCha20-Poly1305) within the version bounds, and no TLS 1.3 suite"

/*
The TLS 1.2 suites either end offers: ECDHE key exchange and an AEAD cipher,
RFC 9325 section 4.2's four in its order and then ChaCha20-Poly1305. No static
RSA, which gives no forward secrecy (RFC 9325 section 4.1), and no CBC, which
RFC 9113 Appendix A forbids for HTTP/2 and RFC 8310 section 9 holds DoT to BCP
195 for. TLS 1.3's suites are all of that shape already; `order_tls13` orders
them.
*/
@(private)
TLS12_CIPHERS :: "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:" +
	"ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:" +
	"ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305"

/*
Pick a protocol, server preference first.

`arg` points at our length-prefixed preference list, most preferred first, with
a trailing zero byte marking the end. It belongs to the `SSL_CTX` this handshake
holds a reference to (see `alpn_ex_index`), so it is still there however long
the peer takes to send its ClientHello. Choosing by *our* order rather than the
client's is what RFC 7301 recommends and is what lets a browser that offers
"h2, http/1.1" be answered with h2.
*/
@(private)
alpn_select :: proc "c" (
	ssl: ^SSL,
	out: ^[^]u8,
	outlen: ^u8,
	input: [^]u8,
	inlen: c.uint,
	arg: rawptr,
) -> c.int {
	wanted := ([^]u8)(arg)
	if wanted == nil {
		return SSL_TLSEXT_ERR_NOACK
	}

	w: u32 = 0
	for wanted[w] != 0 {
		want_len := u32(wanted[w])
		i: u32 = 0
		for i < u32(inlen) {
			plen := u32(input[i])
			if i + 1 + plen > u32(inlen) {
				break
			}
			if plen == want_len {
				same := true
				for k in 0 ..< plen {
					if input[i + 1 + k] != wanted[w + 1 + k] {
						same = false
						break
					}
				}
				if same {
					out^ = wanted[w + 1:]
					outlen^ = u8(want_len)
					return SSL_TLSEXT_ERR_OK
				}
			}
			i += 1 + plen
		}
		w += 1 + want_len
	}
	// Nothing in common. Failing here is better than answering HTTP/1.1 to a
	// client that will only ever send HTTP/2 frames.
	return SSL_TLSEXT_ERR_ALERT_FATAL
}

/*
Create a server context from a PEM certificate chain and private key.

`alpn_protocols` lists what the server will speak, most preferred first. A
client offering none of them gets a fatal alert rather than a mismatched
connection. `Out_Of_Memory` when `allocator` has no room for the context or
the temp allocator none for the file names.
*/
server_context :: proc(
	cert_file, key_file: string,
	alpn_protocols: []string = nil,
	allocator := context.allocator,
) -> (
	ctx: ^Context,
	err: Error,
) {
	ptr, perr := new_ssl_ctx(server = true)
	if perr != .None {
		return nil, perr
	}
	ok := false
	defer if !ok {
		SSL_CTX_free(ptr)
	}
	/*
	No server-side session cache: resumption is by ticket alone.

	OpenSSL's server default caches the session of every TLS 1.2 full handshake
	that issues no ticket, up to 20,480 per context at a few hundred bytes each.
	A client that refuses tickets fills it without ever coming back: ~10 MB per
	context that a public endpoint lets the internet allocate, twice over with
	DoT and DoH, and kept by a context a reload displaced until its last
	connection closes. RFC 7858 §3.4 asks DNS servers to "enable fast TLS session
	resumption [RFC5077]", which is resumption without server-side state, and §5
	gives avoiding per-client state as its point. Tickets are untouched by this
	mode, so TLS 1.2 and 1.3 clients holding one still resume; a client that
	refuses them does a full handshake each time.
	*/
	ssl_ctx_set_session_cache_mode(ptr, SSL_SESS_CACHE_OFF)
	// Rotated, rather than OpenSSL's one key for the life of the context; see
	// `TICKET_KEY_INTERVAL`.
	if !install_ticket_keys(ptr) {
		return nil, .Context_Failed
	}

	ccert, cert_err := strings.clone_to_cstring(cert_file, context.temp_allocator)
	ckey, key_err := strings.clone_to_cstring(key_file, context.temp_allocator)
	if cert_err != nil || key_err != nil {
		return nil, .Out_Of_Memory
	}
	if SSL_CTX_use_certificate_chain_file(ptr, ccert) != 1 {
		return nil, .Certificate_Failed
	}
	if SSL_CTX_use_PrivateKey_file(ptr, ckey, SSL_FILETYPE_PEM) != 1 {
		return nil, .Certificate_Failed
	}
	if SSL_CTX_check_private_key(ptr) != 1 {
		return nil, .Certificate_Failed
	}

	if len(alpn_protocols) > 0 {
		// Owned by the `SSL_CTX`, not by the wrapper below: the callback reads
		// it on every handshake, including handshakes still running after a
		// reload has released the wrapper. See `alpn_ex_index`.
		if aerr := install_alpn(ptr, alpn_protocols); aerr != .None {
			return nil, aerr
		}
	}

	ctx = new(Context, allocator)
	if ctx == nil {
		return nil, .Out_Of_Memory
	}
	ok = true
	ctx.ptr = ptr
	ctx.is_server = true
	ctx.signer = signer_of(ptr)
	ctx.allocator = allocator
	return ctx, .None
}

/*
Drop this reference to the `SSL_CTX` and release the wrapper.

Nothing else here has the wrapper's lifetime, which is the point: `SSL_CTX_free`
is a reference count decrement, and a connection accepted before this call still
holds one. Anything freed alongside it that a handshake can still reach would be
freed too early, which is why the ALPN preference list belongs to the
`SSL_CTX` rather than to the wrapper. The ticket keys are the one deliberate
exception: they are erased here (`retire_ticket_keys`), so a handshake still
running on this `SSL_CTX` completes without a ticket.
*/
context_destroy :: proc(ctx: ^Context) {
	if ctx == nil {
		return
	}
	if ctx.ptr != nil {
		// An open connection may keep the `SSL_CTX` alive past this.
		retire_ticket_keys(ctx)
		SSL_CTX_free(ctx.ptr)
	}
	free(ctx, ctx.allocator)
}

@(private)
socket_fd :: proc(s: net.TCP_Socket) -> c.int {
	return c.int(net.Socket(s))
}

/*
Wrap a connected socket in a TLS client session.

`hostname` is used both for SNI and, when the context verifies, for certificate
name checking; an IP address is checked against the certificate and sent no
SNI. Pass "" only for an unverified context. `Out_Of_Memory` when `allocator`
has no room for the connection or the temp allocator none for `hostname`.
*/
client_connect :: proc(ctx: ^Context, socket: net.TCP_Socket, hostname: string, allocator := context.allocator) -> (conn: ^Conn, err: Error) {
	/*
	Verification without a name to verify against is not verification.

	`SSL_VERIFY_PEER` only asks that the chain end somewhere trusted; what ties
	the certificate to the peer we meant to reach is `SSL_set1_host` below, and
	that needs a name. Going ahead without one would accept any certificate any
	trusted CA ever issued, for any name at all - so this refuses instead,
	rather than quietly handing back a session the caller believes is checked.
	*/
	if ctx.verify && hostname == "" {
		return nil, .Verify_Failed
	}

	ssl := SSL_new(ctx.ptr)
	if ssl == nil {
		return nil, .Handshake_Failed
	}
	if SSL_set_fd(ssl, socket_fd(socket)) != 1 {
		SSL_free(ssl)
		return nil, .Handshake_Failed
	}
	if hostname != "" {
		/*
		A name with a NUL in it is not the name it looks like.

		`clone_to_cstring` ends the string at the first NUL, so what would be
		bound is a prefix of what was configured: "good.example\x00evil.test" is
		checked as "good.example" and the session comes back looking verified
		against a name nobody asked for. OpenSSL refuses embedded NULs itself -
		`X509_VERIFY_PARAM_set1_host` will not take one - but it only ever sees
		what survived the conversion, so the refusal belongs on this side of it.
		*/
		if strings.index_byte(hostname, 0) >= 0 {
			SSL_free(ssl)
			return nil, .Verify_Failed
		}
		// Checked: `SSL_set1_host` given nil checks no name at all.
		chost, cerr := strings.clone_to_cstring(hostname, context.temp_allocator)
		if cerr != nil {
			SSL_free(ssl)
			return nil, .Out_Of_Memory
		}

		// No SNI for an address: "Literal IPv4 and IPv6 addresses are not
		// permitted in "HostName"" (RFC 6066 section 3). `SSL_set1_host` below
		// still checks the address against the certificate's IP SAN. For a
		// name, fatal rather than best-effort: a server that picks its
		// certificate by SNI sends the wrong one when the extension is missing,
		// and the name check below then fails in a way that reads as the peer's
		// fault.
		if netx.parse_address(hostname) == nil && !ssl_set_tlsext_host_name(ssl, chost) {
			SSL_free(ssl)
			return nil, .Handshake_Failed
		}

		/*
		Ties certificate verification to the name we asked for, and the result
		is checked because nothing downstream would notice if it had not taken.

		`SSL_VERIFY_PEER` on its own asks only that the chain end somewhere
		trusted, and `SSL_get_verify_result` returns X509_V_OK for a session with
		no name bound to it - so a discarded failure here is a handshake that
		accepts any certificate any trusted CA ever issued, for any name, while
		reporting itself as verified. That is the hole the empty-hostname refusal
		above exists to prevent, reached by another route.
		*/
		bound := SSL_set1_host(ssl, chost) == 1
		if ctx.verify && !bound {
			SSL_free(ssl)
			return nil, .Verify_Failed
		}
	}

	conn = new(Conn, allocator)
	if conn == nil {
		SSL_free(ssl)
		return nil, .Out_Of_Memory
	}
	conn.ssl = ssl
	conn.socket = socket
	conn.allocator = allocator
	// Before the handshake, for the reason `server_handshake` gives.
	adopt_socket(conn)

	err = handshake_loop(conn, .Connect)
	if err == .None && ctx.verify && SSL_get_verify_result(ssl) != X509_V_OK {
		err = .Verify_Failed
	}
	if err != .None {
		SSL_free(ssl)
		free(conn, allocator)
		return nil, err
	}
	return conn, .None
}

/*
A session that has taken its settings from a context but has not yet shaken
hands.

It exists so that the two halves of accepting a connection can be timed apart;
see `server_session`. Carries the socket as well as the `SSL` so a caller
holding one has everything `server_handshake` needs, and cannot pair a session
with the wrong socket.
*/
Server_Session :: struct {
	ssl:    ^SSL,
	socket: net.TCP_Socket,
}

/*
The half of accepting that reads `ctx`.

Split out from `server_accept` so a caller whose context can be replaced under
it - `server.reload_tls`, on SIGHUP - can hold whatever guards the replacement
across exactly this much and no more. `SSL_new` takes the reference that keeps
the `SSL_CTX` alive for the rest of the connection, so from the moment it
returns the context may be swapped out and freed with this session none the
wiser. Before it returns, both the `Context` and the `SSL_CTX` are still being
read, and freeing either is a use-after-free.

The handshake is deliberately not part of this: it blocks on the network for as
long as the peer takes, and a caller that held its lock across it would let any
client decide when a renewed certificate is picked up.
*/
server_session :: proc(ctx: ^Context, socket: net.TCP_Socket) -> (session: Server_Session, err: Error) {
	ssl := SSL_new(ctx.ptr)
	if ssl == nil {
		return {}, .Handshake_Failed
	}
	if SSL_set_fd(ssl, socket_fd(socket)) != 1 {
		SSL_free(ssl)
		return {}, .Handshake_Failed
	}
	return Server_Session{ssl = ssl, socket = socket}, .None
}

/*
Shake hands on a session `server_session` prepared, and wrap the result.

The session is consumed either way: a handshake that fails, or finds no room in
`allocator` for the connection (`Out_Of_Memory`), releases the `SSL` before
returning, so a caller has nothing left to clean up after an error.
*/
server_handshake :: proc(session: Server_Session, allocator := context.allocator) -> (conn: ^Conn, err: Error) {
	conn = new(Conn, allocator)
	if conn == nil {
		SSL_free(session.ssl)
		return nil, .Out_Of_Memory
	}
	conn.ssl = session.ssl
	conn.socket = session.socket
	conn.allocator = allocator
	// Before the handshake rather than after it: the socket's timeouts are read
	// here, and the deadline below needs them.
	adopt_socket(conn)

	if err = handshake_loop(conn, .Accept); err != .None {
		SSL_free(conn.ssl)
		free(conn, allocator)
		return nil, err
	}
	return conn, .None
}

@(private)
Handshake_Side :: enum u8 {
	Connect,
	Accept,
}

/*
Shake hands within one deadline, however many messages the peer splits it into.

SO_RCVTIMEO bounds one read and is restarted by every byte that arrives, so a
handshake run on a blocking socket has no bound at all against a peer that sends
a byte inside every wait. On the server side that holds the connection, its
fiber and one of the server's connection slots before any of the server's
per-query budgets can see it; on the client side - `client_connect`, which dials
DoT and DoH upstreams - an upstream, or anything on the path to it, trickling its
ServerHello holds the query that dialled it (#346). The data phase is already
bounded this way - see `transfer`, which takes its deadline once and waits in
`wait_ready` - and this is the same shape in front of it, on the socket `adopt_socket`
has just made non-blocking.

The deadline is the socket's receive timeout, which is the caller's figure: for
an accepted connection the per-connection budget, and for a dial what was left
of the deadline `upstream.open_stream` was given. A zero timeout is the caller having set no
SO_RCVTIMEO, and waits as long as the peer takes, as a blocking handshake on
such a socket would.
*/
@(private)
handshake_loop :: proc(conn: ^Conn, side: Handshake_Side) -> Error {
	timeout := time.Duration(conn.read_timeout_ns)
	deadline := time.tick_add(loop.tick_now(), timeout)
	for {
		ERR_clear_error()
		ret := SSL_connect(conn.ssl) if side == .Connect else SSL_accept(conn.ssl)
		if ret == 1 {
			return .None
		}
		// Both taken here, in this order, for the reason `classify_handshake`
		// gives. A would-block is the retry to wait out rather than a failure on a
		// non-blocking socket; everything else is classified.
		saved := posix.errno()
		code := SSL_get_error(conn.ssl, ret)
		switch code {
		case SSL_ERROR_WANT_READ:
			if !wait_ready(conn, {.In}, .Read, timeout, deadline) {
				return .Timeout
			}
		case SSL_ERROR_WANT_WRITE:
			if !wait_ready(conn, {.Out}, .Write, timeout, deadline) {
				return .Timeout
			}
		case:
			return classify_handshake(code, saved)
		}
	}
}

// `server_session` then `server_handshake` in one call: the tests' and itest's
// form, for a caller with no context lifetime to worry about. The server keeps
// the two apart.
server_accept :: proc(ctx: ^Context, socket: net.TCP_Socket, allocator := context.allocator) -> (conn: ^Conn, err: Error) {
	session := server_session(ctx, socket) or_return
	return server_handshake(session, allocator)
}

/*
Take over the socket: carry the caller's timeouts over as wait deadlines and stop
blocking on it.

A blocking read waits on SO_RCVTIMEO, which bounds one read and is restarted by
every byte, and it waits inside OpenSSL where nothing outside can shorten it.
Neither of the two things that follow can live with that. The data phase may have
a reader and a writer at once, and the lock keeping them out of each other's way
must not span a wait. The handshake has to end at a deadline of its own rather
than whenever a trickling peer stops - see `handshake_loop`, which is why both
halves take this before their handshake.
*/
@(private)
adopt_socket :: proc(conn: ^Conn) {
	conn.read_timeout_ns = i64(loop.socket_timeout(linux.Fd(socket_fd(conn.socket)), .RCVTIMEO))
	conn.write_timeout_ns = i64(loop.socket_timeout(linux.Fd(socket_fd(conn.socket)), .SNDTIMEO))
	_ = net.set_blocking(conn.socket, false)
}


/*
Change how long this connection waits.

Callers that set socket options before handing the socket over need nothing
here; those were picked up at the handshake. This is for the ones that change
their mind afterwards, like the HTTP/2 upstream, which stretches its read
timeout into a polling interval once the connection turns long-lived.
*/
set_timeouts :: proc(conn: ^Conn, read, write: time.Duration) {
	sync.atomic_store(&conn.read_timeout_ns, i64(read))
	sync.atomic_store(&conn.write_timeout_ns, i64(write))
}

/*
Change how long a read waits and leave the write deadline where it is.

For a caller that shortens its reads for a moment without a view on what the
connection's writes should be waiting for - draining what a client had already
sent before closing on it, where the read wait is a bound on the drain and the
write wait is still the connection's. `set_timeouts` would need the writer's
figure passed back in to leave it alone, which is a value that caller has no
business knowing.
*/
set_read_timeout :: proc(conn: ^Conn, read: time.Duration) {
	sync.atomic_store(&conn.read_timeout_ns, i64(read))
}

/*
The same for writes, and the same reason in the other direction.

For a caller whose writes are bounded by something the connection has no view
on - a query's own deadline, where the read side is a shared connection's and
belongs to whoever happens to be reading it. `set_timeouts` would need the
reader's figure passed back in to leave it alone, and on a connection several
callers read and write at once that figure is nobody's to know.
*/
set_write_timeout :: proc(conn: ^Conn, write: time.Duration) {
	sync.atomic_store(&conn.write_timeout_ns, i64(write))
}

@(private)
Op :: enum u8 {
	Read,
	Write,
}

/*
One transfer, with the waiting done outside the lock.

The lock covers only the call into OpenSSL, which cannot block now that the
socket is non-blocking: it either makes progress or asks to be retried once the
socket is ready. That wait then happens in `wait_ready` with the lock released, so a
reader parked on an idle connection holds nothing a writer needs.
*/
@(private)
transfer :: proc(conn: ^Conn, op: Op, buf: []u8, timeout: time.Duration) -> (n: int, err: Error) {
	deadline := time.tick_add(loop.tick_now(), timeout)
	for {
		sync.mutex_lock(&conn.mu)
		ERR_clear_error()
		ssl_enter(conn)
		ret: c.int
		switch op {
		case .Read:
			ret = SSL_read(conn.ssl, raw_data(buf), c.int(len(buf)))
		case .Write:
			ret = SSL_write(conn.ssl, raw_data(buf), c.int(len(buf)))
		}
		// Read under the lock that covered the call it describes: it reports on
		// the session's state, which another thread may move the moment the
		// lock goes.
		code := c.int(SSL_ERROR_NONE) if ret > 0 else SSL_get_error(conn.ssl, ret)
		ssl_leave(conn)
		sync.mutex_unlock(&conn.mu)

		if ret > 0 {
			return int(ret), .None
		}
		switch code {
		case SSL_ERROR_WANT_READ:
			if !wait_ready(conn, {.In}, op, timeout, deadline) {
				return 0, .Timeout
			}
		case SSL_ERROR_WANT_WRITE:
			if !wait_ready(conn, {.Out}, op, timeout, deadline) {
				return 0, .Timeout
			}
		case SSL_ERROR_ZERO_RETURN:
			return 0, .Closed
		case SSL_ERROR_SYSCALL:
			// A would-block arrives as WANT_READ or WANT_WRITE on a non-blocking
			// socket, so this is a real failure rather than a timeout.
			return 0, .Closed if ret == 0 else .IO_Error
		case:
			return 0, .IO_Error
		}
	}
}

/*
Wait for the socket, with the connection's lock released. A zero timeout waits
indefinitely, as a blocking socket with no SO_RCVTIMEO would.

On a loop this parks the fiber on the loop's epoll, and the loop runs other
connections meanwhile; off one - the blocklist downloads, a test - it is `poll`.
Either way the deadline is the one the caller took at the start of the transfer,
so a wait woken early and found not ready resumes against what is left of it
rather than starting over. A cancelled fiber's wait ends as a timeout does, and
so does an interrupted one (`loop.interrupt`) when `op` is a read, a handshake's
included. A write that waits for a record to come in first is not a read: an
interrupt neither ends that wait nor is spent on it, and is kept for the read.

The deadline is a `Tick` rather than a `Time` because it is a bound on waiting
rather than a moment anyone reads off a clock: `Time` is the wall clock, and a
backward step of it - an NTP correction on a host whose clock has drifted -
extends every deadline in flight by the size of the step, which on a handshake
is the unbounded hold `handshake_loop` exists to end, arriving by another route. A
forward step cuts healthy waits short. The monotonic clock has neither.
*/
@(private)
wait_ready :: proc(conn: ^Conn, events: loop.Events, op: Op, timeout: time.Duration, deadline: time.Tick) -> bool {
	if timeout > 0 && time.tick_diff(loop.tick_now(), deadline) <= 0 {
		return false
	}
	return loop.wait_fd(linux.Fd(socket_fd(conn.socket)), events, deadline if timeout > 0 else {}, interruptible = op == .Read) == .Ready
}

read :: proc(conn: ^Conn, buf: []u8) -> (n: int, err: Error) {
	if len(buf) == 0 {
		return 0, .None
	}
	n, err = transfer(conn, .Read, buf, time.Duration(sync.atomic_load(&conn.read_timeout_ns)))
	// After `transfer` has let go of `mu`: a record already decrypted is read
	// without touching the socket, so the wrapper's count never sees it.
	loop.take_turn()
	return
}

write :: proc(conn: ^Conn, buf: []u8) -> (n: int, err: Error) {
	timeout := time.Duration(sync.atomic_load(&conn.write_timeout_ns))
	written := 0
	for written < len(buf) {
		/*
		Partial writes are off by default, so a successful SSL_write took the
		whole slice it was given and this loop turns over once. It stays a loop
		because that mode is a per-context setting, and a future context that
		enabled it would otherwise silently drop the tail.
		*/
		sent, werr := transfer(conn, .Write, buf[written:], timeout)
		if werr != .None {
			return written, werr
		}
		written += sent
	}
	// Writes go out through OpenSSL straight to the socket; see `read`.
	loop.take_turn()
	return written, .None
}

// Read exactly len(buf) bytes, or fail.
read_full :: proc(conn: ^Conn, buf: []u8) -> Error { // lint:allow the server and upstream packages' tests read whole frames across packages
	got := 0
	for got < len(buf) {
		n, err := read(conn, buf[got:])
		if err != .None {
			return err
		}
		if n == 0 {
			return .Closed
		}
		got += n
	}
	return .None
}

close :: proc(conn: ^Conn) {
	if conn == nil {
		return
	}
	if conn.ssl != nil {
		// Callers are expected to have stopped using the connection by now, but
		// taking the lock costs nothing here and keeps the rule about this `SSL`
		// object true right to the end of its life.
		sync.mutex_lock(&conn.mu)
		ssl_enter(conn)
		SSL_shutdown(conn.ssl)
		SSL_free(conn.ssl)
		ssl_leave(conn)
		conn.ssl = nil
		sync.mutex_unlock(&conn.mu)
	}
	net.close(conn.socket)
	free(conn, conn.allocator)
}

/*
Send close_notify on a session another thread may still be reading, ahead of a
`shutdown(2)` that ends that read. RFC 8446 6.1 wants the alert before the write
side closes, and after the shutdown there is none: the reader's EOF is then a
fatal error that forbids `close` sending it, and the alert that error writes
raises SIGPIPE on the closed side. The socket is non-blocking, so a peer that has
stopped reading costs nothing here. `close` still frees the session.
*/
send_close_notify :: proc(conn: ^Conn) {
	if conn == nil {
		return
	}
	sync.mutex_lock(&conn.mu)
	if conn.ssl != nil {
		ssl_enter(conn)
		SSL_shutdown(conn.ssl)
		ssl_leave(conn)
	}
	sync.mutex_unlock(&conn.mu)
}

// The protocol agreed during the handshake, or "" if none was negotiated.
alpn_protocol :: proc(conn: ^Conn) -> string {
	data: [^]u8
	length: c.uint
	SSL_get0_alpn_selected(conn.ssl, &data, &length)
	if length == 0 || data == nil {
		return ""
	}
	return string(data[:length])
}

describe_error :: proc(err: Error, allocator := context.allocator) -> string {
	#partial switch err {
	case .No_Suite:
		return fmt.aprintf("%v: %s", err, NO_SUITE_REASON, allocator = allocator)
	case .Handshake_Failed, .Certificate_Failed, .Context_Failed:
		detail := last_error(context.temp_allocator)
		return fmt.aprintf("%v: %s", err, detail, allocator = allocator)
	case .Closed:
		// Set only by a handshake that the transport killed; a connection closed
		// anywhere else leaves it clear and falls through to the bare name.
		if last_handshake_errno != .NONE {
			return fmt.aprintf("%v: %s", err, posix.strerror(last_handshake_errno), allocator = allocator)
		}
	}
	return fmt.aprintf("%v", err, allocator = allocator)
}
