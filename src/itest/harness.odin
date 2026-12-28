package itest

import "base:runtime"
import "core:fmt"
import "core:net"
import "core:os"
import "core:path/filepath"
import "core:strings"
import "core:sys/posix"
import "core:time"
import "elodin:dns"
import "elodin:metrics"
import "elodin:tlsx"
import "elodin:netx"
import "elodin:testkit"

/*
Test harness.

Each case gets a fresh elodin process, started from the real binary with a
generated configuration, so the suite verifies the artefact that ships rather
than the library it was built from.
*/

Runner :: struct {
	binary:    string,
	work_dir:  string,
	cert_file: string,
	key_file:  string,
	next_port: int,
	// The slot's claim port. See `claim_port_slot`.
	port_limit: int,
	passed:    int,
	failed:    int,
	skipped:   int,
	// Failure descriptions, reported together at the end.
	failures:  [dynamic]string,
	current:   string,
	current_failed: bool,
	// Between `start_case` and `end_case`. See `fail`.
	in_case:   bool,
	verbose:   bool,
	/*
	End each case by asking the server to shut down rather than killing it.

	Off by default because it costs the suite a shutdown per server - the
	maintenance loop notices the signal on a 200ms slice - and nothing in the ordinary run needs it. What needs it is a
	binary built with `-sanitize:address`: LeakSanitizer reports at exit, and a
	process that was killed never has one. See `mise run leakcheck`.
	*/
	graceful_stop: bool,
	// The binary is the static build, musl and its own OpenSSL linked in; read
	// once from its `--version` (see `binary_is_static`).
	static:    bool,
	// The binary is built with AddressSanitizer (`binary_has_asan`).
	asan:      bool,
}

/*
How long one wait may go without what it waits for before it gives up.

The waits on a server's own progress have no deadlines of their own: what a
wait is for either happens or the server it waits on ends, and `stop_waiting`
sees either at once. A metric wait given `within` is for a case whose server
would make the awaited thing happen anyway after a timeout of its own: the wait
has to fail before that, so it cannot wait on the event alone
(`run_h2_stall_case`). This is not a guess at how slow a runner can be - the longest wait in the
suite is ten times shorter - but what is left when something neither happens
nor ends: a hang. Without it that would hold the run until the CI job's own
timeout and end it with nothing to say where; with it the wait gives up, says
so at once on stderr, the case fails with its own message and last reading,
and the run goes on.
*/
WAIT_HANG :: 5 * time.Minute

// A graceful stop gave up at `WAIT_HANG`; see `stop_server`.
@(private)
graceful_hung: bool

// Whether a wait in the case in progress, or in the setup since the last one,
// gave up at `WAIT_HANG`. Read and moved on the main thread, where every wait runs.
@(private)
case_gave_up: bool

// A wait between cases that gave up at `WAIT_HANG`, as a failure of the setup.
report_setup_gave_up :: proc(r: ^Runner) {
	if case_gave_up {
		fail(r, "a wait gave up after %v, so the setup is taken to be hung", WAIT_HANG)
		case_gave_up = false
	}
}

// One wait, for `stop_waiting`: begun when this is made, on `srv` (nil for a
// wait on a mock alone).
Wait :: struct {
	began: time.Tick,
	srv:   ^Server,
}

wait_on :: proc(srv: ^Server = nil) -> Wait {
	return Wait{began = time.tick_now(), srv = srv}
}

/*
Whether a wait should stop: its server has ended, or it has gone `WAIT_HANG`
without what it waits for - or an earlier wait in the same case already gave
up, so a hung case costs one `WAIT_HANG` rather than one per wait.
*/
stop_waiting :: proc(w: Wait) -> bool {
	if w.srv != nil && server_ended(w.srv) {
		return true
	}
	if case_gave_up {
		return true
	}
	if time.tick_since(w.began) < WAIT_HANG {
		return false
	}
	case_gave_up = true
	// At once, so a run its job ends before the report still says where.
	fmt.eprintfln("\nitest: a wait has gone %v without what it waits for; giving it up", WAIT_HANG)
	return true
}

/*
Ports are handed out from a slot of SLOT_PORTS, so that runs from several
worktrees can go side by side without taking each other's ports.

A run claims the first free slot by listening on its last port, which
`next_port` never hands out, and holds that listener until it exits. The
kernel drops the claim when the run ends however it ends, so a killed run
leaves no lock behind to clean up. The slots sit below the ephemeral range,
which starts at 32768, so the kernel never hands a slot port to an outgoing
connection.
*/
FIRST_SLOT_PORT :: 20000
SLOT_PORTS      :: 1000
SLOTS           :: 12

claim_port_slot :: proc() -> (base: int, ok: bool) {
	for slot in 0 ..< SLOTS {
		base = FIRST_SLOT_PORT + slot * SLOT_PORTS
		if _, err := net.listen_tcp(net.Endpoint{net.IP4_Loopback, base + SLOT_PORTS - 1}); err == nil {
			return base, true
		}
	}
	return 0, false
}

Server :: struct {
	process:   os.Process,
	udp_port:  int,
	dot_port:  int,
	doh_port:  int,
	log_path:  string,
	running:   bool,
	// How the process ended, once a wait has reaped it (`server_ended`, `wait_exit`).
	ended:     os.Process_State,
	// See `Runner.graceful_stop`.
	graceful:  bool,
	// Started on its configuration as written, which `reload_to` keeps to.
	verbatim:  bool,
}

next_port :: proc(r: ^Runner) -> int {
	for {
		p := r.next_port
		if p >= r.port_limit {
			fmt.eprintfln("itest: the run used up its %d ports; raise SLOT_PORTS", SLOT_PORTS)
			os.exit(2)
		}
		r.next_port += 1
		if port_is_free(p) {
			return p
		}
	}
}

// The slot keeps other itest runs out, not everything else on the machine: a
// soak harness or a stray server can be listening inside it, so a port in use
// on either transport is skipped.
port_is_free :: proc(port: int) -> bool {
	tcp, terr := net.listen_tcp(net.Endpoint{net.IP4_Loopback, port})
	if terr != nil {
		return false
	}
	net.close(tcp)
	udp, uerr := netx.bound_udp_socket(net.IP4_Loopback, port)
	if uerr != nil {
		return false
	}
	net.close(udp)
	return true
}

// --- case bookkeeping ------------------------------------------------------

start_case :: proc(r: ^Runner, name: string) {
	report_setup_gave_up(r)
	// A copy: a name is often on the temporary allocator, which `end_case`
	// frees, and `fail` names the last case after it ends.
	delete(r.current)
	r.current = strings.clone(name)
	r.current_failed = false
	r.in_case = true
	case_gave_up = false
	if r.verbose {
		fmt.printf("  %-52s ", name)
	}
}

end_case :: proc(r: ^Runner) {
	if case_gave_up {
		fail(r, "a wait gave up after %v, so the case is taken to be hung", WAIT_HANG)
	}
	r.in_case = false
	case_gave_up = false
	if r.current_failed {
		r.failed += 1
		if r.verbose {
			fmt.println("FAIL")
		} else {
			fmt.print("x")
		}
	} else {
		r.passed += 1
		if r.verbose {
			fmt.println("ok")
		} else {
			fmt.print(".")
		}
	}
	free_all(context.temp_allocator)
}

skip_case :: proc(r: ^Runner, name: string, reason: string) {
	r.skipped += 1
	append(&r.failures, fmt.aprintf("SKIP %s: %s", name, reason))
	if r.verbose {
		fmt.printf("  %-52s skipped (%s)\n", name, reason)
	} else {
		fmt.print("s")
	}
}

/*
Record a failure against the case that is running, or as one of its own when
none is.

A group sets up its server before its first `start_case`, so a server that
never came up fails here with no case open. Marking the case that last ran
would put the failure under a name that had already passed, and no `end_case`
would come to count it - the next `start_case` clears the mark. So a server
that never came up is counted as a failure of its own, not read as one skip
with nothing failed (issue #468).
*/
fail :: proc(r: ^Runner, format: string, args: ..any) {
	message := fmt.tprintf(format, ..args)
	if !r.in_case {
		r.failed += 1
		// No progress mark: the harness's own scratch runners fail outside a
		// case on purpose, and the details and the total are what report this.
		if r.current == "" {
			append(&r.failures, fmt.aprintf("FAIL (setup): %s", message))
		} else {
			append(&r.failures, fmt.aprintf("FAIL (setup, after %q): %s", r.current, message))
		}
		return
	}
	r.current_failed = true
	append(&r.failures, fmt.aprintf("FAIL %s: %s", r.current, message))
}

check :: proc(r: ^Runner, condition: bool, format: string, args: ..any) -> bool {
	if !condition {
		fail(r, format, ..args)
	}
	return condition
}

check_eq_int :: proc(r: ^Runner, got, want: int, what: string) -> bool {
	return check(r, got == want, "%s: got %d, want %d", what, got, want)
}

check_eq_str :: proc(r: ^Runner, got, want: string, what: string) -> bool {
	return check(r, got == want, "%s: got %q, want %q", what, got, want)
}

// --- running the binary directly -------------------------------------------

Run_Result :: struct {
	exit_code: int,
	output:    string,
	ok:        bool,
}

/*
Write a fixture file a case reads, failing the case when the write does not
land. Discarded, a failed write turns up later as an unrelated assertion - or
passes: `--check` on a file that was never written exits non-zero, which a
rejection case reads as the rejection it wanted.
*/
write_fixture :: proc(r: ^Runner, path: string, data: []u8) -> bool {
	if werr := os.write_entire_file(path, data); werr != nil {
		fail(r, "cannot write %s: %v", path, werr)
		return false
	}
	return true
}

/*
Write `body` to `name` in the run's work directory and hand back the path, failing
the case when the write does not land (see `write_fixture`).
*/
write_work_file :: proc(r: ^Runner, name: string, body: string) -> (path: string, ok: bool) {
	path = filepath.join({r.work_dir, name}, context.temp_allocator) or_else ""
	return path, write_fixture(r, path, transmute([]u8)body)
}

// `--check` on `path`. A binary that did not run fails the case here, since a
// zero exit code and empty output would otherwise pass any case that expects
// success.
new_check :: proc(r: ^Runner, path: string, tag: string) -> Run_Result {
	res := run_binary(r, []string{"--config", path, "--check"}, tag)
	check(r, res.ok, "could not run the binary")
	return res
}

/*
`--check` on a configuration written out as `<tag>.yaml`. Neither a write that
did not land nor a binary that did not run is mistaken for the rejection a case
may be looking for: both fail the case and come back with `ok` false.
*/
check_config_text :: proc(r: ^Runner, tag: string, body: string) -> Run_Result {
	path, written := write_work_file(r, fmt.tprintf("%s.yaml", tag), body)
	if !written {
		return {}
	}
	return new_check(r, path, tag)
}

// Run the binary to completion with `args` and collect what it printed. For the
// one-shot modes - `--version`, `--check` - that never bind a socket.
run_binary :: proc(r: ^Runner, args: []string, tag: string) -> Run_Result {
	out_path := filepath.join({r.work_dir, fmt.tprintf("cli-%s.txt", tag)}, context.temp_allocator) or_else ""
	command := make([dynamic]string, 0, len(args) + 1, context.temp_allocator)
	append(&command, r.binary)
	append(&command, ..args)
	return run_command(command[:], nil, out_path)
}

// How a static build's `--version` line ends; see `openssl_build` in src/main.
STATIC_MARK :: ", " + tlsx.STATIC_LABEL + ")"

/*
Whether the binary under test is the static build, which carries musl and its
own OpenSSL, as its `--version` says. `ok` false when it would not say.
*/
binary_is_static :: proc(r: ^Runner) -> (static, ok: bool) {
	res := run_binary(r, []string{"--version"}, "version-static")
	if !res.ok || res.exit_code != 0 {
		return false, false
	}
	return strings.contains(res.output, STATIC_MARK), true
}

/*
This process's environment less every variable whose `NAME=VALUE` starts with
one of `drop`, with room for `extra` more. `ok` false is a failure already
reported, under `name`.
*/
environ_without :: proc(r: ^Runner, name: string, drop: []string, extra := 0) -> (env: [dynamic]string, ok: bool) {
	inherited, eerr := os.environ(context.temp_allocator)
	if eerr != nil {
		fail(r, "%s: cannot read the environment: %v", name, eerr)
		return
	}
	env = make([dynamic]string, 0, len(inherited) + extra, context.temp_allocator)
	outer: for kv in inherited {
		for prefix in drop {
			if strings.has_prefix(kv, prefix) {
				continue outer
			}
		}
		append(&env, kv)
	}
	return env, true
}

/*
Run `command` to completion, its output collected through `out_path`; `env` nil
inherits this process's environment. Into a file and waited on rather than
through process_exec, which polls its pipes without blocking and spins a core
for as long as the command runs. Waited on with no deadline of its own, as for
`wait_started`; one that `stop_waiting` gives up on is killed, and not `ok`.
*/
run_command :: proc(command: []string, env: []string, out_path: string) -> Run_Result {
	out_file, oerr := os.open(out_path, {.Write, .Create, .Trunc}, os.Permissions_Read_All + {.Write_User})
	if oerr != nil {
		return {}
	}

	process, perr := os.process_start(
		os.Process_Desc{command = command, env = env, stdout = out_file, stderr = out_file},
	)
	if perr != nil {
		os.close(out_file)
		return {}
	}
	state: os.Process_State
	hang := wait_on()
	for {
		werr: os.Error
		state, werr = os.process_wait(process, POLL_INTERVAL)
		if werr == nil && state.exited {
			break
		}
		if werr != nil && werr != os.General_Error.Timeout || stop_waiting(hang) {
			_ = os.process_kill(process) // lint:allow it may have ended on its own meanwhile, and the wait below reaps it either way
			_, _ = os.process_wait(process) // lint:allow reaped only; the run is reported as not ok
			os.close(out_file)
			return {}
		}
	}
	os.close(out_file)

	data, rerr := os.read_entire_file(out_path, context.temp_allocator)
	text := rerr == nil ? string(data) : ""
	return Run_Result{exit_code = state.exit_code, output = text, ok = true}
}

// --- server lifecycle ------------------------------------------------------

Server_Options :: struct {
	config:    string,
	// The ports a case is going to use. `udp_port` is where the server is told
	// to listen and how the log and configuration are named, so it is always
	// set; the rest are the endpoints `start_server` probes before handing the
	// server over. A case that leaves one at zero is saying it does not dial
	// that endpoint - not that the endpoint is off.
	udp_port:  int,
	tcp_port:  int,
	dot_port:  int,
	doh_port:  int,
	// Let the server download remote blocklists. Off by default so the suite
	// stays hermetic; the list cases point it at a local HTTP mock.
	allow_fetch: bool,
	// Passed through to `start_server_raw`; see there.
	verbatim:  bool,
	env:       []string,
	wrap:      []string,
}

/*
Write the configuration, start the binary, and wait until it answers.

Readiness is established by querying the server rather than by sleeping, so the
suite neither races the process nor pays for a fixed delay - and with no
deadline either (see `wait_started`), so a slow start is waited out rather than
reported as a broken one.

One probe per endpoint the case named, because the listeners come up in
sequence and not together: `arm_listeners` starts reading udp, then tcp, then
dot, then doh, so an answer over UDP says only that the first of them is serving.
Every port is bound before any is read, so a case that dials an endpoint not yet
read is queued rather than refused, and its handshake or query waits on the
start.
*/
start_server :: proc(r: ^Runner, opts: Server_Options) -> (srv: Server, ok: bool) {
	srv = start_server_raw(r, opts.config, opts.udp_port, opts.allow_fetch, opts.verbatim, opts.env, opts.wrap) or_return
	srv.dot_port = opts.dot_port
	srv.doh_port = opts.doh_port

	never := ""
	switch {
	case !wait_started(&srv, opts.udp_port, .Udp):
		never = "became ready"
	case opts.tcp_port > 0 && !wait_started(&srv, opts.tcp_port, .Tcp):
		never = "answered over tcp"
	case opts.dot_port > 0 && !wait_started(&srv, opts.dot_port, .Dot):
		never = "answered over dot"
	case opts.doh_port > 0 && !wait_started(&srv, opts.doh_port, .Doh):
		never = "handshook over doh"
	}
	if never != "" {
		fail(r, "server on port %d never %s; log:\n%s", opts.udp_port, never, read_log(&srv))
		stop_server(&srv)
		return srv, false
	}
	return srv, true
}

// Where `start_server_raw` writes the configuration for the server on `udp_port`,
// and so where a reload has to write the one it moves to.
config_path :: proc(r: ^Runner, udp_port: int) -> string {
	return filepath.join({r.work_dir, fmt.tprintf("elodin-%d.yaml", udp_port)}, context.temp_allocator) or_else ""
}

/*
The configuration most cases start from: UDP on loopback and nothing else
listening, `servers` as the upstreams, and the cache and blocking off so nothing
sits between an upstream's answer and the client.

Each section a case varies is a parameter rather than text appended after, since
the loader refuses a key given twice. `servers` is the `upstream.servers` value
(`upstream_at` for one loopback mock); `listeners_extra` and `upstream_extra` are
more keys inside those sections, indented two spaces; `extra` is more top-level
sections. An empty `timeout` leaves the key out, and a zero `readers` leaves
`listeners.udp.readers` at its default. `udp`, when set, is the whole UDP
listener in place of the loopback one on `udp_port`.
*/
base_config :: proc(
	udp_port: int,
	servers: string,
	log := "{ level: warn }",
	timeout := "2s",
	upstream_extra := "",
	listeners_extra := "",
	tcp := "{ enabled: false }",
	cache := "{ enabled: false }",
	blocking := "{ enabled: false }",
	extra := "",
	readers := 0,
	udp := "",
) -> string {
	b := strings.builder_make(context.temp_allocator)
	udp_line := udp
	if udp_line == "" {
		udp_readers := fmt.tprintf(", readers: %d", readers) if readers > 0 else ""
		udp_line = fmt.tprintf(`{{ enabled: true, address: "127.0.0.1", port: %d%s }}`, udp_port, udp_readers)
	}
	fmt.sbprintf(&b, "log: %s\nlisteners:\n  udp: %s\n  tcp: %s\n", log, udp_line, tcp)
	write_lines(&b, listeners_extra)
	strings.write_string(&b, "upstream:\n")
	if timeout != "" {
		fmt.sbprintf(&b, "  timeout: %s\n", timeout)
	}
	write_lines(&b, upstream_extra)
	fmt.sbprintf(&b, "  servers: %s\ncache: %s\nblocking: %s\n", servers, cache, blocking)
	write_lines(&b, extra)
	return strings.to_string(b)
}

// `text` on lines of its own: a newline after it when it has none.
@(private = "file")
write_lines :: proc(b: ^strings.Builder, text: string) {
	if text == "" {
		return
	}
	strings.write_string(b, text)
	if !strings.has_suffix(text, "\n") {
		strings.write_byte(b, '\n')
	}
}

/*
The DoH listener on loopback at `port`, serving `/dns-query` with `cert` and
`key` (the run's own when left empty), as a `listeners_extra` line for
`base_config`; `extra` is more keys inside the braces (", http2: false", say).
*/
doh_listener :: proc(r: ^Runner, port: int, extra := "", cert := "", key := "") -> string {
	return fmt.tprintf(
		`  doh: {{ enabled: true, address: "127.0.0.1", port: %d, path: /dns-query, cert_file: %s, key_file: %s%s }}`,
		port,
		cert if cert != "" else r.cert_file,
		key if key != "" else r.key_file,
		extra,
	)
}

// The DoT listener on loopback at `port`, as a `listeners_extra` line for
// `base_config`; `extra`, `cert` and `key` as for `doh_listener`.
dot_listener :: proc(r: ^Runner, port: int, extra := "", cert := "", key := "") -> string {
	return fmt.tprintf(
		`  dot: {{ enabled: true, address: "127.0.0.1", port: %d, cert_file: %s, key_file: %s%s }}`,
		port,
		cert if cert != "" else r.cert_file,
		key if key != "" else r.key_file,
		extra,
	)
}

// The DoT and DoH listeners on loopback at `dot_port` and `doh_port`, as
// `listeners_extra` lines for `base_config`; `cert` and `key` as for `doh_listener`.
tls_listeners :: proc(r: ^Runner, dot_port, doh_port: int, cert := "", key := "") -> string {
	return fmt.tprintf("%s\n%s", dot_listener(r, dot_port, cert = cert, key = key), doh_listener(r, doh_port, cert = cert, key = key))
}

// A stream listener on loopback at `port`, as a `tcp` value for `base_config`.
tcp_at :: proc(port: int) -> string {
	return fmt.tprintf(`{{ enabled: true, address: "127.0.0.1", port: %d }}`, port)
}

/*
Whether the server can be asked to drop to `nobody`: the run is root and the
account exists. `user` is then the `user: nobody` line to go under `server:`,
led by its newline, and `uid` is the account's.
*/
nobody_drop :: proc() -> (user: string, uid: posix.uid_t, ok: bool) {
	if posix.geteuid() != 0 {
		return
	}
	account := posix.getpwnam("nobody")
	if account == nil {
		return
	}
	return "\n  user: nobody", account.pw_uid, true
}

// The metrics endpoint on loopback at `port`, as a configuration line.
metrics_at :: proc(port: int) -> string {
	return fmt.tprintf("metrics: {{ enabled: true, address: \"127.0.0.1\", port: %d }}\n", port)
}

// One loopback upstream, as a `servers` value for `base_config`.
upstream_at :: proc(port: int) -> string {
	return fmt.tprintf(`["127.0.0.1:%d"]`, port)
}

// Loopback upstreams on `ports`, in order and each under `scheme` ("udp://",
// say, or none), as a `servers` value for `base_config`.
upstreams_at :: proc(ports: []int, scheme := "") -> string {
	b := strings.builder_make(context.temp_allocator)
	strings.write_byte(&b, '[')
	for port, i in ports {
		fmt.sbprintf(&b, "%s\"%s127.0.0.1:%d\"", ", " if i > 0 else "", scheme, port)
	}
	strings.write_byte(&b, ']')
	return strings.to_string(b)
}

// Validation off, as a configuration line, for a case about something else.
DNSSEC_OFF :: "dnssec: { enabled: false }\n"

/*
Turn DNSSEC validation off for cases that are not about it.

A shipped configuration validates, and the mock upstreams cannot produce a chain
of trust for the names they invent: leaving it on would turn every case in the
suite into a SERVFAIL about something none of them are asking. Cases that do
test validation write their own `dnssec:` block, which this leaves alone.
*/
@(private)
without_dnssec :: proc(config: string, allocator := context.temp_allocator) -> string {
	if names_key(config, "dnssec") {
		return config
	}
	return strings.concatenate({config, "\n", DNSSEC_OFF}, allocator)
}

/*
Whether `config` sets `key` anywhere: `key:` at the start of a line or after a
flow's `{` or `,`, outside a comment. A comment that mentions it, or a longer key
that ends in it, does not count.

shortcut: a `#` inside a quoted value is read as a comment; no suite config has
one, so revisit if a case quotes one.
*/
@(private = "file")
names_key :: proc(config, key: string) -> bool {
	for line in strings.split_lines(config, context.temp_allocator) {
		text := line
		if hash := strings.index_byte(text, '#'); hash >= 0 {
			text = text[:hash]
		}
		for at := strings.index(text, key); at >= 0; {
			end := at + len(key)
			before := strings.trim_right_space(text[:at])
			if end < len(text) && text[end] == ':' && (before == "" || strings.has_suffix(before, "{") || strings.has_suffix(before, ",")) {
				return true
			}
			next := strings.index(text[end:], key)
			at = end + next if next >= 0 else -1
		}
	}
	return false
}

/*
Run the case under `server.sandbox: mode` unless it names a mode itself: the
suite is how the syscall allowlist and the Landlock rules are known to cover
every path the server takes (#417). Added to the `server:` section the case
wrote, in the block or flow style it wrote it in, or as a section of its own.
*/
with_sandbox :: proc(config, mode: string, allocator := context.temp_allocator) -> string {
	if names_key(config, "sandbox") {
		return config
	}
	lines := strings.split_lines(config, context.temp_allocator)
	for line, i in lines {
		if !strings.has_prefix(line, "server:") {
			continue
		}
		rest := strings.trim_space(line[len("server:"):])
		if strings.has_prefix(rest, "{") {
			inner := strings.trim_space(rest[1:])
			sep := "" if strings.has_prefix(inner, "}") else ","
			lines[i] = fmt.aprintf("server: {{ sandbox: %s%s %s", mode, sep, inner, allocator = context.temp_allocator)
		} else {
			// The siblings' indent, from the first line that has content.
			indent := "  "
			for next in lines[i + 1:] {
				body := strings.trim_left(next, " ")
				if body == "" || strings.has_prefix(body, "#") {
					continue
				}
				if width := len(next) - len(body); width > 0 {
					indent = next[:width]
				}
				break
			}
			lines[i] = fmt.aprintf("server:\n%ssandbox: %s", indent, mode, allocator = context.temp_allocator)
		}
		return strings.join(lines, "\n", allocator)
	}
	return fmt.aprintf("%s\nserver:\n  sandbox: %s\n", config, mode, allocator = allocator)
}

// What the suite writes for `config`, at a start and at every reload alike, so a
// reload changes only what the case changed.
@(private = "file")
as_written :: proc(r: ^Runner, config: string, verbatim: bool) -> string {
	return config if verbatim else with_sandbox(without_dnssec(config), suite_sandbox(r))
}

/*
The mode every case runs under unless it names one: `strict`, except for a
binary built with AddressSanitizer, whose LeakSanitizer stops the process with
`ptrace` at exit and runs a symbolizer, neither of which the allowlist has.
*/
suite_sandbox :: proc(r: ^Runner) -> string {
	return "basic" if r.asan else "strict"
}

// Start the process without probing it. Callers that cannot use the UDP probe
// establish readiness themselves.
start_server_raw :: proc(
	r: ^Runner,
	config: string,
	udp_port: int,
	allow_fetch := false,
	// Write the configuration exactly as given, so a case can observe what the
	// shipped defaults do rather than what the suite prefers.
	verbatim := false,
	// The whole environment the process starts with, `KEY=VALUE` each; nil is
	// this process's own.
	env: []string = nil,
	// A command the binary runs under, such as a tracer; `process` is then that
	// command's, not the binary's.
	wrap: []string = nil,
) -> (
	srv: Server,
	ok: bool,
) {
	cfg_path := config_path(r, udp_port)
	log_path := filepath.join({r.work_dir, fmt.tprintf("elodin-%d.log", udp_port)}, context.temp_allocator) or_else ""

	written := as_written(r, config, verbatim)
	if werr := os.write_entire_file(cfg_path, transmute([]u8)written); werr != nil {
		fail(r, "cannot write the config to %s: %v", cfg_path, werr)
		return {}, false
	}

	log_file, lerr := os.open(log_path, {.Write, .Create, .Trunc}, os.Permissions_Read_All + {.Write_User})
	if lerr != nil {
		fail(r, "cannot open the log file %s: %v", log_path, lerr)
		return {}, false
	}
	defer os.close(log_file)

	command := make([dynamic]string, 0, 4 + len(wrap), context.temp_allocator)
	append(&command, ..wrap)
	append(&command, r.binary, "--config", cfg_path)
	if !allow_fetch {
		append(&command, "--no-fetch")
	}

	process, perr := os.process_start(
		os.Process_Desc{command = command[:], env = env, stdout = log_file, stderr = log_file},
	)
	if perr != nil {
		fail(r, "cannot start %s: %v", r.binary, perr)
		return {}, false
	}

	srv = Server {
		process  = process,
		udp_port = udp_port,
		// Heap: a Server outlives many cases, and end_case resets the temp
		// allocator between them.
		log_path = strings.clone(log_path, context.allocator),
		running  = true,
		// Carried on the server rather than looked up at stop time, so a case
		// that keeps one past the runner's frame still ends it the same way.
		graceful = r.graceful_stop,
		verbatim = verbatim,
	}
	return srv, true
}

// Each probe attempt's socket timeout: a datagram sent before the listener is
// bound is lost, so the probe retries rather than waits.
@(private)
PROBE_TIMEOUT :: 250 * time.Millisecond

// The CHAOS version.bind query every readiness probe sends, which the server
// answers locally, whatever its upstreams.
@(private)
probe_query :: proc() -> []u8 {
	return build_query("version.bind.", u16(dns.Type.TXT), class = u16(dns.Class.CH))
}

/*
Probe `port` over `over` until the server answers there, or `stop_waiting` says
to stop: its process has ended, or the case has hung.

No deadline of its own, on purpose. There is no time a start has to beat,
only something it has to do, and any budget is a guess at how slow a runner can
get: a start that downloads its lists, say, answers only once they are in
(`build_lists` runs before `arm_listeners`), and one such loopback download
under AddressSanitizer in CI outran five seconds. A slow start is waited out. A
broken one has exited - a configuration refused, a crash, a sanitizer report -
which the next attempt sees, so it fails at once with the log that says why.
One that hangs without exiting is given up on at `WAIT_HANG`.

The listeners are armed in order - udp, tcp, dot, doh - so each one a case dials
is probed in turn. DoT is asked the same CHAOS query as the others. DoH only
completes a handshake: its path is per-case configuration the harness is not
told, and the handshake is the part that races - a bare connect can succeed
against a listener whose accept loop is not running yet. The ALPN list is the
one the h2 cases offer, so the probe negotiates what they go on to negotiate.
*/
@(private)
wait_started :: proc(srv: ^Server, port: int, over: Probe) -> bool {
	query := probe_query()
	hang := wait_on(srv)
	for {
		answered: bool
		{
			// Unbounded, so each attempt gives back what it allocated.
			runtime.DEFAULT_TEMP_ALLOCATOR_TEMP_GUARD()
			switch over {
			case .Udp:
				answered = query_udp(port, query, context.temp_allocator, PROBE_TIMEOUT).ok
			case .Tcp:
				answered = query_tcp(port, query, context.temp_allocator, PROBE_TIMEOUT).ok
			case .Dot:
				answered = query_dot(port, query, context.temp_allocator).ok
			case .Doh:
				conn, ok := dial_tls(port, []string{"h2", "http/1.1"})
				if ok {
					close_conn(&conn)
				}
				answered = ok
			}
		}
		if answered {
			return true
		}
		if stop_waiting(hang) {
			return false
		}
		if over != .Udp {
			time.sleep(PROBE_RETRY_PAUSE) // lint:allow a refused dial comes back at once; see PROBE_RETRY_PAUSE
		}
	}
}

@(private)
Probe :: enum {
	Udp,
	Tcp,
	Dot,
	Doh,
}

/*
How long to wait between attempts at a stream listener that is not up yet.

The UDP probe needs no such pause: a datagram sent to an unbound port is
answered by nothing at all, so an attempt already costs `PROBE_TIMEOUT`. A dial
to a port nothing listens on is refused at once, on any stream transport, and
retrying it flat out would spin a core for as long as the start takes to save
milliseconds.
*/
@(private)
PROBE_RETRY_PAUSE :: 10 * time.Millisecond

/*
Poll the log until a line shows up, or give up.

The read-once counterpart, `log_contains`, is only sound when something already
establishes that the line is on the file: a query the server answered carries
its own query-log line, because `handle_query` logs before the response is
handed to the socket. Where the case learned what to expect from a *different*
observable - a receive timeout on a datagram nothing was sent back for, a
handshake that verifies against a renewed certificate - there is no such
ordering, and the line reaches the file on the server's own schedule. Reading
once then asserts that the write beat the read, which is a statement about the
machine rather than about the server.

So this re-reads until the needle appears or the server has ended, the same
shape as `wait_started`, and with no deadline for the same reason. It is also
how a server that is configured not to answer this suite - the `allow_from`
cases, which have to ask from a source outside the list - is waited for at all: the UDP probe can never
succeed there, and the line the listeners print once they are bound says the
same thing without needing an answer.
*/
wait_for_log :: proc(srv: ^Server, needle: string) -> bool {
	return wait_for_log_count(srv, needle, 1)
}

/*
The same wait, for a line this suite logs more than once.

A case whose own action repeats something an earlier case already provoked
cannot read for the line: the earlier one satisfies it and the wait returns
before this server has done anything. So it takes `log_count` before acting and
waits for one more than that.
*/
wait_for_log_count :: proc(srv: ^Server, needle: string, want: int) -> bool {
	return wait_file_count(srv, srv.log_path, needle, want)
}

/*
Whether the file at `path`, which `srv` writes, comes to hold `needle` at least
`want` times; a file that cannot be read yet holds it no times. Waited for until
it does or `stop_waiting` says to stop - read once more then, for a line written
on the way out - with no deadline of its own, as for `wait_started`.
*/
wait_file_count :: proc(srv: ^Server, path, needle: string, want: int) -> bool {
	holds :: proc(path, needle: string, want: int) -> bool {
		runtime.DEFAULT_TEMP_ALLOCATOR_TEMP_GUARD()
		data, err := os.read_entire_file(path, context.temp_allocator)
		return err == nil && strings.count(string(data), needle) >= want
	}
	hang := wait_on(srv)
	for !holds(path, needle, want) {
		if stop_waiting(hang) {
			return holds(path, needle, want)
		}
		time.sleep(20 * time.Millisecond) // lint:allow a poll of another process's file, which raises no event
	}
	return true
}

/*
Whether `srv`'s process has ended, reaping it if so, so that `stop_server` has
nothing left to stop. A wait that cannot tell counts as ended: there is nothing
left to wait on.
*/
server_ended :: proc(srv: ^Server) -> bool {
	if !srv.running {
		return true
	}
	state, err := os.process_wait(srv.process, 0)
	if err == nil && state.exited {
		srv.running = false
		srv.ended = state
		return true
	}
	return err != nil && err != os.General_Error.Timeout
}

/*
That `srv`, started on a configuration it must refuse, exits non-zero and logs
`needle`. Its exit is waited for with no deadline of its own (`wait_exit`). The
process is reaped here, so the
caller's deferred `stop_server` has nothing left to stop.
*/
expect_refused_start :: proc(r: ^Runner, srv: ^Server, needle: string) -> bool {
	state, ended := wait_exit(srv)
	if !check(r, ended, "the server kept running on a configuration it must refuse") {
		return false
	}
	exited := check(r, state.exit_code != 0, "the refusal exited 0")
	logged := check(r, log_contains(srv, needle), "the refusal does not say %q:\n%s", needle, read_log(srv))
	return exited && logged
}


/*
End a case's server.

SIGKILL by default, which is quick and says nothing about the process: whatever
it was doing stops where it stood. Under `--graceful-stop` it is asked first,
the way an init system would, because a binary built with a sanitizer only
reports what it found on its way out - and a killed process never gets there.
That is waited out however long it takes, since an instrumented exit walks the
whole heap and a kill would lose the report; the kill stays for a server the
signal could not reach, or that hung (`wait_exit`), which the wait reports
through `case_gave_up`.
*/
stop_server :: proc(srv: ^Server) {
	if srv.running && srv.graceful && !graceful_hung {
		// Once one shutdown has hung, every later one is killed instead, so a
		// regression costs the run one `WAIT_HANG` rather than one per server.
		if _, ok := signal_shutdown(srv); !ok && srv.running {
			graceful_hung = true
		}
	}
	if srv.running {
		_ = os.process_kill(srv.process) // lint:allow it may have ended on its own meanwhile, and the wait below reaps it either way
		_, _ = os.process_wait(srv.process) // lint:allow reaped only; how it ended was judged by the shutdown above
		srv.running = false
	}
	// Unconditional: a server that has already been stopped by other means
	// still left its log path behind.
	delete(srv.log_path)
	srv.log_path = ""
}

/*
Stop the server the way an init system would, and wait for it to go.

`stop_server` uses SIGKILL, which says nothing about whether the process can
shut itself down. This sends the signal systemd sends and reports how the
process ended. There is no deadline of its own: what a case asks of the stop -
that it did not wait out a download or a lookup - it reads off the log
afterwards (`wait_exit`). `ok` is false when the signal could not be sent or the
process did not end. The log is left in place for the caller to read.
*/
signal_shutdown :: proc(srv: ^Server) -> (state: os.Process_State, ok: bool) {
	if !srv.running {
		return {}, false
	}
	if posix.kill(posix.pid_t(srv.process.pid), .SIGTERM) != .OK {
		return {}, false
	}
	return wait_exit(srv)
}

/*
Wait for `srv`'s process to end, reaping it, for up to `WAIT_HANG`: no deadline
of its own, as for `wait_started`. Its own clock, not cut short by a wait that
gave up earlier in the case, so the stop after a hung case still gets its turn.
`ok` false is a process still running, or one whose end could not be read.
*/
wait_exit :: proc(srv: ^Server) -> (state: os.Process_State, ok: bool) {
	began := time.tick_now()
	for srv.running {
		s, err := os.process_wait(srv.process, POLL_INTERVAL)
		if err == nil && s.exited {
			srv.running = false
			srv.ended = s
			return s, true
		}
		if err != nil && err != os.General_Error.Timeout {
			return {}, false
		}
		if time.tick_since(began) >= WAIT_HANG {
			case_gave_up = true
			fmt.eprintfln("\nitest: a server has gone %v without exiting; giving the wait up", WAIT_HANG)
			return {}, false
		}
	}
	// Reaped already, by a wait that saw it end: how it ended is kept.
	return srv.ended, srv.ended.exited
}

/*
Ask for a certificate reload the way an operator would.

`systemctl reload` on the shipped unit sends this, or an operator's own
`kill -HUP` does. Unlike `signal_shutdown` there is nothing here to wait for -
the process keeps running - so this only reports whether the signal was
delivered; the caller checks the effect through the log or a fresh connection.
*/
signal_reload :: proc(srv: ^Server) -> bool {
	if !srv.running {
		return false
	}
	return posix.kill(posix.pid_t(srv.process.pid), .SIGHUP) == .OK
}

/*
Rewrite the server's file, send SIGHUP, and wait for `needle` to be logged once
more than it was: the line that says this reload, rather than an earlier one,
is over.
*/
reload_to :: proc(r: ^Runner, srv: ^Server, config: string, needle: string) -> bool {
	before := log_count(srv, needle)
	written := as_written(r, config, srv.verbatim)
	if !write_fixture(r, config_path(r, srv.udp_port), transmute([]u8)written) {
		return false
	}
	return signal_reload(srv) && wait_for_log_count(srv, needle, before + 1)
}

read_log :: proc(srv: ^Server) -> string {
	data, err := os.read_entire_file(srv.log_path, context.temp_allocator)
	if err != nil {
		return "(log unavailable)"
	}
	return string(data)
}

// One read of the log as it stands. Sound only where the case already holds an
// ordering that puts the line on the file - see `wait_for_log`, which is what a
// case that learned what to expect from some other observable wants instead.
log_contains :: proc(srv: ^Server, needle: string) -> bool {
	return strings.contains(read_log(srv), needle)
}

// Counts how often a substring appears in the server log; used to observe which
// upstream answered.
log_count :: proc(srv: ^Server, needle: string) -> int {
	return strings.count(read_log(srv), needle)
}

// SIGHUP, SIGINT and SIGTERM in a thread's signal mask.
STOP_AND_RELOAD_MASK :: u64(1) << (u64(posix.Signal.SIGHUP) - 1) | u64(1) << (u64(posix.Signal.SIGINT) - 1) | u64(1) << (u64(posix.Signal.SIGTERM) - 1)

/*
Which of the server's threads would take SIGTERM, SIGINT or SIGHUP (#416).

The kernel hands a process-directed signal to any thread that has it unblocked,
and one taken in a timed socket read fails that read with EINTR: a list
download, or an upstream read and the query behind it. Only the main thread,
whose reads are none of those, is to take them, so every other is started with
them blocked (`loop.spawn_thread`). Read from each thread's SigBlk, the mask the kernel
consults.

The main thread blocks them too while it starts a thread, and that thread can
act - ask an upstream, answer - before `loop.spawn_thread` returns and restores
the mask. So the masks are read again until the main thread takes them or
`stop_waiting` says to stop, and the last reading is returned.
*/
threads_taking_signals :: proc(srv: ^Server) -> (main_takes: bool, others, taking: int, ok: bool) {
	hang := wait_on(srv)
	for {
		{
			// A reading's scratch goes at once, or a long wait holds every one.
			runtime.DEFAULT_TEMP_ALLOCATOR_TEMP_GUARD()
			main_takes, others, taking, ok = read_signal_masks(srv.process.pid)
		}
		if !ok || main_takes || stop_waiting(hang) {
			return
		}
		time.sleep(20 * time.Millisecond) // lint:allow a poll of another process's masks, which raise no event
	}
}

// One reading of `threads_taking_signals`.
@(private = "file")
read_signal_masks :: proc(pid: int) -> (main_takes: bool, others, taking: int, ok: bool) {
	ids, listed := task_ids(pid)
	if !listed {
		return
	}
	for id in ids {
		mask, read := proc_status_field(fmt.tprintf("/proc/%d/task/%s/status", pid, id), "SigBlk")
		if !read {
			continue // a thread that has just ended
		}
		blocked, parsed := parse_hex_u64(mask)
		if !parsed {
			return
		}
		takes := blocked & STOP_AND_RELOAD_MASK != STOP_AND_RELOAD_MASK
		if id == fmt.tprintf("%d", pid) {
			main_takes = takes
			continue
		}
		others += 1
		if takes {
			taking += 1
		}
	}
	return main_takes, others, taking, true
}

/*
The thread ids of process `pid`, from `/proc/<pid>/task`, read with `readdir`
alone. `os.read_directory_by_path` opens every entry it lists, so a thread that
ends between the listing and the open fails the whole read; a name read here is
only a name, and a reader of its files skips one that has gone.
*/
task_ids :: proc(pid: int, allocator := context.temp_allocator) -> (ids: []string, ok: bool) {
	dir := posix.opendir(strings.clone_to_cstring(fmt.tprintf("/proc/%d/task", pid), context.temp_allocator))
	if dir == nil {
		return
	}
	defer posix.closedir(dir)
	found := make([dynamic]string, allocator)
	for {
		posix.set_errno(.NONE)
		entry := posix.readdir(dir)
		if entry == nil {
			return found[:], posix.get_errno() == .NONE
		}
		// Names here are digits, and `.` and `..`; each ends in a NUL inside its record.
		name := string(cstring(&entry.d_name[0]))
		if name != "." && name != ".." {
			append(&found, strings.clone(name, allocator))
		}
	}
}

// One numeric field of /proc/<pid>/`file`, such as `VmRSS` in KiB or `Threads`
// from `status`, or `AnonHugePages` (KiB, summed over the mappings by the kernel)
// from `smaps_rollup`.
proc_status_int :: proc(pid: int, field: string, file := "status") -> (n: int, ok: bool) {
	value := proc_status_field(fmt.tprintf("/proc/%d/%s", pid, file), field) or_return
	n64 := netx.parse_decimal(strings.trim_space(strings.trim_suffix(value, "kB")), u64(max(int))) or_return
	return int(n64), true
}

// A hex number of at most 64 bits, digits only, as `/proc` writes a signal mask.
parse_hex_u64 :: proc(s: string) -> (n: u64, ok: bool) {
	if s == "" || len(s) > 16 {
		return
	}
	for i in 0 ..< len(s) {
		v := netx.hex_digit(s[i]) or_return
		n = n << 4 | u64(v)
	}
	return n, true
}

// One field of a /proc status file, such as `VmRSS` or `SigBlk`, trimmed; not
// ok when the file cannot be read (a thread that has just ended) or lacks it.
proc_status_field :: proc(path, field: string) -> (value: string, ok: bool) {
	data, err := os.read_entire_file(path, context.temp_allocator)
	if err != nil {
		return
	}
	text := string(data)
	for line in strings.split_lines_iterator(&text) {
		if strings.has_prefix(line, field) && strings.has_prefix(line[len(field):], ":") {
			return strings.trim_space(line[len(field) + 1:]), true
		}
	}
	return
}

// --- DNS message helpers ---------------------------------------------------

/*
Decode a message, failing the case when the bytes cannot be read.

Every helper that reads one answers a question of the form "is this in it", and
a decode error must not come back as "no" - the same answer a readable message
with nothing in it gives - or a negative assertion would pass on bytes nothing
read, which is the one failure the suite most exists to catch.

A message rather than a reply: the cookie cases read what the mock upstream was
asked, so the bytes are as often a forwarded query, and naming the wrong one
would send a reader after the wrong half of the exchange.

Package-visible rather than file-private: the per-file helpers in the case files
read their own corner of a reply and want the same rule applied to the decode.
*/
decode_reply :: proc(
	r: ^Runner,
	wire: []u8,
	allocator := context.temp_allocator,
) -> (msg: dns.Message, ok: bool) {
	err: dns.Decode_Error
	msg, err = dns.decode_message(wire, allocator)
	if err != .None {
		fail(r, "the message (%d bytes) could not be decoded: %v", len(wire), err)
		return {}, false
	}
	return msg, true
}

// Build a query by hand rather than through the dns package, so a codec bug
// cannot hide by being applied to both sides.
build_query :: proc(
	name: string,
	qtype: u16,
	id: u16 = 0x4242,
	class := u16(dns.Class.IN),
	edns_size: u16 = 0,
	dnssec_ok := false,
	checking_disabled := false,
	// A COOKIE option to carry in the OPT record, which needs `edns_size` set.
	cookie: []u8 = nil,
	// A PADDING option, same again: the bytes a client pads its query with.
	padding: []u8 = nil,
	// An edns-tcp-keepalive option, same again. It carries no value: RFC 7828
	// section 3.1 gives OPTION-LENGTH 0 in a query, the TIMEOUT being the
	// server's to state.
	keepalive := false,
	// edns-key-tag options (RFC 8145 section 4.1), same again: each one's data.
	key_tags: [][]u8 = nil,
	allocator := context.temp_allocator,
) -> []u8 {
	buf := make([dynamic]u8, 0, 64, allocator)

	arcount: u16 = 1 if edns_size > 0 else 0
	dns.append_u16(&buf, id)
	append(&buf, 0x01, 0x10 if checking_disabled else 0x00) // RD, and CD when asked
	dns.append_u16(&buf, 1) // qdcount
	append(&buf, 0, 0, 0, 0) // ancount, nscount
	dns.append_u16(&buf, arcount)

	append_name(&buf, name)
	dns.append_u16(&buf, qtype)
	dns.append_u16(&buf, class)

	if edns_size > 0 {
		ttl: u32 = dns.EDNS_DO if dnssec_ok else 0
		append(&buf, 0) // root name
		dns.append_u16(&buf, u16(dns.Type.OPT))
		dns.append_u16(&buf, edns_size)
		dns.append_u16(&buf, u16(ttl >> 16))
		dns.append_u16(&buf, u16(ttl))
		rdlength := 0
		if cookie != nil {
			rdlength += 4 + len(cookie)
		}
		if padding != nil {
			rdlength += 4 + len(padding)
		}
		if keepalive {
			rdlength += 4
		}
		for tags in key_tags {
			rdlength += 4 + len(tags)
		}
		dns.append_u16(&buf, u16(rdlength))
		if cookie != nil {
			append_query_option(&buf, .Cookie, cookie)
		}
		if padding != nil {
			append_query_option(&buf, .Padding, padding)
		}
		if keepalive {
			// No TIMEOUT, which is the only shape a client sends.
			append_query_option(&buf, .TCP_Keepalive, nil)
		}
		for tags in key_tags {
			append_query_option(&buf, .Key_Tag, tags)
		}
	}
	return buf[:]
}

// One EDNS option, code, length and data, as `build_query` writes it.
@(private = "file")
append_query_option :: proc(buf: ^[dynamic]u8, code: dns.EDNS_Option_Code, data: []u8) {
	dns.append_u16(buf, u16(code))
	dns.append_u16(buf, u16(len(data)))
	append(buf, ..data)
}

// `name` in wire form, label by label to the root, by hand for the same reason.
append_name :: proc(buf: ^[dynamic]u8, name: string) {
	rest := strings.trim_suffix(name, ".")
	for len(rest) > 0 {
		label := rest
		if idx := strings.index_byte(rest, '.'); idx >= 0 {
			label = rest[:idx]
			rest = rest[idx + 1:]
		} else {
			rest = ""
		}
		append(buf, u8(len(label)))
		append(buf, ..transmute([]u8)label)
	}
	append(buf, 0)
}

/*
An upstream's denial of `name` A with `zone`'s SOA in authority, as a genuine
one carries: without it the cache turns the reply away for that alone. A NODATA
or NXDOMAIN by `rcode`, over an A record at `name` when `data` is set. On the
heap: a mock keeps its payloads past `end_case`, which empties the temp arena.
*/
denial_reply :: proc(name: string, rcode: dns.Rcode, zone: string, data := false) -> []u8 {
	answer := make([]dns.Record, 1 if data else 0, context.temp_allocator)
	if data {
		answer[0] = dns.Record{name = name, type = .A, class = .IN, ttl = 300, data = dns.Rdata_A{addr = {203, 0, 113, 9}}}
	}
	authority := make([]dns.Record, 1, context.temp_allocator)
	authority[0] = dns.Record {
		name  = zone,
		type  = .SOA,
		class = .IN,
		ttl   = 3600,
		data  = dns.Rdata_SOA {
			ns = strings.concatenate({"ns.", zone}, context.temp_allocator),
			mbox = strings.concatenate({"hostmaster.", zone}, context.temp_allocator),
			serial = 1,
			minimum = 600,
		},
	}
	msg := dns.Message {
		answer    = answer,
		authority = authority,
	}
	msg.flags.rcode = u8(rcode)
	return encode_reply(name, .A, msg)
}

/*
Encode `msg` as the reply to one `name`/`qtype` question: the question is set
and QR, RD and RA are on, whatever else `msg` carries. Nil when it cannot be
encoded whole, which a mock serves as no reply at all.
*/
encode_reply :: proc(name: string, qtype: dns.Type, msg: dns.Message, allocator := context.allocator) -> []u8 {
	msg := msg
	question := make([]dns.Question, 1, context.temp_allocator)
	question[0] = dns.Question {
		name  = name,
		type  = qtype,
		class = .IN,
	}
	msg.question = question
	msg.flags.qr = true
	msg.flags.rd = true
	msg.flags.ra = true
	wire, truncated, err := dns.encode_message(msg, allocator)
	if err != .None || truncated {
		return nil
	}
	return wire
}

// The info-code of the extended error a response carries (RFC 8914), or -1 if
// it has none.
extended_error :: proc(r: ^Runner, wire: []u8) -> int {
	code, _ := extended_error_with_text(r, wire) // lint:allow only the info-code is asked for
	return code
}

// The extended error a response carries, info-code and extra text, or -1 and "".
extended_error_with_text :: proc(r: ^Runner, wire: []u8) -> (code: int, text: string) {
	msg, ok := decode_reply(r, wire)
	if !ok {
		return -1, ""
	}
	data, found := dns.find_edns_option(msg, .Ext_Error)
	if !found || len(data) < 2 {
		return -1, ""
	}
	return int(data[0]) << 8 | int(data[1]), string(data[2:])
}

// The COOKIE option carried in a message, if it has one.
find_cookie :: proc(r: ^Runner, wire: []u8) -> (cookie: []u8, found: bool) {
	msg := decode_reply(r, wire) or_return
	return dns.find_edns_option(msg, .Cookie)
}

// The PADDING option carried in a message, if it has one.
find_padding :: proc(r: ^Runner, wire: []u8) -> (padding: []u8, found: bool) {
	msg := decode_reply(r, wire) or_return
	return dns.find_edns_option(msg, .Padding)
}

/*
The edns-tcp-keepalive option carried in a message, if it has one.

The raw bytes, as `find_cookie` and `find_padding` hand back theirs, rather than
the number inside them. A length is the whole of what separates the two shapes
RFC 7828 section 3.1 defines - none in a query, two octets in a response - so a
reader that decoded the value and reported a wrong length as "no option" would
answer "did this server write a keepalive" with "no" for the one wrong answer
worth catching: the client's own zero-length option echoed back verbatim. Those
are the bytes a case asserting absence has to be able to see.

`keepalive_units` is the other half, for the cases that want the number.
*/
find_keepalive :: proc(r: ^Runner, wire: []u8) -> (timeout: []u8, found: bool) {
	msg := decode_reply(r, wire) or_return
	return dns.find_edns_option(msg, .TCP_Keepalive)
}

// The TIMEOUT those bytes state, in the 100ms units of RFC 7828 section 3.1.
// `ok` is false for any length but the two octets a response carries.
keepalive_units :: proc(timeout: []u8) -> (units: u16, ok: bool) {
	if len(timeout) != 2 {
		return 0, false
	}
	return u16(timeout[0]) << 8 | u16(timeout[1]), true
}

// Whether `msg` is a whole header with TC set.
truncated :: proc(msg: []u8) -> bool {
	f, ok := dns.peek_flags(msg)
	return ok && len(msg) >= dns.HEADER_SIZE && f.tc
}

Header :: struct {
	id:       u16,
	qr:       bool,
	aa:       bool,
	tc:       bool,
	rd:       bool,
	ra:       bool,
	ad:       bool,
	cd:       bool,
	rcode:    int,
	qdcount:  int,
	ancount:  int,
	nscount:  int,
	arcount:  int,
}

/*
Read the header straight from the bytes, without the decoder under test.

A reply too short to hold one fails the case as well as handing back a zeroed
header: that zero reads as NOERROR with every count at zero, which is what most
cases assert, so bytes nothing could read would otherwise satisfy them. The caller's own
checks still run over the zeroed header, so a case that counts or accumulates
what it reads here - `cases_queryid.odin` draws distinct transaction IDs from it -
wants a length guard of its own rather than a second failure line.
*/
parse_header :: proc(r: ^Runner, wire: []u8) -> (h: Header) {
	if len(wire) < dns.HEADER_SIZE {
		fail(r, "the reply is %d bytes, too short to hold a header", len(wire))
		return {}
	}
	h.id, _ = dns.peek_id(wire) // lint:allow the length is checked above
	flags, _ := dns.peek_flags(wire) // lint:allow the length is checked above
	h.qr, h.aa, h.tc, h.rd = flags.qr, flags.aa, flags.tc, flags.rd
	h.ra, h.ad, h.cd = flags.ra, flags.ad, flags.cd
	// The header's own four bits: the OPT record's high bits are not this.
	h.rcode = int(flags.rcode)
	h.qdcount = int(u16(wire[4]) << 8 | u16(wire[5]))
	h.ancount = int(u16(wire[6]) << 8 | u16(wire[7]))
	h.nscount = int(u16(wire[8]) << 8 | u16(wire[9]))
	h.arcount = int(u16(wire[10]) << 8 | u16(wire[11]))
	return h
}

fixture :: proc(key: string) -> Fixture {
	for f in FIXTURES {
		if f.key == key {
			return f
		}
	}
	panic(fmt.tprintf("no fixture named %q", key))
}

// The A/AAAA addresses in a response, as dotted or colon text, for assertions
// that care about which answer came back.
answer_addresses :: proc(r: ^Runner, wire: []u8, allocator := context.temp_allocator) -> []string {
	msg, ok := decode_reply(r, wire, allocator)
	if !ok {
		return nil
	}
	out := make([dynamic]string, 0, len(msg.answer), allocator)
	for rec in msg.answer {
		#partial switch d in rec.data {
		case dns.Rdata_A:
			append(&out, fmt.aprintf("%d.%d.%d.%d", d.addr[0], d.addr[1], d.addr[2], d.addr[3], allocator = allocator))
		case dns.Rdata_AAAA:
			b := strings.builder_make(allocator)
			for i in 0 ..< 8 {
				if i > 0 {
					strings.write_byte(&b, ':')
				}
				fmt.sbprintf(&b, "%02x%02x", d.addr[i * 2], d.addr[i * 2 + 1])
			}
			append(&out, strings.to_string(b))
		}
	}
	return out[:]
}

/*
Ask the server `name`/`qtype` over UDP and read the reply's header: `ok` is
false, and the case failed with `what`, when nothing came back.
*/
ask :: proc(r: ^Runner, udp_port: int, name: string, qtype: u16, what := "no response") -> (res: Query_Result, h: Header, ok: bool) {
	// Temp: every caller reads the reply inside the case that asked.
	res = query_udp(udp_port, build_query(name, qtype), context.temp_allocator)
	if !check(r, res.ok, "%s", what) {
		return res, {}, false
	}
	return res, parse_header(r, res.wire), true
}

// That the reply carries exactly one address, and that it is `want`.
check_one_address :: proc(r: ^Runner, wire: []u8, want: string, what: string) -> bool {
	addrs := answer_addresses(r, wire)
	if !check(r, len(addrs) == 1, "%s: got %d addresses %v, want only %s", what, len(addrs), addrs, want) {
		return false
	}
	return check_eq_str(r, addrs[0], want, what)
}

// The first address in a reply's answer section, or "" when it has none.
first_address :: proc(r: ^Runner, wire: []u8) -> string {
	addrs := answer_addresses(r, wire)
	return addrs[0] if len(addrs) > 0 else ""
}

// Whether the answer section carries a record of this type, for assertions about
// which upstream's answer came back rather than about what is in it.
answer_has_type :: proc(r: ^Runner, wire: []u8, qtype: u16, allocator := context.temp_allocator) -> bool {
	msg := decode_reply(r, wire, allocator) or_return
	for rec in msg.answer {
		if u16(rec.type) == qtype {
			return true
		}
	}
	return false
}

// The smallest TTL in the answer section, for cache assertions.
min_answer_ttl :: proc(r: ^Runner, wire: []u8) -> (ttl: u32, ok: bool) {
	msg := decode_reply(r, wire) or_return
	if len(msg.answer) == 0 {
		return 0, false
	}
	ttl = max(u32)
	for rec in msg.answer {
		ttl = min(ttl, rec.ttl)
	}
	return ttl, true
}

first_cname_or_name :: proc(r: ^Runner, wire: []u8) -> string {
	msg, ok := decode_reply(r, wire)
	if !ok {
		return ""
	}
	for rec in msg.answer {
		if n, is_name := rec.data.(dns.Rdata_Name); is_name {
			return n.name
		}
	}
	return ""
}

/*
Verify a CMS SignedData structure with `openssl` and hand back what was inside it.

The Apple profile endpoint signs with the listener's own certificate, and the
only assertion worth making about a signature is one made by something that did
not produce it. `openssl cms` is that: an implementation with no share in this
server's idea of the format, reading the same bytes a device would.

`ca_file` is the certificate the signature is expected to chain to, so passing
the wrong one is how a case proves *which* certificate signed - which is what a
renewal has to change.
*/
cms_verify :: proc(r: ^Runner, der: []u8, ca_file: string) -> (payload: string, ok: bool) {
	der_path := fmt.tprintf("%s/cms-verify.der", r.work_dir)
	out_path := fmt.tprintf("%s/cms-verify.out", r.work_dir)
	if werr := os.write_entire_file(der_path, der); werr != nil {
		return "", false
	}

	command := []string{"openssl", "cms", "-verify", "-inform", "der", "-in", der_path, "-CAfile", ca_file, "-out", out_path}
	res := run_command(command, nil, fmt.tprintf("%s/cms-verify.log", r.work_dir))
	if !res.ok || res.exit_code != 0 {
		return "", false
	}
	data, rerr := os.read_entire_file(out_path, context.temp_allocator)
	if rerr != nil {
		return "", false
	}
	return string(data), true
}

/*
Whether the binary is built with AddressSanitizer, skipping case `name` if so.
A sanitizer's runtime answers malloc itself and ignores glibc's settings, and
its quarantine grows every process alike.
*/
built_with_asan :: proc(
	r: ^Runner,
	name: string,
	reason := "the binary is built with AddressSanitizer, whose allocator is not glibc's",
) -> bool {
	if r.asan {
		skip_case(r, name, reason)
	}
	return r.asan
}

// Whether the binary at `path` carries AddressSanitizer's runtime.
binary_has_asan :: proc(path: string) -> (asan: bool, err: os.Error) {
	// Heap: the binary is megabytes, and the temp allocator lives to the end of
	// a case.
	exe := os.read_entire_file(path, context.allocator) or_return
	defer delete(exe)
	return strings.contains(string(exe), "__asan_init"), nil
}

/*
Start `m`, or skip `group` when it will not: a mock that cannot bind says
nothing about the server. The mock is stopped and freed on the way out, so a
caller only defers `mock_stop` once this has said yes.
*/
mock_start_or_skip :: proc(r: ^Runner, m: ^Mock, group: string, cert_file := "", key_file := "") -> bool {
	if mock_start(m, cert_file, key_file) {
		return true
	}
	skip_case(r, group, fmt.tprintf("cannot start the mock %q on port %d", m.name, m.port))
	mock_stop(m)
	return false
}

// A mock named `name` on a port of its own, not yet started, answering each of
// `fixtures` with its captured response.
fixture_mock :: proc(r: ^Runner, name: string, fixtures: []Fixture) -> ^Mock {
	mock := mock_make(name, next_port(r))
	for f in fixtures {
		mock_reply(mock, f.qname, f.qtype, testkit.unhex(f.response, context.allocator))
	}
	return mock
}

// A started mock on a port of its own that answers every name with `addr`, or
// `group` skipped (see `mock_start_or_skip`).
synth_mock :: proc(r: ^Runner, name, group: string, addr: [4]u8) -> (m: ^Mock, port: int, ok: bool) {
	port = next_port(r)
	m = mock_make(name, port)
	mock_synth_all(m, addr)
	if !mock_start_or_skip(r, m, group) {
		return nil, port, false
	}
	return m, port, true
}

/*
How many descriptors a process holds, counted off `/proc/<pid>/fd` (`pid` 0 is
this process), or false when the directory cannot be read to the end.

Counted by `metrics.descriptor_count`, which opens none of the entries:
`os.read_dir` opens every entry it lists to fill in a `File_Info`, so a
descriptor closed between the listing and the open - a connection the server is
finishing with, a mock thread's socket - fails the whole read with ENOENT. The
one `opendir` holds is counted when `pid` is this process, the same on every
reading.
*/
open_descriptor_count :: proc(pid: int = 0) -> (n: int, ok: bool) {
	path: cstring = "/proc/self/fd" if pid == 0 else fmt.ctprintf("/proc/%d/fd", pid)
	count, count_ok := metrics.descriptor_count(path)
	return int(count), count_ok
}

/*
A self-signed pair naming `name` in both CN and SAN, so a verifying client
dialling `name` accepts one and refuses the other; `san` replaces the SAN where
given. P-256 unless `rsa`, which is RSA-2048: the key static-RSA key exchange
needs. OpenSSL's output goes beside `cert_path`, and to stderr when it fails;
its run is bounded as `run_command`'s are.
*/
generate_named_cert :: proc(cert_path, key_path, name: string, rsa := false, san := "") -> bool {
	key_args := []string{"-newkey", "rsa:2048"} if rsa else []string{"-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"}
	command := make([dynamic]string, context.temp_allocator)
	append(&command, "openssl", "req", "-x509")
	append(&command, ..key_args)
	append(
		&command,
		"-nodes",
		"-keyout",
		key_path,
		"-out",
		cert_path,
		"-days",
		"2",
		"-subj",
		fmt.tprintf("/CN=%s", name),
		"-addext",
		fmt.tprintf("subjectAltName=%s", san if san != "" else fmt.tprintf("DNS:%s", name)),
	)
	run := run_command(command[:], nil, fmt.tprintf("%s.openssl.log", cert_path))
	if run.ok && run.exit_code != 0 {
		fmt.eprintf("openssl exited %d:\n%s", run.exit_code, run.output)
	}
	return run.ok && run.exit_code == 0
}

// Complete a DoT handshake verifying the peer against `ca_file`, under the
// name the corresponding certificate was issued for. `false` covers both "no
// connection" and "the certificate presented was not the one trusted" - the
// suite only ever needs to tell "the expected certificate is live" from
// "it is not". An empty `ca_file` is `false`: `dial_tls` would verify nothing.
dot_handshake_verifies :: proc(dot_port: int, ca_file, hostname: string) -> bool {
	if ca_file == "" {
		return false
	}
	conn := dial_tls(dot_port, ca_file = ca_file, hostname = hostname) or_return
	close_conn(&conn)
	return true
}

// Retries the probe rather than sleeping a fixed amount: the reload is
// noticed on the maintenance loop's 200ms poll, which is fast but not
// instant, and a fixed sleep would either race it or pad every run. Until it
// verifies or `stop_waiting` says to stop, as for `wait_started`.
wait_for_handshake :: proc(srv: ^Server, dot_port: int, ca_file, hostname: string) -> bool {
	verifies :: proc(dot_port: int, ca_file, hostname: string) -> bool {
		runtime.DEFAULT_TEMP_ALLOCATOR_TEMP_GUARD()
		return dot_handshake_verifies(dot_port, ca_file, hostname)
	}
	hang := wait_on(srv)
	for !verifies(dot_port, ca_file, hostname) {
		if stop_waiting(hang) {
			return false
		}
		time.sleep(50 * time.Millisecond) // lint:allow a poll of another process's listener, which raises no event
	}
	return true
}

/*
Wait until nothing listens on TCP `port` any more: a server stopping closes its
listeners only after it has set `stop`, so a case that needs the stop in effect
waits on this rather than on the log line, which comes before. Until it is
closed or `stop_waiting` says to stop, as for `wait_started`.
*/
wait_port_closed :: proc(srv: ^Server, port: int) -> bool {
	hang := wait_on(srv)
	for tcp_port_open(port) {
		if stop_waiting(hang) {
			return false
		}
		time.sleep(50 * time.Millisecond) // lint:allow a poll of another process's listener, which raises no event
	}
	return true
}

// One `blocking.lists` entry, fetched from the HTTP mock at `path`; an empty
// `format` leaves it to be sniffed.
list_entry :: proc(name: string, http_port: int, path: string, format := "hosts") -> string {
	entry := fmt.tprintf(`{{ name: %s, url: "http://127.0.0.1:%d%s"`, name, http_port, path)
	return fmt.tprintf("%s, format: %s }}", entry, format) if format != "" else fmt.tprintf("%s }}", entry)
}

/*
A blocking configuration over `lists`, each a `list_entry`, with an upstream at
`upstream_port` and the cache off. The default `cache_dir` cannot be written, so
a case that wants the cached copy names one of its own.
*/
config_lists :: proc(
	udp_port, upstream_port: int,
	lists: []string,
	cache_dir := "/proc/elodin-cannot-write-here",
	refresh := "1s",
	log := "{ level: debug }",
	extra := "",
) -> string {
	return base_config(
		udp_port,
		upstream_at(upstream_port),
		log = log,
		timeout = "3s",
		blocking = fmt.tprintf(
			"{{ enabled: true, response: nxdomain, cache_dir: %q, refresh: %s, lists: [%s] }}",
			cache_dir,
			refresh,
			strings.join(lists, ", ", context.temp_allocator),
		),
		extra = extra,
	)
}

// Overwrite `dst` with `src`'s bytes, the way a renewal tool replaces a
// certificate file in place.
install_cert :: proc(dst, src: string) -> bool {
	data, err := os.read_entire_file(src, context.temp_allocator)
	if err != nil {
		return false
	}
	return os.write_entire_file(dst, data) == nil
}

// `tcp_port` of 0 leaves the stream listener off, which is what every case that
// is about datagrams wants: a listener nothing connects to would only be a port
// for the suite to collide on.
config_rate_limit :: proc(
	udp_port, upstream_port: int,
	limit: string,
	tcp_port := 0,
	// `::` for the case that needs both families on one port; loopback otherwise,
	// so the rest of the suite binds no more than it is asking about.
	udp_address := "127.0.0.1",
	// `warn` for every case that only reads answers, which is all of them but
	// the one asserting a startup line: what the limiter was configured with is
	// reported at `info`, and the rest of the suite has no use for those lines
	// or for the other dozen a start writes at that level. A refused datagram
	// logs nothing at any level short of debug, so this is about what a failing
	// case has to be read out of and not about the volume a flood produces.
	log_level := "warn",
) -> string {
	return base_config(
		udp_port,
		upstream_at(upstream_port),
		log = fmt.tprintf("{{ level: %s }}", log_level),
		timeout = "3s",
		tcp = tcp_at(tcp_port) if tcp_port > 0 else "{ enabled: false }",
		cache = "{ enabled: true, max_entries: 100 }",
		udp = fmt.tprintf(`{{ enabled: true, address: "%s", port: %d }}`, udp_address, udp_port),
		extra = fmt.tprintf(
			`server:
  # Pinned rather than derived from whatever machine the suite is running on:
  # the flood below has to fit inside max_pending for the unlimited run to be
  # the baseline it claims to be. Otherwise the case measures this machine's
  # shed threshold instead of the limiter.
  max_pending: 256
  rate_limit: {{ %s }}`,
			limit,
		),
	)
}
