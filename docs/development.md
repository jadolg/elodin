# Developing elodin

## Build

- [mise](https://mise.jdx.dev) pins the toolchain (Odin, clang, and Go for the
  benchmark) and runs the tasks; `mise install` fetches them and checks each
  download against `mise.lock`. After changing a version in `mise.toml`, run
  `mise lock` and commit both: CI and the image install with `--locked`, which
  refuses a version the lock does not list
- OpenSSL 3.x with headers (`openssl-devel` / `libssl-dev`) for DoT, DoH and the
  DNSSEC signature checks

Odin uses `clang` as its linker driver, so mise pins that too. The pinned clang
defaults to conda's sysroot, so the tasks pass `--sysroot=/ -B/usr/bin`
(`ELODIN_LDFLAGS` in `mise.toml`) to link against the system OpenSSL. Drop the
`clang` pin from `[tools]` and those flags are no longer needed.

```sh
mise trust
mise run build            # bin/elodin, with debug info
mise run release          # bin/elodin, optimised
mise run test             # unit tests
mise run itest            # integration tests against the built binary (after scripts/stack_frames.py)
mise run itest-release    # the same suite against the optimised build
mise run release-static   # bin/static/elodin: musl and OpenSSL linked in (needs docker)
mise run itest-static     # the suite against it, inside Alpine (needs docker)
mise run image            # the container image, elodin:dev: docker build . and its verify target
mise run itest-image      # the suite against the image's binary, then scripts/image-smoke.sh
mise run leakcheck        # the same suite under AddressSanitizer
mise run verify           # check + test + itest
mise run check            # -vet -strict-style on every package (tests included), and scripts/lint.py
mise run fuzz             # build the libFuzzer targets in src/fuzz
mise run fuzz-regression  # replay the committed corpus through each of them
mise run parity           # compare answers with the upstream's, synthetic upstream
mise run parity-regression # replay the seeds in testdata/parity-seeds
mise run re2-diff         # regex rules against urlfilter, AdGuard Home's engine
mise run run              # run locally on port 5354 with examples/dev.yaml
mise run certs            # self-signed certificate for local DoT/DoH testing
mise run bench            # throughput, latency, CPU and memory (see bench/README.md)
mise run deb              # a .deb from this checkout, into dist/
mise run clean            # remove bin/
```

## Layout

```
src/main/      entry point: arguments, startup order, signals, maintenance loop
src/dns/       message codec: names, compression, records, EDNS, TTL patching
src/yaml/      YAML subset parser and typed accessors
src/config/    configuration schema, loading, validation and sizing
src/filter/    sink-list matching and list-format parsers
src/brlock/    a reader-writer lock whose readers each count on a cache line of their own
src/cache/     LRU answer cache
src/dnssec/    validation: canonical form, signatures, NSEC/NSEC3, chain of trust
src/upstream/  transports (UDP/TCP/DoT/DoH), pooling, strategies, cookies, HTTP/1.1 and h2 clients
src/server/    resolver, listeners, DoH endpoint, cookies, local zones, list refresh
src/h2/        HTTP/2 framing, HPACK, and the server connection state machine
src/tlsx/      OpenSSL bindings and a small TLS wrapper
src/loop/      event loops: fibers, epoll, timers, waits that park, socket calls, and the
               clocks (`loop.now`, `loop.tick_now`); `check` refuses core:time's, which
               skip the vDSO, outside the tests, itest and fuzz
src/logx/      logging, in logfmt
src/quote/     `quote.Quoted`, which `%q` writes as ASCII only: every value a message shows
               with `%q` goes through it, and `check` refuses one that does not
src/netx/      core:net's address parsers, held to what an address and a port are; `check`
               refuses core:net's own outside the tests, itest and fuzz
src/metrics/   Prometheus exposition format, and process figures out of /proc
src/privdrop/  giving up root once the listeners hold their ports
src/sandbox/   no_new_privs, Landlock and the syscall allowlist (server.sandbox)
src/itest/     integration suite: harness, mock upstreams (DNS, HTTP, DoH/h2), clients, fixtures,
               and the upstream-parity check with its own independent wire walker
src/fuzz/      libFuzzer targets for the DNS, DNSSEC, HPACK, h2, HTTP/1.1, DoH, blocklist,
               regex, url, Retry-After and YAML parsers, and their shared harness
src/testkit/   fixtures the unit tests of more than one package share; only test files
               import it, and the lint holds it to the test rules
testdata/      fuzz corpus and dictionary, committed so a found crash stays
               found, the parity seeds that have found a divergence, plus
               gen/ - the generator behind the DNSSEC fixtures
bench/         benchmark harness and DNSSEC survey, in Go, with committed results
scripts/       fuzz and leak-check helpers; lint.py, the patterns `check` refuses;
               push-gate.sh and merge-gate.sh, which push and merge only past the
               gates; and re2diff/: regex rules against urlfilter, a Go generator
               and oracle with the Odin driver it runs
examples/      the annotated reference configuration, one per deployment (local-only,
               lan, small-device, public, container), a development one, and a
               Grafana dashboard
packaging/     systemd unit and the .deb build script
```

Everything that waits on the network runs on the event loops in `src/loop`: one
thread each, and on them fibers - a query, a connection, a racer, an upstream
reader - that park where they wait and are resumed by epoll or a timer. Code on
a loop waits only through `loop`'s calls (`wait_fd`, `sleep`, `Mutex`, `Cond`,
`Sema`, and the socket wrappers): a `core:sync` wait or a blocking socket there
puts every fiber on the loop to sleep, and a `sync.Mutex` held across a park is a
deadlock as soon as another fiber on the same loop asks for it. Off a loop - the
tests, the blocklist rebuild - the same calls block the thread as before.

A fiber's `context.temp_allocator` is a scratch arena of its own, freed when its
job returns; a few thread-locals (the pinned generation, the prefetch flag, the
handshake errno) are saved and restored with it (`loop.register_local`).

## Testing

`mise run verify` runs the type check, unit and integration tests. Leak checking
and fuzz regression run in CI; `mise run bench` measures rather than asserts.
`scripts/push-gate.sh` runs `check` and `test` and pushes only if both pass; the
integration suite, the parity seeds, the leak check and the fuzz corpus are CI's
to run on the pull request. `scripts/merge-gate.sh <pr>` merges only a head that
is not behind `main` and whose every check passed.

**Lint** (`scripts/lint.py`, part of `check`) refuses patterns that reviews kept
finding. Some rules hold for the whole tree (`strings.equal_fold` and
`strings.to_lower` outside tests, `strings.trim_space` in HTTP code, `strconv`'s
integer parsers on config and wire input, a format in `testing.expect`, a
`%q`, `%w` or `{:q}` outside the tests whose value is not given as a plain `%q` of
`quote.Quoted(...)`, or that sits in a format no call reads, such as a constant, an
import of `elodin:testkit` outside tests, a receive timeout tested by hand
rather than through `netx.timed_out`, `net.make_bound_udp_socket` outside `src/netx`
(it hands back a socket it could not bind, still open; `netx.bound_udp_socket`
does not), a `.odin:<line>` reference, an exported procedure nothing outside test files
calls, which belongs in a test file - the itest counts as a caller, a fuzz
target does not - and, in `.github/`, a third-party action not pinned by full
commit SHA on its `uses:` line (`actions/*` and `./` are exempt) and an `actions/checkout` whose
`with:` does not set `persist-credentials: false`, and, in a shell script that sets
`pipefail` (by `.sh` or a `#!` naming sh or bash), a pipe into `grep -q` or
`grep -m`, whose writer can die of SIGPIPE once grep has its match); others only for
lines a branch adds, diffed against `LINT_BASE` (default: the merge base with
`origin/main`): a discarded error or `ok` in a test, `time.sleep` and `time.now`
in tests, `strconv`'s integer parsers in tests and the itest, comments
narrating history, and a bare `512`, `1232` or `65535` in code, where a named
size belongs, outside a scalar constant's own declaration (`NAME :: 512`,
`NAME : T : 512`); a type, a procedure or a composite literal is not exempt. A deliberate exception carries
`lint:allow <reason>` on its line. `scripts/lint_test.py` holds each rule to what
it refuses and allows, and `.claude/hooks/guard_test.py` does the same for the
Claude Code hook; `check` runs both.

**Unit tests** (`mise run test`) run per package, so a failure names one. One
test on its own is `odin test src/<pkg> -collection:elodin=src
-define:ODIN_TEST_NAMES=<pkg>.<test>`, after `mise run prepare` has assembled
the fiber switch into `bin/elodin_switch.o`, which every build links. The task
also runs the bench's own Go tests (`cd bench && go test ./...`). They
cover:

- the message codec: round trips for every modelled RDATA type, compression,
  truncation, EDNS, pointer loops, hostile record counts
- the YAML parser, configuration loading, list parsing and matching, the cache
- the HTTP/2 codec; the HPACK cases use the worked examples in RFC 7541
  appendix C, so the codec is checked against the specification, not itself
- regression tests in `tlsx`, `upstream`, `h2` and `server` for bugs found by
  other means

The DNSSEC cases use real signed traffic captured from a public resolver
(`src/dnssec/fixtures_test.odin`): the root and `com` (RSA/SHA-256),
`example.com` and `www.cloudflare.com` (ECDSA P-256), `ed25519.nl` (Ed25519), an
NSEC denial from the root, an NSEC3 denial from `com`, and an unsigned
delegation. The validator walks each chain in full. The same fixtures are then
tampered with (a flipped address byte, a stripped signature, a corrupted DS
digest, a mismatched anchor, a clock a year later) and each must come back
bogus. The tests pin the validation time, since the signatures expire. Three
cases cover specific attacks, each confirmed to fail against the code before its
fix:

- a DNSKEY set signed by a key sharing the attested key's tag
- an injected RRSIG naming the zone a denial is checked against
- a response built to maximise upstream lookups for one question

**Integration tests** (`mise run itest`) start the built binary as a separate
process against scripted mock upstreams, so they test what ships. The suite is
hermetic: no public resolver is contacted, ports come from a private range, and
the suite generates its own TLS certificate.

```
mise run itest              # summary
./bin/itest -v              # one line per case
./bin/itest --keep          # keep the working directory and server logs
./bin/itest --binary <path> # test a specific build
```

The cases that bind outsized copies of `/etc/passwd` and `/etc/group` need a
private user and mount namespace (`unshare -rm`). They skip where one can't be
made: in a container under Docker's default seccomp profile, or as an
unprivileged user where AppArmor restricts unprivileged user namespaces. With
`ELODIN_ITEST_NEED_USERNS` set to anything, they fail there instead. CI sets it
in the `test`, `itest-release` and `leakcheck` jobs, which lift that
restriction first. The Docker jobs (`itest-static`, `image`) leave it unset and
skip them.

It covers:

- the command line and `--check`, orderly shutdown, and that every log line of a
  real run parses as logfmt
- the wire format: captured fixtures replayed and compared byte for byte, EDNS
  forwarding, 0x20 case preservation, truncation, FORMERR/NOTIMP handling;
  forwarded transaction ids per RFC 5452
- `allow_from` and the UDP answer-size ceiling
- every listener, including DoH over both HTTP versions and the Apple profile
  end to end; h2 upstreams
- blocking and rewrites in every mode: the new record types from their zone-file
  form, additive rules falling through, PTR synthesis in both families and each
  case that gets none
- rate limiting on every budget, including the per-client connection-table share
  and connection-open rate
- the rebinding guard on and off, the cache
- all three upstream strategies with health cooldown and pooling; per-domain
  routes, including nested ones and an anchor that restores validation
- blocklist downloads and their cache directory
- DNSSEC refusal and the CD bypass, the reserved-name table with each key,
  cookies in both directions
- certificate and configuration reload over `SIGHUP`, the metrics endpoint

`src/itest/fixtures.odin` holds real DNS responses captured from a public
resolver, including compression pointers, DNSSEC records and types the codec
does not model. The mock replays them verbatim and the suite compares the bytes
the client receives with the bytes the upstream sent. Fixtures generated with
elodin's own encoder would let a codec bug agree with itself.

**Memory** is checked in two places:

- `odin test` wraps each test in a tracking allocator, and
  `ODIN_TEST_FAIL_ON_BAD_MEMORY` (set by `mise run test`) makes a finding fail
  the test. This only catches a procedure that keeps memory it was lent: the
  query path allocates from its fiber's scratch, freed whole, and the rest
  belongs to the running server, not to anything a unit test calls.
- `mise run leakcheck` builds the binary with `-sanitize:address` and runs the
  integration suite against it, asking each server to exit rather than killing
  it, since ASan reports on exit. This reaches the configuration, the listeners'
  TLS contexts, and the answers a racer allocates on the heap because they may
  outlive the caller's scratch. Being ASan, it also catches use-after-free, and
  it builds with `-define:ELODIN_SCRATCH_DEBUG=true`, which makes every scratch
  allocation a heap allocation of its own so that a pointer kept past a fiber's
  reset is reported rather than read out of reused arena. It is not part of
  `mise run verify`; CI runs it on every change.

**Fuzzing** covers the parsers that read untrusted bytes, one libFuzzer target
each under `src/fuzz/`:

| target | parser |
|---|---|
| `dns` | `dns.decode_message`, and its re-encode under a size limit (`encode_message`'s truncation walk, as `fit_response` runs it), checked to stay within the limit, decode again, keep every answer and authority record and the rcode unless it sets TC, set TC only when something was left out, and keep the OPT record wherever it fits; `dns.cut_to_fit`, the cut `fit_response` and the cache make on the raw bytes first, checked to read wherever the whole message reads, to fit to the same answer and authority records and rcode, to set TC wherever the whole message's fit does, and to write each additional RRset whole or not at all; `dns.truncated_response`, which the UDP read loop calls on a rate-limited query without decoding it; and the walkers and in-place editors the server runs on an upstream's raw answer (EDNS, including the OPT record appended for an EDNS client, TTL, rcode and question-case) |
| `h2` | the HPACK decoder |
| `yaml` | the configuration file parser |
| `http` | the HTTP/1.1 response reader used for list downloads and DoH upstreams |
| `list` | the blocklist formats |
| `dnssec` | the DNSSEC RDATA parsers and the DER built from an upstream's keys and signatures |
| `h2conn` | the h2 frame layer and stream state machine, server and client side |
| `doh` | the HTTP/1.1 request parser DoH clients write into |
| `url` | `netx.split_url` and `netx.resolve_reference`, which a list download's redirect `Location` goes through |
| `retry_after` | `h2.parse_retry_after`, the delay-seconds and three HTTP-date forms of a DoH upstream's `Retry-After` |

The two HTTP readers take a socket, so their targets feed them one end of a
socket pair holding the input.

Odin has no `-fsanitize=fuzzer`, so `mise run fuzz` emits LLVM IR per target and
has clang instrument and link it into `bin/fuzz_*`, with ASan on, bounds checks
kept and `ELODIN_SCRATCH_DEBUG` set. The fiber switch is assembly that `odin build`
would assemble itself; the task assembles and links it for IR.

- `.github/workflows/fuzz.yml` fuzzes nightly against a corpus cached between
  runs; `workflow_dispatch` runs it on demand after a parser changes.
- `mise run fuzz-regression`, run by CI on every change, replays
  `testdata/fuzz-corpus/` through each target once without generating anything,
  so a found crash stays found.
- A target needing inputs longer than libFuzzer's default cap (4 KB, or its
  largest seed if longer) puts the cap in
  `testdata/fuzz-corpus/<target>.max_len`, next to its optional `.dict`: one
  line holding a bare number, plus only `#` comment lines or empty lines.
  `scripts/fuzz-max-len.sh` reads it and refuses anything else. Such a target
  also runs with `-len_control=0`, so it gets inputs up to the cap from the
  start.
- A target that feeds its input through a socket refuses a cap above
  `harness.MAX_FEED` at start-up, since `feed` truncates anything longer.

**Regex rules against AdGuard Home** (`mise run re2-diff`): random patterns,
valid RE2 and not, and random names built from wire bytes go through
urlfilter's `DNSEngine`, the name spelled as miekg/dns spells it, and through
elodin. A pattern elodin keeps must block exactly the names urlfilter blocks;
one it refuses is counted, not failed. `RE2DIFF_ARGS="-n 200000 -seed 7 -v"`
sets the count and seed and lists the refused patterns urlfilter would have
blocked with. `fuzz.yml` runs two million nightly.

**Parity with the upstream** (`mise run parity`) checks that nothing is lost
between the two sides of the resolver, rather than whether a given answer is
right. A seeded generator makes queries nobody wrote a case for: types the codec
has no structure for, unknown EDNS options, names with bytes a hostname never
holds, 0x20 case randomisation, every transport. Every field of every answer is
compared with the upstream's: the full twelve-bit rcode with the extended half
reassembled, each header flag, and each section as a multiset of records with
names inside RDATA expanded. Every allowed difference is listed in
`src/itest/parity_compare.odin` with its reason and citation; any other
difference fails the run.

The OPT record is checked the other way round. RFC 6891 section 6.1.1 forbids
forwarding or caching it, so elodin writes its own (`normalise_client_opt` in
`src/server/resolver.odin`). The check is that nothing of the upstream's
crossed: none of its options reach the client, the DO bit echoes the query, not
the answer, and the reserved flag bits are zero.

There are two modes, of different strength:

- **Synthetic upstream**: the reference is the exact message elodin received,
  from a mock that answers any name and type deterministically from a zone of
  awkward constructs (a compressed name inside the RDATA of every type that may
  carry one; character-strings empty, full-length and in long runs; TTLs at both
  ends of their range; unassigned types with opaque RDATA; answers too large for
  a datagram; an OPT carrying a cookie and an NSID). Hermetic and reproducible,
  so any divergence is elodin's.
- **Real resolver** (`--parity-upstream 1.1.1.1:53`): the reference is a second,
  byte-identical query sent straight to it, retried over TCP if truncated. A
  real resolver rotates RRsets, expires TTLs and answers from different anycast
  nodes, so a name must answer the same way twice before it is used, and a
  difference must survive re-asking. It finds answers no mock would serve.

**Scenarios** (`--parity-scenario <name|all>`, listed in
`src/itest/parity_scenario.odin`) run each mode against configurations closer to
a resolver in service. Each moves several levers at once:

- the upstream transport (UDP, TCP, DoT, DoH)
- the strategy (failover, race, round robin) and a zone routed elsewhere
- the cache; cookies off or required
- the UDP ceiling at 512, 1232 and 4096
- block rules on a name and on a CNAME target, with an allow rule inside them
- clients over UDP, TCP, DoT, and DoH as POST, GET and HTTP/2
- the rarer legal traffic (`wide`, `wide-cache`, `wide-tight`; see
  `src/itest/parity_wide.odin`): other opcodes, header and OPT bits a receiver
  ignores, payload sizes under 512, the remaining assigned types and their null
  and empty forms; replies with every rcode, extended ones included, DNAME
  synthesis, denials behind a CNAME, referrals, AD set, no OPT record or one
  ahead of the glue, and close to 64 KB
- live only: validation and the cache both off, and the upstream reached over
  DoT or DoH at the resolver's own name

What a scenario answers itself is checked, not skipped: a blocked name gets the
configured block response without asking the upstream; a `cookies.require`
client gets BADCOOKIE and a cookie with its own half before its query is held to
parity; a route reaches its own upstream and nothing else; a cached answer's
TTLs have counted down by no more than the entry's age.

Both modes use their own wire walker (`src/itest/parity_wire.odin`), which does
not import `elodin:dns`: a comparator built on the codec under test would lose a
record identically on both sides and report agreement.

**Seeds**: every query in a run derives from one 64-bit seed, printed during the
run and in any failure, so `--parity-seed` reproduces a nightly run locally.
`mise run parity-regression` replays the seeds in `testdata/parity-seeds` (those
that have found something) on every pull request.

**Nightly**: `.github/workflows/parity.yml` runs both modes nightly with a fresh
seed.

- The synthetic job is a gate: its reference is exact, so a divergence is a bug.
- The live job only reports: two queries to one anycast address can hit nodes
  with different data, and elodin's cache can answer without asking. That noise
  runs at about one query in two hundred. Findings are followed up by hand,
  usually by reproducing them against the synthetic upstream.

The live mode has no mise task, so a bare `mise run` never reaches a public
resolver; run `./bin/itest --parity --parity-upstream <host:port>` yourself.

A live run reads the host clock before its first query, because signatures are
judged against it. When `chronyc tracking` (synchronised) puts the clock more
than 60 seconds off NTP time, the run exits 1 with `itest: the host clock: ...`
before it claims a port or sends anything. Fix the clock (`sudo chronyc
makestep`) and run again. Otherwise it prints a `clock:` line: the measured
offset, `timedatectl`'s `NTPSynchronized` when chronyc cannot measure, or
`unchecked` when neither tool answers. The run goes ahead in those cases. The
clock is read again after each scenario that sent queries: one that has moved
past the limit fails `parity: the host clock` naming that scenario, whose
divergences are then the clock's, and the run stops. The synthetic mode skips
the check, since its answers carry no signatures.

```
mise run parity                                   # 2000 queries per scenario, synthetic upstream
./bin/itest --parity --parity-seed 1 -v           # reproduce one run
./bin/itest --parity --parity-scenario cache      # one scenario; `all` for every one
./bin/itest --parity --parity-explain             # print the allowed differences too
./bin/itest --parity --parity-upstream 1.1.1.1:53 --parity-scenario all # against a real resolver
```

**Against live DNS**: the layers above show that forged answers are refused, but
not that working names keep working; a validator refusing everything would pass
them. From `bench/`, `go run ./cmd/bench -survey 9.9.9.9:53` resolves every name
in `bench/domains.txt` through elodin with validation on and through a reference
validating resolver, and compares rcode and AD bit. The deliberately broken
zones in the list must be refused and everything else must resolve. Names served
without the AD bit are the SHA-1 downgrade described under
[DNSSEC](dnssec.md#dnssec), a property of the host's crypto policy, not the
zone.

**HTTP/2 interop** with a foreign implementation (curl, via nghttp2) is checked
by hand: `curl --http2 -k -H 'content-type: application/dns-message'
--data-binary @query.bin https://127.0.0.1:443/dns-query`.

**CI** (`.github/workflows/ci.yml`) runs on every pull request and every push to
`main`:

- once: `mise run check`, `fuzz-regression`, `parity-regression`, `leakcheck`,
  `itest-release`
- on both architectures: `mise run test`, `itest`, `itest-static`, `itest-image`, `build`, and `mise run deb`,
  whose package is installed on the runner, made to resolve a handful of names
  through the resolver takeover it performs, then removed, checking the runner
  gets its own resolver back

When a job that builds Odin code fails, the core of any process that crashed
in it, the compiler included, is in a `cores-<job>-<arch>-<attempt>` artifact,
kept 14 days (`.github/actions/core-dumps`); a green job uploads none. A job
keeps its first ten cores; the first five get a gdb backtrace in the log and
their binary in the artifact. Anything built with `-sanitize:address` (the
leakcheck server, the fuzz targets) leaves no core: AddressSanitizer sets its
core limit to 1, which makes the kernel skip a piped dump. A test thread's
own segfault is caught by the Odin test runner and fails that test instead. A
crash in a thread a test starts spins in the runner's handler; a minute
before the `test` step's 15-minute timeout the test binaries get SIGABRT,
which leaves that core.
