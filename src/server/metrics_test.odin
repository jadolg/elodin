package server

import "core:fmt"
import "core:net"
import "core:reflect"
import "core:slice"
import "core:strconv"
import "core:strings"
import "core:testing"
import "core:time"
import "elodin:cache"
import "elodin:config"
import "elodin:dns"
import "elodin:loop"
import "elodin:testkit"
import "elodin:tlsx"
import "elodin:upstream"

/*
The page `metrics_fixture` renders with `stats`, and with whichever components a
case is about. `limiter` defaults to none, which is what every case about `Stats`
wants: the endpoint reads the limiter's counters through `rate_limit_stats`,
which answers zeroes for a nil one. A case about those counters passes one in.
*/
@(private = "file")
render_fixture :: proc(
	stats: Stats,
	limiter: ^Rate_Limiter = nil,
	group: ^upstream.Group = nil,
	profiles: ^Profile_Signer = nil,
) -> string {
	cfg: config.Config
	s := metrics_fixture(&cfg, stats)
	s.limiter = limiter
	s.group = group
	s.profiles = profiles
	return render_with(&s)
}

@(private = "file")
render_with :: proc(s: ^Server) -> string {
	listeners: Listeners
	return render_metrics(s, &listeners, context.temp_allocator)
}

// A failover group of the one upstream `spec` names, which the caller frees with
// `destroy_one_upstream_group`.
@(private = "file")
one_upstream_group :: proc(t: ^testing.T, spec: config.Upstream_Spec, loc := #caller_location) -> (g: upstream.Group, ok: bool) {
	u, uerr := upstream.make_upstream(spec, 0, time.Second, context.allocator)
	if !testing.expectf(t, uerr == .None, "cannot build the upstream: %v", uerr, loc = loc) {
		return {}, false
	}
	servers := make([]^upstream.Upstream, 1, context.allocator)
	servers[0] = u
	return upstream.Group{servers = servers, strategy = .Failover, attempts = 1}, true
}

@(private = "file")
destroy_one_upstream_group :: proc(g: ^upstream.Group) {
	upstream.destroy(g.servers[0])
	delete(g.servers, context.allocator)
}

// The metric name a `# TYPE` line declares, or false for any other line.
@(private = "file")
type_name :: proc(line: string) -> (name: string, ok: bool) {
	if !strings.has_prefix(line, "# TYPE ") {
		return "", false
	}
	name = line[len("# TYPE "):]
	if space := strings.index_byte(name, ' '); space > 0 {
		name = name[:space]
	}
	return name, true
}

/*
Every counter the log line reports has a series here.

The failure this guards against is the one `test_stats_of_carries_every_counter`
guards against a field further up: a counter the query path maintains, that the
endpoint never publishes, is a number an operator cannot alert on and has no way
of knowing is missing - the scrape looks complete either way.

Distinct values, so a series reading the wrong field fails rather than passing
on a coincidence.
*/
@(test)
test_every_counter_reaches_the_endpoint :: proc(t: ^testing.T) {
	page := render_fixture(DISTINCT_STATS)

	// Each field of `Stats` and its series, read from the endpoint below. The
	// walk after it holds the table to every field there is.
	series := []struct {
		field, line: string,
	} {
		{field = "queries", line = "elodin_queries_total 1"},
		{field = "blocked", line = `elodin_answers_total{outcome="blocked"} 2`},
		{field = "cached", line = `elodin_answers_total{outcome="cached"} 3`},
		{field = "forwarded", line = `elodin_answers_total{outcome="forwarded"} 4`},
		{field = "failed", line = `elodin_answers_total{outcome="failed"} 5`},
		{field = "rewritten", line = `elodin_answers_total{outcome="rewritten"} 6`},
		{field = "dropped", line = "elodin_queries_dropped_total 7"},
		{field = "refused", line = "elodin_queries_refused_total 8"},
		{field = "conn_refused", line = "elodin_connections_refused_total 9"},
		{field = "conn_failed", line = "elodin_connections_failed_total 10"},
		{field = "handshakes", line = "elodin_tls_handshakes_total 11"},
		{field = "secure", line = `elodin_dnssec_answers_total{result="secure"} 12`},
		{field = "bogus", line = `elodin_dnssec_answers_total{result="bogus"} 13`},
		{field = "rebind", line = "elodin_rebind_refused_total 14"},
		{field = "special_use", line = "elodin_special_use_total 15"},
		{field = "accept_backoff", line = "elodin_accept_backoffs_total 16"},
		{field = "coalesced", line = "elodin_answers_coalesced_total 18"},
		{field = "upstream_shed", line = "elodin_queries_upstream_shed_total 19"},
	}
	for name in reflect.struct_field_names(Stats) {
		if name == "unreadable_rcode" {
			continue
		}
		listed := false
		for row in series {
			if row.field == name {
				expect_line(t, page, row.line)
				listed = true
			}
		}
		testing.expectf(t, listed, "Stats.%s has no series in this table", name)
	}
	/*
	`unreadable_rcode` is the one counter whose series is not here, and
	deliberately: it is published per upstream, because "which of the group is
	doing this" is the question it exists to answer and a total cannot.
	`sum()` gives the figure this line would have. Its series is pinned by
	`test_an_unreadable_rcode_is_published_against_the_upstream` below, over a
	group this fixture has no room for; the stats line's total is pinned by the
	reflection walk in `test_the_stats_line_carries_every_counter`.
	*/
	free_all(context.temp_allocator)
}

/*
The limiter's own counters reach the endpoint too, including the connections it
refused.

Separate from the test above because these do not come off `Stats`: the endpoint
reads them through `rate_limit_stats`, so a counter added to the limiter and not
added there publishes a zero for as long as nobody checks. `conn_rate_limited`
is the one that matters most here - `elodin_connections_refused_total` reading
zero through a handshake flood is the blindness issue #247 was filed about, and
a series that reported the connection-rate bound as a flat zero would be the
same blindness with a metric name on it.
*/
@(test)
test_the_limiters_counters_reach_the_endpoint :: proc(t: ^testing.T) {
	// Distinct values, so a series reading the wrong counter fails.
	limiter := make_rate_limiter(500, 2)
	defer destroy_rate_limiter(limiter)
	limiter.limited = 3
	limiter.slipped = 5
	limiter.conn_limited = 7

	page := render_fixture(Stats{}, limiter)
	expect_line(t, page, "elodin_rate_limited_total 3")
	expect_line(t, page, "elodin_rate_limit_slipped_total 5")
	expect_line(t, page, "elodin_connections_rate_limited_total 7")
	free_all(context.temp_allocator)
}

/*
A failing upstream is published with what went wrong, not only that it failed.

`elodin_upstream_failures_total` is a single number per upstream, and the log
cannot stand in for the split: each kind is warned about at most once a minute,
so an operator reading the log sees that a kind happened and nothing about how
often. Between a `timeout` and
a `tls_failed` against the same server lie different problems and different
fixes, so the scrape carries the breakdown.

A real exchange rather than a hand-set counter, so the wiring from `exchange`
through `record_failure` to the page is what is under test. The port is one
the kernel has just handed back, so connecting to it is refused at once and
nothing here waits for a timeout.
*/
@(test)
test_a_failed_exchange_is_published_with_its_kind :: proc(t: ^testing.T) {
	// A port nobody is listening on: bound to learn a free one, then dropped.
	probe, bound, listening := testkit.listen_loopback(t)
	if !listening {
		return
	}
	net.close(probe)

	g, gok := one_upstream_group(t, config.Upstream_Spec{name = "broken", kind = .TCP, address = "127.0.0.1", port = bound.port})
	if !gok {
		return
	}
	defer destroy_one_upstream_group(&g)

	query := dns.Message {
		id       = 0x7a7a,
		question = []dns.Question{{name = "example.com.", type = .A, class = .IN}},
	}
	query.flags.rd = true
	wire, _, enc_err := dns.encode_message(query, context.temp_allocator)
	if !testing.expectf(t, enc_err == .None, "cannot encode the query: %v", enc_err) {
		return
	}

	_, xerr := upstream.exchange(g.servers[0], wire, 500 * time.Millisecond, context.temp_allocator)
	if !testing.expectf(t, xerr == .Dial_Failed, "expected a refused dial, got %v", xerr) {
		return
	}

	page := render_fixture(Stats{}, group = &g)

	expect_line(t, page, `elodin_upstream_failure_kind_total{upstream="broken",error="dial_failed"} 1`)
	// The total it splits still reads the same, which is what lets the two be
	// graphed together: the kind family is a breakdown, not a second count.
	expect_line(t, page, `elodin_upstream_failures_total{upstream="broken"} 1`)
	// And a kind that did not happen is not stated at all, rather than stated
	// as a zero for every member of the enum against every upstream.
	testing.expect(
		t,
		!strings.contains(page, `error="timeout"`),
		"a kind this upstream never produced was published anyway",
	)

	free_all(context.temp_allocator)
}

/*
The upstream that sent an rcode no client could read is named in the scrape.

The line the server logs for one of these is said once a window and demoted
to debug between, because the bytes behind it are ones an on-path attacker can
write - so a four-member group with one broken member would otherwise leave an
operator watching a total climb with no way to tell which member. Nor does
`elodin_upstream_failures_total` say: `resolve_insisting` refuses to count this
as a failure, on purpose, so the offending server keeps a clean failure count
and an `elodin_upstream_up` of 1.

No socket is opened. `make_upstream` resolves a literal address and builds the
structure; nothing here sends anything.
*/
@(test)
test_an_unreadable_rcode_is_published_against_the_upstream :: proc(t: ^testing.T) {
	g, gok := one_upstream_group(t, config.Upstream_Spec{name = "broken", kind = .UDP, address = "127.0.0.1", port = 5353})
	if !gok {
		return
	}
	defer destroy_one_upstream_group(&g)
	u := g.servers[0]

	upstream.note_unreadable_rcode(u)
	upstream.note_unreadable_rcode(u)
	upstream.note_swept_rcode(u)
	upstream.note_swept_rcode(u)
	upstream.note_swept_rcode(u)

	page := render_fixture(Stats{unreadable_rcode = 2}, group = &g)

	expect_line(t, page, `elodin_upstream_unreadable_rcode_total{upstream="broken"} 2`)
	// And the swept series beside it, over the same upstream and the same
	// reasoning: `resolve_insisting` passed over three of its replies for a
	// member that could answer, and nothing else in the page says so.
	expect_line(t, page, `elodin_upstream_swept_rcode_total{upstream="broken"} 3`)
	// And it is not counted as a failure or a reason to call the server down,
	// which is what makes the series above the only trace it leaves.
	expect_line(t, page, `elodin_upstream_failures_total{upstream="broken"} 0`)
	expect_line(t, page, `elodin_upstream_up{upstream="broken"} 1`)

	free_all(context.temp_allocator)
}

/*
A family is declared once, whatever it holds.

Two `# TYPE` lines for one metric name are a duplicate, and a scraper rejects
the whole response over it rather than the line - so a page that is merely
noisy in this respect is a page that reports nothing at all.
*/
@(test)
test_no_family_is_declared_twice :: proc(t: ^testing.T) {
	page := render_fixture(Stats{})
	seen := make(map[string]bool, 64, context.temp_allocator)
	for line in strings.split_lines_iterator(&page) {
		name, declares := type_name(line)
		if !declares {
			continue
		}
		testing.expectf(t, !seen[name], "%s was declared more than once", name)
		seen[name] = true
	}
	testing.expect(t, len(seen) > 0, "nothing was declared at all")
	free_all(context.temp_allocator)
}

/*
Every sample belongs to a family declared before it.

A bare sample is legal in the format and is what a scraper stores when the
declaration is missing: the number arrives untyped, so `rate()` over what is
really a counter is left to whoever writes the query. A metric renamed in one
place and not the other lands exactly here.
*/
@(test)
test_every_sample_belongs_to_a_declared_family :: proc(t: ^testing.T) {
	page := render_fixture(Stats{})
	declared := make(map[string]bool, 64, context.temp_allocator)
	for line in strings.split_lines_iterator(&page) {
		if line == "" {
			continue
		}
		if name, declares := type_name(line); declares {
			declared[name] = true
			continue
		}
		if strings.has_prefix(line, "#") {
			continue
		}
		name := line
		if cut := strings.index_any(name, "{ "); cut > 0 {
			name = name[:cut]
		}
		testing.expectf(t, declared[name], "%q was sampled without a # TYPE line", name)
	}
	free_all(context.temp_allocator)
}

/*
The process family is the part of this the issue asked for by name, and it is
the part that cannot be faked from a counter.
*/
@(test)
test_the_process_family_is_published :: proc(t: ^testing.T) {
	page := render_fixture(Stats{})
	for name in ([]string {
			"process_cpu_seconds_total",
			"process_resident_memory_bytes",
			"process_virtual_memory_bytes",
			"process_threads",
			"process_start_time_seconds",
		}) {
		testing.expectf(t, strings.contains(page, name), "%s was not published", name)
	}
	free_all(context.temp_allocator)
}

@(private = "file")
expect_line :: proc(t: ^testing.T, page: string, line: string, loc := #caller_location) {
	// With the newline, so that a shorter name is not matched by a longer one
	// that happens to start with it.
	wanted := strings.concatenate({line, "\n"}, context.temp_allocator)
	testing.expectf(t, strings.contains(page, wanted), "%q is not on the page", line, loc = loc)
}

/*
Every counter in `Stats` appears in the line, with its own value.

Read off the struct rather than off a list kept here by hand, which is the
difference between a guard and a note: a hand-kept list checks only the counters
somebody remembered.

`reflect.struct_field_names` cannot forget. A counter added to `Stats` and left
out of `stats_line` fails here on the day it is added.

Distinct values, and the value is asserted with the name, so a field printed from
the wrong counter fails rather than passing on the presence of its key. Every
field of `Stats` is a `u64` and every one belongs in the line, so there is no
exception list - and if either ever stops being true, this test is where it has
to be argued.
*/
@(test)
test_the_stats_line_carries_every_counter :: proc(t: ^testing.T) {
	st := DISTINCT_STATS
	cs := cache.Stats {
		hits      = 20,
		misses    = 21,
		stale     = 22,
		withheld  = 23,
		evictions = 24,
		prefetches        = 25,
		prefetch_failures = 26,
	}
	line := stats_line(st, cs, 30, 31, 40, 41, 42)
	// Whole fields, so that `queries=1` is not found inside `queries=10`, nor
	// `failed=5` inside `conn_failed=5`.
	fields := strings.fields(line, context.temp_allocator)

	for name in reflect.struct_field_names(Stats) {
		value := reflect.struct_field_value_by_name(st, name)
		count, ok := value.(u64)
		testing.expectf(t, ok, "Stats.%s is not a u64; this guard assumes every counter is one", name)
		if !ok {
			continue
		}
		want := fmt.tprintf("%s=%d", name, count)
		testing.expectf(t, slice.contains(fields, want), "the stats line is missing %q: %s", want, line)
	}

	// The figures that do not live in `Stats` - the limiter's and the cache's -
	// which the walk above cannot see.
	for want in ([]string {
			"conn_rate_limited=42",
			"limited=40",
			"truncated=41",
			"cache_entries=30",
			"cache_bytes=31",
			"cache_hits=20",
			"cache_withheld=23",
			"cache_misses=21",
			"cache_stale=22",
			"cache_evictions=24",
			"cache_prefetches=25",
			"cache_prefetch_failures=26",
		}) {
		testing.expectf(t, slice.contains(fields, want), "the stats line is missing %q: %s", want, line)
	}
	free_all(context.temp_allocator)
}

/*
The profile endpoint's counters are published, and only by a server that has one.

Two things at once. A server with no profile endpoint should not carry series
that are permanently zero and mean nothing - a scrape saying "zero refused" for a
server that could never refuse anything is noise an operator has to learn to
ignore. And the refusal counter is the only thing that says a certificate has
gone out of its validity window and taken the endpoint with it, so a server that
does have one must publish it.
*/
@(test)
test_profile_counters_reach_the_endpoint :: proc(t: ^testing.T) {
	bare := render_fixture(Stats{})
	testing.expect(
		t,
		!strings.contains(bare, "elodin_mobileconfig_"),
		"a server with no profile endpoint should publish no profile series",
	)

	signer, ctx, ok := make_test_signer(t)
	if !ok {
		return
	}
	defer tlsx.context_destroy(ctx)
	defer destroy_profile_signer(signer)

	_, status := profile_for_host(signer, "elodin.local", tlsx.unix_now(), context.temp_allocator)
	testing.expect_value(t, status, Profile_Status.OK)
	// A host the certificate does not cover: a 400, counted on its own series so
	// a renewal that dropped a name is not read as the endpoint breaking down.
	_, unknown := profile_for_host(signer, "dns.example", tlsx.unix_now(), context.temp_allocator)
	testing.expect_value(t, unknown, Profile_Status.Unknown_Host)
	// A year past a certificate minted for thirty days: refused, and counted.
	_, expired := profile_for_host(
		signer,
		"elodin.local",
		tlsx.unix_now() + 365 * 24 * 3600,
		context.temp_allocator,
	)
	testing.expect_value(t, expired, Profile_Status.Unavailable)

	page := render_fixture(Stats{}, profiles = signer)

	expect_line(t, page, "elodin_mobileconfig_signed_total 1")
	expect_line(t, page, "elodin_mobileconfig_refused_total 1")
	expect_line(t, page, "elodin_mobileconfig_unknown_host_total 1")
}

/*
Uptime is measured on the moment clock from `up_since`, not on the wall clock
from `started` (issue #557): `started` is an epoch time for
`process_start_time_seconds`, and a step of the wall clock would move a duration
read off it. The two are set a thousand days apart here, so a gauge read from
the wrong one is off by that much.
*/
@(test)
test_uptime_is_measured_on_the_moment_clock :: proc(t: ^testing.T) {
	cfg: config.Config
	s := metrics_fixture(&cfg, {})
	s.started = time.time_add(time.now(), -1000 * 24 * time.Hour)
	s.up_since = loop.moment_add(loop.moment_now(), -5 * time.Second)
	out := render_with(&s)

	PREFIX :: "\nelodin_uptime_seconds "
	at := strings.index(out, PREFIX)
	if !testing.expect(t, at >= 0, "no elodin_uptime_seconds sample") {
		return
	}
	line := out[at + len(PREFIX):]
	line = line[:strings.index_byte(line, '\n')]
	up, parsed := strconv.parse_f64(line)
	testing.expectf(t, parsed && up >= 5 && up < 60, "uptime read %q, want five seconds and change", line)
	free_all(context.temp_allocator)
}

/*
One value per `Stats` counter, each distinct and none zero, for the three tests
that check a counter reaches the snapshot, the endpoint and the stats line. A
zero lets a dropped field pass whole-struct equality, and a repeat lets a field
read from the wrong counter pass. Kept in one place so a counter added to `Stats`
is added here once, and `test_distinct_stats_covers_every_counter` fails until
it is.
*/
DISTINCT_STATS :: Stats {
	queries          = 1,
	blocked          = 2,
	cached           = 3,
	forwarded        = 4,
	failed           = 5,
	rewritten        = 6,
	dropped          = 7,
	refused          = 8,
	conn_refused     = 9,
	conn_failed      = 10,
	handshakes       = 11,
	secure           = 12,
	bogus            = 13,
	rebind           = 14,
	special_use      = 15,
	accept_backoff   = 16,
	unreadable_rcode = 17,
	coalesced        = 18,
	upstream_shed    = 19,
}

@(test)
test_distinct_stats_covers_every_counter :: proc(t: ^testing.T) {
	seen := make(map[u64]string, context.temp_allocator)
	for name in reflect.struct_field_names(Stats) {
		count, is_u64 := reflect.struct_field_value_by_name(DISTINCT_STATS, name).(u64)
		if !testing.expectf(t, is_u64, "Stats.%s is not a u64", name) {
			continue
		}
		testing.expectf(t, count != 0, "DISTINCT_STATS leaves Stats.%s at zero", name)
		if other, dup := seen[count]; dup {
			testing.expectf(t, false, "DISTINCT_STATS gives Stats.%s and Stats.%s the same %d", other, name, count)
		}
		seen[count] = name
	}
	free_all(context.temp_allocator)
}

/*
Issue #905's metrics page: one built short, which would read as series that
stopped, is reported as not built. Each allocation a render makes is refused in
turn, alone, and each time `render_metrics` says so.
*/
@(test)
test_a_metrics_page_without_room_says_so :: proc(t: ^testing.T) {
	// An upstream, whose series are gathered in scratch of their own.
	g, gok := one_upstream_group(t, config.Upstream_Spec{name = "counted", kind = .UDP, address = "127.0.0.1", port = 5353})
	if !gok {
		return
	}
	defer destroy_one_upstream_group(&g)
	cfg: config.Config
	s := metrics_fixture(&cfg, Stats{})
	s.group = &g
	listeners: Listeners
	counted := testkit.Fail_Nth{backing = context.temp_allocator, fail_at = max(int)}
	page: string
	ok: bool
	{
		context.temp_allocator = testkit.fail_nth(&counted)
		page, ok = render_metrics(&s, &listeners, context.temp_allocator)
	}
	if !testing.expect(t, ok && strings.has_suffix(page, "\n"), "with room, the page was not built") ||
	   !testing.expect(t, counted.seen > 0, "a render asked for no memory") {
		return
	}
	for n in 1 ..= counted.seen {
		f := testkit.Fail_Nth{backing = context.temp_allocator, fail_at = n, fail_for = 1}
		context.temp_allocator = testkit.fail_nth(&f)
		_, ok = render_metrics(&s, &listeners, context.temp_allocator)
		context.temp_allocator = f.backing
		if !testing.expectf(t, !ok, "allocation %d of %d refused: the page was reported whole", n, counted.seen) {
			break
		}
	}
	free_all(context.temp_allocator)
}
