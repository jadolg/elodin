package itest

import "base:runtime"
import "core:fmt"
import "core:strings"
import "core:time"
import "elodin:config"
import "elodin:dns"
import "elodin:netx"

/*
The Prometheus endpoint, against the running binary.

Two things are worth establishing from outside the process. That the port is not
open unless the configuration asks for it - the default an operator inherits on
upgrade. And that what a scrape returns is derived from the queries that
actually went through the resolver, rather than from counters the endpoint keeps
for itself: the cases below query the server first and then read the numbers
back.
*/

@(private = "file")
config_metrics :: proc(udp_port, upstream_port: int, metrics: string) -> string {
	return base_config(
		udp_port,
		upstream_at(upstream_port),
		timeout = "3s",
		cache = "{ enabled: true, max_entries: 100 }",
		extra = metrics,
	)
}

run_metrics_cases :: proc(r: ^Runner) {
	mock, upstream_port, mock_ok := synth_mock(r, "metrics", "metrics", {203, 0, 113, 21})
	if !mock_ok {
		return
	}
	defer mock_stop(mock)

	/*
	Nothing is listening unless it was asked for.

	The whole of the argument for shipping this on by default is that it costs
	nothing; the argument against is that a resolver which opens a port an
	operator never wrote in a file has widened their exposure on their behalf.
	This is the case that keeps the second one true.
	*/
	start_case(r, "metrics: no endpoint unless the configuration asks for one")
	{
		udp_port := next_port(r)
		metrics_port := next_port(r)
		srv, ok := start_server(
			r,
			Server_Options{config = config_metrics(udp_port, upstream_port, ""), udp_port = udp_port},
		)
		if ok {
			defer stop_server(&srv)
			check(r, !tcp_port_open(9153), "something is listening on the default metrics port with metrics off")
			check(r, !tcp_port_open(metrics_port), "the metrics port is open with metrics off")
		}
	}
	end_case(r)

	start_case(r, "metrics: a scrape reports the queries that went through")
	{
		udp_port := next_port(r)
		metrics_port := next_port(r)
		srv, ok := start_server(
			r,
			Server_Options {
				config = config_metrics(
					udp_port,
					upstream_port,
					fmt.tprintf("metrics: {{ enabled: true, address: \"127.0.0.1\", port: %d }}\n", metrics_port),
				),
				udp_port = udp_port,
			},
		)
		if ok {
			defer stop_server(&srv)
			if check(r, wait_http(&srv, metrics_port, "/metrics"), "the metrics endpoint never answered") {
				QUERIES :: 4
				// A baseline, because the harness establishes readiness by
				// asking a question of its own and that question is a query
				// like any other. What is being checked is the difference the
				// four below make.
				before := metric_value(metrics_page(&srv, metrics_port), "elodin_queries_total")
				for i in 0 ..< QUERIES {
					// The same name every time, so all but the first are cache
					// hits and both counters below have something to say.
					q := build_query("counted.example.", u16(dns.Type.A), id = u16(100 + i), allocator = context.temp_allocator)
					query_udp(udp_port, q, context.temp_allocator)
				}

				res := http_request(metrics_port, "GET", "/metrics", context.temp_allocator)
				if check(r, res.status == 200, "a scrape returned %d", res.status) {
					check(
						r,
						header_contains(res.headers, "text/plain; version=0.0.4"),
						"the response is not the exposition format:\n%s",
						res.headers,
					)
					page := string(res.body)
					check_eq_int(
						r,
						metric_value(page, "elodin_queries_total") - before,
						QUERIES,
						"the rise in elodin_queries_total",
					)
					check_metric(r, page, `elodin_answers_total{outcome="forwarded"}`, 1)
					check_metric(r, page, `elodin_answers_total{outcome="cached"}`, QUERIES - 1)
					check_metric(r, page, "elodin_cache_hits_total", QUERIES - 1)
					check_metric(r, page, "elodin_cache_entries", 1)

					// The families that cannot be derived from a counter, which
					// is the half of the issue a log line could not have covered.
					for name in ([]string{"process_cpu_seconds_total", "process_resident_memory_bytes", "process_threads"}) {
						check(r, strings.contains(page, name), "%s is missing from the scrape", name)
					}
					check(
						r,
						strings.contains(page, "elodin_upstream_queries_total{upstream="),
						"the upstream family is missing from the scrape",
					)
					// The loops and what is in flight on them (#547). Nothing is
					// in flight once the four were answered, and the bound is the
					// one the file derived.
					check(r, metric_value(page, "elodin_loops") >= 1, "elodin_loops is missing or zero")
					check(r, strings.contains(page, `elodin_fibers{loop="0"}`), "elodin_fibers is missing from the scrape")
					/*
					Waited for rather than read off this scrape: a query's fiber
					sends the answer and only then counts itself done (`udp_job`),
					so the scrape can land between the two with the last of the
					four still counted. Every counter above is settled before the
					send; this gauge alone is not.
					*/
					// Until it settles, with no deadline of its own, as for `wait_started`.
					inflight := -1
					hang := wait_on(&srv)
					for !stop_waiting(hang) {
						runtime.DEFAULT_TEMP_ALLOCATOR_TEMP_GUARD()
						scrape := http_request(metrics_port, "GET", "/metrics", context.temp_allocator)
						if inflight = metric_value(string(scrape.body), "elodin_queries_inflight"); inflight == 0 {
							break
						}
						time.sleep(10 * time.Millisecond) // lint:allow a poll of a gauge, which raises no event
					}
					check_eq_int(r, inflight, 0, "elodin_queries_inflight once the four were answered")
					check(r, metric_value(page, "elodin_queries_inflight_max") >= config.MIN_DERIVED_PENDING, "elodin_queries_inflight_max is missing or below the derived floor")
				}

				// Anything but the configured path is a 404, and anything that
				// would change state is refused: this endpoint only reads.
				check_eq_int(
					r,
					http_request(metrics_port, "GET", "/", context.temp_allocator).status,
					404,
					"a request off the metrics path",
				)
				refused := http_request(metrics_port, "POST", "/metrics", context.temp_allocator)
				check_eq_int(r, refused.status, 405, "a POST to the metrics path")
				// RFC 9110 15.5.6: a 405 MUST carry Allow.
				check_eq_str(r, header_value(refused.headers, "allow"), "GET, HEAD", "allow on the 405")
				// RFC 9110 9.3.2 and 8.6: a refusal to HEAD has no content, and so no
				// Content-Length that GET would not have sent.
				missing := http_request(metrics_port, "HEAD", "/", context.temp_allocator)
				check_eq_int(r, missing.status, 404, "a HEAD off the metrics path")
				check_eq_str(r, header_value(missing.headers, "content-length"), "", "content-length on the 404 to HEAD")
			}
		}
	}
	end_case(r)

	start_case(r, "metrics: the configured path is the only one served")
	{
		udp_port := next_port(r)
		metrics_port := next_port(r)
		srv, ok := start_server(
			r,
			Server_Options {
				config = config_metrics(
					udp_port,
					upstream_port,
					fmt.tprintf(
						"metrics: {{ enabled: true, address: \"127.0.0.1\", port: %d, path: /internal/prom }}\n",
						metrics_port,
					),
				),
				udp_port = udp_port,
			},
		)
		if ok {
			defer stop_server(&srv)
			if check(r, wait_http(&srv, metrics_port, "/internal/prom"), "the metrics endpoint never answered") {
				check_eq_int(
					r,
					http_request(metrics_port, "GET", "/metrics", context.temp_allocator).status,
					404,
					"the default path with another one configured",
				)
			}
		}
	}
	end_case(r)
}

/*
Wait for the endpoint rather than for the resolver.

`start_server` establishes readiness by asking a DNS question, and the metrics
listener binds after the ones that answer those - so a scrape sent the moment
the probe succeeds can arrive before there is anything to accept it.

Until it answers, or `stop_waiting(srv)` says to stop, with no deadline of its
own, as for `wait_started`.
*/
wait_http :: proc(srv: ^Server, port: int, path: string) -> bool {
	answers :: proc(port: int, path: string) -> bool {
		runtime.DEFAULT_TEMP_ALLOCATOR_TEMP_GUARD()
		return http_request(port, "GET", path, context.temp_allocator).status == 200
	}
	hang := wait_on(srv)
	for !answers(port, path) {
		if stop_waiting(hang) {
			return false
		}
		time.sleep(50 * time.Millisecond) // lint:allow a refused dial comes back at once
	}
	return true
}

// A sample is the metric, a space, and the value, on a line of its own.
@(private = "file")
check_metric :: proc(r: ^Runner, page: string, name: string, want: int) {
	wanted := fmt.tprintf("\n%s %d\n", name, want)
	check(r, strings.contains(page, wanted), "%s is not %d in the scrape", name, want)
}

// The page the metrics endpoint `srv` serves, once it answers; "" when it never does.
metrics_page :: proc(srv: ^Server, metrics_port: int) -> string {
	if !wait_http(srv, metrics_port, "/metrics") {
		return ""
	}
	return string(http_request(metrics_port, "GET", "/metrics", context.temp_allocator).body)
}

/*
Wait until the metric `name`, plus the metric `plus` when one is named, is
`want` or more, for no longer than `within`, or until `stop_waiting` says to
stop. `last` is the reading it stopped on, -1 for none. `within` is checked
between reads, each of which `metrics_page` bounds.
*/
wait_metric_at_least :: proc(
	srv: ^Server,
	metrics_port: int,
	name: string,
	want: int,
	plus := "",
	within := WAIT_HANG,
) -> (
	reached: bool,
	last: int,
) {
	return wait_metric(srv, metrics_port, name, plus, want, at_most = false, within = within)
}

/*
Wait until the metric `name` is `want` or less, for no longer than `within`, or
until `stop_waiting` says to stop. `last` is the reading it stopped on, -1 for
none. `within` is checked between reads, each of which `metrics_page` bounds.
*/
wait_metric_at_most :: proc(
	srv: ^Server,
	metrics_port: int,
	name: string,
	want: int,
	within := WAIT_HANG,
) -> (
	reached: bool,
	last: int,
) {
	return wait_metric(srv, metrics_port, name, "", want, at_most = true, within = within)
}

// `wait_metric_at_least` and `wait_metric_at_most`, `at_most` choosing which.
@(private = "file")
wait_metric :: proc(
	srv: ^Server,
	metrics_port: int,
	name, plus: string,
	want: int,
	at_most: bool,
	within: time.Duration,
) -> (
	reached: bool,
	last: int,
) {
	last = -1
	hang := wait_on(srv)
	// Only a bound shorter than `WAIT_HANG` is checked here, so a wait that
	// reaches that gives up through `stop_waiting`, as every other wait does.
	bounded := within < WAIT_HANG
	for !stop_waiting(hang) && !(bounded && time.tick_since(hang.began) >= within) {
		runtime.DEFAULT_TEMP_ALLOCATOR_TEMP_GUARD()
		page := metrics_page(srv, metrics_port)
		last = metric_value(page, name)
		if extra := metric_value(page, plus) if plus != "" else 0; last >= 0 && extra >= 0 {
			last += extra
		} else {
			last = -1
		}
		if last >= 0 && (last <= want if at_most else last >= want) {
			return true, last
		}
		time.sleep(10 * time.Millisecond) // lint:allow a poll of a gauge, which raises no event
	}
	return false, last
}

// The sum of `name`'s samples on `page` across every label set; 0 for none.
metric_sum :: proc(page: string, name: string) -> int {
	total := 0
	rest := page
	for line in strings.split_lines_iterator(&rest) {
		if !strings.has_prefix(line, name) || len(line) == len(name) || (line[len(name)] != ' ' && line[len(name)] != '{') {
			continue
		}
		space := strings.last_index_byte(line, ' ')
		if value, ok := netx.parse_decimal(line[space + 1:], u64(max(int))); ok {
			total += int(value)
		}
	}
	return total
}

// The sample `name` on `page`, or -1 when it is not there or not a plain count,
// which no counter on the page can be.
metric_value :: proc(page: string, name: string) -> int {
	prefix := fmt.tprintf("\n%s ", name)
	at := strings.index(page, prefix)
	if at < 0 {
		return -1
	}
	rest := page[at + len(prefix):]
	line_end := strings.index_byte(rest, '\n')
	if line_end < 0 {
		return -1
	}
	value, ok := netx.parse_decimal(rest[:line_end], u64(max(int)))
	return int(value) if ok else -1
}
