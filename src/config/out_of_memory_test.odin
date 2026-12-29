package config

import "base:runtime"
import "core:os"
import "core:mem/virtual"
import "core:strings"
import "core:testing"
import "elodin:testkit"

/*
A configuration that reaches the loader's lists and the checks that build theirs
in the temp allocator: servers in a route and out of one, two blocking lists,
rate-limit overrides, rewrites, and a trust anchor with DNSSEC on.
*/
@(private = "file")
OOM_DOC :: `
upstream:
  bootstrap: [1.1.1.1, 9.9.9.9]
  servers:
    - https://dns.google/dns-query
    - tcp://9.9.9.9
    - 192.168.1.1
  zones:
    - domains: [corp.example, dev.corp.example]
      servers: [10.0.0.1, "https://dns.example/q"]
server:
  rate_limit:
    responses_per_second: 100
    overrides:
      - { prefix: 198.51.100.0/24, responses_per_second: 5 }
      - { prefix: 203.0.113.0/24, responses_per_second: 7 }
blocking:
  lists:
    - https://lists.example/a.txt
    - https://lists.example/b.txt
  rules: ["||tracker.example^"]
dnssec:
  enabled: true
  trust_anchors: ["` + ROOT_ANCHOR + `"]
rewrites:
  - domain: nas.home
    answer: 192.168.1.50
  - domain: "*.lan"
    answers: [192.168.1.10, "fd00::10"]
`

// Which allocator `refuse_load` refuses from.
@(private = "file")
Refused :: enum {
	Heap,
	Temp,
}

// What `refuse_load` saw: whether the load came through, how many messages it
// was refused with and what the first was, and the counts of what it holds.
@(private = "file")
Outcome :: struct {
	loaded:   bool,
	messages: int,
	first:    string,
	counts:   [4]int,
}

// Load `src` into an arena of its own with `f` refusing requests of `refused`.
@(private = "file")
refuse_load :: proc(src: string, f: ^testkit.Fail_Nth, refused: Refused) -> (o: Outcome) {
	arena: virtual.Arena
	if virtual.arena_init_growing(&arena) != nil {
		return {messages = -1}
	}
	defer virtual.arena_destroy(&arena)
	heap := virtual.arena_allocator(&arena)
	// Set here rather than in a branch, which would scope it to the branch.
	f.backing = heap
	failing := testkit.fail_nth(f)
	context.temp_allocator = failing if refused == .Temp else context.temp_allocator
	cfg, err := load_string(src, failing if refused == .Heap else heap, tls_files = false)
	e, has := err.?
	if has && len(e.messages) > 0 {
		// Not the message itself, which is in the arena about to go.
		o.first = "out of memory" if e.messages[0] == out_of_memory[0] else "another message"
	}
	o.loaded, o.messages = !has, len(e.messages)
	o.counts = {len(cfg.upstream.servers), len(cfg.upstream.zones), len(cfg.blocking.lists), len(cfg.rewrites)}
	return o
}

/*
A load whose allocator or temp allocator refuses a request is refused with
`out_of_memory` alone, whichever request it is: refused once and served after (a
refused append drops its entry and the load goes on), or refused from there on
(#885). Nothing refused, it loads whole.
*/
@(test)
test_load_refused_memory_is_refused :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	whole := refuse_load(OOM_DOC, &testkit.Fail_Nth{fail_at = max(int)}, .Heap)
	want := whole.counts
	if !testing.expectf(t, whole.loaded && want == {3, 1, 2, 2}, "the document did not load whole: %v", whole) {
		return
	}
	for refused in Refused {
		for fail_for in ([?]int{1, max(int)}) {
			n := 0
			for fail_at := 1; ; fail_at += 1 {
				f := testkit.Fail_Nth{fail_at = fail_at, fail_for = fail_for}
				o := refuse_load(OOM_DOC, &f, refused)
				if f.seen < fail_at {
					testing.expectf(t, o.loaded && o.counts == want, "%v: nothing refused, and the load came back %v", refused, o)
					break
				}
				n += 1
				testing.expectf(t, !o.loaded && o.messages == 1 && o.first == "out of memory", "%v, %d refused from request %d: %v", refused, fail_for, fail_at, o)
			}
			testing.expectf(t, n > 0, "%v, %d refused: no request was", refused, fail_for)
		}
	}
}

/*
Two lists that would share a cache file are refused whichever request of the
temp allocator spelling their names is refused (#780): a name spelt short is told
apart from the other, so the check would pass the pair.
*/
@(test)
test_lists_sharing_a_cache_file_are_refused_without_memory :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	SHARED :: MINIMAL + "blocking:\n  lists:\n    - https://l.example/a_b\n    - https://l.example/a/b\n"
	if _, ok := expect_refused(t, SHARED, "would share the cache file", tls_files = false); !ok {
		return
	}
	refused := 0
	for fail_at := 1; ; fail_at += 1 {
		f := testkit.Fail_Nth{fail_at = fail_at, fail_for = 1}
		o := refuse_load(SHARED, &f, .Temp)
		if f.seen < fail_at {
			testing.expectf(t, !o.loaded && o.messages == 1 && o.first == "another message", "nothing refused, and the pair came back %v", o)
			break
		}
		refused += 1
		testing.expectf(t, !o.loaded && o.messages == 1 && o.first == "out of memory", "request %d refused: %v", fail_at, o)
	}
	testing.expect(t, refused > 0, "no request was refused")
}

/*
A file that cannot be read is refused with the reason, or with `out_of_memory`
alone where `allocator` refused the message, and never with a message that came
back empty (#885).
*/
@(test)
test_an_unread_file_is_refused_with_its_reason_or_out_of_memory :: proc(t: ^testing.T) {
	refused := 0
	for fail_at := 1; ; fail_at += 1 {
		arena: virtual.Arena
		if !testing.expect(t, virtual.arena_init_growing(&arena) == nil, "no arena") {
			return
		}
		f := testkit.Fail_Nth{fail_at = fail_at, fail_for = max(int), backing = virtual.arena_allocator(&arena)}
		_, err := load_file("/nonexistent/elodin-oom-test.yaml", testkit.fail_nth(&f))
		e, has := err.?
		served := f.seen < fail_at
		ok := has && len(e.messages) == 1
		if ok && served {
			ok = strings.has_prefix(e.messages[0], "cannot read config file")
		} else if ok {
			ok = e.messages[0] == out_of_memory[0]
			refused += 1
		}
		testing.expectf(t, ok, "refused from request %d: %v", fail_at, err)
		virtual.arena_destroy(&arena)
		if served {
			break
		}
	}
	testing.expect(t, refused > 0, "no request was refused")
}

// Where the file-read test writes its configuration.
@(private = "file")
OOM_DIR_PREFIX :: "/tmp/elodin-config-oom-test-"

/*
A file read whole into an allocator that refuses from some request on is refused
with `out_of_memory` alone, refused once or from there on, wherever the
refusal lands: in the read itself, which
`os.read_entire_file` reports as an allocator error, or in the load (#885).
*/
@(test)
test_a_file_read_without_memory_is_refused_with_out_of_memory :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	dir, made := testkit.private_test_dir(t, OOM_DIR_PREFIX)
	if !made {
		return
	}
	defer {
		os.remove_all(dir)
		delete(dir, runtime.heap_allocator())
	}
	path, joined := testkit.path_in(t, dir, "oom.yaml")
	if !joined {
		return
	}
	if !testing.expect(t, os.write_entire_file(path, OOM_DOC) == nil, "cannot write the configuration") {
		return
	}
	defer testing.expect(t, os.remove(path) == nil, "cannot remove the configuration")
	for fail_for in ([?]int{1, max(int)}) {
		refused := 0
		for fail_at := 1; ; fail_at += 1 {
			arena: virtual.Arena
			if !testing.expect(t, virtual.arena_init_growing(&arena) == nil, "no arena") {
				return
			}
			f := testkit.Fail_Nth{fail_at = fail_at, fail_for = fail_for, backing = virtual.arena_allocator(&arena)}
			_, err := load_file(path, testkit.fail_nth(&f), tls_files = false)
			e, has := err.?
			served := f.seen < fail_at
			if served {
				testing.expectf(t, !has, "nothing refused, and the load came back %v", err)
			} else {
				refused += 1
				testing.expectf(t, has && len(e.messages) == 1 && e.messages[0] == out_of_memory[0], "%d refused from request %d: %v", fail_for, fail_at, err)
			}
			virtual.arena_destroy(&arena)
			if served {
				break
			}
		}
		testing.expectf(t, refused > 0, "%d refused: no request was", fail_for)
	}
}
