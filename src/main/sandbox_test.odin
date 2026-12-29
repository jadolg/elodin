package main

import "base:runtime"
import "core:fmt"
import "core:math/rand"
import "core:os"
import "core:path/filepath"
import "core:slice"
import "core:strings"
import "core:sys/linux"
import "core:sys/posix"
import "core:testing"
import "elodin:config"
import "elodin:testkit"

// A scratch tree in a test directory of its own: `dir`, a file `dir/real/file`
// and a symlink `dir/link` to it, so a test sees a name and its target in two
// directories.
@(private = "file")
Tree :: struct {
	dir, real_dir, real_file, link: string,
}

@(private = "file")
make_tree :: proc(t: ^testing.T, loc := #caller_location) -> (tree: Tree, ok: bool) {
	if tree.dir, ok = scratch_dir(t, loc = loc); !ok {
		return
	}
	tree.real_dir = strings.concatenate({tree.dir, "/real"}, context.temp_allocator)
	tree.real_file = strings.concatenate({tree.real_dir, "/file"}, context.temp_allocator)
	tree.link = strings.concatenate({tree.dir, "/link"}, context.temp_allocator)
	if err := os.make_directory_all(tree.real_dir); err != nil {
		testing.expectf(t, false, "cannot make %s: %v", tree.real_dir, err, loc = loc)
		return
	}
	if err := os.write_entire_file(tree.real_file, transmute([]u8)string("x")); err != nil {
		testing.expectf(t, false, "cannot write %s: %v", tree.real_file, err, loc = loc)
		return
	}
	if err := os.symlink(tree.real_file, tree.link); err != nil {
		testing.expectf(t, false, "cannot link %s: %v", tree.link, err, loc = loc)
		return
	}
	return tree, true
}

// Where `scratch_dir` makes its directories.
@(private = "file")
SCRATCH_PREFIX :: "/tmp/elodin-main-sandbox-test-"

/*
A `testkit.private_test_dir` for one test, its path on the temp allocator; the
caller removes it with `remove_tree`. False, with the test failed, where none
could be made.
*/
@(private = "file")
scratch_dir :: proc(t: ^testing.T, loc := #caller_location) -> (dir: string, ok: bool) {
	made: string
	if made, ok = testkit.private_test_dir(t, SCRATCH_PREFIX, loc = loc); !ok {
		return
	}
	dir = strings.clone(made, context.temp_allocator)
	delete(made, runtime.heap_allocator())
	return
}

/*
`name` in a `private_dir` made and removed again, so nothing is there: its name
ends in a random suffix, which nobody else can guess to plant something at. On
the temp allocator. False, with the test failed, where none could be made.
*/
@(private = "file")
absent_path :: proc(t: ^testing.T, name: string, loc := #caller_location) -> (path: string, ok: bool) {
	dir: string
	if dir, ok = scratch_dir(t, loc = loc); !ok {
		return
	}
	remove_tree(t, Tree{dir = dir})
	return testkit.path_in(t, dir, name, loc = loc)
}

@(private = "file")
remove_tree :: proc(t: ^testing.T, tree: Tree) {
	if tree.dir != "" {
		err := os.remove_all(tree.dir)
		testing.expectf(t, err == nil, "cannot remove %s: %v", tree.dir, err)
	}
}

/*
The cache directory has a rule while blocking is off if it is there, so a
reload that turns blocking on can write to it; one that is not there has none,
and is not made, as nothing asked for it.
*/
@(test)
test_the_plan_grants_an_existing_cache_with_blocking_off :: proc(t: ^testing.T) {
	tree, ok := make_tree(t)
	defer remove_tree(t, tree)
	if !ok {
		return
	}
	cfg := config.default_config()
	cfg.blocking.enabled = false
	cfg.server.sandbox = .Basic

	cfg.blocking.cache_dir = tree.real_dir
	plan, pinned := sandbox_plan(&cfg, tree.real_file, "", context.temp_allocator)
	testing.expectf(t, len(pinned) == 0, "pinned %v", pinned)
	testing.expectf(t, plan.cache_dir == tree.real_dir, "an existing cache: %q, want %q", plan.cache_dir, tree.real_dir)

	cfg.blocking.cache_dir = strings.concatenate({tree.dir, "/absent"}, context.temp_allocator)
	plan, pinned = sandbox_plan(&cfg, tree.real_file, "", context.temp_allocator)
	testing.expectf(t, plan.cache_dir == "", "an absent cache with blocking off: %q, want none", plan.cache_dir)
	testing.expect(t, !os.exists(cfg.blocking.cache_dir), "the plan made the cache directory")
}

// A log reached through a symlink is made where it points, and only there: the
// link's own directory - `/dev` for `/dev/stdout` led to a file - is not granted.
@(test)
test_the_plan_grants_a_symlinked_logs_target_directory_only :: proc(t: ^testing.T) {
	tree, ok := make_tree(t)
	defer remove_tree(t, tree)
	if !ok {
		return
	}
	cfg := config.default_config()
	cfg.server.sandbox = .Basic
	plan, pinned := sandbox_plan(&cfg, tree.real_file, tree.link, context.temp_allocator)
	testing.expectf(t, plan.log_dir == tree.real_dir, "log grants %q, want only %q", plan.log_dir, tree.real_dir)
	testing.expectf(t, len(pinned) == 0, "pinned %v", pinned)

	plan, pinned = sandbox_plan(&cfg, tree.real_file, "", context.temp_allocator)
	testing.expectf(t, plan.log_dir == "" && len(pinned) == 0, "logging to stderr: grants %q, pinned %v", plan.log_dir, pinned)
}

/*
A symlinked log whose target cannot be spelt for want of memory grants nothing:
not the link's own directory, which only a log not made yet falls back to, and
not the directory of an empty target.
*/
@(test)
test_a_log_that_cannot_be_resolved_for_want_of_memory_grants_nothing :: proc(t: ^testing.T) {
	tree, ok := make_tree(t)
	defer remove_tree(t, tree)
	if !ok {
		return
	}
	// The premise: with memory, the target's directory and only that.
	dir, found := log_dir_of(tree.link, context.temp_allocator)
	testing.expectf(t, found && dir == tree.real_dir, "log_dir_of(%s) = %q, %v; want %q", tree.link, dir, found, tree.real_dir)

	// The link's name refused, its directory's not.
	{
		name_refused := testkit.Fail_Nth{fail_at = 1, fail_for = 1}
		context.temp_allocator = testkit.fail_nth(&name_refused)
		dir, found = log_dir_of(tree.link, context.allocator)
		testing.expectf(t, name_refused.seen >= 1, "the link was never spelt")
	}
	testing.expectf(t, !found, "with no room to spell the link, the log grants %q", dir)
	if found {
		delete(dir)
	}

	// The resolved target refused its copy.
	target_refused := testkit.Fail_Nth{backing = context.temp_allocator, fail_at = 1, fail_for = 1}
	dir, found = log_dir_of(tree.link, testkit.fail_nth(&target_refused))
	testing.expectf(t, target_refused.seen >= 1, "the target was copied %d times", target_refused.seen)
	testing.expectf(t, !found, "with no room to copy the target, the log grants %q", dir)

	// A log not made yet, whose name has no room to be looked at without
	// following it: whether there is nothing there cannot be told.
	not_yet := strings.concatenate({tree.real_dir, "/new.log"}, context.temp_allocator)
	dir, found = log_dir_of(not_yet, context.temp_allocator)
	testing.expectf(t, found && dir == tree.real_dir, "log_dir_of(%s) = %q, %v; want %q", not_yet, dir, found, tree.real_dir)
	{
		lstat_refused := testkit.Fail_Nth{fail_at = 2, fail_for = 1}
		context.temp_allocator = testkit.fail_nth(&lstat_refused)
		dir, found = log_dir_of(not_yet, context.allocator)
		testing.expectf(t, lstat_refused.seen >= 2, "the name was spelt %d times, want the second refused", lstat_refused.seen)
	}
	testing.expectf(t, !found, "with no room to look at a log not made yet, it grants %q", dir)
	if found {
		delete(dir)
	}
}

/*
Under strict: the directory of a re-read file and of its symlink's target, and
procfs and the cgroup tree at their mounts, never an entry under /proc whose
inode procfs replaces. Basic confines no reads, so it lists none.
*/
@(test)
test_the_strict_plan_reads_targets_and_mounts :: proc(t: ^testing.T) {
	tree, ok := make_tree(t)
	defer remove_tree(t, tree)
	if !ok {
		return
	}
	cfg := config.default_config()
	cfg.server.sandbox = .Strict
	plan, pinned := sandbox_plan(&cfg, tree.link, "", context.temp_allocator)
	testing.expectf(t, len(pinned) == 0, "pinned %v", pinned)
	for want in ([]string{tree.dir, tree.real_dir, "/proc", "/sys/fs/cgroup"}) {
		testing.expectf(t, slice.contains(plan.readable, want), "%v lacks %q", plan.readable, want)
	}
	for path in plan.readable {
		testing.expectf(t, !strings.has_prefix(path, "/proc/"), "%q is under /proc, whose inodes do not last", path)
	}

	cfg.server.sandbox = .Basic
	plan, pinned = sandbox_plan(&cfg, tree.link, "", context.temp_allocator)
	testing.expectf(t, len(plan.readable) == 0 && len(pinned) == 0, "basic lists reads %v, pins %v", plan.readable, pinned)
}

// A file directly in `/` or `/etc` is granted alone and named: the directory
// would be every path, or every secret on the host.
@(test)
test_the_plan_pins_files_directly_in_shared_directories :: proc(t: ^testing.T) {
	cfg := config.default_config()
	cfg.server.sandbox = .Strict
	plan, pinned := sandbox_plan(&cfg, "/etc/elodin-test.yaml", "/elodin-test.log", context.temp_allocator)
	testing.expectf(t, slice.contains(plan.readable, "/etc/elodin-test.yaml"), "%v lacks the file itself", plan.readable)
	for dir in PINNED_DIRS {
		testing.expectf(t, !slice.contains(plan.readable, dir), "%v grants %s", plan.readable, dir)
		testing.expectf(t, plan.log_dir != dir, "the log grants %s", dir)
	}
	testing.expectf(t, slice.contains(pinned, "/etc/elodin-test.yaml") && slice.contains(pinned, "/elodin-test.log"), "pinned %v", pinned)
}

// A shared directory reached through a symlink is the shared directory: the
// rule is put on what the name opens.
@(test)
test_the_plan_pins_a_shared_directory_reached_through_a_link :: proc(t: ^testing.T) {
	tree, ok := make_tree(t)
	defer remove_tree(t, tree)
	if !ok {
		return
	}
	etc := strings.concatenate({tree.dir, "/etc-link"}, context.temp_allocator)
	if err := os.symlink("/etc", etc); !testing.expectf(t, err == nil, "cannot link %s: %v", etc, err) {
		return
	}
	cfg := config.default_config()
	cfg.server.sandbox = .Strict
	config_path := strings.concatenate({etc, "/elodin-test.yaml"}, context.temp_allocator)
	plan, pinned := sandbox_plan(&cfg, config_path, "", context.temp_allocator)
	testing.expectf(t, !slice.contains(plan.readable, etc) && !slice.contains(plan.readable, "/etc"), "%v grants /etc through %s", plan.readable, etc)
	testing.expectf(t, len(pinned) == 1, "pinned %v, want the configuration", pinned)
}

// A log on a device, FIFO or socket is written through the descriptor already
// open, and its directory would be all of /dev; a regular file, or one not made
// yet, is granted where it is.
@(test)
test_the_plan_grants_only_a_regular_or_new_log :: proc(t: ^testing.T) {
	tree, ok := make_tree(t)
	defer remove_tree(t, tree)
	if !ok {
		return
	}
	fifo := strings.concatenate({tree.dir, "/fifo"}, context.temp_allocator)
	cfifo := strings.clone_to_cstring(fifo, context.temp_allocator)
	if !testing.expectf(t, posix.mkfifo(cfifo, {.IRUSR, .IWUSR}) == .OK, "cannot make %s: %v", fifo, posix.errno()) {
		return
	}
	cfg := config.default_config()
	cfg.server.sandbox = .Basic
	for path in ([]string{"/dev/null", fifo}) {
		plan, pinned := sandbox_plan(&cfg, "/etc/elodin/elodin.yaml", path, context.temp_allocator)
		testing.expectf(t, plan.log_dir == "" && len(pinned) == 0, "a log at %s grants %q, pins %v", path, plan.log_dir, pinned)
	}
	not_yet := strings.concatenate({tree.real_dir, "/new.log"}, context.temp_allocator)
	for path in ([]string{tree.real_file, not_yet}) {
		plan, pinned := sandbox_plan(&cfg, "/etc/elodin/elodin.yaml", path, context.temp_allocator)
		testing.expectf(t, plan.log_dir == tree.real_dir && len(pinned) == 0, "a log at %s grants %q, pins %v, want %q", path, plan.log_dir, pinned, tree.real_dir)
	}
}

/*
A log name that is there but leads to no path - a descriptor link to a deleted
file or a memfd, as `/dev/stdout` can be, or a dangling symlink - grants
nothing. The name's own directory would be the descriptor table here and all of
`/dev` for `/dev/stdout`; only a name with nothing at it falls back to the
directory it would be made in.
*/
@(test)
test_a_log_name_that_leads_to_no_path_grants_nothing :: proc(t: ^testing.T) {
	tree, ok := make_tree(t)
	defer remove_tree(t, tree)
	if !ok {
		return
	}
	deleted := strings.concatenate({tree.dir, "/deleted"}, context.temp_allocator)
	cdeleted := strings.clone_to_cstring(deleted, context.temp_allocator)
	fd := posix.open(cdeleted, {.CREAT, .RDWR, .CLOEXEC}, {.IRUSR, .IWUSR})
	if !testing.expectf(t, fd >= 0, "cannot make %s: %v", deleted, posix.errno()) {
		return
	}
	defer posix.close(fd)
	if !testing.expectf(t, posix.unlink(cdeleted) == .OK, "cannot unlink %s: %v", deleted, posix.errno()) {
		return
	}
	memfd, merr := linux.memfd_create("elodin-log", {.CLOEXEC})
	if !testing.expectf(t, merr == .NONE, "cannot make a memfd: %v", merr) {
		return
	}
	defer linux.close(memfd)
	dangling := strings.concatenate({tree.dir, "/dangling"}, context.temp_allocator)
	gone := strings.concatenate({tree.real_dir, "/gone"}, context.temp_allocator)
	if err := os.symlink(gone, dangling); !testing.expectf(t, err == nil, "cannot link %s: %v", dangling, err) {
		return
	}

	cfg := config.default_config()
	cfg.server.sandbox = .Basic
	for path in ([]string{fmt.tprintf("/proc/self/fd/%d", fd), fmt.tprintf("/proc/self/fd/%d", memfd), dangling}) {
		// The premise: a regular file or nothing to `stat`, and no path to `realpath`.
		_, why := resolve_why(path, context.temp_allocator)
		testing.expectf(t, regular_or_missing(path) && why == .ENOENT, "premise: %s: regular or missing %v, realpath %v", path, regular_or_missing(path), why)
		plan, pinned := sandbox_plan(&cfg, "/etc/elodin/elodin.yaml", path, context.temp_allocator)
		testing.expectf(t, plan.log_dir == "" && len(pinned) == 0, "a log at %s grants %q, pins %v", path, plan.log_dir, pinned)
	}
}

/*
Under strict: every `file:` list, disabled or with blocking off, since a reload
may turn it on; the resolver's files; and the directories a hashed certificate
directory's entries lead into.
*/
@(test)
test_the_strict_plan_reads_lists_resolver_and_cert_targets :: proc(t: ^testing.T) {
	tree, ok := make_tree(t)
	defer remove_tree(t, tree)
	if !ok {
		return
	}
	cfg := config.default_config()
	cfg.server.sandbox = .Strict
	cfg.blocking.enabled = false
	cfg.blocking.lists = []config.Block_List{{name = "off", file = tree.real_file, enabled = false}}
	plan, pinned := sandbox_plan(&cfg, "/etc/elodin/elodin.yaml", "", context.temp_allocator)
	testing.expectf(t, len(pinned) == 0, "pinned %v", pinned)
	testing.expectf(t, slice.contains(plan.readable, tree.real_dir), "%v lacks a disabled list's directory", plan.readable)
	// The resolver's files by themselves: their directory, /etc, holds every
	// other secret on the host. Unless a symlink leads into /etc itself.
	for file in ([]string{"/etc/resolv.conf", "/etc/hosts"}) {
		testing.expectf(t, slice.contains(plan.readable, file), "%v lacks %s", plan.readable, file)
	}
	etc_by_link := false
	for file in ([]string{"/etc/resolv.conf", "/etc/hosts"}) {
		if target, resolved := resolve(file, context.temp_allocator); resolved && target != file && filepath.dir(target) == "/etc" {
			etc_by_link = true
		}
	}
	testing.expectf(t, etc_by_link || !slice.contains(plan.readable, "/etc"), "%v grants all of /etc", plan.readable)

	// A hashed entry in a certificate directory that leads elsewhere.
	certs := strings.concatenate({tree.dir, "/certs"}, context.temp_allocator)
	if err := os.make_directory(certs); !testing.expectf(t, err == nil, "cannot make %s: %v", certs, err) {
		return
	}
	hashed := strings.concatenate({certs, "/0000abcd.0"}, context.temp_allocator)
	if err := os.symlink(tree.real_file, hashed); !testing.expectf(t, err == nil, "cannot link %s: %v", hashed, err) {
		return
	}
	readable := make([dynamic]string, context.temp_allocator)
	pins := make([dynamic]string, context.temp_allocator)
	add_cert_dir(&readable, &pins, certs, context.temp_allocator)
	testing.expectf(t, len(pins) == 0, "pinned %v", pins)
	testing.expectf(t, slice.contains(readable[:], certs), "%v lacks the directory itself", readable)
	testing.expectf(t, slice.contains(readable[:], tree.real_dir), "%v lacks where its entries lead", readable)
	testing.expectf(t, !slice.contains(readable[:], tree.dir), "%v grants the directory's parent", readable)
}

// OpenSSL's bundle is reached where it leads: its name's directory, where the
// host's private keys are, is not granted; one that is itself in such a
// directory is granted alone.
@(test)
test_the_bundle_is_reached_where_it_leads :: proc(t: ^testing.T) {
	tree, ok := make_tree(t)
	defer remove_tree(t, tree)
	if !ok {
		return
	}
	out := make([dynamic]string, context.temp_allocator)
	add_bundle(&out, tree.link, context.temp_allocator)
	testing.expectf(t, slice.equal(out[:], []string{tree.real_dir}), "grants %v, want only %q", out, tree.real_dir)

	for dir in ([]string{"/etc/ssl", "/etc/ssl/private", "/etc/pki/tls", "/etc/pki/tls/private"}) {
		testing.expectf(t, is_pinned(dir), "%s, which holds private keys, is not pinned", dir)
	}
}

// A directory that is not there gets no rule, and so no warning that it is out
// of reach: OpenSSL's built-in paths often are not.
@(test)
test_a_missing_directory_is_not_granted :: proc(t: ^testing.T) {
	tree, ok := make_tree(t)
	defer remove_tree(t, tree)
	if !ok {
		return
	}
	out := make([dynamic]string, context.temp_allocator)
	pins := make([dynamic]string, context.temp_allocator)
	absent := strings.concatenate({tree.dir, "/absent"}, context.temp_allocator)
	grant_dir(&out, &pins, absent, strings.concatenate({absent, "/cert.pem"}, context.temp_allocator), context.temp_allocator)
	grant_dir(&out, &pins, tree.real_dir, tree.real_file, context.temp_allocator)
	testing.expectf(t, slice.equal(out[:], []string{tree.real_dir}) && len(pins) == 0, "grants %v, pins %v, want only %q", out, pins, tree.real_dir)
}

// A file directly in root's home, an account's home, or one of the roots other
// services keep data in is granted alone: the directory would expose them.
@(test)
test_the_plan_pins_homes_and_shared_roots :: proc(t: ^testing.T) {
	for dir in ([]string{"/root", "/home/someone", "/tmp", "/var/lib", "/srv"}) {
		testing.expectf(t, is_pinned(dir), "%s is not pinned", dir)
	}
	for dir in ([]string{"/etc/elodin", "/home/someone/elodin", "/var/lib/elodin"}) {
		testing.expectf(t, !is_pinned(dir), "%s, a directory of its own, is pinned", dir)
	}
}

// A log led by a link into a pinned directory is named at startup as the file
// it is, in that directory - not by the link's name, somewhere else.
@(test)
test_a_pinned_log_is_named_by_the_file_it_is :: proc(t: ^testing.T) {
	tree, ok := make_tree(t)
	defer remove_tree(t, tree)
	if !ok {
		return
	}
	// Directly in /tmp, a pinned directory, which is the case under test. Named
	// with a random part and made with O_EXCL, so a link planted at the name
	// fails the test rather than being followed.
	target := fmt.tprintf("/tmp/elodin-pinned-log-%d-%x.log", posix.getpid(), rand.uint64())
	made, oerr := os.open(target, {.Write, .Create, .Excl}, {.Read_User, .Write_User})
	if !testing.expectf(t, oerr == nil, "cannot make the log %s: %v", target, oerr) {
		return
	}
	os.close(made)
	defer {
		err := os.remove(target)
		testing.expectf(t, err == nil, "cannot remove %s: %v", target, err)
	}
	link := strings.concatenate({tree.dir, "/elodin.log"}, context.temp_allocator)
	if !testing.expect(t, os.symlink(target, link) == nil, "cannot link the log") {
		return
	}
	cfg := config.default_config()
	cfg.server.sandbox = .Basic
	plan, pinned := sandbox_plan(&cfg, tree.real_file, link, context.temp_allocator)
	testing.expectf(t, slice.equal(pinned, []string{target}), "pinned %v, want the file %q", pinned, target)
	testing.expectf(t, plan.log_dir == target, "the log grants %q, want the file alone", plan.log_dir)
}

// A resolver file a container does not have gets no rule, so no warning.
@(test)
test_a_missing_resolver_file_is_not_granted :: proc(t: ^testing.T) {
	out := make([dynamic]string, context.temp_allocator)
	pins := make([dynamic]string, context.temp_allocator)
	absent, ok := absent_path(t, "hosts")
	if !ok {
		return
	}
	add_file_rule(&out, &pins, absent, context.temp_allocator)
	testing.expectf(t, len(out) == 0 && len(pins) == 0, "grants %v, pins %v", out, pins)
}

// The list host a start resolves through the system: the first enabled list,
// blocking or allow, whose URL names a host rather than an address.
@(test)
test_system_resolved_list_host_is_the_first_named_url :: proc(t: ^testing.T) {
	cfg := config.default_config()
	cfg.blocking.enabled = true
	Case :: struct {
		lists, allow: []config.Block_List,
		want:         string,
	}
	named := config.Block_List{url = "https://lists.example:8443/hosts.txt", enabled = true}
	cases := []Case {
		{lists = {named}, want = "lists.example"},
		{lists = {{url = "https://192.0.2.1/hosts.txt", enabled = true}, {url = "https://[2001:db8::1]:8443/x", enabled = true}}},
		{lists = {{url = "https://192.0.2.1/hosts.txt", enabled = true}, {url = "https://first.example/x", enabled = true}, named}, want = "first.example"},
		{lists = {{url = "https://off.example/x"}}},
		{lists = {{file = "/etc/elodin/hosts.txt", enabled = true}}},
		{lists = {{url = "https://192.0.2.1/x", enabled = true}}, allow = {{url = "https://allow.example/x", enabled = true}}, want = "allow.example"},
	}
	for c in cases {
		cfg.blocking.lists, cfg.blocking.allow_lists = c.lists, c.allow
		host, found := system_resolved_list_host(&cfg)
		testing.expectf(t, found == (c.want != "") && host == c.want, "%v / %v: got %q (%v), want %q", c.lists, c.allow, host, found, c.want)
	}
	// Nothing is downloaded with blocking off, so nothing is resolved.
	cfg.blocking.enabled = false
	cfg.blocking.lists, cfg.blocking.allow_lists = {named}, nil
	host, found := system_resolved_list_host(&cfg)
	testing.expectf(t, !found, "blocking off still named %q", host)
}

// Each warning is said where a reload would hit it, and only there.
@(test)
test_unreachable_later_warnings :: proc(t: ^testing.T) {
	missing, ok := absent_path(t, "cache")
	if !ok {
		return
	}
	cfg := config.default_config()
	cfg.server.sandbox = .Strict
	cfg.blocking.enabled = false
	cfg.blocking.cache_dir = missing

	said := unreachable_later_warnings(&cfg, context.temp_allocator)
	testing.expectf(t, strings.contains(said[0], missing), "a missing cache with blocking off: %q", said[0])
	cfg.blocking.cache_dir = "/tmp"
	said = unreachable_later_warnings(&cfg, context.temp_allocator)
	testing.expectf(t, said[0] == "", "a cache that exists: %q", said[0])
	cfg.blocking.enabled = true
	cfg.blocking.cache_dir = missing
	said = unreachable_later_warnings(&cfg, context.temp_allocator)
	testing.expectf(t, said[0] == "", "blocking on, which makes the cache itself: %q", said[0])

	cfg.blocking.lists = {{url = "https://lists.example/hosts.txt", enabled = true}}
	said = unreachable_later_warnings(&cfg, context.temp_allocator)
	testing.expectf(t, strings.contains(said[1], `"lists.example"`), "a named list under strict: %q", said[1])
	cfg.upstream.bootstrap = {"1.1.1.1"}
	said = unreachable_later_warnings(&cfg, context.temp_allocator)
	testing.expectf(t, said[1] == "", "with a bootstrap: %q", said[1])
	cfg.upstream.bootstrap = nil
	cfg.server.sandbox = .Basic
	said = unreachable_later_warnings(&cfg, context.temp_allocator)
	testing.expectf(t, said[1] == "", "under basic, which reads resolv.conf afresh: %q", said[1])
}
