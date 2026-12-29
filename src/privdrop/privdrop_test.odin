package privdrop

import "core:fmt"
import "core:log"
import "core:os"
import "core:strings"
import "core:sys/posix"
import "core:testing"
import "elodin:testkit"

/*
Every test here runs unprivileged, which is exactly where the interesting
behaviour lives: resolution has to work without any privilege at all, and a
drop that cannot happen has to say so rather than carrying on as root.

The one thing not covered is a real drop, which needs a root process to be
possible at all. The check at the end of `apply` is what stands in for it: the
drop is only reported as done once the kernel agrees it happened.
*/

@(private = "file")
skip_when_root :: proc() -> bool {
	if posix.geteuid() == 0 {
		log.info("running as root; skipping the unprivileged case")
		return true
	}
	return false
}

@(test)
test_resolve_named_user :: proc(t: ^testing.T) {
	id, err := resolve("root", "")
	testing.expect_value(t, err, Error.None)
	testing.expect_value(t, id.uid, posix.uid_t(0))
	testing.expect_value(t, id.gid, posix.gid_t(0))
}

@(test)
test_resolve_numeric_user :: proc(t: ^testing.T) {
	id, err := resolve("0", "")
	testing.expect_value(t, err, Error.None)
	testing.expect_value(t, id.uid, posix.uid_t(0))
	testing.expect_value(t, id.gid, posix.gid_t(0))
}

@(test)
test_resolve_explicit_group_wins :: proc(t: ^testing.T) {
	// A uid with no passwd entry of its own is fine as long as the group is
	// given, which is the whole point of allowing one to be.
	id, err := resolve("60999", "root")
	testing.expect_value(t, err, Error.None)
	testing.expect_value(t, id.uid, posix.uid_t(60999))
	testing.expect_value(t, id.gid, posix.gid_t(0))
}

@(test)
test_resolve_rejects_unknown_names :: proc(t: ^testing.T) {
	_, uerr := resolve("elodin-no-such-user", "")
	testing.expect_value(t, uerr, Error.Unknown_User)

	_, gerr := resolve("root", "elodin-no-such-group")
	testing.expect_value(t, gerr, Error.Unknown_Group)

	_, eerr := resolve("", "")
	testing.expect_value(t, eerr, Error.Unknown_User)
}

/*
A numeric id is digits and nothing else, and fits the id type. Read by
`strconv` and cut to 32 bits, each of these would be root, `(uid_t)-1`, or an
id never written - the last wraps to 4135583743. A start as root on one of the
first two would find the drop already done and report success (#639).
`(uid_t)-1` is the set*id calls' "leave this id alone", never an identity.
*/
@(test)
test_resolve_refuses_a_numeric_id_out_of_range :: proc(t: ^testing.T) {
	for user in ([]string{"4294967296", "18446744073709551616", "4294967295", "99999999999999999999999"}) {
		id, err := resolve(user, "root")
		testing.expectf(t, err == .Id_Out_Of_Range, "user %q resolved to uid %d (%v)", user, id.uid, err)
	}
	for group in ([]string{"4294967296", "18446744073709551616", "4294967295"}) {
		id, err := resolve("60999", group)
		testing.expectf(t, err == .Id_Out_Of_Range, "group %q resolved to gid %d (%v)", group, id.gid, err)
	}

	// The largest id there is, and a leading zero, which is still that number.
	id, err := resolve("4294967294", "04294967294")
	testing.expect_value(t, err, Error.None)
	testing.expect_value(t, id.uid, posix.uid_t(4294967294))
	testing.expect_value(t, id.gid, posix.gid_t(4294967294))
}

// Not digits, so not an id: what is left is a name, and no account is called this.
@(test)
test_resolve_reads_only_digits_as_an_id :: proc(t: ^testing.T) {
	for user in ([]string{"+0", "0_0", "-0", "+60999", " 0", "0 "}) {
		id, err := resolve(user, "root")
		testing.expectf(t, err == .Unknown_User, "user %q resolved to uid %d (%v)", user, id.uid, err)
	}
	for group in ([]string{"+0", "0_0", " 0"}) {
		id, err := resolve("60999", group)
		testing.expectf(t, err == .Unknown_Group, "group %q resolved to gid %d (%v)", group, id.gid, err)
	}
}

/*
A numeric uid nobody has an account for leaves nowhere to read a primary group
from. Guessing one would be a silent choice about which files the process can
reach, so it is refused instead.
*/
@(test)
test_resolve_bare_numeric_uid_needs_a_group :: proc(t: ^testing.T) {
	UID :: 60999
	// Through the same reentrant lookup `resolve` uses; `posix.getpwuid` answers
	// out of a buffer the other tests in this package are reading at the time.
	account := Account{uid = UID}
	if found, lerr := look_up(passwd_by_uid, &account); found || lerr != .None {
		log.info("uid 60999 has a passwd entry here; skipping")
		return
	}
	_, err := resolve(fmt.tprintf("%d", UID), "")
	testing.expect_value(t, err, Error.Unknown_Group)
}

/*
Being asked to become who we already are is not a failure. It is what a
correctly configured service looks like when systemd has already put it under
its own account, and refusing there would make the unit and the config
mutually exclusive.
*/
@(test)
test_apply_is_a_noop_for_the_current_identity :: proc(t: ^testing.T) {
	id := Identity {
		uid  = posix.geteuid(),
		gid  = posix.getegid(),
		name = "self",
	}
	testing.expect_value(t, apply(id), Error.None)
}

@(test)
test_apply_refuses_what_it_cannot_do :: proc(t: ^testing.T) {
	if skip_when_root() {
		return
	}
	id := Identity {
		uid  = 0,
		gid  = 0,
		name = "root",
	}
	// Without the privilege to change uid, the only honest answer is to say so.
	// Reporting success would leave the caller believing it had dropped.
	testing.expect_value(t, apply(id), Error.Not_Permitted)
}

@(test)
test_hand_over_to_its_own_owner_and_not_to_root :: proc(t: ^testing.T) {
	dir, ok := testkit.scratch_dir(t, "elodin-privdrop-test")
	if !ok {
		return
	}
	defer os.remove_all(dir)

	entry, eok := testkit.path_in(t, dir, "some.list")
	if !eok {
		return
	}
	if err := os.write_entire_file(entry, []u8{'x'}); err != nil {
		testing.expectf(t, false, "cannot write %s: %v", entry, err)
		return
	}

	// Handing a path to the identity already holding it is the no-op case, and
	// the only one an unprivileged test can carry out.
	self := Identity {
		uid  = posix.geteuid(),
		gid  = posix.getegid(),
		name = "self",
	}
	testing.expect(t, hand_over(dir, self), "handing a path to its own owner should succeed")

	if skip_when_root() {
		return
	}
	other := Identity {
		uid  = 0,
		gid  = 0,
		name = "root",
	}
	testing.expect(t, !hand_over(dir, other), "an unprivileged chown to root should be reported as failed")
}

/*
As root, a directory handed to another account changes owner, and nothing in
it does: a plain file, and a hard link to a file elsewhere, which a chown would
hand over wherever it lives (#688). No test of what is found in the directory
tells the two apart - an inode whose other name was replaced since has one link
left, and that one is in here - so none is chowned; elodin's own copies are
given to the account as they are written.
*/
@(test)
test_hand_over_as_root_takes_the_directory_alone :: proc(t: ^testing.T) {
	if posix.geteuid() != 0 {
		log.info("skipped: handing a file to another account needs root")
		return
	}
	dir, ok := testkit.scratch_dir(t, "elodin-privdrop-root")
	if !ok {
		return
	}
	defer os.remove_all(dir)
	elsewhere, eok := testkit.scratch_dir(t, "elodin-privdrop-root-elsewhere")
	if !eok {
		return
	}
	defer os.remove_all(elsewhere)
	plain, staged := stage_root_hand_over(t, dir, elsewhere)
	if !staged {
		return
	}

	nobody := Identity {
		uid  = 65534,
		gid  = 65534,
		name = "nobody",
	}
	// Not where no chown to 65534 can succeed: a user namespace mapping no
	// such uid.
	if posix.chown(plain, nobody.uid, nobody.gid) != .OK {
		log.info("skipped: a chown to 65534 fails here")
		return
	}
	if !testing.expect(t, posix.chown(plain, 0, 0) == .OK, "cannot give the probe back") {
		return
	}
	testing.expect(t, hand_over(dir, nobody), "handing the directory over failed")
	// The positive half: the directory itself was handed over.
	testing.expectf(t, owner(fmt.ctprintf("%s", dir)) == nobody.uid, "the directory is uid %d's", owner(fmt.ctprintf("%s", dir)))
	for name in ([]string{"plain.list", "hardlink.list"}) {
		uid := owner(fmt.ctprintf("%s/%s", dir, name))
		testing.expectf(t, uid == 0, "%s in the directory was given to uid %d", name, uid)
	}
}

/*
`plain.list` in `dir`, and `hardlink.list` there, the only name left of a file
first made in `elsewhere` - as `passwd` replaces /etc/shadow. False, with the
test failed, where either could not be made.
*/
@(private = "file")
stage_root_hand_over :: proc(t: ^testing.T, dir, elsewhere: string) -> (plain: cstring, ok: bool) {
	outside := fmt.ctprintf("%s/outside", elsewhere)
	plain = fmt.ctprintf("%s/plain.list", dir)
	for p in ([]cstring{outside, plain}) {
		if !testing.expectf(t, os.write_entire_file(string(p), []u8{'x'}) == nil, "cannot write %s", p) {
			return
		}
	}
	if !testing.expect(t, posix.link(outside, fmt.ctprintf("%s/hardlink.list", dir)) == .OK, "cannot make hardlink.list") {
		return
	}
	if !testing.expect(t, os.remove(string(outside)) == nil, "cannot remove the other name") {
		return
	}
	return plain, true
}

// The uid that owns `p`, or the largest where it cannot be read.
@(private = "file")
owner :: proc(p: cstring) -> posix.uid_t {
	st: posix.stat_t
	if posix.stat(p, &st) != .OK {
		return max(posix.uid_t)
	}
	return st.st_uid
}

/*
A cache directory that is itself a symlink is not followed, with or without a
trailing slash: a slash would have the kernel resolve the link before
O_NOFOLLOW looks at it.
*/
@(test)
test_hand_over_follows_no_symlinked_directory :: proc(t: ^testing.T) {
	real, ok := testkit.scratch_dir(t, "elodin-privdrop-real")
	if !ok {
		return
	}
	defer os.remove_all(real)
	link := fmt.tprintf("%s-link", real)
	if !testing.expect(t, posix.symlink(strings.clone_to_cstring(real, context.temp_allocator), strings.clone_to_cstring(link, context.temp_allocator)) == .OK, "cannot make the link") {
		return
	}
	defer os.remove(link)
	self := Identity {
		uid  = posix.geteuid(),
		gid  = posix.getegid(),
		name = "self",
	}
	for path in ([]string{link, fmt.tprintf("%s/", link), fmt.tprintf("%s/.", link)}) {
		testing.expectf(t, !hand_over(path, self), "%q, a symlink, was followed", path)
	}
	// The premise: the directory itself, named, is handed over.
	testing.expect(t, hand_over(real, self), "the real directory was not handed over")

	// A symlink to nothing is there, not missing: refused, not "nothing yet".
	dangling := fmt.tprintf("%s-dangling", real)
	if !testing.expect(t, posix.symlink(fmt.ctprintf("%s-nowhere", real), strings.clone_to_cstring(dangling, context.temp_allocator)) == .OK, "cannot make the dangling link") {
		return
	}
	defer os.remove(dangling)
	testing.expect(t, !hand_over(dangling, self), "a dangling symlink read as a cache directory not made yet")
}

// Trailing slashes and `/.` go; `..` stays, as the kernel resolves it after the
// links before it.
@(test)
test_last_component_path :: proc(t: ^testing.T) {
	cases := [][2]string {
		{"/var/cache/elodin", "/var/cache/elodin"},
		{"/var/cache/elodin/", "/var/cache/elodin"},
		{"/var/cache/elodin//./", "/var/cache/elodin"},
		{"/srv/link/../cache", "/srv/link/../cache"},
		{"/", "/"},
		{"cache/.", "cache"},
	}
	for c in cases {
		testing.expectf(t, last_component_path(c[0]) == c[1], "%q: got %q, want %q", c[0], last_component_path(c[0]), c[1])
	}
}

@(test)
test_hand_over_ignores_a_path_that_is_not_there :: proc(t: ^testing.T) {
	self := Identity {
		uid  = posix.geteuid(),
		gid  = posix.getegid(),
		name = "self",
	}
	// A cache directory that was never created is not something to fail over:
	// the process makes it itself on the next refresh, under its own account.
	testing.expect(t, hand_over("/nonexistent/elodin-cache", self), "a missing path should not be an error")
}

/*
A file the process cannot open is out of reach, whichever way it is asked for,
and one it can is not. Mode 0 stands in for a root-owned 0600 key, which an
unprivileged process cannot open either; root opens anything, so the case is
skipped there.
*/
@(test)
test_can_reopen :: proc(t: ^testing.T) {
	if skip_when_root() {
		return
	}
	dir, ok := testkit.scratch_dir(t, "elodin-privdrop-reopen")
	if !ok {
		return
	}
	defer os.remove_all(dir)

	open_one, o_ok := testkit.path_in(t, dir, "open")
	shut, s_ok := testkit.path_in(t, dir, "shut")
	read_only, r_ok := testkit.path_in(t, dir, "read-only")
	missing, m_ok := testkit.path_in(t, dir, "missing")
	if !o_ok || !s_ok || !r_ok || !m_ok {
		return
	}
	testing.expect(t, os.write_entire_file(open_one, []byte{}, {.Read_User, .Write_User}) == nil, "cannot write the open file")
	testing.expect(t, os.write_entire_file(shut, []byte{}, {}) == nil, "cannot write the shut file")
	testing.expect(t, os.write_entire_file(read_only, []byte{}, {.Read_User}) == nil, "cannot write the read-only file")

	testing.expect(t, can_reopen(open_one, false), "a readable file is out of reach")
	testing.expect(t, can_reopen(open_one, true), "a writable file is out of reach")
	testing.expect(t, !can_reopen(shut, false), "a file with no permissions is in reach for reading")
	testing.expect(t, !can_reopen(shut, true), "a file with no permissions is in reach for writing")
	testing.expect(t, can_reopen(read_only, false), "a read-only file is out of reach for reading")
	testing.expect(t, !can_reopen(read_only, true), "a read-only file is in reach for writing")
	testing.expect(t, !can_reopen(missing, false), "a missing file is in reach")
	testing.expect(t, !os.exists(missing), "checking a missing file created it")
}


// A name the temp allocator has no room to spell is refused for want of memory,
// not looked up: getpwnam_r and getgrnam_r given no name crash glibc.
@(test)
test_a_name_with_no_room_to_spell_it_is_refused :: proc(t: ^testing.T) {
	refused := testkit.Fail_Nth{fail_at = 1, fail_for = max(int)}
	user_err, group_err: Error
	{
		context.temp_allocator = testkit.fail_nth(&refused)
		_, user_err = resolve("root", "")
		_, group_err = resolve("0", "root")
	}
	testing.expectf(t, refused.seen == 2, "%d scratch allocations, want one per name", refused.seen)
	testing.expectf(t, user_err == .Out_Of_Memory, "a user name with no room: %v", user_err)
	testing.expectf(t, group_err == .Out_Of_Memory, "a group name with no room: %v", group_err)
	testing.expect(t, explain(.Out_Of_Memory) != explain(.Unknown_User), "the refusal reads as no such user")
}

// A database that answers `ERANGE` until the buffer holds `needs` bytes, then
// `answer` and `found`, together even where `answer` is an error; `sizes` is
// every buffer it was given.
@(private = "file")
Fake_Db :: struct {
	needs:  int,
	answer: posix.Errno,
	found:  bool,
	sizes:  [dynamic]int,
}

@(private = "file")
fake_call :: proc(state: rawptr, buf: []byte) -> (found: bool, errno: posix.Errno) {
	db := (^Fake_Db)(state)
	append(&db.sizes, len(buf))
	if len(buf) < db.needs {
		return false, .ERANGE
	}
	return db.found, db.answer
}

/*
An entry too big for the first buffer is read with a bigger one, not reported
as a name nobody has (#948). The buffer doubles from 4 KiB and stops at 1 MiB,
so a database that keeps answering `ERANGE` costs a bounded allocation and ends
in its own refusal.
*/
@(test)
test_a_lookup_grows_its_buffer_to_a_bound :: proc(t: ^testing.T) {
	cases := []struct {
		needs: int,
		found: bool,
		err:   Error,
		calls: int,
	}{
		{needs = 0, found = true, err = .None, calls = 1},
		{needs = LOOKUP_BUF + 1, found = true, err = .None, calls = 2},
		{needs = 300_000, found = true, err = .None, calls = 8},
		{needs = LOOKUP_MAX, found = true, err = .None, calls = 9},
		{needs = LOOKUP_MAX + 1, found = false, err = .Entry_Too_Large, calls = 9},
	}
	for c in cases {
		db := Fake_Db{needs = c.needs, found = true, sizes = make([dynamic]int, context.temp_allocator)}
		found, err := look_up(fake_call, &db)
		testing.expectf(t, found == c.found && err == c.err, "needs %d: found %v, %v", c.needs, found, err)
		testing.expectf(t, len(db.sizes) == c.calls, "needs %d: %d calls %v, want %d", c.needs, len(db.sizes), db.sizes[:], c.calls)
		for size, i in db.sizes {
			testing.expectf(t, size == LOOKUP_BUF << uint(i), "needs %d: call %d had %d bytes", c.needs, i, size)
		}
	}
	testing.expect(t, explain(.Entry_Too_Large) != explain(.Unknown_Group), "an outsized entry reads as no such group")
}

/*
A database that cannot be read is not a name it lacks: the start is refused
either way, but "no such user" sends the operator after a typo in a name that is
right (#948). Not found is the zero errno with no entry, and an entry handed back
with an errno is not believed.
*/
@(test)
test_a_lookup_error_is_not_a_missing_name :: proc(t: ^testing.T) {
	for errno in ([]posix.Errno{.EIO, .EMFILE, .ENOMEM, .EAGAIN}) {
		db := Fake_Db{answer = errno, found = true, sizes = make([dynamic]int, context.temp_allocator)}
		found, err := look_up(fake_call, &db)
		testing.expectf(t, !found && err == .Lookup_Failed, "%v: found %v, %v", errno, found, err)
		testing.expectf(t, len(db.sizes) == 1, "%v was retried %d times", errno, len(db.sizes))
	}
	missing := Fake_Db{answer = .NONE, found = false, sizes = make([dynamic]int, context.temp_allocator)}
	found, err := look_up(fake_call, &missing)
	testing.expectf(t, !found && err == .None, "a missing name: found %v, %v", found, err)
	testing.expect(t, explain(.Lookup_Failed) != explain(.Unknown_User), "a failed lookup reads as no such user")
	testing.expect(t, explain(.Lookup_Failed) != explain(.Unknown_Group), "a failed lookup reads as no such group")
}

// Every error has words of its own, and a value past the last is said to be
// none of them rather than read out of the table's bounds.
@(test)
test_every_error_is_explained :: proc(t: ^testing.T) {
	for err in Error {
		testing.expectf(t, explain(err) != "unknown error", "%v has no words", err)
	}
	testing.expect_value(t, explain(Error(max(u8))), "unknown error")
}

// A buffer the allocator refuses ends the lookup for want of memory, with no
// call made into a buffer that is not there.
@(test)
test_a_lookup_with_no_room_for_its_buffer_is_refused :: proc(t: ^testing.T) {
	db := Fake_Db{needs = LOOKUP_BUF + 1, found = true, sizes = make([dynamic]int, context.temp_allocator)}
	refused := testkit.Fail_Nth{fail_at = 2, fail_for = max(int)}
	found: bool
	err: Error
	{
		context.allocator = testkit.fail_nth(&refused)
		found, err = look_up(fake_call, &db)
	}
	testing.expectf(t, !found && err == .Out_Of_Memory, "found %v, %v", found, err)
	testing.expectf(t, len(db.sizes) == 1, "%d calls, want the one before the refusal", len(db.sizes))
}

// A path the temp allocator has no room to spell cannot be opened again for want
// of memory, not for the bad address a nil path would be.
@(test)
test_a_reopen_with_no_room_to_spell_the_path_is_out_of_memory :: proc(t: ^testing.T) {
	refused := testkit.Fail_Nth{fail_at = 1, fail_for = max(int)}
	err: posix.Errno
	{
		context.temp_allocator = testkit.fail_nth(&refused)
		err = reopen_error("/dev/null", false)
	}
	testing.expect(t, refused.seen >= 1, "the path was never spelt")
	testing.expectf(t, err == .ENOMEM, "a path with no room: %v", err)
}

// The fields of the first line of the database file `path` whose field `key`
// is `want`, or nil.
@(private = "file")
file_entry :: proc(path: string, key: int, want: string) -> []string {
	data, err := os.read_entire_file(path, context.temp_allocator)
	if err != nil {
		return nil
	}
	text := string(data)
	for line in strings.split_lines_iterator(&text) {
		fields := strings.split(line, ":", context.temp_allocator)
		if len(fields) > key && fields[key] == want {
			return fields
		}
	}
	return nil
}

/*
An account outside root's group, resolved each way: by name, by bare uid, and
its group by name. Every other test here resolves root, whose gid is the 0 a
dropped gid copy would give. The files themselves are what the answer is checked
against, so a lookup that loses the gid fails rather than skips.
*/
@(test)
test_resolve_keeps_a_gid_other_than_roots :: proc(t: ^testing.T) {
	account := file_entry("/etc/passwd", 0, "nobody")
	if len(account) < 4 || account[3] == "0" {
		log.info("no nobody outside gid 0 in /etc/passwd; skipping")
		return
	}
	uid, gid := account[2], account[3]
	group := file_entry("/etc/group", 2, gid)
	if !testing.expectf(t, len(group) > 0, "no /etc/group line has nobody's gid %s", gid) {
		return
	}
	cases := [?]struct {
		user, group: string,
		want_uid:    string,
	}{{"nobody", "", uid}, {uid, "", uid}, {"0", group[0], "0"}}
	for c in cases {
		id, err := resolve(c.user, c.group)
		testing.expectf(t, err == .None, "resolve(%q, %q): %v", c.user, c.group, err)
		testing.expectf(t, fmt.tprintf("%d", id.uid) == c.want_uid, "resolve(%q, %q) gave uid %d, want %s", c.user, c.group, id.uid, c.want_uid)
		testing.expectf(t, fmt.tprintf("%d", id.gid) == gid, "resolve(%q, %q) gave gid %d, want %s", c.user, c.group, id.gid, gid)
	}
}
