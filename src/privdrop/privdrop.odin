/*
Giving up root once there is nothing left that needs it.

Binding :53 is the only privileged thing elodin does, and it happens once at
startup. Everything after that — parsing DNS wire data, HTTP/2 frames and TLS
records straight off the network — is exactly the code an attacker gets to
reach, and it runs for the life of the process. Staying root through all of it
means any single memory bug in that surface is a root compromise rather than a
compromise of one service account. The release build keeps bounds checks on,
which catches one class of that surface's bugs and no others.

`packaging/elodin.service` already avoids the problem by never being root:
systemd binds the port through `AmbientCapabilities` and runs the process under
`DynamicUser`. This package is for every other way of starting it — a bare
`sudo elodin`, a container, an init system without that machinery — where the
process has to put the privilege down itself. What the account may do once it
is that account is narrowed further by `sandbox`.
*/
package privdrop

import "core:c"
import "core:strings"
import "core:sys/linux"
import "core:sys/posix"
import "elodin:netx"

when ODIN_OS == .Darwin {
	foreign import libc "system:System"
} else {
	foreign import libc "system:c"
}

/*
Not in `core:sys/posix` because it is not in POSIX: setting the supplementary
group list is a BSD extension every Unix went on to adopt. It matters here
because `setgid` does not touch that list, so a process that dropped uid and
gid without it would keep root's supplementary groups and whatever they open.
*/
@(default_calling_convention = "c")
foreign libc {
	setgroups :: proc(size: c.size_t, list: [^]posix.gid_t) -> c.int ---
}

Identity :: struct {
	uid:  posix.uid_t,
	gid:  posix.gid_t,
	// What the operator wrote, kept for log lines.
	name: string,
}

Error :: enum u8 {
	None,
	Unknown_User,
	Unknown_Group,
	// A user or group written as digits that is past the id's width, or is the
	// width's all-ones value.
	Id_Out_Of_Range,
	// Asked to become somebody else without the privilege to do it.
	Not_Permitted,
	Setgroups_Failed,
	Setgid_Failed,
	Setuid_Failed,
	// Every call reported success and the process is still not who it should be.
	Still_Privileged,
	// No room to spell a user or group name, or to read its entry, for the lookup.
	Out_Of_Memory,
	// The entry, or a line read past on the way to it, does not fit `LOOKUP_MAX`.
	Entry_Too_Large,
	// The user or group database gave an error rather than an answer.
	Lookup_Failed,
}

explain :: proc(err: Error) -> string {
	if err > max(Error) {
		return "unknown error"
	}
	return EXPLANATIONS[err]
}

// Every `Error` must have one: the literal does not compile with any missing.
@(private, rodata)
EXPLANATIONS := [Error]string {
	.None             = "no error",
	.Unknown_User     = "no such user",
	.Unknown_Group    = "no such group",
	.Id_Out_Of_Range  = "a numeric user or group id is at most 4294967294",
	.Not_Permitted    = "not running as root, so the identity cannot be changed",
	.Setgroups_Failed = "cannot clear the supplementary groups",
	.Setgid_Failed    = "cannot change group",
	.Setuid_Failed    = "cannot change user",
	.Still_Privileged = "the identity did not change despite every call reporting success",
	.Out_Of_Memory    = "there is no memory to look the user or group up",
	.Entry_Too_Large  = "an entry in the user or group database is over 1 MiB",
	.Lookup_Failed    = "the user or group database could not be read",
}

is_root :: proc() -> bool {
	return posix.geteuid() == 0 || posix.getuid() == 0
}

/*
Turn what the operator configured into ids, without changing anything.

Kept separate from `apply` so it can run before the listeners bind: a misspelt
user name is then a startup error, rather than a process that comes up, takes
the port, and only then discovers it has nowhere to go.

`user` is a name or a numeric uid; `group` is a name or a numeric gid, and may
be empty to take the user's primary group. Digits and nothing else are an id,
and anything else is a name: `+1000` and `1_000` are looked up as accounts of
those names, not read as uid 1000. An id must fit the 32-bit id type below its
all-ones value, which the set*id calls read as "leave this id alone" - cut to
its low 32 bits, 4294967296 would be uid 0, and a start as root would find the
drop already done (#639).
*/
resolve :: proc(user: string, group: string) -> (id: Identity, err: Error) {
	if user == "" {
		return {}, .Unknown_User
	}
	id.name = user

	have_gid := false
	if is_numeric_id(user) {
		uid, in_range := netx.parse_decimal(user, MAX_ID)
		if !in_range {
			return {}, .Id_Out_Of_Range
		}
		id.uid = posix.uid_t(uid)
	} else {
		uid, gid, lerr := account_of_name(user)
		if lerr != .None {
			return {}, lerr
		}
		id.uid = uid
		id.gid = gid
		have_gid = true
	}

	if group != "" {
		if is_numeric_id(group) {
			gid, in_range := netx.parse_decimal(group, MAX_ID)
			if !in_range {
				return {}, .Id_Out_Of_Range
			}
			id.gid = posix.gid_t(gid)
		} else {
			gid, lerr := gid_of_name(group)
			if lerr != .None {
				return {}, lerr
			}
			id.gid = gid
		}
		have_gid = true
	}

	// Only a numeric uid with no group comes here. It is allowed to have no
	// account behind it — containers do this — but then there is no primary
	// group to read, and picking one would be a silent decision about what the
	// process can reach.
	if !have_gid {
		gid, lerr := group_of_uid(id.uid)
		if lerr != .None {
			return {}, lerr
		}
		id.gid = gid
	}
	return id, .None
}

// The largest uid or gid: both types are 32 bits, and all ones is not an id.
@(private)
MAX_ID :: u64(max(u32)) - 1
// `explain(.Id_Out_Of_Range)` spells it out.
#assert(MAX_ID == 4294967294)

#assert(size_of(posix.uid_t) == size_of(u32) && size_of(posix.gid_t) == size_of(u32))

@(private)
is_numeric_id :: proc(s: string) -> bool {
	return s != "" && strings.trim_left(s, "0123456789") == ""
}

/*
The passwd and group lookups, done reentrantly.

`getpwuid`, `getpwnam` and `getgrnam` each answer out of one static buffer per
process, so two threads looking something up at the same time read each other's
entries. What that looks like is a uid parsed correctly from the configuration
and a gid belonging to whoever the other thread happened to ask about — a drop
into the wrong group, which is the one mistake this package exists to avoid, and
one that leaves no trace of having happened.

elodin resolves once at startup, before any event loop exists, so nothing in the
running server races here. The `_r` forms cost a buffer and remove
the possibility, rather than leaving it resting on the order the startup path
happens to run in.

Each call reads the entry into a buffer it is given, and says `ERANGE` when
the entry does not fit, or when a longer line it reads past on the way does:
glibc's `files` backend gives `ERANGE` for a name that is not there at all once
one group in the file outgrows the buffer. About 240 members fill 4 KiB, which
a site-wide `users` group or a directory-backed one passes. So the buffer starts
at `LOOKUP_BUF` and doubles on `ERANGE` up to `LOOKUP_MAX`, which bounds what a
hostile or broken database can make the process allocate; past it the answer is
`Entry_Too_Large`. Any other errno is `Lookup_Failed`. Both refuse the start, as
a missing name does, but neither reads as "no such user": the name is right and
the operator should be looking at the database. Guessing a gid instead is what
the whole file is written to avoid.
*/
@(private)
LOOKUP_BUF :: 4096
@(private)
LOOKUP_MAX :: 1 << 20
// `explain(.Entry_Too_Large)` spells it out.
#assert(LOOKUP_MAX == 1024 * 1024)

// One `_r` call into `buf`, keeping what it read in `state`: whether it found
// the entry, or the errno it gave.
@(private)
Lookup_Call :: #type proc(state: rawptr, buf: []byte) -> (found: bool, errno: posix.Errno)

// Run `call` with room enough for the entry, or say why not. Not found is
// `found` false with `.None`; the caller knows which kind of name it was.
@(private)
look_up :: proc(call: Lookup_Call, state: rawptr) -> (found: bool, err: Error) {
	for size := LOOKUP_BUF; ; size *= 2 {
		buf, merr := make([]byte, size)
		if merr != nil {
			return false, .Out_Of_Memory
		}
		hit, errno := call(state, buf)
		delete(buf)
		switch {
		case errno == .NONE:
			return hit, .None
		case errno != .ERANGE:
			return false, .Lookup_Failed
		case size >= LOOKUP_MAX:
			return false, .Entry_Too_Large
		}
	}
}

// The name or uid asked about, and what the entry said. The entry's strings
// live in a buffer `look_up` frees, so only the ids are kept.
@(private)
Account :: struct {
	name: cstring,
	uid:  posix.uid_t,
	gid:  posix.gid_t,
}

@(private)
passwd_by_uid :: proc(state: rawptr, buf: []byte) -> (found: bool, errno: posix.Errno) {
	a := (^Account)(state)
	pw: posix.passwd
	result: ^posix.passwd
	errno = posix.getpwuid_r(a.uid, &pw, raw_data(buf), len(buf), &result)
	a.gid = pw.pw_gid
	return result != nil, errno
}

@(private)
passwd_by_name :: proc(state: rawptr, buf: []byte) -> (found: bool, errno: posix.Errno) {
	a := (^Account)(state)
	pw: posix.passwd
	result: ^posix.passwd
	errno = posix.getpwnam_r(a.name, &pw, raw_data(buf), len(buf), &result)
	a.uid = pw.pw_uid
	a.gid = pw.pw_gid
	return result != nil, errno
}

@(private)
group_by_name :: proc(state: rawptr, buf: []byte) -> (found: bool, errno: posix.Errno) {
	a := (^Account)(state)
	gr: posix.group
	result: ^posix.group
	errno = posix.getgrnam_r(a.name, &gr, raw_data(buf), len(buf), &result)
	a.gid = gr.gr_gid
	return result != nil, errno
}

// `uid`'s primary group: `.Unknown_Group` when it has no account to read one
// from, or `look_up`'s errors.
@(private)
group_of_uid :: proc(uid: posix.uid_t) -> (gid: posix.gid_t, err: Error) {
	a := Account{uid = uid}
	found, lerr := look_up(passwd_by_uid, &a)
	if lerr != .None {
		return 0, lerr
	}
	if !found {
		return 0, .Unknown_Group
	}
	return a.gid, .None
}

// `.Unknown_User`, `look_up`'s errors, or `.Out_Of_Memory` with no room to
// spell `name`: glibc's getpwnam_r crashes on a nil name.
@(private)
account_of_name :: proc(name: string) -> (uid: posix.uid_t, gid: posix.gid_t, err: Error) {
	cname, cerr := strings.clone_to_cstring(name, context.temp_allocator)
	if cerr != nil {
		return 0, 0, .Out_Of_Memory
	}
	a := Account{name = cname}
	found, lerr := look_up(passwd_by_name, &a)
	if lerr != .None {
		return 0, 0, lerr
	}
	if !found {
		return 0, 0, .Unknown_User
	}
	return a.uid, a.gid, .None
}

// `.Unknown_Group`, or the errors `account_of_name` gives.
@(private)
gid_of_name :: proc(name: string) -> (gid: posix.gid_t, err: Error) {
	cname, cerr := strings.clone_to_cstring(name, context.temp_allocator)
	if cerr != nil {
		return 0, .Out_Of_Memory
	}
	a := Account{name = cname}
	found, lerr := look_up(group_by_name, &a)
	if lerr != .None {
		return 0, lerr
	}
	if !found {
		return 0, .Unknown_Group
	}
	return a.gid, .None
}

/*
Become `id`, for good.

Order is the whole of the correctness here. The supplementary groups go first
because only root may clear them, then the gid, then the uid — dropping the uid
first would take away the privilege needed for the other two and leave the
process holding root's groups. `setgid` and `setuid` are the real, effective
and saved ids together, so there is no saved uid left to step back into.

The final check is not ceremony. Both calls can report success on a system
where a resource limit or a container's uid map quietly leaves the process
where it was, and a drop that did not happen must never read as one that did.
*/
apply :: proc(id: Identity) -> Error {
	if already(id) {
		return .None
	}
	if !is_root() {
		return .Not_Permitted
	}

	if setgroups(0, nil) != 0 {
		return .Setgroups_Failed
	}
	if posix.setgid(id.gid) != .OK {
		return .Setgid_Failed
	}
	if posix.setuid(id.uid) != .OK {
		return .Setuid_Failed
	}
	if !already(id) {
		return .Still_Privileged
	}
	return .None
}

// Real as well as effective: an effective id alone can be handed back.
@(private)
already :: proc(id: Identity) -> bool {
	return(
		posix.getuid() == id.uid &&
		posix.geteuid() == id.uid &&
		posix.getgid() == id.gid &&
		posix.getegid() == id.gid \
	)
}

/*
`path` without its trailing slashes and `/.`: with either, the kernel resolves
a symlink at what reads as the last component before O_NOFOLLOW is looked at.
Only those: `..` is resolved after the links before it, so taking it out by
text would name another directory than the one the process writes to.
*/
last_component_path :: proc(path: string) -> string {
	p := path
	for len(p) > 1 {
		switch {
		case strings.has_suffix(p, "/"):
			p = p[:len(p) - 1]
		case strings.has_suffix(p, "/."):
			p = p[:len(p) - 2]
		case:
			return p
		}
	}
	return p if p != "" else path
}

/*
Hand a directory the process keeps writing to over to `id`.

The blocklist cache is elodin's own output, and every list is downloaded and
cached after the drop, by the account, so the directory has to be the
account's first. Ownership moves with the process; a log file the process
creates is the account's from the start (`logx.init`). The files an operator
names and SIGHUP reads again are not taken over; see `can_reopen`.

The directory alone, and nothing in it. Owning the directory is what the
account needs - it writes each copy afresh and renames it into place - and a
copy left by an earlier start that was not the account's is replaced, not
written through. Anything else in there, once the directory is the
account's, may be anything at all: a hard link is the same inode as a file
elsewhere, and no test of what is found there - its type, its links, its owner,
its name - tells a copy elodin wrote from a file the account linked in. Opened
`O_DIRECTORY|O_NOFOLLOW` and chowned through that descriptor, so a symlink in
its place is not followed.

A path that does not exist is not a failure: nothing has been cached yet, and
the process creates the directory itself, under its own account.
*/
hand_over :: proc(path: string, id: Identity) -> bool {
	if path == "" {
		return true
	}
	cpath := strings.clone_to_cstring(last_component_path(path), context.temp_allocator)
	// Missing by its own name, not by a link's target: a dangling symlink is
	// there, and is refused below.
	st: posix.stat_t
	if posix.lstat(cpath, &st) != .OK && posix.errno() == .ENOENT {
		return true
	}
	// `core:sys/linux`'s flags, not `core:sys/posix`'s, which are the x86
	// values on every architecture: on arm64 they ask for O_DIRECT instead.
	dir, oerr := linux.open(cpath, {.DIRECTORY, .NOFOLLOW, .CLOEXEC})
	if oerr != .NONE {
		return false
	}
	defer linux.close(dir)
	return linux.fchown(dir, linux.Uid(id.uid), linux.Gid(id.gid)) == .NONE
}

/*
Whether the process, as it now is, can open `path` again: for reading, or for
appending with `write`. Opened for real and closed, not judged from the mode
bits, so ACLs, groups and a parent directory it cannot search all count.

For after the drop. A SIGHUP reads the configuration, the certificates and
`file:` lists again by name, and opens the log again, as the account the process
became - while startup read them as root. Those files belong to the operator (a
certbot key is root's, 0600) and are shared with whatever else uses them, so
they are not handed over as the blocklist cache is; the caller says which ones
are out of reach instead, at startup rather than at the first reload. Not
created when missing, and O_NONBLOCK so a FIFO named by mistake does not hang
the start.
*/
can_reopen :: proc(path: string, write: bool) -> bool {
	return reopen_error(path, write) == .NONE
}

// Why `can_reopen` would say no: the error the open failed with, ENOMEM with no
// room to spell `path`, or NONE.
reopen_error :: proc(path: string, write: bool) -> posix.Errno {
	cpath, cerr := strings.clone_to_cstring(path, context.temp_allocator)
	if cerr != nil {
		return .ENOMEM
	}
	// NOCTTY as `logx.open_log` sets it: a tty opened here by a session leader
	// would become its controlling terminal, and closing it does not undo that.
	flags: posix.O_Flags = {.NONBLOCK, .CLOEXEC, .NOCTTY}
	fd := posix.open(cpath, flags + ({.WRONLY, .APPEND} if write else {}))
	if fd < 0 {
		return posix.errno()
	}
	posix.close(fd)
	return .NONE
}
