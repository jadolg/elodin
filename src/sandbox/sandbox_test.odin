package sandbox

import "base:runtime"
import "core:fmt"
import "core:io"
import "core:mem"
import "core:os"
import "core:strings"
import "core:sync"
import "core:sys/linux"
import "core:sys/posix"
import "core:testing"
import "core:thread"
import "elodin:testkit"

/*
Each test sandboxes a forked child, since neither layer can be taken off the
process that has it. The child reports through its exit status: the bits of the
checks that failed, bits 0 to 6 only, or `SKIP_STATUS` when the kernel lacks
what is tested, which no set of failed checks can equal. It
allocates only from an arena over its own stack, as the parent's other threads
may hold the heap's lock at the fork.
*/
@(private = "file")
SKIP_STATUS :: 1 << 7

// A child's body. `dirs` is what its test passed to `run_child`: tests run in
// parallel, so a package variable would hand it another test's paths.
@(private = "file")
Child :: #type proc(dirs: []string) -> u8

@(private = "file")
Outcome :: struct {
	status: int,
	signal: posix.Signal,
	exited: bool,
}

@(private = "file")
run_child :: proc(t: ^testing.T, body: Child, dirs: []string = nil, loc := #caller_location) -> (out: Outcome, ok: bool) {
	pid := posix.fork()
	if pid < 0 {
		testing.expectf(t, false, "fork: %v", posix.errno(), loc = loc)
		return {}, false
	}
	if pid == 0 {
		buf: [64 * 1024]u8
		arena: mem.Arena
		mem.arena_init(&arena, buf[:])
		context = runtime.default_context()
		context.allocator = mem.arena_allocator(&arena)
		context.temp_allocator = context.allocator
		linux.exit_group(i32(body(dirs)))
	}
	status: i32
	if posix.waitpid(pid, &status, {}) != pid {
		testing.expectf(t, false, "waitpid: %v", posix.errno(), loc = loc)
		return {}, false
	}
	if posix.WIFEXITED(status) {
		return {status = int(posix.WEXITSTATUS(status)), exited = true}, true
	}
	if posix.WIFSIGNALED(status) {
		return {signal = posix.WTERMSIG(status)}, true
	}
	testing.expectf(t, false, "the child neither exited nor was killed: %x", status, loc = loc)
	return {}, false
}

// The child's checks all passed: it exited, with no bit set.
@(private = "file")
expect_passed :: proc(t: ^testing.T, out: Outcome, child := "the child", loc := #caller_location) {
	testing.expectf(t, out.exited, "%s was killed by %v", child, out.signal, loc = loc)
	testing.expectf(t, out.status == 0, "%s's failed checks: %b", child, out.status, loc = loc)
}

@(private = "file")
PR_GET_NO_NEW_PRIVS :: 39

@(private = "file")
no_new_privs :: proc() -> bool {
	return linux.syscall(linux.SYS_prctl, uintptr(PR_GET_NO_NEW_PRIVS), uintptr(0), uintptr(0), uintptr(0), uintptr(0)) == 1
}

// No new privileges under basic and strict; off leaves it as it was, which a
// run under a sandbox of its own may already have set.
@(test)
test_confine_sets_no_new_privs_unless_off :: proc(t: ^testing.T) {
	off :: proc(_: []string) -> u8 {
		before := no_new_privs()
		_, ok := confine({mode = .Off})
		return u8(!ok) << 1 | u8(no_new_privs() != before) << 2
	}
	basic :: proc(_: []string) -> u8 {
		_, ok := confine({mode = .Basic})
		return u8(!ok) << 1 | u8(!no_new_privs()) << 2
	}
	strict :: proc(_: []string) -> u8 {
		_, ok := confine({mode = .Strict})
		return u8(!ok) << 1 | u8(!no_new_privs()) << 2
	}
	bodies := [Mode]Child {
		.Off    = off,
		.Basic  = basic,
		.Strict = strict,
	}
	for body, mode in bodies {
		if out, ok := run_child(t, body); ok {
			expect_passed(t, out, child = fmt.tprint(mode))
		}
	}
}

@(private = "file")
install_filter :: proc() -> bool {
	if linux.syscall(linux.SYS_prctl, uintptr(PR_SET_NO_NEW_PRIVS), uintptr(1), uintptr(0), uintptr(0), uintptr(0)) != 0 {
		return false
	}
	return filter_syscalls() == .NONE
}

@(private = "file")
errno_of :: proc(ret: int) -> linux.Errno {
	return linux.Errno(-ret) if ret < 0 else .NONE
}

@(private = "file")
CLONE_NEWUSER :: 0x10000000
@(private = "file")
SOCK_NONBLOCK :: uintptr(1 << uint(linux.Socket_FD_Flags_Bits.NONBLOCK))
@(private = "file")
SOCK_CLOEXEC :: uintptr(1 << uint(linux.Socket_FD_Flags_Bits.CLOEXEC))

// What the filter lets through, and how it refuses what it refuses with an
// error rather than the kill.
@(test)
test_the_filter_answers_by_the_call_and_its_arguments :: proc(t: ^testing.T) {
	body :: proc(_: []string) -> u8 {
		if !install_filter() {
			return 1
		}
		failed: u8
		self := uintptr(linux.getpid())
		// Bit 1: the stream socket, or the options set on it.
		if fd := linux.syscall(linux.SYS_socket, uintptr(linux.Address_Family.INET), uintptr(linux.Socket_Type.STREAM), uintptr(0)); fd < 0 {
			failed |= 1 << 1
		} else {
			defer linux.close(linux.Fd(fd))
			tv: [2]i64
			one: i32 = 1
			set :: proc(fd: int, level: linux.Socket_API_Level, name: $N, value: rawptr, size: int) -> linux.Errno {
				return errno_of(linux.syscall(linux.SYS_setsockopt, uintptr(fd), uintptr(level), uintptr(name), value, uintptr(size)))
			}
			// Off the list at both levels: SO_KEEPALIVE under SOL_SOCKET, and
			// TCP_DEFER_ACCEPT, the same number, under IPPROTO_TCP. TCP_NODELAY's
			// number under SOL_SOCKET is SO_DEBUG: an option on the list, at the wrong level.
			if set(fd, .SOCKET, linux.Socket_Option.RCVTIMEO_OLD, &tv, size_of(tv)) != .NONE ||
			   set(fd, .TCP, linux.Socket_TCP_Option.NODELAY, &one, size_of(one)) != .NONE ||
			   set(fd, .SOCKET, linux.Socket_Option.KEEPALIVE, &one, size_of(one)) != .EPERM ||
			   set(fd, .TCP, linux.Socket_Option.KEEPALIVE, &one, size_of(one)) != .EPERM ||
			   set(fd, .SOCKET, linux.Socket_TCP_Option.NODELAY, &one, size_of(one)) != .EPERM {
				failed |= 1 << 1
			}
		}
		if errno_of(linux.syscall(linux.SYS_socket, uintptr(linux.Address_Family.UNIX), uintptr(linux.Socket_Type.DGRAM), uintptr(0))) != .EAFNOSUPPORT {
			failed |= 1 << 2
		}
		// A protocol of its own module refused; TCP named outright allowed.
		if errno_of(linux.syscall(linux.SYS_socket, uintptr(linux.Address_Family.INET), uintptr(linux.Socket_Type.STREAM), uintptr(linux.Protocol.SCTP))) != .EPERM ||
		   errno_of(linux.syscall(linux.SYS_socket, uintptr(linux.Address_Family.INET6), uintptr(linux.Socket_Type.DGRAM), uintptr(linux.Protocol.UDPLite))) != .EPERM {
			failed |= 1 << 2
		}
		if fd := linux.syscall(linux.SYS_socket, uintptr(linux.Address_Family.INET), uintptr(linux.Socket_Type.STREAM), uintptr(linux.Protocol.TCP)); fd < 0 {
			failed |= 1 << 2
		} else {
			linux.close(linux.Fd(fd))
		}
		// Raw refused whoever asks; a datagram socket with its flags allowed.
		if errno_of(linux.syscall(linux.SYS_socket, uintptr(linux.Address_Family.INET), uintptr(linux.Socket_Type.RAW), uintptr(linux.Protocol.ICMP))) != .EPERM {
			failed |= 1 << 2
		}
		if fd := linux.syscall(linux.SYS_socket, uintptr(linux.Address_Family.INET6), uintptr(linux.Socket_Type.DGRAM) | SOCK_NONBLOCK | SOCK_CLOEXEC, uintptr(0)); fd < 0 {
			failed |= 1 << 2
		} else {
			linux.close(linux.Fd(fd))
		}
		if errno_of(linux.syscall(linux.SYS_clone3, uintptr(0), uintptr(0))) != .ENOSYS {
			failed |= 1 << 3
		}
		// SIGCHLD as the exit signal; a filter that let it through would have
		// made a child, which leaves at once.
		ret := linux.syscall(linux.SYS_clone, CLONE_NEWUSER | uintptr(linux.Signal.SIGCHLD), uintptr(0), uintptr(0), uintptr(0), uintptr(0))
		if ret == 0 {
			linux.exit_group(0)
		}
		if errno_of(ret) != .EPERM {
			failed |= 1 << 4
		}
		if linux.syscall(linux.SYS_kill, self, uintptr(0)) != 0 || errno_of(linux.syscall(linux.SYS_kill, uintptr(1), uintptr(0))) != .EPERM {
			failed |= 1 << 5
		}
		tid := uintptr(linux.gettid())
		if linux.syscall(linux.SYS_tgkill, self, tid, uintptr(0)) != 0 || errno_of(linux.syscall(linux.SYS_tgkill, uintptr(1), uintptr(1), uintptr(0))) != .EPERM {
			failed |= 1 << 5
		}
		limit: [2]u64
		if linux.syscall(linux.SYS_prlimit64, uintptr(0), uintptr(linux.RLimit_Kind.NOFILE), uintptr(0), &limit) != 0 ||
		   errno_of(linux.syscall(linux.SYS_prlimit64, uintptr(1), uintptr(linux.RLimit_Kind.NOFILE), uintptr(0), &limit)) != .EPERM ||
		   errno_of(linux.syscall(linux.SYS_prlimit64, self, uintptr(linux.RLimit_Kind.NOFILE), uintptr(0), &limit)) != .EPERM {
			failed |= 1 << 6
		}
		return failed
	}
	// The raw socket's EPERM is the filter's only where this run opens one
	// without it; without CAP_NET_RAW the kernel refuses it the same way.
	if fd := linux.syscall(linux.SYS_socket, uintptr(linux.Address_Family.INET), uintptr(linux.Socket_Type.RAW), uintptr(linux.Protocol.ICMP)); fd < 0 {
		fmt.eprintfln("sandbox: this run cannot open a raw socket (%v), so the raw-socket refusal is not the filter's here", linux.Errno(-fd))
	} else {
		linux.close(linux.Fd(fd))
	}
	if out, ok := run_child(t, body); ok {
		expect_passed(t, out)
	}
}

// A loop thread pins itself with `sched_setaffinity(0, ...)` when
// `server.pin_loops` is on, and may not have run yet when the filter goes on;
// another process is not its to move.
@(test)
test_the_filter_lets_a_thread_pin_itself_and_no_other :: proc(t: ^testing.T) {
	body :: proc(_: []string) -> u8 {
		mask: [16]u64
		if linux.syscall(linux.SYS_sched_getaffinity, uintptr(0), uintptr(size_of(mask)), &mask) < 0 {
			return 4
		}
		if !install_filter() {
			return 1
		}
		failed: u8
		if linux.syscall(linux.SYS_sched_setaffinity, uintptr(0), uintptr(size_of(mask)), &mask) != 0 {
			failed |= 1 << 1
		}
		// Its own pid is the main thread's tid, which another thread is not to move.
		self := uintptr(linux.getpid())
		if errno_of(linux.syscall(linux.SYS_sched_setaffinity, uintptr(1), uintptr(size_of(mask)), &mask)) != .EPERM ||
		   errno_of(linux.syscall(linux.SYS_sched_setaffinity, self, uintptr(size_of(mask)), &mask)) != .EPERM {
			failed |= 1 << 2
		}
		return failed
	}
	if out, ok := run_child(t, body); ok {
		expect_passed(t, out)
	}
}

/*
What a serving process makes threads with is allowed - `pthread_create`, through
`clone` with CLONE_THREAD - and a process is not: `clone(SIGCHLD)` is fork. And
`sysinfo`, which sizing falls back to where `/proc/meminfo` cannot be read.
*/
@(test)
test_the_filter_lets_threads_start_and_refuses_a_fork :: proc(t: ^testing.T) {
	body :: proc(_: []string) -> u8 {
		if !install_filter() {
			return 1
		}
		failed: u8
		ret := linux.syscall(linux.SYS_clone, uintptr(linux.Signal.SIGCHLD), uintptr(0), uintptr(0), uintptr(0), uintptr(0))
		if ret == 0 {
			linux.exit_group(0)
		}
		if errno_of(ret) != .EPERM {
			failed |= 1 << 1
		}
		started := thread.create_and_start(proc() {})
		if started == nil {
			failed |= 1 << 2
		} else {
			thread.join(started)
			thread.destroy(started)
		}
		info: linux.Sys_Info
		if linux.sysinfo(&info) != .NONE {
			failed |= 1 << 3
		}
		// A thread's policy may be set as glibc sets it, and only to that.
		param: [1]i32
		if linux.syscall(linux.SYS_sched_setscheduler, uintptr(0), uintptr(linux.Sched_Policy.OTHER), &param) != 0 ||
		   errno_of(linux.syscall(linux.SYS_sched_setscheduler, uintptr(0), uintptr(linux.Sched_Policy.IDLE), &param)) != .EPERM {
			failed |= 1 << 4
		}
		return failed
	}
	if out, ok := run_child(t, body); ok {
		expect_passed(t, out)
	}
}

// A call off the list ends the process, and the kill reaches it as SIGSYS.
@(test)
test_a_call_off_the_list_kills_the_process :: proc(t: ^testing.T) {
	body :: proc(_: []string) -> u8 {
		if !install_filter() {
			return 1
		}
		linux.syscall(linux.SYS_getppid)
		return 2
	}
	if out, ok := run_child(t, body); ok {
		testing.expectf(t, !out.exited && out.signal == .SIGSYS, "exited %v with %d, signal %v", out.exited, out.status, out.signal)
	}
}

// An x86_64 process can still make i386 calls through `int 0x80`, by numbers
// that mean other calls: i386's 20, getpid, is x86_64's writev, on the list.
// Where the i386 entry is off (`ia32_emulation=0`) the call faults with or
// without a filter, so that is checked first.
@(test)
test_a_foreign_architecture_kills_the_process :: proc(t: ^testing.T) {
	when ODIN_ARCH != .amd64 {
		return
	} else {
		unfiltered :: proc(_: []string) -> u8 {
			page, ok := i386_getpid_page()
			if !ok {
				return 4
			}
			page()
			return 0
		}
		filtered :: proc(_: []string) -> u8 {
			page, ok := i386_getpid_page()
			if !ok {
				return 4
			}
			if !install_filter() {
				return 1
			}
			page()
			return 2
		}
		premise, premise_ok := run_child(t, unfiltered)
		if !premise_ok {
			return
		}
		if !premise.exited {
			fmt.eprintfln("sandbox: the i386 entry is off here (an unfiltered int 0x80 ends in %v), so it is not tested", premise.signal)
			return
		}
		if !testing.expectf(t, premise.status == 0, "the unfiltered child's failed checks: %b", premise.status) {
			return
		}
		if out, ok := run_child(t, filtered); ok {
			testing.expectf(t, !out.exited && out.signal == .SIGSYS, "exited %v with %d, signal %v", out.exited, out.status, out.signal)
		}
	}
}

// mov eax, 20; int 0x80; ret - on a page of its own, as Odin has no inline way
// to reach the i386 entry.
@(private = "file")
i386_getpid_page :: proc() -> (call: proc "c" (), ok: bool) {
	code := [?]u8{0xB8, I386_GETPID, 0, 0, 0, 0xCD, 0x80, 0xC3}
	page, err := linux.mmap(0, PAGE, {.READ, .WRITE, .EXEC}, {.PRIVATE, .ANONYMOUS})
	if err != .NONE {
		return nil, false
	}
	mem.copy(page, &code, len(code))
	return cast(proc "c" ())page, true
}

@(private = "file")
I386_GETPID :: 20

// A `testkit.scratch_dir` with a file in it, for the Landlock tests.
@(private = "file")
scratch_dir :: proc(t: ^testing.T, name: string, loc := #caller_location) -> (dir: string, ok: bool) {
	dir = testkit.scratch_dir(t, fmt.tprintf("elodin-sandbox-test-%s", name), loc) or_return
	path, joined := testkit.path_in(t, dir, "existing", loc)
	if !joined {
		return dir, false
	}
	if err := os.write_entire_file(path, transmute([]u8)string("x")); err != nil {
		testing.expectf(t, false, "cannot write %s: %v", path, err, loc = loc)
		return dir, false
	}
	return dir, true
}

@(private = "file")
remove_scratch :: proc(t: ^testing.T, dir: string) {
	if dir == "" {
		return
	}
	err := os.remove_all(dir)
	testing.expectf(t, err == nil, "cannot remove %s: %v", dir, err)
}

@(private = "file")
can_create :: proc(dir: string) -> bool {
	path := strings.clone_to_cstring(strings.concatenate({dir, "/new"}, context.temp_allocator), context.temp_allocator)
	fd, err := linux.open(path, {.WRONLY, .CREAT, .CLOEXEC}, {.IRUSR, .IWUSR})
	if err != .NONE {
		return false
	}
	linux.close(fd)
	return true
}

@(private = "file")
can_read :: proc(dir: string) -> bool {
	path := strings.clone_to_cstring(strings.concatenate({dir, "/existing"}, context.temp_allocator), context.temp_allocator)
	fd, err := linux.open(path, {.CLOEXEC})
	if err != .NONE {
		return false
	}
	linux.close(fd)
	return true
}

/*
Basic confines writing to the cache and log directories and leaves reading
alone; strict confines reading to its readable paths too. A readable path that
is a file - `/proc/meminfo` in the plan - takes a file rule rather than failing
the ruleset, and one that does not exist is reported rather than failing it.
Once it is in force, `refusal_hint` names it for what it confines: a write under
either, a read only under strict.
*/
@(test)
test_landlock_confines_writes_and_under_strict_reads :: proc(t: ^testing.T) {
	inside, in_ok := scratch_dir(t, "inside")
	defer remove_scratch(t, inside)
	outside, out_ok := scratch_dir(t, "outside")
	defer remove_scratch(t, outside)
	if !in_ok || !out_ok {
		return
	}
	// The children's `dirs`: inside, then outside.
	dirs := []string{inside, outside}

	basic :: proc(dirs: []string) -> u8 {
		inside, outside := dirs[0], dirs[1]
		report, ok := confine({mode = .Basic, cache_dir = inside})
		if report.landlock == .Unavailable {
			return SKIP_STATUS
		}
		failed: u8
		failed |= u8(!ok || report.landlock != .Applied)
		failed |= u8(!can_create(inside)) << 1
		failed |= u8(can_create(outside)) << 2
		failed |= u8(!can_read(outside)) << 3
		if report.landlock != .Applied {
			return failed
		}
		eacces := os.Platform_Error(linux.Errno.EACCES)
		failed |= u8(refusal_hint(eacces, write = true) != REFUSAL_HINT) << 4
		failed |= u8(refusal_hint(eacces, write = false) != "") << 5
		failed |= u8(refusal_hint(os.Platform_Error(linux.Errno.ENOENT), write = true) != "") << 6
		return failed
	}
	strict :: proc(dirs: []string) -> u8 {
		inside, outside := dirs[0], dirs[1]
		missing := strings.concatenate({outside, "/missing"}, context.temp_allocator)
		report, ok := confine({mode = .Strict, log_dir = outside, readable = {inside, "/proc/meminfo", missing}})
		if report.landlock == .Unavailable {
			return SKIP_STATUS
		}
		failed: u8
		failed |= u8(!ok || report.landlock != .Applied)
		failed |= u8(!can_read(inside)) << 1
		failed |= u8(can_read(outside)) << 2
		// The log directory is written to, never read.
		failed |= u8(!can_create(outside)) << 3
		failed |= u8(can_create(inside)) << 4
		meminfo, err := linux.open("/proc/meminfo", {.CLOEXEC})
		failed |= u8(err != .NONE) << 5
		linux.close(meminfo)
		failed |= u8(len(report.unreachable) != 1 || report.unreachable[0] != {missing, i32(linux.Errno.ENOENT)}) << 6
		return failed
	}
	strict_hints :: proc(_: []string) -> u8 {
		report, ok := confine({mode = .Strict})
		if report.landlock == .Unavailable {
			return SKIP_STATUS
		}
		if !ok || report.landlock != .Applied {
			return 1
		}
		eacces := os.Platform_Error(linux.Errno.EACCES)
		failed: u8
		failed |= u8(refusal_hint(eacces, write = false) != REFUSAL_HINT) << 1
		failed |= u8(refusal_hint(eacces, write = true) != REFUSAL_HINT) << 2
		failed |= u8(refusal_hint(os.Platform_Error(linux.Errno.ENOENT), write = false) != "") << 3
		return failed
	}
	children := [?]struct {
		name: string,
		body: Child,
	}{{"basic", basic}, {"strict", strict}, {"strict's hints", strict_hints}}
	for c in children {
		out, ok := run_child(t, c.body, dirs)
		if !ok {
			continue
		}
		if out.exited && out.status == SKIP_STATUS {
			// Only where this process sees no Landlock either.
			abi := max(landlock_abi(), 0)
			if !testing.expectf(t, abi == 0, "the child found no Landlock where this process finds ABI %d", abi) {
				continue
			}
			fmt.eprintfln("sandbox: Landlock is not available here, so %s is not tested", c.name)
			continue
		}
		expect_passed(t, out, child = c.name)
	}
}

// A kernel's ABI decides which rights a ruleset may handle; one it does not
// know is EINVAL, and the ruleset would fail.
@(test)
test_landlock_handles_only_what_the_abi_knows :: proc(t: ^testing.T) {
	testing.expect_value(t, supported_access(1), ABI1_ACCESS)
	testing.expect(t, .Refer in supported_access(2) && .Truncate not_in supported_access(2), "ABI 2 is Refer and not Truncate")
	testing.expect(t, .Truncate in supported_access(3) && .Ioctl_Dev not_in supported_access(4), "ABI 3 and 4 have Truncate and not Ioctl_Dev")
	testing.expect(t, .Ioctl_Dev in supported_access(5), "ABI 5 has Ioctl_Dev")
	testing.expect_value(t, supported_scopes(5), Scope_Set{})
	testing.expect_value(t, supported_scopes(6), Scope_Set{.Abstract_Unix_Socket, .Signal})
}

// The hint is for a refusal Landlock may have made: EACCES, with it in force,
// on writing, or on reading where it confines reads too. `refusal_hint` asks
// `hint_for` with the flags `confine` sets: checked here in a child, which may
// set them without another test seeing it, and under a real ruleset by the
// Landlock test.
@(test)
test_the_refusal_hint_names_the_sandbox_only_when_it_may_be_why :: proc(t: ^testing.T) {
	eacces, enoent := os.Platform_Error(linux.Errno.EACCES), os.Platform_Error(linux.Errno.ENOENT)
	Case :: struct {
		in_force, reads, write: bool,
		err:                    os.Error,
		hinted:                 bool,
	}
	cases := []Case {
		{in_force = false, reads = true, write = true, err = eacces, hinted = false},
		{in_force = true, reads = false, write = true, err = eacces, hinted = true},
		{in_force = true, reads = false, write = false, err = eacces, hinted = false},
		{in_force = true, reads = true, write = false, err = eacces, hinted = true},
		{in_force = true, reads = true, write = true, err = enoent, hinted = false},
		// As `core:os` reports EACCES.
		{in_force = true, reads = false, write = true, err = io.Error.Permission_Denied, hinted = true},
	}
	for c in cases {
		hint := hint_for(c.err, write = c.write, in_force = c.in_force, reads = c.reads)
		testing.expectf(t, (hint == REFUSAL_HINT) == c.hinted, "%v", c)
	}

	// Exits with the first case whose hints differ, plus one: bit 0 in force,
	// 1 reads, 2 write, 3 EACCES rather than ENOENT.
	wiring :: proc(_: []string) -> u8 {
		for bits in 0 ..< 16 {
			in_force, reads, write := bits & 1 != 0, bits & 2 != 0, bits & 4 != 0
			err := os.Platform_Error(linux.Errno.EACCES if bits & 8 != 0 else linux.Errno.ENOENT)
			sync.atomic_store(&landlock_in_force, in_force)
			sync.atomic_store(&landlock_reads, reads)
			if refusal_hint(err, write = write) != hint_for(err, write = write, in_force = in_force, reads = reads) {
				return u8(bits + 1)
			}
		}
		return 0
	}
	if out, ok := run_child(t, wiring); ok {
		testing.expectf(t, out.exited, "the wiring child was killed by %v", out.signal)
		testing.expectf(t, out.status == 0, "refusal_hint and hint_for differ, first at case %04b", out.status - 1)
	}
}

// The program fits the buffer it is built in, with room: one that outgrew it
// would refuse every strict start.
@(test)
test_the_program_fits_its_buffer :: proc(t: ^testing.T) {
	when AUDIT_ARCH != 0 {
		program: [PROGRAM_MAX]Sock_Filter
		n := build_program(program[:], 1, u32(linux.Sched_Policy.OTHER))
		testing.expectf(t, n > 0 && n <= len(program), "%d instructions for a buffer of %d", n, len(program))
	}
}

/*
A process started under another policy - `chrt --batch` - gives it to every
thread glibc starts, by `sched_setscheduler` on the new tid, so that policy is
allowed too; another still is not.
*/
@(test)
test_the_filter_lets_threads_start_under_the_processs_policy :: proc(t: ^testing.T) {
	body :: proc(_: []string) -> u8 {
		param: [1]i32
		if linux.syscall(linux.SYS_sched_setscheduler, uintptr(0), uintptr(linux.Sched_Policy.BATCH), &param) != 0 {
			return 4
		}
		if !install_filter() {
			return 1
		}
		failed: u8
		started := thread.create_and_start(proc() {})
		if started == nil {
			failed |= 1 << 1
		} else {
			thread.join(started)
			thread.destroy(started)
		}
		if linux.syscall(linux.SYS_sched_setscheduler, uintptr(0), uintptr(linux.Sched_Policy.BATCH), &param) != 0 ||
		   errno_of(linux.syscall(linux.SYS_sched_setscheduler, uintptr(0), uintptr(linux.Sched_Policy.IDLE), &param)) != .EPERM {
			failed |= 1 << 2
		}
		return failed
	}
	if out, ok := run_child(t, body); ok {
		expect_passed(t, out)
	}
}

// Where the rmdir test makes the directory it removes.
@(private = "file")
RMDIR_PREFIX :: "/tmp/elodin-sandbox-rmdir-test-"

// `os.remove` on a directory is rmdir, on x86_64 a call of its own.
@(test)
test_the_filter_lets_a_directory_be_removed :: proc(t: ^testing.T) {
	dir, made := testkit.private_test_dir(t, RMDIR_PREFIX)
	if !made {
		return
	}
	defer {
		if os.exists(dir) {
			err := os.remove(dir)
			testing.expectf(t, err == nil, "cannot remove %s: %v", dir, err)
		}
		delete(dir, runtime.heap_allocator())
	}
	body :: proc(dirs: []string) -> u8 {
		if !install_filter() {
			return 1
		}
		return u8(os.remove(dirs[0]) != nil) << 1
	}
	if out, ok := run_child(t, body, {dir}); ok {
		expect_passed(t, out)
	}
	testing.expect(t, !os.exists(dir), "the directory is still there")
}

// fcntl's commands: the four a serving process issues - O_NONBLOCK by
// `net.set_blocking`, O_APPEND on the log, FD_CLOEXEC by musl's `open` - and
// EPERM for the rest, among them each that names a process to signal (#791).
@(test)
test_the_filter_lets_fcntl_set_flags_and_never_name_an_owner :: proc(t: ^testing.T) {
	body :: proc(_: []string) -> u8 {
		if !install_filter() {
			return 1
		}
		fd := linux.syscall(linux.SYS_socket, uintptr(linux.Address_Family.INET), uintptr(linux.Socket_Type.DGRAM), uintptr(0))
		if fd < 0 {
			return 1 << 1
		}
		defer linux.close(linux.Fd(fd))
		fcntl :: proc(fd: int, cmd: linux.FCntl_Command, arg: uintptr = 0) -> int {
			return linux.syscall(linux.SYS_fcntl, uintptr(fd), uintptr(cmd), arg)
		}
		failed: u8
		NONBLOCK :: uintptr(1 << uint(linux.Open_Flags_Bits.NONBLOCK))
		APPEND :: uintptr(1 << uint(linux.Open_Flags_Bits.APPEND))
		ASYNC :: uintptr(O_ASYNC)
		flags := fcntl(fd, .GETFL)
		if flags < 0 || fcntl(fd, .SETFL, uintptr(flags) | NONBLOCK | APPEND) != 0 || fcntl(fd, .GETFL) & int(NONBLOCK) == 0 {
			failed |= 1 << 2
		}
		if fcntl(fd, .SETFD, 1) != 0 || fcntl(fd, .GETFD) != 1 {
			failed |= 1 << 3
		}
		// O_ASYNC with a flag the call may set, and the call left as it was.
		if errno_of(fcntl(fd, .SETFL, NONBLOCK | ASYNC)) != .EPERM || fcntl(fd, .GETFL) & int(ASYNC) != 0 {
			failed |= 1 << 4
		}
		self := uintptr(linux.getpid())
		owner: [2]i32 = {0, i32(self)}
		if errno_of(fcntl(fd, .SETOWN, self)) != .EPERM ||
		   errno_of(fcntl(fd, .SETOWN_EX, uintptr(&owner))) != .EPERM ||
		   errno_of(fcntl(fd, .SETSIG, uintptr(linux.Signal.SIGUSR1))) != .EPERM ||
		   errno_of(fcntl(fd, .SETLEASE, 0)) != .EPERM ||
		   errno_of(fcntl(fd, .DUPFD_CLOEXEC, 0)) != .EPERM {
			failed |= 1 << 5
		}
		return failed
	}
	if out, ok := run_child(t, body); ok {
		expect_passed(t, out)
	}
}

/*
What `probe_signal_through_socket`'s prober saw: `status` its exit status, bit
1 to 3 set when F_SETOWN, F_SETSIG and F_SETFL with O_ASYNC were refused with
EPERM; and whether the victim took the socket's SIGUSR1.
*/
@(private = "file")
Signal_Probe :: struct {
	status:    int,
	signalled: bool,
}

/*
The kernel signals a socket's owner when a datagram arrives on it, given an
owner (F_SETOWN), a signal (F_SETSIG) and O_ASYNC: a kill the filter's `kill`
rule never sees (#791). A victim of the same uid waits, a prober asks for that
signal to it on a socket of its own, filtered or not, and sends itself a datagram.
The datagram read back is no sign the signal was sent: the kernel wakes a
reader before it signals the owner, and under load the prober can exit in
between. So the victim, with SIGUSR1 blocked from its fork on, waits for it
itself and exits 0 when it comes, and the unfiltered probe waits for the
victim. With all three fcntl calls refused the socket has no owner to signal,
so the filtered probe ends the victim at once.
*/
@(private = "file")
probe_signal_through_socket :: proc(t: ^testing.T, filtered: bool, loc := #caller_location) -> (probe: Signal_Probe, ok: bool) {
	ready: [2]linux.Fd
	if err := linux.pipe2(&ready, {.CLOEXEC}); err != .NONE {
		testing.expectf(t, false, "pipe2: %v", err, loc = loc)
		return {}, false
	}
	defer linux.close(ready[0])
	victim := posix.fork()
	if victim < 0 {
		linux.close(ready[1])
		testing.expectf(t, false, "fork: %v", posix.errno(), loc = loc)
		return {}, false
	}
	if victim == 0 {
		await_signal(ready[1])
	}
	reaped := false
	defer if !reaped {
		posix.kill(victim, .SIGKILL)
		posix.waitpid(victim, nil, {})
	}
	// A byte, not the pipe's end, says SIGUSR1 is blocked: a fork elsewhere in
	// the test run can hold the write end open.
	linux.close(ready[1])
	mark: [1]u8
	if n, err := linux.read(ready[0], mark[:]); n != 1 || err != .NONE {
		testing.expectf(t, false, "the victim did not block SIGUSR1: read %d, %v", n, err, loc = loc)
		return {}, false
	}
	prober := posix.fork()
	if prober < 0 {
		testing.expectf(t, false, "fork: %v", posix.errno(), loc = loc)
		return {}, false
	}
	if prober == 0 {
		linux.exit_group(i32(signal_through_socket(i32(victim), filtered)))
	}
	status: i32
	if posix.waitpid(prober, &status, {}) != prober {
		testing.expectf(t, false, "waitpid: %v", posix.errno(), loc = loc)
		return {}, false
	}
	if !posix.WIFEXITED(status) {
		testing.expectf(t, false, "the prober was killed by %v", posix.WTERMSIG(status), loc = loc)
		return {}, false
	}
	probe.status = int(posix.WEXITSTATUS(status))
	if filtered {
		posix.kill(victim, .SIGKILL)
	}
	if posix.waitpid(victim, &status, {}) != victim {
		testing.expectf(t, false, "waitpid: %v", posix.errno(), loc = loc)
		return {}, false
	}
	reaped = true
	probe.signalled = posix.WIFEXITED(status) && posix.WEXITSTATUS(status) == 0
	return probe, true
}

// The victim's body: block SIGUSR1, say so with a byte on `ready`, and exit 0
// once SIGUSR1 comes, 1 if it does not, 2 if it could not set up.
@(private = "file")
await_signal :: proc(ready: linux.Fd) -> ! {
	usr1: linux.Sig_Set
	usr1[0] = 1 << (uint(linux.Signal.SIGUSR1) - 1)
	if linux.rt_sigprocmask(.SIG_BLOCK, &usr1, nil) != .NONE {
		linux.exit_group(2)
	}
	if n, err := linux.write(ready, {1}); n != 1 || err != .NONE {
		linux.exit_group(2)
	}
	wait := linux.Time_Spec {
		time_sec = 10,
	}
	got, err := linux.rt_sigtimedwait(&usr1, nil, &wait)
	linux.exit_group(0 if err == .NONE && got == .SIGUSR1 else 1)
}

// The prober's body: bit 0 for a socket it could not set up or a datagram that
// did not come back, bits 1 to 3 for the three fcntl calls refused with EPERM.
@(private = "file")
signal_through_socket :: proc(victim: i32, filtered: bool) -> u8 {
	fd, err := linux.socket(.INET, .DGRAM, {}, linux.Protocol(0))
	if err != .NONE {
		return 1
	}
	defer linux.close(fd)
	addr := linux.Sock_Addr_In {
		sin_family = .INET,
		sin_addr   = {127, 0, 0, 1},
	}
	size := u32(size_of(addr))
	wait := linux.Time_Val{seconds = 10}
	if linux.bind(fd, &addr) != .NONE ||
	   linux.syscall(linux.SYS_getsockname, fd, &addr, &size) != 0 ||
	   linux.setsockopt(fd, linux.SOL_SOCKET, linux.Socket_Option.RCVTIMEO_OLD, &wait) != .NONE {
		return 1
	}
	if filtered && !install_filter() {
		return 1
	}
	refused: u8
	calls := [3][2]uintptr {
		{uintptr(linux.FCntl_Command.SETOWN), uintptr(victim)},
		{uintptr(linux.FCntl_Command.SETSIG), uintptr(linux.Signal.SIGUSR1)},
		{uintptr(linux.FCntl_Command.SETFL), uintptr(O_ASYNC)},
	}
	for call, i in calls {
		if errno_of(linux.syscall(linux.SYS_fcntl, fd, call[0], call[1])) == .EPERM {
			refused |= 1 << uint(i + 1)
		}
	}
	buf: [1]u8
	if n, serr := linux.sendto(fd, buf[:], {}, &addr); n != 1 || serr != .NONE {
		return refused | 1
	}
	if n, rerr := linux.recvfrom(fd, buf[:], {}, &addr); n != 1 || rerr != .NONE {
		return refused | 1
	}
	return refused
}

// The road open without the filter, so that the refusal is the filter's.
@(test)
test_the_filter_refuses_a_signal_sent_through_a_socket :: proc(t: ^testing.T) {
	if open, ok := probe_signal_through_socket(t, filtered = false); ok {
		testing.expectf(t, open.status == 0 && open.signalled, "unfiltered: status %b, SIGUSR1 sent: %v", open.status, open.signalled)
	}
	if shut, ok := probe_signal_through_socket(t, filtered = true); ok {
		testing.expectf(t, shut.status == 0b1110 && !shut.signalled, "filtered: status %b, SIGUSR1 sent: %v", shut.status, shut.signalled)
	}
}

// A length the kernel rounds up to whatever its page is.
@(private = "file")
PAGE :: 4096

// The run's own memory may be made executable: neither layer is on it already,
// as under a unit with `MemoryDenyWriteExecute`.
@(private = "file")
memory_can_become_executable :: proc() -> bool {
	page, err := linux.mmap(0, PAGE, {.READ, .WRITE}, {.PRIVATE, .ANONYMOUS})
	if err != .NONE {
		return false
	}
	defer linux.munmap(page, PAGE)
	return linux.mprotect(page, PAGE, {.READ, .EXEC}) == .NONE
}

/*
Under the filter no memory becomes executable (#790): `mmap` and `mprotect`
naming PROT_EXEC are EPERM, for pages that are anonymous or a file's, written
or not. Readable and writable memory, which every allocation and the loader's
read-only relocations take, is allowed.
*/
@(test)
test_the_filter_refuses_executable_memory :: proc(t: ^testing.T) {
	body :: proc(_: []string) -> u8 {
		if !memory_can_become_executable() {
			return SKIP_STATUS
		}
		page, err := linux.mmap(0, PAGE, {.READ, .WRITE}, {.PRIVATE, .ANONYMOUS})
		if err != .NONE {
			return 1
		}
		exe, open_err := linux.open("/proc/self/exe", {.CLOEXEC})
		if open_err != .NONE {
			return 1
		}
		defer linux.close(exe)
		if !install_filter() {
			return 1
		}
		failed: u8
		if linux.mprotect(page, PAGE, {.READ, .EXEC}) != .EPERM || linux.mprotect(page, PAGE, {.READ, .WRITE, .EXEC}) != .EPERM {
			failed |= 1 << 1
		}
		_, rwx := linux.mmap(0, PAGE, {.READ, .WRITE, .EXEC}, {.PRIVATE, .ANONYMOUS})
		_, rx := linux.mmap(0, PAGE, {.READ, .EXEC}, {.PRIVATE, .ANONYMOUS})
		_, file := linux.mmap(0, PAGE, {.READ, .EXEC}, {.PRIVATE}, exe)
		if rwx != .EPERM || rx != .EPERM || file != .EPERM {
			failed |= 1 << 2
		}
		if linux.mprotect(page, PAGE, {.READ}) != .NONE || linux.mprotect(page, PAGE, {.READ, .WRITE}) != .NONE {
			failed |= 1 << 3
		}
		if mapped, map_err := linux.mmap(0, PAGE, {.READ, .WRITE}, {.PRIVATE, .ANONYMOUS}); map_err != .NONE {
			failed |= 1 << 4
		} else {
			linux.munmap(mapped, PAGE)
		}
		return failed
	}
	out, ok := run_child(t, body)
	if !ok {
		return
	}
	if out.exited && out.status == SKIP_STATUS {
		if testing.expect(t, !memory_can_become_executable(), "the child could not make memory executable where this process can") {
			fmt.eprintln("sandbox: this run cannot make memory executable at all, so the filter's refusal is not tested")
		}
		return
	}
	expect_passed(t, out)
}

/*
Basic and strict have the kernel refuse memory that is written and then run
(`PR_SET_MDWE`, Linux 6.3), as the filter does under strict but on every
kernel call: a new mapping both writable and executable, or one made
executable that was not, is EACCES. A file mapped executable from the start -
loading a library - is not. Off sets nothing. And where Landlock is in force,
`/proc/self/mem`, which writes into any page whatever its protection, cannot be
opened for writing.
*/
@(test)
test_confine_refuses_memory_written_then_run_unless_off :: proc(t: ^testing.T) {
	checks :: proc(mode: Mode) -> u8 {
		if !memory_can_become_executable() {
			return SKIP_STATUS
		}
		self_mem, mem_err := linux.open("/proc/self/mem", {.RDWR, .CLOEXEC})
		if mem_err != .NONE {
			return 1
		}
		linux.close(self_mem)
		// Opened first: under strict, Landlock refuses reading the binary.
		exe, open_err := linux.open("/proc/self/exe", {.CLOEXEC})
		if open_err != .NONE {
			return 1
		}
		defer linux.close(exe)
		report, ok := confine({mode = mode})
		if !ok {
			return 1
		}
		if mode == .Off {
			return u8(report.mdwe || !memory_can_become_executable()) << 1
		}
		if !report.mdwe {
			return SKIP_STATUS
		}
		failed: u8
		page, err := linux.mmap(0, PAGE, {.READ, .WRITE}, {.PRIVATE, .ANONYMOUS})
		if err != .NONE || linux.mprotect(page, PAGE, {.READ, .EXEC}) != .EACCES {
			failed |= 1 << 2
		}
		_, rwx := linux.mmap(0, PAGE, {.READ, .WRITE, .EXEC}, {.PRIVATE, .ANONYMOUS})
		failed |= u8(rwx != .EACCES) << 3
		if mapped, map_err := linux.mmap(0, PAGE, {.READ, .EXEC}, {.PRIVATE}, exe); map_err != .NONE {
			failed |= 1 << 4
		} else {
			linux.munmap(mapped, PAGE)
		}
		if report.landlock == .Applied {
			_, write_err := linux.open("/proc/self/mem", {.RDWR, .CLOEXEC})
			failed |= u8(write_err != .EACCES) << 5
		}
		return failed
	}
	bodies := [Mode]Child {
		.Off    = proc(_: []string) -> u8 {return checks(.Off)},
		.Basic  = proc(_: []string) -> u8 {return checks(.Basic)},
		.Strict = proc(_: []string) -> u8 {return checks(.Strict)},
	}
	for body, mode in bodies {
		out, ok := run_child(t, body)
		if !ok {
			continue
		}
		if out.exited && out.status == SKIP_STATUS {
			// Only where this process cannot make memory executable either, or
			// its kernel has no MDWE to ask for.
			if !testing.expectf(t, !memory_can_become_executable() || !testkit.mdwe_available(), "%v: skipped where this process can make memory executable and the kernel has MDWE", mode) {
				continue
			}
			fmt.eprintfln("sandbox: %v: no MDWE here, or memory cannot be made executable at all, so W^X is not tested", mode)
			continue
		}
		expect_passed(t, out, child = fmt.tprint(mode))
	}
}

// A grant whose path the temp allocator has no room to spell is reported as
// unopened for want of memory, and given no rule.
@(test)
test_a_grant_with_no_room_to_spell_its_path_is_unopened :: proc(t: ^testing.T) {
	refused := testkit.Fail_Nth{fail_at = 1, fail_for = max(int)}
	unopened: bool
	errno: linux.Errno
	{
		context.temp_allocator = testkit.fail_nth(&refused)
		unopened, errno = add_rule(-1, Grant{"/", READ_ACCESS}, READ_ACCESS)
	}
	testing.expect(t, refused.seen >= 1, "the path was never spelt")
	testing.expectf(t, unopened && errno == .ENOMEM, "a grant with no room: unopened %v, %v", unopened, errno)
}
