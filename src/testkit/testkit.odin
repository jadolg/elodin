/*
Fixtures the unit tests of more than one package share. A package's tests cannot
reach another package's `_test.odin` files, so a helper two packages' tests need
lives here, and only test files import it. It imports `dns`, `loop` and `netx`,
and `loop` imports `brlock`, so the tests of those four cannot import it: they
keep their own copies, each saying so.
*/
package testkit

import "base:runtime"
import "core:encoding/hex"
import "core:fmt"
import "core:math/rand"
import "core:mem"
import "core:net"
import "core:os"
import "core:path/filepath"
import "core:strings"
import "core:sync"
import "core:sys/linux"
import "core:sys/posix"
import "core:testing"
import "core:time"
import "elodin:dns"
import "elodin:loop"
import "elodin:netx"

/*
A window-0 type bit map (RFC 4034 section 4.1.2) holding `types`, every one
below 256; nil for none, since a window with no type set is never written.
*/
type_bitmap :: proc(types: ..dns.Type) -> []u8 {
	if len(types) == 0 {
		return nil
	}
	high := 0
	for type in types {
		assert(int(type) < 256, "type_bitmap writes window 0 only")
		high = max(high, int(type))
	}
	length := high / 8 + 1
	out := make([]u8, 2 + length, context.temp_allocator)
	out[1] = u8(length)
	for type in types {
		out[2 + int(type) / 8] |= 0x80 >> u8(int(type) % 8)
	}
	return out
}

/*
Whether `ready(data)` holds within `within`, polled every millisecond and asked
once more at the end: for a state another thread reaches, a reader, a worker or
a loop's counts, that signals nothing a test can wait on.
*/
wait_until :: proc(data: ^$T, ready: proc(data: ^T) -> bool, within: time.Duration) -> bool {
	start := loop.tick_now()
	for !ready(data) && loop.tick_since(start) < within {
		time.sleep(time.Millisecond) // lint:allow the poll interval of a deadline-bounded wait
	}
	return ready(data)
}

/*
Whether thread `tid` of this process is asleep within `within`, as `/proc`
reports it. The caller knows where the thread can block, so asleep is there.
*/
wait_until_asleep :: proc(tid: linux.Pid, within: time.Duration) -> bool {
	path_buf: [64]u8
	path := fmt.bprintf(path_buf[:], "/proc/self/task/%d/stat", tid)
	start := loop.tick_now()
	for loop.tick_since(start) < within {
		if data, err := os.read_entire_file(path, context.temp_allocator); err == nil {
			// The state follows the command name, which may hold anything but
			// ends at the last ')'.
			stat := string(data)
			if end := strings.last_index_byte(stat, ')'); end >= 0 && end + 2 < len(stat) && stat[end + 2] == 'S' {
				return true
			}
		}
		time.sleep(time.Millisecond) // lint:allow /proc reports a thread's state; there is no event to wait on
	}
	return false
}

// How long a test gives a thread to park in its wait: `wait_until_asleep`'s
// `within` for a wait the thread reaches at once.
ASLEEP_WAIT :: 5 * time.Second

// Bytes `fd` sent that its peer has not acknowledged: `SIOCOUTQ`. -1 when the
// kernel will not say.
unacked_bytes :: proc(fd: linux.Fd) -> int {
	SIOCOUTQ :: 0x5411
	n: i32
	if i32(linux.ioctl(fd, SIOCOUTQ, uintptr(&n))) < 0 {
		return -1
	}
	return int(n)
}

// Bytes `fd` holds that its reader has not taken: `FIONREAD`, which on a UDP
// socket is the next datagram's. -1 when the kernel will not say.
unread_bytes :: proc(fd: linux.Fd) -> int {
	FIONREAD :: 0x541B
	n: i32
	if i32(linux.ioctl(fd, FIONREAD, uintptr(&n))) < 0 {
		return -1
	}
	return int(n)
}

/*
An allocator that refuses `fail_for` requests from its `fail_at`th on, counting
every allocation and resize in `seen`, and hands every other to `backing`. Left
zero, `backing` is the temp allocator in force when `fail_nth` makes the
allocator, so installing it as `context.temp_allocator` does not hand requests
back to itself.

An arena that runs dry refuses everything after the first refusal too, so a
check missing at one allocation is covered by whichever check comes next. This
refuses a short run and then lets the next succeed, which is what finds it.
*/
Fail_Nth :: struct {
	backing:  mem.Allocator,
	seen:     int,
	fail_at:  int,
	fail_for: int,
}

// `f` as an allocator.
fail_nth :: proc(f: ^Fail_Nth) -> mem.Allocator {
	if f.backing.procedure == nil {
		f.backing = context.temp_allocator
	}
	return {procedure = fail_nth_proc, data = f}
}

fail_nth_proc :: proc(
	data: rawptr,
	mode: mem.Allocator_Mode,
	size, alignment: int,
	old_memory: rawptr,
	old_size: int,
	loc := #caller_location,
) -> (
	[]byte,
	mem.Allocator_Error,
) {
	f := cast(^Fail_Nth)data
	#partial switch mode {
	case .Alloc, .Alloc_Non_Zeroed, .Resize, .Resize_Non_Zeroed:
		f.seen += 1
		// Not `seen < fail_at + fail_for`, which wraps for a `fail_for` of `max(int)`.
		if f.seen >= f.fail_at && f.seen - f.fail_at < f.fail_for {
			return nil, .Out_Of_Memory
		}
	}
	backing := f.backing if f.backing.procedure != nil else context.temp_allocator
	assert(backing.data != data, "a Fail_Nth is its own backing; build it with `fail_nth` or give it one")
	return backing.procedure(backing.data, mode, size, alignment, old_memory, old_size, loc)
}

/*
Shrink `socket`'s `option` buffer (`.RCVBUF` or `.SNDBUF`) to the kernel's
floor, and say whether it took: read back, since a setting that did not take
leaves a test that stalls nothing passing with nothing blocked.

Through `setsockopt` rather than `net.set_option`, whose buffer-size option
binds the value in a `case` listing several types, where it stays an `any`,
and hands the kernel the `any`'s data pointer as the size - megabytes, with
which no `send` ever waits.
*/
shrink_buffer :: proc(socket: net.TCP_Socket, option: posix.Sock_Option) -> bool {
	want: i32 = 2048
	if posix.setsockopt(posix.FD(socket), i32(posix.SOL_SOCKET), option, &want, posix.socklen_t(size_of(want))) != .OK {
		return false
	}
	got: i32
	size := posix.socklen_t(size_of(got))
	if posix.getsockopt(posix.FD(socket), i32(posix.SOL_SOCKET), option, &got, &size) != .OK {
		return false
	}
	// Linux doubles what it is given and holds it at a floor of a few KB.
	return got <= 16 * 1024
}

/*
A loopback listener whose connections advertise a window of a few KB, its
`accept` bounded by `wait`. Closed again on every failure, so a caller that gets
`ok` false has nothing to clean up.
*/
stall_listener :: proc(wait: time.Duration, backlog := 4) -> (listener: net.TCP_Socket, bound: net.Endpoint, ok: bool) {
	fd, serr := linux.socket(.INET, .STREAM, {.CLOEXEC}, .TCP)
	if serr != .NONE {
		return
	}
	listener = net.TCP_Socket(fd)
	// Set before `listen`, so the handshake advertises it.
	if !shrink_buffer(listener, .RCVBUF) ||
	   net.bind(listener, net.Endpoint{address = net.IP4_Loopback, port = 0}) != nil ||
	   net.set_option(listener, .Receive_Timeout, wait) != nil ||
	   linux.listen(fd, i32(backlog)) != .NONE {
		net.close(listener)
		return
	}
	berr: net.Network_Error
	bound, berr = net.bound_endpoint(listener)
	if berr != nil {
		net.close(listener)
		return
	}
	return listener, bound, true
}

// The segment size `stall_dial` asks for: an internet path's, so the far end
// sizes its send buffer as it would off loopback, whose 64 KiB segments let it
// buffer many times more before a write waits.
STALL_MSS :: 1460

/*
A connection to `port` on IPv4 loopback that advertises a window of a few KB and
segments of `STALL_MSS`, so the far end's writes stall once that is in flight
and its send buffer is full. Closed again on every failure.
*/
stall_dial :: proc(port: int) -> (socket: net.TCP_Socket, ok: bool) {
	fd, serr := linux.socket(.INET, .STREAM, {.CLOEXEC}, .TCP)
	if serr != .NONE {
		return
	}
	socket = net.TCP_Socket(fd)
	mss := i32(STALL_MSS)
	to := linux.Sock_Addr_In {
		sin_family = .INET,
		sin_port   = u16be(port),
		sin_addr   = {127, 0, 0, 1},
	}
	// Both before `connect`, so the handshake carries them.
	if !shrink_buffer(socket, .RCVBUF) ||
	   linux.setsockopt(fd, linux.SOL_TCP, linux.Socket_TCP_Option.MAXSEG, &mss) != .NONE ||
	   linux.connect(fd, &to) != .NONE {
		net.close(socket)
		return {}, false
	}
	return socket, true
}

// The bytes `text` spells in hex. A literal that does not decode is a broken
// fixture, so it panics rather than hand back nothing for a case to run on.
unhex :: proc(text: string, allocator := context.temp_allocator) -> []u8 {
	out, err := hex.decode(transmute([]u8)text, allocator)
	if err != nil {
		panic("a test's hex literal does not decode")
	}
	return out
}

// The names `private_dir` tries before it gives up.
PRIVATE_DIR_TRIES :: 8

// The count in each `private_dir`'s name. The test runner seeds every test's
// generator alike, so the random suffix alone repeats across tests at once.
@(private = "file")
private_dirs_made: int

/*
Close `socket` with SO_LINGER 0, so the peer gets a reset rather than an
orderly end of stream. False where the option is refused; the socket is closed
either way.
*/
reset_close :: proc(socket: net.TCP_Socket) -> bool {
	lg := posix.linger {
		l_onoff  = 1,
		l_linger = 0,
	}
	set := posix.setsockopt(posix.FD(socket), posix.SOL_SOCKET, .LINGER, &lg, posix.socklen_t(size_of(lg))) == .OK
	net.close(socket)
	return set
}

// A TCP listener on a loopback port the kernel picks, and that port; nothing is
// left open, and the test has failed, where there is none.
listen_loopback :: proc(t: ^testing.T, loc := #caller_location) -> (listener: net.TCP_Socket, bound: net.Endpoint, ok: bool) {
	sock, lerr := net.listen_tcp(net.Endpoint{address = net.IP4_Loopback, port = 0})
	if !testing.expectf(t, lerr == nil, "cannot listen on loopback: %v", lerr, loc = loc) {
		return
	}
	at, berr := net.bound_endpoint(sock)
	if !testing.expectf(t, berr == nil, "cannot read the bound port: %v", berr, loc = loc) {
		net.close(sock)
		return
	}
	return sock, at, true
}

/*
A directory of this run's own: `prefix` (an absolute path's leading part) with
the pid, this run's count of them and a random suffix appended, made by this
call at mode 0700, so nothing can already be there and nobody else can plant
anything in it, and the keys a test writes into it are this user's to read.
Held for the run, on the heap; "" and false when none could be made.
*/
private_dir :: proc(prefix: string) -> (dir: string, ok: bool) {
	for _ in 0 ..< PRIVATE_DIR_TRIES {
		made := sync.atomic_add(&private_dirs_made, 1)
		dir = fmt.aprintf("%s%d-%d-%x", prefix, os.get_pid(), made, rand.uint64(), allocator = runtime.heap_allocator())
		#partial switch linux.mkdir(strings.clone_to_cstring(dir, context.temp_allocator), {.IRUSR, .IWUSR, .IXUSR}) {
		case .NONE:
			return dir, true
		case .EEXIST:
			delete(dir, runtime.heap_allocator())
		case:
			delete(dir, runtime.heap_allocator())
			return "", false
		}
	}
	return "", false
}

/*
A `private_dir` under the temporary directory, named for `name`, with ended
runs' directories of that name swept the first time this run asks for one. The
directory is resolved first: a guarded open refuses a symlink anywhere on the
path, and $TMPDIR may hold one. On the heap: the caller removes it, then frees
it with the heap allocator. "" and false, with the test failed, where none could
be made.
*/
scratch_dir :: proc(t: ^testing.T, name: string, loc := #caller_location) -> (dir: string, ok: bool) {
	tmp, terr := os.temp_directory(context.temp_allocator)
	if terr != nil {
		testing.expectf(t, false, "no temporary directory: %v", terr, loc = loc)
		return
	}
	if real, rerr := os.get_absolute_path(tmp, context.temp_allocator); rerr == nil {
		tmp = real
	}
	prefix := fmt.tprintf("%s/%s-", tmp, name)
	sweep_once(prefix)
	dir, ok = private_dir(prefix)
	testing.expectf(t, ok, "cannot make a directory under %s", tmp, loc = loc)
	return
}

/*
A `scratch_dir` that goes with the test: removed, and freed, when `t` ends, so the
caller has nothing to clean up and must not free it. "" and false, with the test
failed, where none could be made.
*/
test_scratch_dir :: proc(t: ^testing.T, name: string, loc := #caller_location) -> (dir: string, ok: bool) {
	if dir, ok = scratch_dir(t, name, loc); !ok {
		return
	}
	// On the heap, as `dir` is: a test may reset its temp allocator before it ends.
	testing.cleanup(t, remove_scratch_dir, new_clone(dir, runtime.heap_allocator()))
	return
}

@(private = "file")
remove_scratch_dir :: proc(held: rawptr) {
	dir := (^string)(held)
	os.remove_all(dir^)
	delete(dir^, runtime.heap_allocator())
	free(dir, runtime.heap_allocator())
}

// The prefixes `scratch_dir` has swept this run, on the heap, so that no
// test's tracking allocator sees them.
@(private = "file")
swept_prefixes: map[string]struct{}

@(private = "file")
swept_lock: sync.Mutex

// `sweep_private_dirs(prefix)`, once a run for each prefix.
@(private = "file")
sweep_once :: proc(prefix: string) {
	sync.guard(&swept_lock)
	if swept_prefixes == nil {
		swept_prefixes = make(map[string]struct{}, runtime.heap_allocator())
	}
	if prefix in swept_prefixes {
		return
	}
	swept_prefixes[strings.clone(prefix, runtime.heap_allocator())] = {}
	sweep_private_dirs(prefix)
}

// `name` under `dir`; a join that cannot allocate fails the test.
path_in :: proc(t: ^testing.T, dir, name: string, loc := #caller_location) -> (string, bool) {
	path, err := filepath.join({dir, name}, context.temp_allocator)
	testing.expectf(t, err == nil, "cannot join %s and %s: %v", dir, name, err, loc = loc)
	return path, err == nil
}

// How long an ended run's private directory is left before a sweep takes it.
@(private)
PRIVATE_DIR_STALE :: time.Hour

/*
Remove the `private_dir`s under `prefix` of runs that have ended. The test runner
leaves through `exit`, which runs neither `@(fini)` nor `atexit` handlers, so a
run cannot remove its own; the next one removes each that is a real directory of
this user's, named by a pid that is gone, and untouched for `PRIVATE_DIR_STALE`.

Read with `lstat`, which does not follow a link: `os.remove_all` would, and a
link planted under the prefix would have it empty whatever it points at. The age
is what keeps a run in another pid namespace sharing the directory, whose pid
this /proc cannot see, from losing its directory mid-run.
*/
sweep_private_dirs :: proc(prefix: string) {
	slash := strings.last_index_byte(prefix, '/')
	if slash <= 0 || !os.exists("/proc/self") {
		return
	}
	entries, err := os.read_all_directory_by_path(prefix[:slash], context.temp_allocator)
	if err != nil {
		return
	}
	for e in entries {
		if !strings.has_prefix(e.fullpath, prefix) {
			continue
		}
		st: linux.Stat
		if linux.lstat(strings.clone_to_cstring(e.fullpath, context.temp_allocator), &st) != .NONE ||
		   !linux.S_ISDIR(st.mode) ||
		   st.uid != linux.getuid() {
			continue
		}
		name := e.fullpath[len(prefix):]
		pid := name[:strings.index_byte(name, '-')] if strings.contains_rune(name, '-') else name
		if _, numeric := netx.parse_decimal(pid, u64(max(i32))); !numeric || os.exists(fmt.tprintf("/proc/%s", pid)) {
			continue
		}
		age := time.diff(time.unix(i64(st.mtime.time_sec), 0), loop.now())
		if age < PRIVATE_DIR_STALE {
			continue
		}
		_ = os.remove_all(e.fullpath) // lint:allow a directory left behind is only the next sweep's
	}
}

// Fails `t` for every allocation `track` still holds and for any bad free,
// each message led by `what`. `dns`'s tests keep their own copy (see the
// package doc).
expect_no_leaks :: proc(t: ^testing.T, track: ^mem.Tracking_Allocator, what := "", loc := #caller_location) {
	sep := ": " if what != "" else ""
	for _, entry in track.allocation_map {
		testing.expectf(t, false, "%s%s%d bytes leaked, allocated at %v", what, sep, entry.size, entry.location, loc = loc)
	}
	testing.expectf(t, len(track.bad_free_array) == 0, "%s%s%d bad frees", what, sep, len(track.bad_free_array), loc = loc)
}

// `prctl`'s `PR_GET_MDWE`, which is EINVAL before Linux 6.3.
@(private)
PR_GET_MDWE :: 66

// Whether the kernel has MDWE (`PR_SET_MDWE`) to set.
mdwe_available :: proc() -> bool {
	return linux.syscall(linux.SYS_prctl, uintptr(PR_GET_MDWE), uintptr(0), uintptr(0), uintptr(0), uintptr(0)) >= 0
}
