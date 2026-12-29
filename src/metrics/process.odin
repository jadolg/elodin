package metrics

import "core:strconv"
import "core:strings"
import "core:sys/posix"

/*
What the kernel will say about this process, gathered at scrape time.

The names these end up under - `process_cpu_seconds_total`,
`process_resident_memory_bytes` and the rest - are the ones every Prometheus
client library exports, deliberately: a dashboard or an alert written against a
Go or a Python service works against this one without being told it is looking
at something else. That convention is the "already pre-made" part of process
metrics; there is nothing else about them worth inventing.

All of it comes from `/proc`, which is read only when something scrapes. A host
without `/proc` - or one where it is not readable after the privilege drop -
leaves `ok` false, and the caller omits the process family rather than
publishing zeros that would read as a process using no CPU and no memory.
*/
Process :: struct {
	ok:             bool,
	cpu_seconds:    f64,
	resident_bytes: i64,
	virtual_bytes:  i64,
	threads:        i64,
	// -1 when `/proc/self/fd` could not be read, which is not the same as none
	// being open. The caller leaves the sample out rather than publishing -1.
	open_fds:       i64,
	max_fds:        i64,
}

/*
Fields of `/proc/self/stat` this reads, counted as `proc(5)` numbers them.

Written out because the file is a single line of unnamed numbers, and an index
off by one there is a plausible-looking value rather than an error: field 23 is
a byte count and field 24 is a page count of the same process, so reading one
for the other is wrong by a factor of the page size and by nothing else.
*/
@(private)
STAT_UTIME :: 14
@(private)
STAT_STIME :: 15
@(private)
STAT_NUM_THREADS :: 20
@(private)
STAT_VSIZE :: 23
@(private)
STAT_RSS :: 24

// Fields 1 and 2 - the pid and the executable name - are consumed separately,
// so the slice below starts at field 3 and has to reach the last field wanted.
@(private)
STAT_FIRST :: 3
@(private)
STAT_FIELDS :: STAT_RSS - STAT_FIRST + 1

/*
The soft `RLIMIT_NOFILE`, or 0 where it cannot be read.

`sysconf(_SC_OPEN_MAX)` reports the live soft limit rather than the value it had
at exec - checked against a process whose limit was lowered under it - so it is
also the right answer for a caller asking at startup whether the limit covers
what it is about to allocate. `server.descriptor_limit` is that caller; this is
where the question is answered, so that the figure an operator is warned about
and the figure `process_max_fds` publishes cannot disagree.

Zero for "could not be read", which callers have to tell apart from a small
limit. An *unlimited* soft limit is not that case and does not come back as zero:
glibc answers this one with `getdtablesize()`, which is `min(rlim_cur, INT_MAX)`,
so `RLIM_INFINITY` arrives as `INT_MAX` and reads as a limit nothing can exceed -
which is the right answer for every caller here.
*/
descriptor_limit :: proc() -> int {
	if limit := posix.sysconf(._OPEN_MAX); limit > 0 {
		return int(limit)
	}
	return 0
}

/*
`vm.max_map_count`: the memory mappings this process may hold, every fiber's
stack and guard among them. Zero when it cannot be read.
*/
map_count_limit :: proc() -> int {
	buf: [32]u8
	text, ok := read_small_file("/proc/sys/vm/max_map_count", buf[:])
	if !ok {
		return 0
	}
	n, parsed := strconv.parse_int(strings.trim_space(text))
	return n if parsed && n > 0 else 0
}

process_stats :: proc() -> (p: Process) {
	p.open_fds = open_fd_count()
	p.max_fds = i64(descriptor_limit())

	// One line, of about fifty small numbers.
	buf: [1024]u8
	text, read_ok := read_small_file("/proc/self/stat", buf[:])
	if !read_ok {
		return
	}

	/*
	The second field is the executable name in parentheses, and it is neither
	escaped nor length-limited in a way that helps: it can contain spaces and
	parentheses of its own, so splitting the line on spaces from the left puts
	every later field at an offset that depends on what the binary was called.
	The last `)` in the line is the end of that field and nothing else, because
	everything after it is numbers and single letters.
	*/
	close_paren := strings.last_index_byte(text, ')')
	if close_paren < 0 || close_paren + 1 >= len(text) {
		return
	}

	fields: [STAT_FIELDS]string
	if split_fields(text[close_paren + 1:], fields[:]) < STAT_FIELDS {
		return
	}

	utime := stat_u64(fields[:], STAT_UTIME) or_else 0
	stime := stat_u64(fields[:], STAT_STIME) or_else 0
	threads := stat_u64(fields[:], STAT_NUM_THREADS) or_else 0
	vsize := stat_u64(fields[:], STAT_VSIZE) or_else 0
	rss_pages := stat_u64(fields[:], STAT_RSS) or_else 0

	// Both times are in clock ticks, which is a build-time constant of the
	// kernel and 100 on every Linux this runs on - but reading it is one call
	// at scrape time against a number that would be silently wrong if it ever
	// were not.
	ticks := posix.sysconf(._CLK_TCK)
	if ticks <= 0 {
		ticks = 100
	}
	page_size := posix.sysconf(._PAGESIZE)
	if page_size <= 0 {
		page_size = 4096
	}

	p.cpu_seconds = f64(utime + stime) / f64(ticks)
	p.threads = i64(threads)
	p.virtual_bytes = i64(vsize)
	p.resident_bytes = i64(rss_pages) * i64(page_size)
	p.ok = true
	return
}

// `n` is a field number as `proc(5)` counts them; the slice starts at field 3.
@(private)
stat_u64 :: proc(fields: []string, n: int) -> (value: u64, ok: bool) {
	return strconv.parse_u64_of_base(fields[n - STAT_FIRST], 10)
}

/*
Split on whitespace into a caller-supplied slice, stopping when it is full.

`strings.fields_iterator` rather than `strings.fields`, which allocates: a scrape
must not be able to disturb the process it is measuring, so this file works out
of stack buffers and takes nothing from an allocator a query might be waiting on.
*/
@(private)
split_fields :: proc(text: string, out: []string) -> (count: int) {
	rest := text
	for field in strings.fields_iterator(&rest) {
		if count == len(out) {
			break
		}
		out[count] = field
		count += 1
	}
	return
}

/*
How many descriptors this process has open.

Worth having next to `elodin_connections_active`: the connection limit counts
connections, and a descriptor leak - or a limit set below what
`server.max_connections` implies - shows up here first, as a count climbing
towards `process_max_fds` while the connection count sits still.

Counted through `readdir` rather than through `os.read_directory`, which clones
a `File_Info` per entry. `.` and `..` are not descriptors; the one `opendir`
itself holds is counted, which is what every other Prometheus client does for
this metric and is off by exactly one for the duration of the scrape.
*/
@(private)
open_fd_count :: proc() -> i64 {
	n, ok := descriptor_count("/proc/self/fd")
	return n if ok else -1
}

/*
How many descriptors a `/proc/<pid>/fd` directory lists, or false when it cannot
be read to the end.

Only names are counted: nothing is opened, so a descriptor closed while the
directory is read is simply in the count or out of it. `readdir` returns nil
both at the end and on an error, so errno is cleared before each call and read
after, and a listing cut short is a failure rather than a smaller count.
*/
descriptor_count :: proc(dir_path: cstring) -> (n: i64, ok: bool) {
	dir := posix.opendir(dir_path)
	if dir == nil {
		return 0, false
	}
	defer posix.closedir(dir)

	for {
		posix.set_errno(.NONE)
		entry := posix.readdir(dir)
		if entry == nil {
			return n, posix.get_errno() == .NONE
		}
		if is_dot_entry(entry) {
			continue
		}
		n += 1
	}
}

/*
Whether a directory entry is `.` or `..`.

Compared byte by byte rather than turned into a string: `d_name` is a C array of
an implementation-defined character type, and the two names being skipped are
three bytes between them. Read through a pointer, and no further than the first
byte that settles it: a record is only `d_reclen` long, so the last one in
`readdir`'s buffer can end well short of the 256 bytes `d_name` is declared
with, and a copy of the whole array reads past the buffer.
*/
@(private)
is_dot_entry :: proc(entry: ^posix.dirent) -> bool {
	name := &entry.d_name
	return name[0] == '.' && (name[1] == 0 || (name[1] == '.' && name[2] == 0))
}

/*
Read a small pseudo-file into a caller-supplied buffer.

`/sys` and `/proc` files report a size of zero, so the read-the-whole-file path
cannot size a buffer from them and grows one on the heap instead. The caller
sizes the buffer to the file it reads, most on the stack: the scrape takes
nothing from an allocator a query might be waiting on, and the config loader's
cgroup and memory probes stay free of allocations it would have to own. This
package imports only `core`, so the loader can share it.

Read to the end rather than trusting one `read`, and refuse a buffer that filled
completely: a prefix of "10737418240", such as "1073", parses as cleanly as the
whole of it and would be a limit off by seven orders of magnitude, and a stat
line missing its tail has lost the half that holds the memory figures. Each
buffer is sized past its file, so a truncation means something is not the file
this expected, and no figure is a better answer than a wrong one.
*/
read_small_file :: proc(path: string, buf: []u8) -> (text: string, ok: bool) {
	// Spelled on the stack and opened with `posix.open`: `os.open` copies the name
	// into an arena of its own and takes its `File` from the heap, so an allocator
	// neither caller can see would decide whether a figure appears.
	cpath: [posix.PATH_MAX]u8
	if len(path) >= len(cpath) || strings.index_byte(path, 0) >= 0 {
		return "", false
	}
	copy(cpath[:], path)
	fd := posix.open(cstring(raw_data(cpath[:])), {.CLOEXEC})
	if fd < 0 {
		return "", false
	}
	defer posix.close(fd)

	n := 0
	for n < len(buf) {
		got := posix.read(fd, raw_data(buf[n:]), uint(len(buf[n:])))
		if got < 0 {
			if posix.errno() == .EINTR {
				continue
			}
			return "", false
		}
		if got == 0 {
			break
		}
		n += int(got)
	}
	if n <= 0 || n == len(buf) {
		return "", false
	}
	return string(buf[:n]), true
}
