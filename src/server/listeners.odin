package server

import "core:fmt"
import "core:mem"
import "core:net"
import "core:os"
import "core:strings"
import "core:sync"
import "core:thread"
import "core:time"
import "elodin:config"
import "elodin:dns"
import "elodin:h2"
import "elodin:logx"
import "elodin:privdrop"
import "elodin:quote"
import "elodin:sandbox"
import "elodin:loop"
import "elodin:metrics"
import "elodin:netx"
import "elodin:tlsx"

Listeners :: struct {
	/*
	The UDP readers, one per event loop, each with a socket of its own.

	Empty when UDP is off, and one entry long unless `listeners.udp.readers`
	says otherwise. Allocated once at startup and never resized, because each
	loop holds a pointer into it for the life of the process.
	*/
	udp:            []Udp_Reader,
	// What the UDP sockets actually bound - one endpoint, since every reader
	// binds the same one. Read once: `plausible_source` needs it for every
	// datagram, and asking the kernel each time is a syscall per query for an
	// answer that cannot change.
	udp_bound:      net.Endpoint,
	// The receive buffer asked for and granted, for the line `arm_listeners`
	// writes.
	udp_buffer:     int,
	udp_granted:    int,
	tcp_socket:     net.TCP_Socket,
	dot_socket:     net.TCP_Socket,
	doh_socket:     net.TCP_Socket,
	/*
	The Prometheus endpoint. Opened by `start_listeners`, but deliberately
	outlives `stop_listeners`: it is stopped on its own, by `stop_metrics`,
	before `drain_queries`. See the note there for why.
	*/
	metrics_socket: net.TCP_Socket,
	tcp_open:       bool,
	dot_open:       bool,
	doh_open:       bool,
	metrics_open:   bool,
	dot_ctx:        ^tlsx.Context,
	doh_ctx:        ^tlsx.Context,
	/*
	Guards the two above against the reload that replaces them.

	`reload_tls` frees the context it displaces, and a connection's fiber that
	has read the pointer but not yet started its session is holding a pointer to
	exactly that. The two are not otherwise ordered - the reload runs on the
	maintenance thread and the read on whichever loop the connection is on - so an atomic on
	the pointer settles which context a connection gets and says nothing about
	whether the one it got is still there. See `accept_tls`.
	*/
	tls_mu:         sync.RW_Mutex,
	conns:          Conn_Manager,
	stop:           bool,
	// The metrics loop's own stop flag, checked instead of `stop` above and
	// set by `stop_metrics` rather than `stop_listeners`. See `metrics_socket`.
	metrics_stop:   bool,
	/*
	What the read and accept loops were given, held here rather than by the
	loops themselves.

	A loop hands its context to every query it starts and every connection it
	accepts, and those outlive it: a query in flight still runs while the server
	drains, and a connection sits in a client read for as long as its timeout
	allows. A loop that released its own context on the way out would
	pull the ground from under both. `destroy_listeners` releases them instead,
	once there is nothing left that could be holding one.

	The UDP loops' contexts are held the same way and in the same place as their
	sockets, in `udp` above: one of each per reader.
	*/
	stream_loop_ctx:  [dynamic]^Stream_Context,
	metrics_loop_ctx: ^Metrics_Context,
	// A thread of its own rather than a fiber, and not routed through `conns`
	// like every other loop: `conn_manager_shutdown` waits on everything on that
	// list and this one must outlive the wait, not sit in the middle of it. See
	// `stop_metrics`.
	metrics_thread:   ^thread.Thread,
}

/*
How long a read or accept loop may wait before it gets a chance to notice that
it has been told to stop.

On an event loop the stop cancels the loop's fiber, which ends its wait at once
(`conn_manager_stop_permanent`); this is for loops run on threads of their
own, which are the tests and the metrics endpoint's accept loop. Closing a
socket does not reliably wake a thread already blocked reading or accepting on
it - the same reason `upstream/h2client.odin` polls rather than trusting close
to cut a read short - so the loops carry a timeout and come up for air instead.
One wakeup a second per listener costs nothing next to the queries going through
them.
*/
@(private)
LISTENER_POLL :: time.Second

@(private)
parse_bind :: proc(address: string, port: int) -> (endpoint: net.Endpoint, ok: bool) {
	addr := netx.parse_address(address)
	if addr == nil {
		return {}, false
	}
	return net.Endpoint{address = addr, port = port}, true
}

/*
Explain a bind failure in terms of what to do about it.

The two that actually happen are a privileged port without the capability to
use it, and something already listening — usually the system resolver.
*/
@(private)
report_bind_failure :: proc(setting: string, address: string, port: int, err: net.Network_Error) {
	logx.errorf("%s: cannot bind %s:%d (%v)", setting, address, port, err)

	#partial switch e in err {
	case net.Bind_Error:
		#partial switch e {
		case .Insufficient_Permissions_For_Address:
			logx.errorf("ports below 1024 need privileges: either grant them once with")
			logx.errorf("sudo setcap 'cap_net_bind_service=+ep' ./bin/elodin")
			logx.errorf("or use a high port, as examples/dev.yaml does")
		case .Address_In_Use:
			logx.errorf("something is already listening there; on most systems that is systemd-resolved:")
			logx.errorf("sudo systemctl stop systemd-resolved")
		}
	}
}

/*
Bind every listener the configuration turns on, and load the TLS contexts,
without reading from any of them: `arm_listeners` starts that. False when one
could not be bound; what was bound is left to `stop_listeners`.
*/
start_listeners :: proc(s: ^Server, l: ^Listeners) -> bool {
	cfg := startup_config(s)
	conn_manager_init(&l.conns, cfg.server.max_connections, cfg.server.max_connections_per_prefix)
	// Said only where it applies: with every stream listener off there are no
	// client connections for the table to bound, and the line would be about a
	// limit nothing in this run can reach.
	streams := config.stream_listeners_enabled(cfg.listeners)
	if streams {
		logx.infof(
			"%s",
			connection_limits_line(cfg.server.max_connections, cfg.server.max_connections_per_prefix),
		)
	}
	/*
	The descriptor warning, which is not gated on the same thing as the line
	above it.

	That line is about the connection table and is silent where nothing can fill
	one. This is about every descriptor the process can want, and the metrics
	endpoint is an accept loop like any other - it meets the same shortage and
	waits in the same place - so a UDP-only configuration with `metrics.enabled`
	is a configuration this has something to say about. The demand is counted
	whatever the listeners are: the queries in flight, the loops and the upstream
	pools hold descriptors in every configuration.

	Startup only - `--check` reads a different process's limit. See
	`descriptor_limit_line`.
	*/
	demand := Descriptor_Demand {
		max_connections = cfg.server.max_connections if streams else 0,
		pooled_upstream = config.pooled_upstream_connections(cfg.upstream),
		in_flight       = cfg.server.max_pending,
		racers          = cfg.server.max_pending * race_width(cfg.upstream),
		udp_readers     = cfg.listeners.udp.readers if cfg.listeners.udp.enabled else 0,
		loops           = len(s.loops),
	}
	if streams || cfg.metrics.enabled {
		// The soft `RLIMIT_NOFILE`, read by the code `process_max_fds` publishes
		// it with, so the two cannot disagree.
		if line, short := descriptor_limit_line(metrics.descriptor_limit(), demand); short {
			logx.warnf("%s", line)
		}
	}
	// The same figures, as fibers; see `map_count_line`.
	if line, short := map_count_line(metrics.map_count_limit(), demand); short {
		logx.warnf("%s", line)
	}

	if cfg.listeners.udp.enabled {
		if !start_udp(s, l) {
			return false
		}
	}
	if cfg.listeners.tcp.enabled {
		if !start_tcp(s, l) {
			return false
		}
	}
	if cfg.listeners.dot.enabled {
		if !start_dot(s, l) {
			return false
		}
	}
	if cfg.listeners.doh.enabled {
		if !start_doh(s, l) {
			return false
		}
	}
	// Fatal, as nothing is read before every bind has worked: an operator who
	// turned it on would otherwise be told the resolver is unmonitored.
	if cfg.metrics.enabled {
		if !start_metrics(s, l) {
			return false
		}
	}
	return true
}

/*
Start reading what `start_listeners` bound: a reader per UDP socket, an accept
loop per stream listener and the metrics endpoint's thread, each saying where it
listens once started. `run` calls it after the privilege drop and the syscall
filter, so no client's bytes are read before either; the kernel queues what
arrives in between. False when one could not be started; the ones started are
left to `stop_listeners`.
*/
arm_listeners :: proc(s: ^Server, l: ^Listeners) -> bool {
	if len(l.udp) > 0 && !arm_udp(s, l) {
		return false
	}
	cfg := startup_config(s).listeners
	if l.tcp_open {
		if !arm_stream_listener(s, l, .TCP) {
			return false
		}
		logx.infof("listening for DNS on %s:%d/tcp", cfg.tcp.address, cfg.tcp.port)
	}
	if l.dot_open {
		if !arm_stream_listener(s, l, .DoT) {
			return false
		}
		logx.infof("listening for DNS-over-TLS on %s:%d", cfg.dot.address, cfg.dot.port)
	}
	if l.doh_open {
		if !arm_stream_listener(s, l, .DoH) {
			return false
		}
		logx.infof("listening for DNS-over-HTTPS on %s:%d%s", cfg.doh.address, cfg.doh.port, cfg.doh.path)
		if cfg.doh.mobileconfig_path != "" {
			logx.infof(
				"serving the Apple .mobileconfig profile on %s:%d%s",
				cfg.doh.address,
				cfg.doh.port,
				cfg.doh.mobileconfig_path,
			)
		}
	}
	if l.metrics_open {
		return arm_metrics(s, l)
	}
	return true
}

stop_listeners :: proc(l: ^Listeners) {
	sync.atomic_store(&l.stop, true)
	// The read and accept loops first, and their sockets only once nothing is
	// waiting on them; see `conn_manager_stop_permanent`. A UDP socket closes
	// when the last query its reader admitted has answered on it, which may be
	// now or during the drain that follows; see `Udp_Reader.holds`.
	conn_manager_stop_permanent(&l.conns)
	for &reader in l.udp {
		release_udp_reader(&reader)
	}
	if l.tcp_open {
		net.close(l.tcp_socket)
	}
	if l.dot_open {
		net.close(l.dot_socket)
	}
	if l.doh_open {
		net.close(l.doh_socket)
	}
	// Metrics is not here; see `stop_metrics`.
	conn_manager_shutdown(&l.conns)
	tlsx.context_destroy(l.dot_ctx)
	tlsx.context_destroy(l.doh_ctx)
}

/*
Stop the metrics endpoint, once the slow part of shutdown is over.

Separate from `stop_listeners` and called right after it rather than as part of
the same sweep, so a scrape lands throughout `conn_manager_shutdown` instead of
finding the port already closed. That join is where shutdown actually spends
its time: it waits, with no overall deadline, for every client connection to
answer the queries it took up: a query waits on its upstreams, and a client slow to
read its answers can hold out for `server.client_timeout`. An operator
watching `elodin_connections_active` fall to zero during that stretch is
watching the shutdown succeed; one watching a gap where the endpoint used to be
cannot tell a slow stop from a stuck one.

Called before the event loops are stopped - unlike everything else this
endpoint reads, they are not freed by a defer later in `run`, they are freed by
`stop_loops` right after the drain, and `render_loop_metrics` takes no lock on the
way in. Keeping the endpoint open across that call would be reading through a
free the moment it landed.
*/
stop_metrics :: proc(l: ^Listeners) {
	if !l.metrics_open {
		return
	}
	sync.atomic_store(&l.metrics_stop, true)
	net.close(l.metrics_socket)
	if l.metrics_thread != nil {
		thread.join(l.metrics_thread)
		thread.destroy(l.metrics_thread)
		l.metrics_thread = nil
	}
}

/*
Release what the loops were given, and close the UDP sockets.

Separate from `stop_listeners` because stopping is not the same as being
finished with: a query admitted before the listeners stopped still runs while
the server drains, reads the context of the reader that admitted it, and answers
on that reader's socket. The caller drains the queries between the two.
*/
destroy_listeners :: proc(l: ^Listeners) {
	for &reader in l.udp {
		// Closed already unless `stop_listeners` never ran, as when startup
		// failed after the bind; the queries are drained by now either way.
		if sync.atomic_load(&reader.holds) > 0 {
			net.close(reader.socket)
		}
		if reader.ctx != nil {
			free(reader.ctx)
			reader.ctx = nil
		}
	}
	delete(l.udp)
	l.udp = nil
	for ctx in l.stream_loop_ctx {
		free(ctx)
	}
	delete(l.stream_loop_ctx)
	l.stream_loop_ctx = nil
	if l.metrics_loop_ctx != nil {
		free(l.metrics_loop_ctx)
		l.metrics_loop_ctx = nil
	}
}

// --- UDP ------------------------------------------------------------------

/*
One reader: a socket, the event loop that drains it, and what it has drained.

They exist because everything a datagram costs before the rate limiter sees it
happens on the loop that read it, so a single reader is one core's worth of
drain rate for the whole server, and past that rate the kernel drops datagrams
in the receive queue - where no configuration and no budget can reach them. See
`listeners.udp.readers`, and the measurement it points at.
*/
Udp_Reader :: struct {
	socket:   net.UDP_Socket,
	// Datagrams this reader has taken off its socket, whatever became of them.
	// Read by the metrics endpoint; incremented by the loop.
	received: u64,
	// The context handed to the loop. Released by `destroy_listeners`, not by
	// the loop, for the reason the field comment on `stream_loop_ctx` gives.
	ctx:      ^Udp_Context,
	/*
	Who still uses `socket`: the reader itself, until `stop_listeners` lets go of
	it, one for each query it started, until that query has answered, and a
	scrape reading its drop counter (`udp_reader_drops`). The one that takes it
	to zero closes the socket (`release_udp_reader`).

	So the socket closes as soon as nothing will read or answer on it - at
	shutdown, once the reader has stopped and its last query has answered,
	rather than after every client connection has drained, which would leave the
	port bound and unread for up to `client_timeout` and clients waiting out their
	own timeouts where a closed port refuses them at once. And never
	before: a query answers on the socket its datagram came in on, and a number
	closed under it goes to the next socket opened.
	*/
	holds:    int,
}

/*
Take one more use of `r.socket`, unless it has been let go of already and so
may be closed. See `Udp_Reader.holds`.
*/
@(private)
take_udp_reader :: proc(r: ^Udp_Reader) -> bool {
	for {
		n := sync.atomic_load(&r.holds)
		if n <= 0 {
			return false
		}
		if _, ok := sync.atomic_compare_exchange_weak(&r.holds, n, n + 1); ok {
			return true
		}
	}
}

/*
Let go of one use of `r.socket`, closing it with the last. See `Udp_Reader.holds`.
*/
@(private)
release_udp_reader :: proc(r: ^Udp_Reader) {
	if sync.atomic_sub(&r.holds, 1) == 1 {
		net.close(r.socket)
	}
}

@(private)
Udp_Context :: struct {
	server:    ^Server,
	listeners: ^Listeners,
	// The reader this loop is, in `listeners.udp`. A pointer rather than an
	// index because the loop touches it per datagram; the slice is allocated
	// once and never resized, so it stays valid for the life of the process.
	reader:    ^Udp_Reader,
}

@(private)
Udp_Job :: struct {
	ctx:    ^Udp_Context,
	data:   []u8,
	client: net.Endpoint,
	// The socket the datagram arrived on, which is the one the answer goes back
	// out of. Every reader's socket is bound to the same address and port, so
	// any of them would put the same thing on the wire; replying on the one
	// that received keeps a query's send queue and its receive queue together.
	socket: net.UDP_Socket,
	// The address the datagram was sent to, which the answer leaves from.
	local:  loop.Udp_Local,
	// Admitted on the `Proven` pool for a valid server cookie, so its answer's
	// size is billed there. See `datagram_rate_check`.
	proven: bool,
}

/*
A zeroed `T` and a copy of `bytes` in one block, the bytes trailing the struct,
so a reader makes one heap allocation per message and the query's fiber one
`free`. `copied` is a view into the block and dies with it - a plain `free`
of the `T` releases both. Nil where the allocator has no room.
*/
@(private)
new_with_bytes :: proc($T: typeid, bytes: []u8) -> (header: ^T, copied: []u8) {
	raw, err := mem.alloc(size_of(T) + len(bytes), align_of(T))
	if err != .None {
		return nil, nil
	}
	header = cast(^T)raw
	copied = ([^]u8)(raw)[size_of(T):][:len(bytes)]
	copy(copied, bytes)
	return header, copied
}

/*
Whether nobody else is already on the port `endpoint` names, saying so where
somebody is.

`SO_REUSEPORT` is what lets the readers share a port with each other, and it
would let them share one with anybody else running as the same effective
user - which, for the port this server binds before it drops privileges,
means a second elodin. A stale process, a unit started twice, a
configuration being tried out beside the running one: without this the
kernel would take the second listener into the group and hand it half the
datagrams, and the operator would have a resolver answering half its queries
from a configuration nobody meant to be serving. With this probe the second
server's bind is refused outright.

Asked with a plain bind, which is refused by exactly the case the readers
must not join and is refused by everything that would have refused them
anyway - systemd-resolved on port 53 holds it without `SO_REUSEPORT`, and a
reuse-port bind is turned away from that too. The probe is closed again
before the readers bind; UDP has no lingering state to leave behind.

Only for a port the file named. An ephemeral bind has no port to ask about
until the first reader has one, and a probe would take a different one.
*/
@(private)
udp_port_free :: proc(endpoint: net.Endpoint, cfg: config.Listener) -> bool {
	if endpoint.port == 0 {
		return true
	}
	probe, perr := netx.bound_udp_socket(endpoint.address, endpoint.port)
	if perr != nil {
		report_bind_failure("listeners.udp", cfg.address, cfg.port, perr)
		return false
	}
	net.close(probe)
	return true
}

@(private)
start_udp :: proc(s: ^Server, l: ^Listeners) -> bool {
	cfg := startup_config(s).listeners.udp
	endpoint, ok := parse_bind(cfg.address, cfg.port)
	if !ok {
		logx.errorf("listeners.udp: %q is not a valid bind address", quote.Quoted(cfg.address))
		return false
	}
	// Both guards are for a `Listeners` built by hand rather than loaded from a
	// file - the tests do that. A loaded configuration has had its reader count
	// derived and a receive buffer outside its bounds refused, so neither branch
	// is reachable from a running server.
	readers := max(cfg.readers, 1)
	buffer := cfg.receive_buffer if cfg.receive_buffer > 0 else config.DEFAULT_UDP_RECEIVE_BUFFER

	if !udp_port_free(endpoint, cfg) {
		return false
	}

	/*
	Bound into a list of their own before `l.udp` exists.

	So that a bind that fails halfway leaves `l.udp` empty rather than half
	filled: `destroy_listeners` closes every socket it finds there, and a reader
	that was never bound holds a zero, which is descriptor 0 and somebody else's.
	Nothing is published to the listener until every socket is open.
	*/
	sockets, serr := make([]net.UDP_Socket, readers, context.temp_allocator)
	if serr != nil {
		logx.errorf("listeners.udp: no memory for the readers")
		return false
	}
	bound := 0
	granted := 0
	bound_port := endpoint.port
	for i in 0 ..< readers {
		/*
		The first socket binds what the file asked for and the rest bind what
		the first got.

		The two differ only when the port is 0, which is an ephemeral bind - what
		every test uses. Asking the kernel for 0 again would hand each reader a
		port of its own, which is one listener per reader on ports nobody knows
		rather than one listener with several readers.
		*/
		socket, got, err := bind_udp_reader(endpoint.address, bound_port, buffer)
		if err != nil {
			// Closed before anything is logged. `sockets` lives in this
			// thread's temp arena, and the reporting helpers in this file -
			// `report_refusal`, `report_shed` - reset that arena on their way
			// out; a line written while descriptors are still only in there
			// would be one release of `logx` away from closing whatever the
			// arena handed out next.
			for open in sockets[:bound] {
				net.close(open)
			}
			report_bind_failure("listeners.udp", cfg.address, bound_port, err)
			return false
		}
		sockets[bound] = socket
		bound += 1
		if i == 0 {
			granted = got
			/*
			Read once, from the first socket, and used for the rest: they all
			bind the same endpoint, and `plausible_source` asks about the
			endpoint rather than about any one socket.

			Fatal when it cannot be read, rather than carried on from. The port
			the rest of the readers ask for is this one, so an unknown port with
			`port: 0` in the file would send every reader back to the kernel for
			an ephemeral port of its own - the listener-per-reader this loop
			exists to avoid, and silently. `plausible_source` would be comparing
			against a zero endpoint besides, which is a check that has stopped
			checking.
			*/
			b, berr := net.bound_endpoint(socket)
			if berr != nil {
				// Closed before the line, for the reason the bind failure
				// above gives.
				for open in sockets[:bound] {
					net.close(open)
				}
				logx.errorf("listeners.udp: cannot read the port the first reader bound (%v)", berr)
				return false
			}
			l.udp_bound = b
			bound_port = b.port
		}
	}

	udp, uerr := make([]Udp_Reader, bound)
	if uerr != nil {
		for open in sockets[:bound] {
			net.close(open)
		}
		logx.errorf("listeners.udp: no memory for the readers")
		return false
	}
	l.udp = udp
	for socket, i in sockets[:bound] {
		l.udp[i].socket = socket
		// The reader's own; see `Udp_Reader.holds`.
		l.udp[i].holds = 1
	}

	l.udp_buffer = buffer
	l.udp_granted = granted
	return true
}

// Start a reader on each UDP socket `start_udp` bound, one to a loop.
@(private)
arm_udp :: proc(s: ^Server, l: ^Listeners) -> bool {
	for i in 0 ..< len(l.udp) {
		ctx := new(Udp_Context)
		if ctx == nil {
			logx.errorf("listeners.udp: no memory for read loop %d of %d", i + 1, len(l.udp))
			return false
		}
		ctx.server = s
		ctx.listeners = l
		ctx.reader = &l.udp[i]
		/*
		One reader to a loop, so each loop drains a socket of its own and the
		queries it reads are answered there - the kernel's hash of the 4-tuple
		spreads the datagrams, and the loops take them in parallel.
		*/
		if conn_spawn(&l.conns, ctx, udp_loop, counted = false, on = server_loop(s, i)) != .Started {
			logx.errorf("listeners.udp: cannot start read loop %d of %d", i + 1, len(l.udp))
			// Nothing was ever handed this one, so it is ours to release. The
			// readers already started are holding their own, and are left to
			// `stop_listeners`, which is also what closes the sockets once they
			// have gone: closing them here would leave it closing descriptors
			// this process has already given back.
			free(ctx)
			return false
		}
		l.udp[i].ctx = ctx
	}

	// The port that was bound rather than the one that was asked for. They are
	// the same figure everywhere but port 0, which the loader refuses in a file
	// and a `Config` built elsewhere (the tests) uses to have the kernel choose:
	// this line is then the only place the chosen one is said.
	logx.infof(
		"listening for DNS on %s:%d/udp (%s)",
		startup_config(s).listeners.udp.address,
		l.udp_bound.port,
		udp_readers_line(len(l.udp), l.udp_buffer, l.udp_granted),
	)
	return true
}

/*
Bind one reader's socket.

`SO_REUSEPORT` before the bind, because it is what lets the second and later
readers bind a port the first already has: the kernel then gives each socket its
own receive queue and picks between them by a hash of the datagram's 4-tuple.
It is set even for a single reader, so that the socket a lone reader binds is
the same socket the first of several would bind, rather than a case that only
the default configuration exercises.

What that opens is bounded by the kernel: Linux requires every socket sharing a
port to have been bound by the same effective uid, so a share of this server's
datagrams is available to whoever can already run as this server's user - who
could read the answers off the wire in any case.

`net.set_option` cannot set the options here - it knows the name `Reuse_Port`
but refuses it, sets `Receive_Buffer_Size` without saying what the kernel
granted, and has no name for `IP_PKTINFO` - so they go through `setsockopt`
directly.
*/
@(private)
bind_udp_reader :: proc(
	address: net.Address,
	port: int,
	buffer: int,
) -> (
	socket: net.UDP_Socket,
	granted: int,
	err: net.Network_Error,
) {
	socket = net.make_unbound_udp_socket(net.family_from_address(address)) or_return
	if !set_reuse_port(socket) {
		net.close(socket)
		// Not a bind error, but reported as one: the operator sees it beside
		// the address it was for, and the socket is no more usable than one
		// whose bind failed.
		return {}, 0, net.Bind_Error.Unknown
	}
	// So an answer can leave from the address its query was sent to, which a
	// wildcard bind does not otherwise do; see `loop.Udp_Local`. Not asked of a
	// concrete bind, which answers from its one address anyway: the `recvmsg`
	// and `sendmsg` it would cost are dearer per query than `recvfrom` and
	// `sendto`.
	if is_wildcard(address) {
		if errno := loop.want_destination(socket, net.family_from_address(address) == .IP6); errno != .NONE {
			net.close(socket)
			logx.errorf("listeners.udp: the kernel refused IP_PKTINFO or IPV6_RECVPKTINFO (%v), so an answer could not leave from the address asked", errno)
			return {}, 0, net.Bind_Error.Unknown
		}
	}
	// A large receive buffer absorbs query bursts that arrive while the loop is
	// busy. What the kernel actually granted is reported at startup: it clamps
	// this to `net.core.rmem_max`, which is 208 KiB by default. Halved, because
	// Linux reports twice what it grants, the other half being its own
	// per-datagram bookkeeping (socket(7)).
	granted = netx.set_receive_buffer(socket, buffer) / 2
	// So the read loop wakes up now and then and can see `stop`.
	if serr := net.set_option(socket, .Receive_Timeout, LISTENER_POLL); serr != nil {
		net.close(socket)
		logx.errorf("listeners.udp: cannot set the socket's poll timeout (%v)", serr)
		return {}, 0, net.Bind_Error.Unknown
	}
	// Read on a loop, which a blocking socket would put to sleep.
	if net.set_blocking(socket, false) != nil {
		net.close(socket)
		return {}, 0, net.Bind_Error.Unknown
	}
	if berr := net.bind(socket, {address, port}); berr != nil {
		net.close(socket)
		return {}, 0, berr
	}
	return socket, granted, nil
}

/*
What the kernel dropped on each reader's receive queue, in reader order.

One place, because both callers ask the same question of the same sockets and
differ only in what they do with the answer: the scrape publishes a sample per
reader and the five-minute line adds them up. `false` is "cannot be measured
here" and not "none" - see `metrics.socket_drops`, which is where the counter
comes from and where the difference is argued out. One reader that cannot be
read, its socket let go of during shutdown included, makes the whole answer
unknown: a total that quietly left it out would be too small.

Each socket is read under a hold of its own, so it cannot close, and its number
go to another socket, during the read.
*/
@(private)
udp_reader_drops :: proc(l: ^Listeners, allocator := context.temp_allocator) -> (drops: []u64, ok: bool) {
	if len(l.udp) == 0 {
		return nil, false
	}
	drops = make([]u64, len(l.udp), allocator)
	for &reader, i in l.udp {
		if !take_udp_reader(&reader) {
			return nil, false
		}
		n, read := metrics.socket_drops(int(reader.socket))
		release_udp_reader(&reader)
		if !read {
			return nil, false
		}
		drops[i] = n
	}
	return drops, true
}

/*
Datagrams the kernel dropped on the readers' receive queues, added up.

`false` is "cannot be measured here" and not "none", for the reason
`udp_reader_drops` above gives. The metrics endpoint publishes the per-reader
figures instead, since which reader is dropping says whether one client is
flooding one 4-tuple or the listener as a whole is behind.
*/
udp_receive_drops :: proc(l: ^Listeners) -> (total: u64, ok: bool) {
	drops, measured := udp_reader_drops(l)
	if !measured {
		return 0, false
	}
	for n in drops {
		total += n
	}
	return total, true
}

/*
What the readers add up to, in one line.

Written once and used twice, so that startup and `--check` cannot come to
different views of the same configuration - the same reason
`connection_limits_line` exists.

The granted receive buffer is said rather than the requested one, and both when
they differ, because the difference is a sysctl an operator has not set: asking
for a megabyte and being given 208 KiB is the ordinary case on an untuned Linux,
and a server that reported only what it asked for would be describing a burst
tolerance it does not have. `granted` is 0 where there is no socket to ask -
`--check`, which parses a file and binds nothing - and the line then says what
was asked for and does not claim it was given.
*/
udp_readers_line :: proc(readers, asked, granted: int) -> string {
	// "1 reader" rather than "1 readers", which is the single-core machine and
	// the default configuration - so it is the wording most installations
	// will read.
	count := "1 reader" if readers == 1 else fmt.tprintf("%d readers", readers)
	if granted <= 0 {
		return fmt.tprintf("%s, asking for %.0M of receive buffer each", count, asked)
	}
	if granted < asked {
		return fmt.tprintf(
			"%s, %.0M of receive buffer each of the %.0M asked for; net.core.rmem_max is the ceiling",
			count,
			granted,
			asked,
		)
	}
	return fmt.tprintf("%s, %.0M of receive buffer each", count, granted)
}

@(private)
udp_loop :: proc(data: rawptr) {
	ctx := cast(^Udp_Context)data
	l := ctx.listeners
	// This loop's own socket and its own buffer. Neither is shared with the
	// other readers: that is the whole of what having several of them buys.
	socket := ctx.reader.socket
	buf := make([]u8, dns.MAX_MESSAGE)
	defer delete(buf)
	// Only a wildcard socket was asked for each datagram's local end; see
	// `bind_udp_reader`.
	wildcard := is_wildcard(l.udp_bound.address)

	/*
	A reader under a flood never waits - its socket always has the next datagram -
	so it would read for ever with every query it started queued behind it on the
	same loop. `loop.recv_udp` steps aside every `loop.TURN_BATCH` calls that did
	not wait, which bounds how far reading can get ahead of answering.
	*/
	for !sync.atomic_load(&l.stop) {
		local: loop.Udp_Local
		n, client, err := loop.recv_udp(socket, buf, &local if wildcard else nil)
		if err != nil {
			if sync.atomic_load(&l.stop) || loop.cancelled() {
				break
			}
			continue
		}
		/*
		Counted here, before anything can turn the datagram away.

		It is what says whether the readers are sharing the load: the kernel
		picks between them by a hash of the 4-tuple, so a flood from one source
		port lands entirely on one reader while ordinary traffic spreads. An
		operator watching one reader's count climb while the others sit still is
		looking at that, and no other counter in this process can show it -
		everything else is charged after the datagram has been read, by whichever
		loop read it.
		*/
		sync.atomic_add(&ctx.reader.received, 1)
		if n < dns.HEADER_SIZE {
			continue
		}

		/*
		Ahead of the allow list, since a source nothing could answer is not a
		client the operator forgot to list: charged to refused=, one would earn
		the warning that says to add its network to server.allow_from.
		*/
		if !plausible_source(l, client) {
			sync.atomic_add(&ctx.server.stats.dropped, 1)
			continue
		}
		// A response is not answered, so it is not charged to a rate-limit
		// budget either, whose slip would answer it (see `handle_query`).
		if dns.peek_is_response(buf[:n]) {
			sync.atomic_add(&ctx.server.stats.dropped, 1)
			continue
		}

		// The checks below read the configuration, so the generation is pinned
		// for this datagram only and let go before the next read blocks: a reader
		// holding one while it waited on a quiet socket would keep a reload from
		// ever releasing it. See `generation.odin`.
		pin_scope(ctx.server)

		/*
		Before the message is parsed, before the limiter and before a query is started:
		a source this server does not answer should cost a prefix compare and
		nothing else.

		Dropped rather than refused. A REFUSED is a datagram sent to whatever
		address the query claimed, which is a reflection of its own - small, but
		free to whoever asked for it - and the source on a datagram is not
		evidence of anything. The stream listeners, where a handshake has
		established who is there, close the connection instead.

		Not charged to the rate limiter, though the limiter is the next thing
		here. That budget is kept per /24, so a denied source in the same /24 as
		an allowed one would be spending its neighbour's: charging refusals
		would turn a narrowed allow list into a way to have the clients beside
		it dropped. Nothing is sent, so there is nothing a response budget is
		bounding.
		*/
		if !config.source_allowed(live(ctx.server).cfg.server.allow_from, client.address) {
			sync.atomic_add(&ctx.server.stats.refused, 1)
			report_refusal(client, .UDP)
			continue
		}

		proven, admitted := udp_rate_admit(ctx, socket, buf[:n], client, local)
		if !admitted {
			continue
		}

		/*
		Shed rather than start once `max_pending` queries are in flight. A query
		added here would be answered long after its client stopped waiting, and
		the effort spent on it is taken from queries that could still have been
		answered in time.

		Asked here as well as at `start_udp_query`'s submit, which decides it:
		this loop is what a flood arrives at, and the copy of the datagram the
		query needs is worth not making for a query about to be shed.
		*/
		limit := live(ctx.server).cfg.server.max_pending
		if limit > 0 && queries_pending(ctx.server) >= limit {
			sync.atomic_add(&ctx.server.stats.dropped, 1)
			report_shed(client, limit)
			continue
		}

		if !start_udp_query(ctx, socket, buf[:n], client, local, proven, limit) {
			break
		}
	}
	// `ctx` is not released here: queries started above still hold it, and they
	// run on while the server drains. `destroy_listeners` has it.
}

/*
Charge `datagram` to the rate limiter, and send the truncated answer its verdict
may call for. `admitted` says the query is to be answered; `proven` is whether
its server cookie proved its source, for the query to carry.
*/
@(private)
udp_rate_admit :: proc(ctx: ^Udp_Context, socket: net.UDP_Socket, datagram: []u8, client: net.Endpoint, local: loop.Udp_Local) -> (proven, admitted: bool) {
	/*
	Charged before the work rather than after the answer.

	A response this server will not send is a query it need not resolve, and
	under a flood the upstream round trips and the cache churn are as much of
	the damage as the traffic. It costs a strictly conservative limiter: the
	reply that never gets built is charged for anyway, and a query that turns
	out to be answerable from cache costs the same as one that is not.

	The server cookie is read here and not left to `udp_job`, because which
	budget pays can depend on it: a datagram the datagram pool would refuse
	is charged to a pool of its own if it proves its source, out of reach of
	a flood spoofing the same prefix. See `datagram_rate_check`.
	*/
	verdict: Rate_Verdict
	verdict, proven = datagram_rate_check(live(ctx.server).limiter, live(ctx.server).cookies, datagram, client, loop.tick_now())
	switch verdict {
	case .Allow:
		return proven, true
	case .Truncate:
		if tc, built := dns.truncated_response(datagram, udp_advertised(ctx.server), context.temp_allocator); built {
			_, _ = loop.send_udp(socket, tc, client, local)
		}
		free_all(context.temp_allocator)
	case .Drop:
	}
	return proven, false
}

/*
Start the query `datagram` carries, as a job holding a copy of it and a hold on
the reader's socket, or drop it as shed. False when the server is stopping and
the reader is to stop reading.
*/
@(private)
start_udp_query :: proc(ctx: ^Udp_Context, socket: net.UDP_Socket, datagram: []u8, client: net.Endpoint, local: loop.Udp_Local, proven: bool, limit: int) -> bool {
	job, data := new_with_bytes(Udp_Job, datagram)
	if job == nil {
		sync.atomic_add(&ctx.server.stats.dropped, 1)
		return true
	}
	job.data = data
	job.ctx = ctx
	job.client = client
	job.socket = socket
	job.local = local
	job.proven = proven

	// The query's use of the socket, given back once it has answered on it.
	sync.atomic_add(&ctx.reader.holds, 1)
	result := submit_query(ctx.server, udp_job, job, limit)
	if result != .Accepted {
		release_udp_reader(ctx.reader)
	}
	switch result {
	case .Accepted:
	case .Full:
		// The bound was reached between `udp_loop`'s check and here, by
		// another loop's reader or a DoH connection's.
		sync.atomic_add(&ctx.server.stats.dropped, 1)
		report_shed(client, limit)
		free(job)
	case .Stopped:
		free(job)
		/*
		Not the server stopping unless `stop` says so: the readers are gone
		before the loops stop, so what refused this start is a stack that
		could not be mapped - memory, or the process's mapping count. That
		datagram is dropped as a shed one is, and the reader reads on;
		leaving here would take the loop off UDP until the next restart.
		*/
		if sync.atomic_load(&ctx.listeners.stop) {
			return false
		}
		sync.atomic_add(&ctx.server.stats.dropped, 1)
		report_query_spawn_failure(.UDP)
	}
	return true
}

/*
Whether a refusal is worth the line it would cost, and whether it is the first.

Every refusal in this file is reached by a peer that chose to be refused, so how
many of them there are is the peer's to decide and the log has to be bounded by
something else. The first one since start is a `warn` naming the setting, so an
operator has one line to grep for; every one after it is `debug`, where somebody
who has gone looking will find it and nobody else pays for it. Without that, a
peer sending refused traffic decides how much this server writes to disk.

Costs one atomic load per refusal while debug is off, which is the case that
matters - the callers are an attacker's send loop and an accept loop, and
formatting an address for every packet is a thing to be made to do only on
purpose.

`say` is false when nothing should be logged at all; `first` is true exactly
once per flag, on the call that turned it. `every` is whether the levels below
`warn` are being written - the callers pass `logx.enabled(.Debug)`, and it is a
parameter rather than a call in here so that what this decides can be asked both
ways without moving a level the whole process shares.
*/
@(private)
report_once :: proc(reported: ^bool, every: bool) -> (say: bool, first: bool) {
	if sync.atomic_load(reported) && !every {
		return false, false
	}
	return true, !sync.atomic_exchange(reported, true)
}

/*
What a refusal on this transport turned away.

UDP refuses a datagram, which is a query. The stream transports refuse on
accept, before a byte has been read, so a connection is all there ever was, and
calling that a query names something that did not happen. The `refused=` counter
is the sum of the two units, and this is what tells an operator which of them a
line is about.
*/
@(private)
refused_unit :: proc(proto: Protocol) -> string {
	return "query" if proto == .UDP else "connection"
}

/*
Say which client `server.allow_from` turned away, once, and then quietly.

A refused source is told nothing: over UDP because a REFUSED is a reflection of
its own, and over the stream transports because the connection is closed before
anything can be written on it. That is the right behaviour toward the client and
it leaves the operator with a resolver that has silently stopped serving
somebody - a default that denies has to be able to say who it denied, or the
first symptom of a network nobody added is a client that "just stopped working"
with nothing to grep for.

So the first refusal since start is a `warn` naming the source and the setting,
and every one after it is `debug`. The counter in the stats line carries the
rest: this is here to point at the setting once, not to log a flood.
*/
@(private)
refusal_reported: bool

@(private)
report_refusal :: proc(client: net.Endpoint, proto: Protocol) {
	say, first := report_once(&refusal_reported, logx.enabled(.Debug))
	if !say {
		return
	}
	/*
	The line itself is what has to be paid for, and it is paid for here.

	`logx` renders a line on the stack, and one too long for its buffer through
	`fmt.tprintf`, out of the calling fiber's scratch - and the two callers are the
	UDP read loop and the accept loops, neither of which resets one. The read
	loop's scratch is not the one a query is answered from; that belongs to the
	fiber the query is started on. The accept loop's is untouched from start to
	shutdown. At `debug`, where every refusal is logged, that would be scratch a
	refused source grows for as long as it keeps sending - which is the level an
	operator turns on to find out why their clients are being refused, so it is the
	level this must not misbehave at.

	Released where the garbage is made rather than at the call sites, and safe
	because both of them hold nothing in the temp allocator across this: the
	check runs before a datagram is parsed and before a connection is spread to
	a loop.
	*/
	defer free_all(context.temp_allocator)

	// The stack rather than that arena: an address is a fixed few dozen bytes,
	// and the less of a refused packet's cost goes through an allocator the
	// better.
	buf: [64]u8
	who := endpoint_text(client, &buf)

	transport := proto_name(proto)
	unit := refused_unit(proto)
	if !first {
		logx.debugf("%s: refused a %s from %s, which is not in server.allow_from", transport, unit, who)
		return
	}
	logx.warnf(
		"%s: refused a %s from %s: it is not in server.allow_from, so nothing was sent back",
		transport,
		unit,
		who,
	)
	logx.warnf(
		"add its network to server.allow_from if that client should be served; refusals are counted as refused= in the stats line, and further ones are logged at debug level",
	)
}

// `e` as a log line prints it, in `buf` rather than in an allocator: an address
// and port are a fixed few dozen bytes. The text lives as long as `buf` does.
@(private)
endpoint_text :: proc(e: net.Endpoint, buf: ^[64]u8) -> string {
	b := strings.builder_from_bytes(buf[:])
	return net.endpoint_to_string(e, &b)
}

/*
Say which client `max_pending` turned away.

Debug only, and not through `report_once`: unlike a refusal, a shed is already
counted as dropped= in the stats line, so an operator watching for it has a
figure that a flood cannot make them miss. This is for the question that figure
raises next - which clients are being turned away - and it is asked by turning
debug on.

A line too long for `logx`'s stack buffer is rendered out of the read loop's
scratch, which that loop resets only where it has something to reset, so it is
released here as `report_refusal` does. Safe for the same reason: both call
sites are about to `continue`, and neither holds anything in the temp allocator
across this.
*/
@(private)
report_shed :: proc(client: net.Endpoint, limit: int) {
	// Before the address is formatted, not after: this is reached once per
	// datagram of exactly the flood that fills `max_pending`, so with debug off it
	// has to cost the load and nothing else.
	if !logx.enabled(.Debug) {
		return
	}
	defer free_all(context.temp_allocator)

	// The stack rather than that arena, as in `report_refusal`.
	buf: [64]u8
	who := endpoint_text(client, &buf)

	logx.debugf("udp: shedding a query from %s, server.max_pending (%d) is reached", who, limit)
}

/*
Say which client the response budget turned away, and on which transport.

Debug only and not through `report_once`, for the reason `report_shed` is not:
these are already counted as limited= in the stats line, so an operator watching
for them has a figure a flood cannot make them miss, and this is for the question
that figure raises next - which clients, and where.

Unlike the two above, `client` arrives formatted: the stream handlers build it
once per connection and hold it for the connection's life, so there is no address
to render here and nothing to release afterwards. `logx.debugf` returns without
formatting anything when debug is off.

`closing` is what the caller did with the connection, and the transports do not
agree: the length-prefixed ones end it, DoH answers 429 and keeps it - see
`serve_doh_request`. An operator reading "closing the connection" for a refusal
that closed nothing would go looking for a disconnection that never happened, so
the caller says which it was rather than the line assuming.

The setting is named with the caveat `report_conn_rate_limit` carries, and for
its reason: since `server.rate_limit.overrides` exists, the figure that refused
this client is the top-level one only where no entry names its network. An
operator sent to a line that is not the one refusing them is the mistake the
override lines at startup exist to prevent, and a message that only knows about
the top of the file would reintroduce it here.
*/
@(private)
report_rate_limited :: proc(client: string, proto: Protocol, closing: bool) {
	logx.debugf(
		"%s: %s from %s, its prefix is over server.rate_limit.responses_per_second - or, where server.rate_limit.overrides names this client's network, over that entry's figure",
		proto_name(proto),
		"closing the connection" if closing else "refusing a query",
		client,
	)
}

/*
What the connection table allows, said once at startup.

Neither figure is in anybody's file by default - `max_connections` ships with one
and the per-prefix share is derived from it at load - so an operator working out
why a client cannot connect has nowhere else to read them. Returned rather than
printed so a test can hold the two forms side by side, and so `--check` can say
the same thing in the same words - an operator reads that before restarting, and
two wordings of one fact drift apart.

The no-cap form is not a shorter version of the other: it says the thing worth
knowing about that configuration, which is that one client may take the table.
It is reachable on purpose, by setting the share to `max_connections` or
above.
*/
connection_limits_line :: proc(limit, prefix_limit: int) -> string {
	if prefix_limit <= 0 || prefix_limit >= limit {
		return fmt.tprintf(
			"connections: at most %d at once across TCP, DoT and DoH, and any one client prefix (/24, /64) may hold all of them",
			limit,
		)
	}
	return fmt.tprintf(
		"connections: at most %d at once across TCP, DoT and DoH, of which one client prefix (/24, /64) may hold %d; connections past a prefix's share are refused and counted as conn_refused=",
		limit,
		prefix_limit,
	)
}

/*
Say why a connection could not be given a fiber, once, and then quietly.

The same reasoning as `report_refusal`, and reached the same way: a peer opening
connections past the limit would otherwise write one line per attempt, at
`warn`, which is on at the default level. The setting is named because it is the
one thing that would change the outcome, and because a connection refused for want of a
slot and one refused for want of an allow-list entry look identical from the
client's side.

The three causes are told apart because they ask for different things. Naming
`max_connections` at a host that ran out of memory for a stack sends an operator to raise a
limit that was never the bound, and the raise makes it worse; naming it at a
client that has filled its own share sends them to raise the table, which hands
that same client more of it and still refuses the next connection from it. Each
keeps its own flag, so one of them going quiet does not silence the others.
*/
@(private)
conn_limit_reported: bool

@(private)
conn_prefix_limit_reported: bool

@(private)
conn_failed_reported: bool

/*
Everything that differs between the three causes, chosen in one place.

Split out of the reporter because the choosing is the part that can be wrong and
the printing is not: a branch inverted here says "raising max_connections will
not help" to the operator whose only problem is `max_connections`, and tells the
host that could not map a stack, or give the memory to track one, to raise it. Every line still appears in the
log, and every one still counts something, so nothing downstream of the
mistake looks wrong. Returned as data so a test can hold them side by side - the
same reason `refused_unit` is its own procedure.

`brief` and `line` take the transport and the limit, in that order, and which
limit that is comes from `spawn_failure_limit`: a share refused against the
table's own size would read as a table that is full when it is not.
*/
@(private)
spawn_failure_words :: proc(why: Spawn_Result) -> Failure_Words {
	switch why {
	case .Limit_Reached:
		return Failure_Words {
			reported = &conn_limit_reported,
			brief = "%s: refusing a connection, the limit of %d is reached",
			line = "%s: refusing a connection, server.max_connections (%d) is reached",
			hint = "raise server.max_connections if this server should hold more clients at once; these are counted as conn_refused= in the stats line, and further ones are logged at debug level",
		}
	case .Prefix_Limit_Reached:
		return Failure_Words {
			reported = &conn_prefix_limit_reported,
			brief = "%s: refusing a connection, this client's prefix already holds the %d it may",
			line = "%s: refusing a connection, this client's /24 or /64 already holds server.max_connections_per_prefix (%d) of them",
			hint = "raise server.max_connections_per_prefix if one client network should be able to hold more of server.max_connections at once, or set it to max_connections to let any one of them hold the table; these are counted as conn_refused= in the stats line, and further ones are logged at debug level",
		}
	case .Started, .Spawn_Failed, .Stopped:
	}
	return Failure_Words {
		reported = &conn_failed_reported,
		brief = "%s: refusing a connection, the OS would not give it a stack or the memory to track it, below the limit of %d",
		line = "%s: refusing a connection, the OS would not give it a stack or the memory to track it - this is below server.max_connections (%d), so raising that will not help",
		hint = "check the process memory limits (RLIMIT_AS, cgroup memory.max, MemoryMax=) and the mapping count (vm.max_map_count, two mappings per fiber stack); these are counted as conn_failed= in the stats line, and further ones are logged at debug level",
	}
}

/*
The limit a refusal is about, which is not the same number for all three.

A prefix's share is the figure that refused the connection, so it is the figure
the line has to name: printing `max_connections` there would tell an operator
their table is full at a moment when half of it is free, and send them to raise
the setting that was not the bound. Paired with the words in a procedure of its
own for the same reason they are - the pairing is what can be wrong.
*/
@(private)
spawn_failure_limit :: proc(why: Spawn_Result, cm: ^Conn_Manager) -> int {
	// Set once by `conn_manager_init` and never written again, so read without
	// the manager's lock - which the accept loop is not holding here anyway.
	return cm.prefix_limit if why == .Prefix_Limit_Reached else cm.limit
}

// Per transport, so the first refusal on each one is said.
@(private)
query_spawn_reported: [Protocol]bool

/*
Say, once, that a query could not be given a fiber of its own.

The query-side twin of `report_spawn_failure`'s third cause: a UDP datagram or an
HTTP/2 request that could not be started because the OS would not give it a
stack or the memory to track it. Counted as dropped=, which is also what `max_pending` shedding counts,
and the two want opposite remedies - so the first one is said at `warn`, naming
what to check. Once per transport for the life of the process: the per-client
detail is the debug lines' job.
Formats nothing out of the scratch, since the HTTP/2 caller's holds the frame
`h2.serve` is still working through.
*/
@(private)
report_query_spawn_failure :: proc(proto: Protocol) {
	// `first`, not `say`: readers on several loops fail together, and only the
	// one that turned the flag may speak.
	if _, first := report_once(&query_spawn_reported[proto], false); !first {
		return
	}
	logx.warnf(
		"%s: dropping a query, the OS would not give it a stack or the memory to track it - this is below server.max_pending, so raising that will not help",
		proto_name(proto),
	)
	logx.warnf(
		"check the process memory limits (RLIMIT_AS, cgroup memory.max, MemoryMax=) and the mapping count (vm.max_map_count); these are counted as dropped= in the stats line",
	)
}

@(private)
report_spawn_failure :: proc(proto: Protocol, why: Spawn_Result, cm: ^Conn_Manager) {
	report_failure_words(spawn_failure_words(why), proto_name(proto), spawn_failure_limit(why, cm))
}

/*
Say that a client is opening connections faster than its prefix may, once.

Bounded like every other refusal in this file, and for the same reason: the peer
decides how many there are. What makes the demotion safe here is
`conn_rate_limited=` in the stats line, which goes on counting after the one
`warn` has scrolled away - the counter and the line were written together
deliberately, since a handshake flood with nothing counting it is the condition
issue #247 was filed about.

Kept apart from `report_spawn_failure` rather than folded in as a fourth cause,
because it is not one: those three are the connection *table* refusing, reached
after a slot was asked for, and this one is the arrival budget refusing before
anything asks. The settings behind them are different and so is the advice, which
is the whole reason that procedure tells its own three apart.

The `warn` does not name the client and the `debug` lines do, which is
`report_refusal`'s split and is here for the same two reasons. The `warn` is one
line at the default level and what it has to carry is the setting, since that is
what an operator changes; putting an address there would put an attacker's address
list in the log at the default level, one line per connection until the flag flips.
But `debug` is where somebody who has gone looking arrives, and the one thing they
need there is who - the counter is deliberately not labelled per prefix (see
`render_metrics`), and the hint under the `warn` sends them to write a filter rule
keyed on a source address. A `debug` line that said "this client's prefix" and
nothing else would answer the question the level exists to answer with the fact it
had already withheld.
*/
@(private)
conn_rate_limit_reported: bool

@(private)
report_conn_rate_limit :: proc(client: net.Endpoint, proto: Protocol, rate: int) {
	say, first := report_once(&conn_rate_limit_reported, logx.enabled(.Debug))
	if !say {
		return
	}
	// As in `report_refusal`: the accept loop never resets its own scratch,
	// which a line too long for `logx`'s stack buffer is rendered out of.
	defer free_all(context.temp_allocator)

	transport := proto_name(proto)
	if !first {
		// The stack rather than the arena, as in `report_refusal`: an address is
		// a fixed few dozen bytes, and this is the level every refusal reaches.
		buf: [64]u8
		who := endpoint_text(client, &buf)
		logx.debugf(
			"%s: refused a connection from %s, whose /24 or /64 is opening them faster than %d/s",
			transport,
			who,
			rate,
		)
		return
	}
	logx.warnf(
		"%s: refusing a connection, this client's /24 or /64 is opening them faster than server.rate_limit.responses_per_second (%d) allows",
		transport,
		rate,
	)
	logx.warnf(
		"a client that only opens connections asks nothing, so it reaches neither response budget however fast it does it - and on DoT and DoH each one costs a TLS handshake; opening one is therefore charged to the same per-prefix figure as an answer. Raise server.rate_limit.responses_per_second - or, where server.rate_limit.overrides names this client's network, the figure above is that entry's and the entry is what to raise - if this client network should be able to reconnect faster, and put a per-source connection rate limit in front of a publicly reachable instance. These are counted as conn_rate_limited= in the stats line, and further ones are logged at debug level",
	)
}

/*
Whether a datagram's source could be a client waiting for an answer.

Two things it cannot be, both free to check and both well established:

Port 0 is not a port anything receives on. A query that says it came from one is
either a probe or a packet built by hand, and answering it sends a datagram to a
port the kernel will not deliver.

Our own listening endpoint is the other. A datagram spoofed as coming from the
address and port this server is answering on makes it talk to itself - every
answer arriving as a new query, forever, at whatever rate the loop sustains. A
source port equal to ours from a loopback address is the same thing under a
wildcard bind, where our own datagrams come from whichever local address their
query was sent to rather than the 0.0.0.0 we asked for.

The same shape aimed at *another* resolver is what a loop between two servers
would be, and this is not what stops that: a client's source port is essentially
never 53, but "essentially never" has counted some real forwarders, so refusing
every datagram from port 53 would refuse them too. What stops it is that neither
end answers an answer - `handle_query` drops anything with QR set before it
looks at the question - so the exchange is one datagram each way rather than a
loop, and the rate limiter bounds even that.

Nor can it be an address that is not one host's (#297): multicast, the limited
broadcast, or the unspecified address. None of them is where a query comes from,
and a reply to one is worse than wasted - on Linux a datagram sent to 0.0.0.0 or
`::` is delivered to this host, on a port the spoofer chose, and one sent to a
multicast group goes out on the default interface with no socket option needed.
A subnet's directed broadcast is not refused here, since telling one apart needs
the interfaces' netmasks: the kernel drops a datagram claiming one as a martian,
and would refuse the reply anyway, as these sockets never set `SO_BROADCAST`.
*/
@(private)
plausible_source :: proc(l: ^Listeners, client: net.Endpoint) -> bool {
	if client.port == 0 || !is_unicast(client.address) {
		return false
	}
	bound := l.udp_bound
	if bound.port == 0 || client.port != bound.port {
		return true
	}
	// Bound to a concrete address, and the source claims to be it.
	if netx.addresses_equal(client.address, bound.address) {
		return false
	}
	// Bound to the wildcard, where our own datagrams leave from whichever local
	// address their query was sent to rather than from the address we bound.
	return !is_loopback(client.address)
}

/*
Whether an address is one of this host's own.

Read as a statement about who is at the other end: `plausible_source` refuses a
datagram from one on our own listening port, since under a wildcard bind that is
this server talking to itself, and `start_metrics` warns when the endpoint it
bound is not one, since anything else serves the numbers to whatever can reach
them. Both questions are asked of addresses that may arrive mapped, so the
mapping is undone before 127/8 is looked for - `::ffff:127.0.0.1` is the address
our own datagrams to a v4 destination carry under a `::` bind.
*/
@(private)
is_loopback :: proc(a: net.Address) -> bool {
	bytes, v6 := netx.address_bytes(a)
	return config.address_in(config.LOOPBACK_NETWORKS, bytes, v6)
}

// Whether a bind address is `0.0.0.0` or `::`, or `::ffff:0.0.0.0`, which Linux
// binds as the IPv4 wildcard on an IPv6 socket.
@(private)
is_wildcard :: proc(a: net.Address) -> bool {
	switch x in netx.unmap(a) {
	case net.IP4_Address:
		return x == net.IP4_Address{}
	case net.IP6_Address:
		return x == net.IP6_Address{}
	}
	return false
}

/*
Whether an address could be one host's: not multicast (224.0.0.0/4, ff00::/8),
not the limited broadcast, not unspecified. Mapped forms are judged as the IPv4
address they carry, which is how the ACL and the limiter read them.

The rest of 0.0.0.0/8 and all of 240.0.0.0/4 are left to the kernel: stacks with
the unicast extensions route them, and the others drop them as martians before a
socket sees them.
*/
@(private)
is_unicast :: proc(a: net.Address) -> bool {
	switch x in netx.unmap(a) {
	case net.IP4_Address:
		return x != net.IP4_Address{} && x[0] & 0xf0 != 224 && x != net.IP4_Address{255, 255, 255, 255}
	case net.IP6_Address:
		return x != net.IP6_Address{} && u16(x[0]) >> 8 != 0xff
	}
	return false
}

@(private)
udp_job :: proc(data: rawptr) {
	job := cast(^Udp_Job)data
	s := job.ctx.server
	reader := job.ctx.reader
	defer {
		free(job)
		free_all(context.temp_allocator)
		// After the send, which is the last use of the socket.
		release_udp_reader(reader)
		query_done(s)
	}

	// Across the answer and the charge for it, so both are this generation's.
	pin_scope(s)
	client := net.endpoint_to_string(job.client, context.temp_allocator)
	response, _, ok := handle_query(s, job.data, .UDP, client, context.temp_allocator)
	if !ok || len(response) == 0 {
		return
	}
	/*
	Charged before the send rather than after it.

	`datagram_rate_check` in the read loop admitted this datagram on one token
	of the pool `job.proven` names, before there was an answer to weigh; this
	is what the answer turned out to cost beyond that, and the next query from
	the prefix is what pays it - see
	`rate_charge_response`. Before the send because the send is attempted either
	way: a datagram the socket would not take is one this server built and
	handed to the kernel, and a budget that only counted the writes that
	succeeded would be one an attacker could empty for free by filling a send
	queue.

	Nothing at all when the estimate is the ceiling, which is what a
	configuration that does not set one resolves to: no answer exceeds it, so
	this is a compare and a return.
	*/
	rate_charge_response(
		live(s).limiter,
		job.client,
		len(response),
		loop.tick_now(),
		.Proven if job.proven else .Datagram,
	)
	_, _ = loop.send_udp(job.socket, response, job.client, job.local)
}

// --- TCP and DoT ----------------------------------------------------------

@(private)
Stream_Context :: struct {
	server:    ^Server,
	listeners: ^Listeners,
	proto:     Protocol,
	/*
	Whether this listener has already said that its accepts keep failing.

	Per listener rather than shared, because what it reports is one socket: a
	listener whose own socket has gone bad says nothing about its neighbour, and
	one flag between them would let whichever failed first silence the other. The
	descriptor shortage is the opposite case and keeps a flag for the process -
	see `accept_failure_words`.
	*/
	accept_reported: bool,
}

@(private)
Stream_Job :: struct {
	ctx:    ^Stream_Context,
	socket: net.TCP_Socket,
	client: net.Endpoint,
}

@(private)
start_stream_listener :: proc(
	s: ^Server,
	l: ^Listeners,
	cfg: config.Listener,
	proto: Protocol,
	socket: ^net.TCP_Socket,
	open: ^bool,
) -> bool {
	name := proto_name(proto)
	endpoint, ok := parse_bind(cfg.address, cfg.port)
	if !ok {
		logx.errorf("listeners.%s: %q is not a valid bind address", name, quote.Quoted(cfg.address))
		return false
	}
	sock, err := net.listen_tcp(endpoint)
	if err != nil {
		report_bind_failure(fmt.tprintf("listeners.%s", name), cfg.address, cfg.port, err)
		return false
	}
	// So the accept loop wakes up now and then and can see `stop`.
	if serr := net.set_option(sock, .Receive_Timeout, LISTENER_POLL); serr != nil {
		net.close(sock)
		logx.errorf("listeners.%s: cannot set the listening socket's poll timeout (%v)", name, serr)
		return false
	}
	socket^ = sock
	open^ = true
	// Accepted on a loop, which a blocking socket would put to sleep.
	if net.set_blocking(sock, false) != nil {
		logx.errorf("listeners.%s: cannot make the listening socket non-blocking", name)
		return false
	}
	return true
}

// Start the accept loop of the stream listener `start_stream_listener` bound
// for `proto`.
@(private)
arm_stream_listener :: proc(s: ^Server, l: ^Listeners, proto: Protocol) -> bool {
	name := proto_name(proto)
	ctx := new(Stream_Context)
	if ctx == nil {
		logx.errorf("listeners.%s: no memory for the accept loop", name)
		return false
	}
	ctx.server = s
	ctx.listeners = l
	ctx.proto = proto
	// Listed before it starts, so a list that cannot grow leaves nothing running
	// that `destroy_listeners` would not release.
	if _, err := append(&l.stream_loop_ctx, ctx); err != nil {
		logx.errorf("listeners.%s: no memory for the accept loop", name)
		free(ctx)
		return false
	}
	/*
	One accept loop per listener, each listener on a loop of its own in turn, so
	that a UDP flood landing on one loop's reader holds up the accepts of at most
	one listener. Accepting is a system call and a few checks per connection,
	and the connections it accepts are spread over every loop from there - see
	`next_loop` - which is where their TLS handshakes and their queries run.
	*/
	at := server_loop(s, len(l.stream_loop_ctx) - 1)
	if conn_spawn(&l.conns, ctx, accept_loop, counted = false, on = at) != .Started {
		logx.errorf("listeners.%s: cannot start the accept loop", name)
		// Nothing was ever handed it, so it is ours to release.
		pop(&l.stream_loop_ctx)
		free(ctx)
		return false
	}
	return true
}

@(private)
start_tcp :: proc(s: ^Server, l: ^Listeners) -> bool {
	return start_stream_listener(s, l, startup_config(s).listeners.tcp, .TCP, &l.tcp_socket, &l.tcp_open)
}

@(private)
DOT_ALPN := []string{"dot"}

// h2 first: browsers will only use a DoH resolver over HTTP/2, and ALPN picks
// by server preference. A client that offers neither gets a clean handshake
// failure rather than a connection that then talks past us.
@(private)
DOH_ALPN := []string{"h2", "http/1.1"}

@(private)
start_dot :: proc(s: ^Server, l: ^Listeners) -> bool {
	cfg := startup_config(s).listeners.dot
	ctx, err := tlsx.server_context(cfg.cert_file, cfg.key_file, DOT_ALPN)
	if err != .None {
		logx.errorf("listeners.dot: %s", tlsx.describe_error(err, context.temp_allocator))
		return false
	}
	l.dot_ctx = ctx
	// Not designated, rather than not started: see `ddr_designate`.
	ddr_designate(s, .DoT, ctx)
	return start_stream_listener(s, l, cfg, .DoT, &l.dot_socket, &l.dot_open)
}

@(private)
start_doh :: proc(s: ^Server, l: ^Listeners) -> bool {
	cfg := startup_config(s).listeners.doh
	ctx, err := tlsx.server_context(cfg.cert_file, cfg.key_file, DOH_ALPN)
	if err != .None {
		logx.errorf("listeners.doh: %s", tlsx.describe_error(err, context.temp_allocator))
		return false
	}
	l.doh_ctx = ctx
	// Not designated, rather than not started: see `ddr_designate`.
	ddr_designate(s, .DoH, ctx)
	if cfg.mobileconfig_path != "" {
		s.profiles = make_profile_signer(ctx, cfg.path, cfg.port)
		if s.profiles == nil {
			logx.errorf("listeners.doh: no memory for the configuration profile signer")
			return false
		}
		warn_unsigned_profiles(s.profiles)
	}
	return start_stream_listener(s, l, cfg, .DoH, &l.doh_socket, &l.doh_open)
}

/*
Re-read the certificate and key files and switch the DoT/DoH listeners over to
what they now contain, without touching the sockets or any connection already
accepted.

A new `SSL_CTX` is built first and swapped in only once it is known good, so a
certificate that fails to load - the wrong key, a typo'd path - leaves the
listener serving what it already had rather than falling over. The context an
open connection's `SSL` holds stays valid after the swap: OpenSSL reference
counts an `SSL_CTX` from `SSL_new` on, so freeing the displaced one here only
releases it once the last connection still using it closes.

Called from the maintenance thread on SIGHUP, one listener at a time; nothing
else running concurrently writes `dot_ctx` or `doh_ctx`, but every connection's
fiber reads them as it starts, on whichever loop it is on, hence `l.tls_mu`.
*/
reload_tls :: proc(s: ^Server, l: ^Listeners) -> bool {
	ok := true
	if l.dot_open {
		if !reload_tls_ctx(s, l, .DoT, &l.dot_ctx, startup_config(s).listeners.dot, DOT_ALPN, "dot", nil) {
			ok = false
		}
	}
	if l.doh_open {
		if !reload_tls_ctx(s, l, .DoH, &l.doh_ctx, startup_config(s).listeners.doh, DOH_ALPN, "doh", s.profiles) {
			ok = false
		}
	}
	return ok
}

@(private)
reload_tls_ctx :: proc(
	s: ^Server,
	l: ^Listeners,
	listener: Protocol,
	slot: ^^tlsx.Context,
	cfg: config.Listener,
	alpn: []string,
	name: string,
	// The profile signer to move onto the renewed certificate, for the listener
	// that has one. Nil for DoT, which signs nothing.
	profiles: ^Profile_Signer,
) -> bool {
	fresh, err := tlsx.server_context(cfg.cert_file, cfg.key_file, alpn)
	if err != .None {
		// OpenSSL's error says nothing of why a file would not open; asked again,
		// the open does, and the sandbox may be it.
		hint := sandbox.refusal_hint(os.Platform_Error(privdrop.reopen_error(cfg.cert_file, false)), write = false)
		if hint == "" {
			hint = sandbox.refusal_hint(os.Platform_Error(privdrop.reopen_error(cfg.key_file, false)), write = false)
		}
		logx.errorf(
			"listeners.%s: keeping the certificate already in use, %s and %s did not load: %s%s",
			name,
			cfg.cert_file,
			cfg.key_file,
			tlsx.describe_error(err, context.temp_allocator),
			hint,
		)
		return false
	}
	/*
	Swapped and released inside the exclusive lock rather than around it.

	Holding it is what says no connection is between reading the pointer
	and taking its reference on the `SSL_CTX` - see `accept_tls` - so the
	displaced context can be freed knowing nobody is about to dereference it.
	Released here and not later because there is nothing to wait for: an open
	connection holds the `SSL_CTX` through its own reference, and this only
	drops ours.

	Loading the replacement happens above, outside the lock, because it reads
	two files.
	*/
	sync.rw_mutex_lock(&l.tls_mu)
	old := slot^
	slot^ = fresh
	// Erases `old`'s ticket keys, which an open connection would keep alive.
	tlsx.context_destroy(old)
	sync.rw_mutex_unlock(&l.tls_mu)
	/*
	After the swap, and outside the lock the swap takes.

	The signer keeps its own references, so it is never holding a pointer into
	the context that was just released, and the moment between the two is not a
	window onto anything unsafe: what it serves until it is told is the profile
	signed by the certificate that was valid a microsecond ago, and that one is
	still checked against the clock before it goes out.
	*/
	profile_signer_adopt(profiles, fresh)
	logx.infof("listeners.%s: reloaded the certificate from %s", name, cfg.cert_file)
	// Kept even when it no longer covers `ddr.name`: see `ddr_designate`.
	ddr_designate(s, listener, fresh, reloaded = true)
	return true
}

/*
Rotate the DoT and DoH session-ticket keys on schedule (see
`tlsx.TICKET_KEY_INTERVAL`), as of `now`.

From the maintenance tick, so a listener nobody connects to still erases a key
two intervals old; a handshake rotates them as well. The tick and `reload_tls`
share the maintenance thread, so nothing frees a context under this today; the
shared lock is the one every reader of the two slots takes, and keeps that true
wherever the call moves.
*/
rotate_ticket_keys :: proc(l: ^Listeners, now: loop.Moment) {
	sync.rw_mutex_shared_lock(&l.tls_mu)
	defer sync.rw_mutex_shared_unlock(&l.tls_mu)
	tlsx.rotate_ticket_keys(l.dot_ctx, now)
	tlsx.rotate_ticket_keys(l.doh_ctx, now)
}

/*
Accept a TLS connection on `proto`, taking the certificate context under the
lock the reload replaces it under.

The shared lock spans reading the pointer and `tlsx.server_session`, which is
the whole of the window that matters: the session takes a reference on the
`SSL_CTX`, so once it has one the reload may swap the context out and free it
without this connection noticing. Everything before that - the pointer still in
the slot, the `Context` behind it - is memory `reload_tls` is about to release,
and reading it afterwards is a use-after-free that ends the process.

The handshake is outside the lock on purpose. It waits on the peer, and a peer
that dawdles over one would otherwise hold off a certificate reload for as long
as it liked; with `server.max_connections` of them, indefinitely. Nothing it
touches is shared with the reload.
*/
@(private)
accept_tls :: proc(l: ^Listeners, proto: Protocol, socket: net.TCP_Socket) -> (^tlsx.Conn, tlsx.Error) {
	session: tlsx.Server_Session
	err: tlsx.Error
	{
		sync.rw_mutex_shared_lock(&l.tls_mu)
		defer sync.rw_mutex_shared_unlock(&l.tls_mu)
		session, err = tlsx.server_session(proto == .DoT ? l.dot_ctx : l.doh_ctx, socket)
	}
	if err != .None {
		return nil, err
	}
	return tlsx.server_handshake(session)
}

@(private)
listening_socket :: proc(l: ^Listeners, proto: Protocol) -> net.TCP_Socket {
	switch proto {
	case .TCP:
		return l.tcp_socket
	case .DoT:
		return l.dot_socket
	case .DoH:
		return l.doh_socket
	case .UDP:
	}
	return l.tcp_socket
}

@(private)
accept_loop :: proc(data: rawptr) {
	ctx := cast(^Stream_Context)data
	l := ctx.listeners
	listener := listening_socket(l, ctx.proto)

	// The run of consecutive failures, reset by anything that is not one - an
	// accepted connection, or the poll tick. See `accept_failed`.
	run: Accept_Run
	// Under a connection storm the backlog always has the next one, and
	// `loop.accept_tcp` steps aside between them; see `loop.take_turn`.
	for !sync.atomic_load(&l.stop) {
		client_socket, client, err := loop.accept_tcp(listener)
		if err != nil && (sync.atomic_load(&l.stop) || loop.cancelled()) {
			break
		}
		/*
		Every outcome goes through `accept_action`, including the successful
		accept and the poll tick, and every field it returns is consumed here.

		One call rather than one per branch, because a read per branch loses the
		re-arm: `recovered` is reached by any call that takes the run to zero,
		and on a quiet listener that is the idle tick far more often than an
		accepted connection. Read on one path only, it would be discarded on the
		one that usually produces it, and the flags would stay set for the life
		of the process.

		A failure is counted rather than judged on the spot, for the reason
		`accept_failed` sets out: a per-connection network error and a descriptor
		shortage arrive as the same value, and only whether it clears tells them
		apart. Not counted as `conn_failed=` - that is a connection this server
		would have served and could not, and a shortage leaves the peer queued to
		be accepted when there is room, so calling it turned away would be a
		refusal that never happened. `accept_backoff=` counts the waiting, which
		is what occurred.

		An accepted connection carries the run rather than clearing it, so that
		the oscillating shortage - one descriptor freed, one connection served,
		`EMFILE` again - is still recognised as one. See `ACCEPT_REPORT_AFTER`.
		*/
		if accept_settle(ctx.server, &run, err, proto_name(ctx.proto), &ctx.accept_reported) {
			continue
		}

		/*
		Closed here rather than handed a fiber that would answer REFUSED.

		A refusal a client can read is the friendlier of the two, and it is what
		BIND and Unbound send - but it has to be written on a connection, and a
		connection is a fiber out of `max_connections` plus, for DoT and DoH, a
		TLS handshake. That would make the allow list a way to exhaust the
		connection limit rather than a defence: a source we have already decided
		not to serve would cost more than one we do. Closing on accept costs a
		prefix compare and a close, and a client whose network is not in the
		list sees the connection go rather than a reason, which is why the log
		has to carry one - see `report_refusal`.
		*/
		// For the rest of this accept, which no longer blocks on anything a
		// client controls; let go before the next accept waits.
		pin_scope(ctx.server)
		if !config.source_allowed(live(ctx.server).cfg.server.allow_from, client.address) {
			sync.atomic_add(&ctx.server.stats.refused, 1)
			report_refusal(client, ctx.proto)
			net.close(client_socket)
			continue
		}

		/*
		The prefix's budget for *arriving*, spent here and nowhere further in.

		This is the only bound on what a client that only dials costs. The
		response budgets are spent by queries, so a peer that completes a
		handshake and hangs up reaches neither of them; `max_connections` and its
		per-prefix share bound how many connections are *held*, and this peer
		holds each one for the length of a handshake and no longer. Measured, that
		was 6,922 handshakes a second and 1.4 of four cores, with every counter
		this server had at the time reading zero - see
		`bench/results/2026-09-03-handshake-floods.md`, and `ratelimit.odin` for
		the pool.

		After the allow list rather than before it: a source this server has
		decided not to serve is closed above without spending anything, so a
		narrowed list cannot become a way to empty the budget of the prefix beside
		it. Before everything else, because a refusal here costs an accept and a
		close, and every step past it - a fiber, a TLS handshake - is the cost
		being bounded. `conn_spawn` below is the other way round for the same
		reason: it walks its table to count the prefix's share, so the cheaper
		bound goes first.

		Closed rather than answered, for the reason the allow list's refusal is:
		writing a reason takes a connection, and a connection is what is being
		refused.
		*/
		if !conn_rate_check(live(ctx.server).limiter, client, loop.tick_now()) {
			// The figure this client's own network is held to, which is the
			// top-level one only where no override names it - see
			// `prefix_response_budget`.
			report_conn_rate_limit(
				client,
				ctx.proto,
				prefix_response_budget(live(ctx.server).limiter, client.address),
			)
			net.close(client_socket)
			continue
		}

		job := new(Stream_Job)
		if job == nil {
			sync.atomic_add(&ctx.server.stats.conn_failed, 1)
			report_spawn_failure(ctx.proto, .Spawn_Failed, &l.conns)
			net.close(client_socket)
			continue
		}
		job.ctx = ctx
		job.socket = client_socket
		job.client = client

		/*
		The client's prefix goes with the job, so the connection is counted
		against its own share of the table as well as against the total. It is
		read here, from the address the accept returned, rather than anywhere
		further in: this is the only place that sees a connection before it costs
		a fiber, and a share checked after the fiber exists would be a limit on
		nothing.
		*/
		if spawned := conn_spawn(
			&l.conns,
			job,
			stream_job,
			client_prefix(client.address),
			on = next_loop(ctx.server),
			socket = client_socket,
		); spawned != .Started {
			/*
			Counted first, and logged only once.

			Bounded the same way `report_refusal` is: this is a refusal a peer
			reaches by opening connections, so a line per attempt is a line rate
			whoever is opening them decides. The counter is what makes that
			demotion safe - a server sitting at its limit still shows a rising
			`conn_refused=` in the stats line long after the one `warn` scrolled
			away.

			Which refusal it was decides the line, and the counter follows what
			the refusal says about this server. Both limits are this server
			deciding it has no room for a client it would otherwise serve, so both
			are `conn_refused=` and an operator watching the counter sees a client
			being turned away either way; the `warn` under it says which figure
			did it, because raising the wrong one of the two makes the other
			worse. A host that cannot give this process the memory for another
			fiber's stack is not a limit doing its job at all - it happens below both, and it is counted
			apart as `conn_failed=` so that raising nothing is the advice.

			`report_spawn_failure` releases the scratch a long line is rendered
			out of: this loop is the one place that never resets it, and nothing here
			outlives the iteration.
			*/
			// `.Stopped` is a connection accepted as shutdown began: not this
			// server refusing a client it could serve, so neither counted nor
			// logged, since either would name a setting with nothing to do with it.
			if spawned != .Stopped {
				if spawned == .Spawn_Failed {
					sync.atomic_add(&ctx.server.stats.conn_failed, 1)
				} else {
					sync.atomic_add(&ctx.server.stats.conn_refused, 1)
				}
				report_spawn_failure(ctx.proto, spawned, &l.conns)
			}
			net.close(client_socket)
			free(job)
		}
	}
	// `ctx` is not released here: every connection fiber started above holds
	// it for as long as its client keeps the connection open, and this loop
	// exits first. `destroy_listeners` has it.
}

@(private)
stream_job :: proc(data: rawptr) {
	job := cast(^Stream_Job)data
	defer {
		free(job)
		free_all(context.temp_allocator)
	}

	s := job.ctx.server
	timeout := client_timeout(s)
	_ = net.set_option(job.socket, .Receive_Timeout, timeout)
	_ = net.set_option(job.socket, .Send_Timeout, timeout)
	_ = net.set_option(job.socket, .TCP_Nodelay, true)

	// The connection handlers below reset the temp allocator after every query,
	// so the client label must not live there: it is used for the lifetime of
	// the connection. A stack buffer owned by this frame outlives all of them.
	client_buf: [64]u8
	client := endpoint_text(job.client, &client_buf)

	switch job.ctx.proto {
	case .TCP:
		defer net.close(job.socket)
		serve_dns_stream(s, {socket = job.socket, peer = job.client, stop = &job.ctx.listeners.stop}, .TCP, client)
	case .DoT, .DoH:
		tls := stream_tls_accept(job, timeout, client)
		if tls == nil {
			return
		}
		defer tlsx.close(tls)
		conn := Conn{socket = job.socket, tls = tls, peer = job.client, stop = &job.ctx.listeners.stop}
		switch {
		case job.ctx.proto == .DoT:
			serve_dns_stream(s, conn, .DoT, client)
		case tlsx.alpn_protocol(tls) == "h2":
			serve_doh2(s, conn, client)
		case:
			serve_doh(s, conn, client)
		}
	case .UDP:
	// not reachable: UDP has no accept loop
	}
}

/*
The TLS handshake a DoT or DoH connection starts with, on the job's own socket.

The handshake is bounded as a whole, and by `handshake_timeout(timeout)` - not by
what the connection's reads are given; the connection's own figure is put back
once it is done. A handshake that fails closes the socket and comes back nil, and
the caller returns with nothing to release. Counted where a handshake has
actually completed - see `Stats.handshakes` for what the figure is for.
*/
@(private)
stream_tls_accept :: proc(job: ^Stream_Job, timeout: time.Duration, client: string) -> ^tlsx.Conn {
	proto := job.ctx.proto
	_ = net.set_option(job.socket, .Receive_Timeout, handshake_timeout(timeout))
	tls, err := accept_tls(job.ctx.listeners, proto, job.socket)
	if err != .None {
		logx.debugf("%s: handshake with %s failed: %v", proto_name(proto), client, err)
		net.close(job.socket)
		return nil
	}
	sync.atomic_add(&job.ctx.server.stats.handshakes, 1)
	tlsx.set_read_timeout(tls, timeout)
	return tls
}

/*
Serve DNS messages on a stream, framed with the two-byte length prefix.

This fiber reads; each query is answered on a fiber of its own, so a client that
pipelines has its answers back as each is ready, in whatever order that is (RFC
7766 sections 6.2.1.1 and 7) - see `Stream_Session`. Returns once every query it read
has been answered. At shutdown it takes up no further message, even one already
buffered, and closes once those it took up are answered, which RFC 7766 section
6.2.3 leaves a server free to do; a client retries what it had not had answered
(section 6.2.4 of the same).
*/
@(private)
serve_dns_stream :: proc(s: ^Server, conn: Conn, proto: Protocol, client: string) {
	session := Stream_Session {
		server = s,
		conn   = conn,
		proto  = proto,
		client = client,
	}
	defer stream_settle(&session)
	reader: Stream_Reader
	budget: Read_Budget
	// A client pipelining queries the cache answers never lets this fiber park;
	// its reads and writes step aside between them (`loop.take_turn`).
	for {
		if conn_stopping(conn) {
			stream_wind_down(&session)
			return
		}
		/*
		One deadline for the length prefix and the body behind it, started fresh
		per message and not restarted by the bytes that arrive inside one - see
		`Read_Budget`. The idle wait is read per message too, so a reload that
		changes `client_timeout` reaches a connection that is already open; `armed`
		keeps an unchanged one from being set again.
		*/
		budget.idle = client_timeout(s)
		budget.deadline = {}
		between := reader.start == reader.end
		waited := loop.tick_now()
		query, read := stream_read_message(conn, &reader, &budget)
		if !read {
			/*
			An idle wait that ran its whole length while the connection still has
			a query in flight, or had one answered inside the wait, is waited
			again: a connection waiting on its answers is not idle (RFC 7766
			section 6.2.3), and the reader goes on reading meanwhile. Only a wait
			between messages - no byte of the next one read, so the deadline
			never started - and one that timed out rather than ended early, as
			the end of the stream or a cancel does.
			*/
			if conn_stopping(conn) {
				stream_wind_down(&session)
				return
			}
			idled := between && budget.idle > 0 && budget.deadline == (time.Tick{}) && loop.tick_since(waited) >= budget.idle
			if idled && stream_awaited(&session, budget.idle) {
				continue
			}
			return
		}
		if sync.atomic_load(&session.broken) {
			return
		}

		/*
		Charged before the answer is built, as the UDP loop charges before it
		queues, and against the prefix's stream budget rather than the one its
		datagrams spend - see the head of `ratelimit.odin` for why a connection is
		metered at all when nothing on it can be reflected, and why it is not
		metered out of the same pool.

		Charged on a message of a plausible length rather than on one that parses,
		which is where the DoH endpoints charge too, and worth writing down because
		it reads like the place they do not. What `serve_doh_request` and
		`h2_charged` keep out of the budget is a request that was never a question
		put to this service - a scanner's 404, a .mobileconfig download, a POST
		naming the wrong content type, a `dns` parameter that is not base64 - and
		none of that has a spelling here, where a length prefix and a socket are the
		whole envelope. Neither of them looks inside the message either: the floor
		all three share is `dns.HEADER_SIZE`, and the length check above turns
		anything under it away without charging, so the three are already charging
		for the same thing.

		Not moved behind the parse, then. A message this long that does not decode
		is answered - `handle_query` builds it a FORMERR out of its own header - so
		it spends the budget on a response, like everything else the budget counts.
		The one length-legal message that goes unanswered is a response arriving
		where queries are read (QR set), and that one is charged here though the
		UDP loop and the DoH paths turn it away uncharged: there an uncharged
		response costs a header read and nothing is sent, while here the handshake
		has shown who is sending, and a client sending nothing else spends its
		budget and has its connection closed like any other. Which leaves the parse
		buying nothing but a rule that differed from the UDP loop's.

		The connection ends rather than this query being skipped. Skipping it
		leaves a client that framed a correct query waiting for an answer that is
		never coming, until `client_timeout` closes the connection anyway, and
		leaves this fiber reading the rest of the flood in the meantime; closing
		says so now and hands the slot back to `max_connections`, once the
		queries already admitted on it are answered. RFC 7766 6.2.3
		has a server free to hold connections open for no time at all when it is
		under heavy load or attack, which is the case this is, and a client that
		wants another answer is free to open one - which costs it a handshake, and
		over DoT and DoH that is the expensive end of the exchange.

		What the client has already sent is drained before the close, because the
		client this is reached by is the one that pipelined: the queries it sent and
		this server never read are still in the receive queue, and closing a socket
		in that state takes the answers already written down with it. See
		`stream_linger`.

		Only when there is something to take, though: a connection whose very first
		query is over the budget - which under a flood of short connections is all
		of them - has written nothing for the reset to discard, so the drain would
		buy nothing and cost up to `STREAM_LINGER_TIMEOUT` of one of
		`max_connections`, which is the slot this close exists to hand back.
		*/
		if !stream_source_allowed(s, conn.peer, proto) {
			return
		}
		if !stream_admits(s, conn.peer) {
			report_rate_limited(client, proto, true)
			stream_wind_down(&session)
			return
		}

		stream_dispatch(&session, query)
		free_all(context.temp_allocator)
	}
}

/*
End a connection this server is closing: every query already read is answered,
and what the client sent after them is drained (`stream_linger`) when an answer
went out that the close could otherwise take back.
*/
@(private)
stream_wind_down :: proc(session: ^Stream_Session) {
	stream_settle(session)
	if stream_answered(session) {
		stream_linger(session.conn)
	}
}

// `response` behind its two-byte length (RFC 1035 section 4.2.2), or false
// where the allocator ran dry.
@(private)
stream_frame :: proc(response: []u8, allocator: mem.Allocator) -> (framed: []u8, ok: bool) {
	framed = dns.alloc_slice([]u8, 2 + len(response), allocator) or_return
	dns.put_be16(framed, 0, u16(len(response)))
	copy(framed[2:], response)
	return framed, true
}

/*
How much of a refused connection `stream_linger` reads and throws away, how long
it waits for any one read, and how long the whole of it may take.

The size is one message at its largest, which is what this connection would have
read next anyway, and it covers the case that gets here with room to spare: a
client pipelining hundreds of questions has sent hundreds of question-sized
messages, which is a few kilobytes between them and not a few megabytes.

The idle wait is short because of what these bytes are: a client that pipelined
wrote them before it could have known the budget had run out, so they are in this
server's receive queue already and a read of a queue with something in it returns
without waiting at all. Once it is empty there is nothing more coming that this
drain is for, and a client is not obliged to shut its sending half down to say so
- so a per-read wait as long as the whole deadline would have every refused
connection hold one of `max_connections` for the full deadline whether or not it
had anything left to give. `http_linger` is bounded the same way, for the same
reason.

The deadline bounds the drain as a whole, which the idle wait alone does not: a
client sending a byte inside every wait stays inside all of them for as long as it
likes, so a drain counted only in bytes and idle time would be somewhere for the
client that has just proved it sends faster than it is answered to sit. Past
either bound the close goes ahead.
*/
@(private)
STREAM_LINGER_BYTES :: 2 + dns.MAX_MESSAGE
@(private)
STREAM_LINGER_TIMEOUT :: 250 * time.Millisecond
@(private)
STREAM_LINGER_IDLE :: 50 * time.Millisecond

/*
Read and throw away what the client had already sent, so that the answers already
written to it are not lost to the close that follows.

`serve_dns_stream` closes on a client that is over its budget, and a client that
pipelines - which RFC 7766 6.2.1.1 allows - has queries in this server's receive
queue that were never read, because the budget ran out before they were reached.
Closing a socket in that state does not send a FIN but an RST (RFC 1122
4.2.2.13), and an RST arriving at a client that has not read yet has its kernel
discard what is already in its receive buffer: the answers this connection did
write, before the budget ran out, are thrown away along with the queries it
declined to read, and the client's `recv` fails where it would have returned
those answers and then the end of the stream. Cutting a flood short is the point
of the close; taking back what was already answered is not. The DoH endpoint
drains before the refusals that close for the same reason - see `http_linger`,
where what would be lost is the refusal `read_http_request` hands back.

Discarded rather than framed and answered: the budget is spent, and what these
bytes ask is the thing being refused. Past either bound the close goes ahead and
takes the RST with it, which is no worse than not draining at all.

Reached only from a connection that has answered something, for the same reason:
with nothing written there is nothing for the RST to take back, and the drain
would be time out of one of `max_connections` spent protecting nothing.
*/
@(private)
stream_linger :: proc(conn: Conn) {
	conn_linger(conn, STREAM_LINGER_IDLE, STREAM_LINGER_TIMEOUT, STREAM_LINGER_BYTES)
}

/*
The drain both `stream_linger` and `http_linger` are: read and discard until
`max_bytes` are gone, a read waits `idle` for nothing, or `timeout` has passed
since the first, whichever comes first. Each caller's figures are argued beside
its constants.

The read timeout goes through `conn_set_read_timeout` rather than `net.set_option`:
over DoT and DoH the connection is a TLS one, where the socket option stopped
applying at the handshake.

The chunk is scratch rather than a local: inlined into the connection loop that
calls it, a 4 KiB local would join a frame that is live under every idle wait,
and keep a page of each held connection's stack resident for nothing (#596). The
connection ends once this returns, and its owner - `stream_job`, or the metrics
loop after a scrape - frees the scratch on its way out.
*/
@(private)
conn_linger :: proc(conn: Conn, idle, timeout: time.Duration, max_bytes: int) {
	conn_set_read_timeout(conn, idle)
	start := loop.tick_now()
	chunk := make([]u8, 4096, context.temp_allocator)
	discarded := 0
	retried := false
	for discarded < max_bytes && loop.tick_since(start) < timeout {
		began := loop.tick_now()
		n, ok := conn_read(conn, chunk)
		if !ok {
			// The one interrupt `conn_manager_shutdown` sends may end a read here
			// before its wait is out, and is not the client: made again, once.
			if retried || !conn_stopping(conn) || loop.tick_since(began) >= idle {
				return
			}
			retried = true
			continue
		}
		discarded += n
	}
}

// A stream that may or may not be wrapped in TLS.
Conn :: struct {
	socket: net.TCP_Socket,
	tls:    ^tlsx.Conn,
	/*
	Who is on the other end, for the rate limiter.

	Carried on the connection because that is what it is a property of, and
	because the `client` the handlers already have is the endpoint formatted for
	a log line - which is not something `prefix_key` can hash a prefix back out
	of. Asking the kernel again per query would be a syscall for an answer that
	cannot change.
	*/
	peer:   net.Endpoint,
	/*
	The listeners' `stop`, nil for a connection no listener accepted. Set, the
	connection reads no further request: its reader asks before each one, and
	`conn_manager_shutdown` interrupts the read it waits in, or else its next.
	*/
	stop:   ^bool,
}

// Whether the server is shutting down, so this connection takes no new request.
@(private)
conn_stopping :: proc(c: Conn) -> bool {
	return c.stop != nil && sync.atomic_load(c.stop)
}

/*
Bound how long one read on this connection waits.

`net.set_option` is not enough on its own, which is the whole reason this exists.
`tlsx` picks SO_RCVTIMEO up at the handshake and then puts the socket into
non-blocking mode, so a TLS read waits on the deadline the connection carries
rather than on the socket option - and a `set_option` afterwards reaches nothing.
Both drains that shorten their reads - `stream_linger` and `http_linger` - are
reached over DoT and DoH as often as over TCP, where the option alone would have
left them waiting out the whole of `client_timeout` for bytes that are not coming,
holding one of `max_connections` while it did. That is the cost the short wait was
written to avoid.

Read only: the write deadline is the connection's, not this moment's.
*/
@(private)
conn_set_read_timeout :: proc(c: Conn, wait: time.Duration) {
	if c.tls != nil {
		tlsx.set_read_timeout(c.tls, wait)
		return
	}
	_ = net.set_option(c.socket, .Receive_Timeout, wait)
}

@(private)
conn_read :: proc(c: Conn, buf: []u8) -> (n: int, ok: bool) {
	if c.tls != nil {
		got, err := tlsx.read(c.tls, buf)
		return got, err == .None && got > 0
	}
	got, err := loop.recv_tcp(c.socket, buf)
	return got, err == nil && got > 0
}

/*
The least a TLS handshake gets, whatever a connection's reads are given.

`server_handshake` bounds the handshake as a whole rather than each read of it,
and the figure it uses is the socket's receive timeout - which is
`client_timeout`, the same value RFC 7828 advertises to a connected client as
how long an idle connection is held. Those two are not the same want. Ten
seconds of idle is generous, but an operator who shortens `client_timeout` to
reclaim slots sooner would otherwise be capping a whole TLS handshake at the
same figure, and a handshake is several round trips plus whatever a lossy path
makes of them: a high-latency client would start failing to connect at all,
which is not what shortening an idle timeout asks for.

So the handshake has a floor under it and the connection's figure is put back
once the handshake is done. Five seconds is many times over what a handshake
costs on any path worth serving, and it is still a bound - which is the whole
point, the trickle being what `tlsx.handshake_loop` is there to end.

The loader refuses a `client_timeout` under a millisecond. A non-positive one in a
`Config` built elsewhere is no receive timeout at all and stays that way, rather
than gaining a floor nothing asked for.
*/
@(private)
HANDSHAKE_FLOOR :: 5 * time.Second

@(private)
handshake_timeout :: proc(client_timeout: time.Duration) -> time.Duration {
	return client_timeout if client_timeout <= 0 else max(client_timeout, HANDSHAKE_FLOOR)
}

/*
The bound on assembling one message, and the idle wait in front of it.

`client_timeout` reaches the socket as SO_RCVTIMEO, which bounds one read and is
restarted by every byte that arrives: a client sending one byte inside every wait
is inside all of them, and holds one of `max_connections` for as long as it cares
to while no query completes, no budget is charged and nothing else reclaims it.
RFC 7766 6.2.3 names exactly that and says the idle timeout should be reset "on
the receipt of a full DNS message, rather than on receipt of any part of a DNS
message". So the reads that assemble one message share a deadline and shorten as
it runs down.

`deadline` is zero until the first read made for that message returns bytes, and
that is the other half of the rule: a connection between questions is not
assembling anything, so it waits `idle` for the first byte - which is the figure
the idle timeout this server advertises states (RFC 7828) - and the message gets
the whole of `idle` from that read on. A message whose head came in behind the
last one, in `Stream_Reader`'s read-ahead, has made no read yet: its next read
waits `idle`, and the deadline starts there - one idle wait and one deadline, as
for a message sent alone. Spending the two out of one budget instead would close
on a keep-alive client that asked late in the window and had its message split
across segments, which is a client this server has no complaint about.

A non-positive `idle` is no receive timeout on the socket at all - see
`test_a_timeout_that_cannot_be_stated_is_left_off` for the other half of what that
setting means - and leaves both unbounded, rather than turning "wait forever" into
"give up at once".
*/
@(private)
Read_Budget :: struct {
	idle:     time.Duration,
	deadline: time.Tick,
	// The wait last put on the socket, zero when nothing is known to be there. A
	// budget kept across a connection's messages skips setting the idle wait it
	// set for the last one.
	armed:    time.Duration,
}

/*
Give this read the idle wait or what is left of the message's deadline, and say
when the deadline is spent.

`conn_set_read_timeout` rather than a bare `net.set_option`, because over DoT and
DoH the socket option stopped applying at the handshake - see there. A read
against the deadline sets the wait every time, since a deadline running down is a
different figure every time; the idle wait is set when `armed` says the socket
holds something else, which is how the message that ran the deadline down has its
short wait put back for the next one. Keeping a socket armed with a wait the
message has already spent is the bug this avoids. On the plain-TCP path each
setting is a `setsockopt`, over DoT and DoH an atomic store.

Floored at a microsecond because `net.set_option` carries the wait to the kernel
as a `timeval`, and anything under a microsecond truncates to a zero one - which
SO_RCVTIMEO reads as no timeout at all rather than as one that has expired. A read
armed that way waits forever, which is the hold this deadline exists to end,
reachable by landing a read inside the last microsecond of it.

`now` is passed in rather than read here, so that a case can put a read inside
that window without racing the clock to do it.
*/
@(private)
conn_arm_read :: proc(c: Conn, b: ^Read_Budget, now: time.Tick) -> bool {
	if b.idle <= 0 {
		return true
	}
	if b.deadline == (time.Tick{}) {
		if b.armed != b.idle {
			conn_set_read_timeout(c, b.idle)
			b.armed = b.idle
		}
		return true
	}
	left := time.tick_diff(now, b.deadline)
	if left <= 0 {
		return false
	}
	b.armed = max(left, time.Microsecond)
	conn_set_read_timeout(c, b.armed)
	return true
}

/*
One read against a budget: the only place the message's deadline is started, so
that every reader shares one answer to what counts as the message beginning.
`clock` is the time it is judged by, which a case steps rather than waits out.
*/
@(private)
conn_read_budgeted :: proc(c: Conn, buf: []u8, b: ^Read_Budget, clock := loop.tick_now) -> (n: int, ok: bool) {
	if !conn_arm_read(c, b, clock()) {
		return 0, false
	}
	/*
	No deadline yet is a connection between messages, waiting for as long as the
	client cares to keep it open. Parked there for `loop.IDLE_TRIM_AFTER`, the
	fiber hands back the stack its last query touched (#596), and its scratch
	if the transport's read loop has freed it (#613). A budget with no idle
	wait never starts a deadline, so there every read counts, the reads inside a
	message included: a trim there costs only refaults if that read lasts
	`loop.IDLE_TRIM_AFTER`, and a message held in the scratch keeps it mapped.
	*/
	loop.set_idle(b.deadline == (time.Tick{}))
	n, ok = conn_read(c, buf)
	loop.set_idle(false)
	if ok && b.idle > 0 && b.deadline == (time.Tick{}) {
		b.deadline = time.tick_add(clock(), b.idle)
	}
	return n, ok
}

/*
What a DNS stream has read and not yet answered.

A query and its length prefix arrive in one segment, and one `recv` into this
takes both, rather than one for the prefix and one for the body (#594). What
arrives behind the message - a pipelined query - waits here for the next one.
The size covers any query a stub sends; a longer message is read past it.
*/
STREAM_READ_AHEAD :: 512

@(private)
Stream_Reader :: struct {
	buf:   [STREAM_READ_AHEAD]u8,
	start: int,
	end:   int,
}

/*
The next length-prefixed message (RFC 1035 4.2.2, RFC 7766 8) on the stream,
or false when the connection ended, the budget ran out, or the prefix gives a
length no DNS message has. The message is in `r` or the temp allocator, and is
good until the next call.
*/
@(private)
stream_read_message :: proc(c: Conn, r: ^Stream_Reader, b: ^Read_Budget) -> (msg: []u8, ok: bool) {
	for r.end - r.start < 2 {
		if !stream_fill(c, r, b) {
			return nil, false
		}
	}
	length := int(dns.be16(r.buf[:], r.start))
	if length < dns.HEADER_SIZE || length > dns.MAX_MESSAGE {
		return nil, false
	}
	r.start += 2
	if length <= len(r.buf) {
		for r.end - r.start < length {
			if !stream_fill(c, r, b) {
				return nil, false
			}
		}
		msg = r.buf[r.start:][:length]
		r.start += length
		return msg, true
	}
	// A message with no room to read it into cannot be read past either, so
	// the connection ends here.
	built: bool
	if msg, built = dns.alloc_slice([]u8, length, context.temp_allocator); !built {
		return nil, false
	}
	got := copy(msg, r.buf[r.start:r.end])
	r.start, r.end = 0, 0
	return msg, conn_read_full(c, msg[got:], b)
}

// One read into the free end of `r`, its unread bytes moved to the front first.
@(private)
stream_fill :: proc(c: Conn, r: ^Stream_Reader, b: ^Read_Budget) -> bool {
	r.end = copy(r.buf[:], r.buf[r.start:r.end])
	r.start = 0
	n, ok := conn_read_budgeted(c, r.buf[r.end:], b)
	r.end += n if ok else 0
	return ok
}

// Read exactly `len(buf)` bytes, within what the budget has left by `clock`. The
// budget is a parameter rather than a default so that a path added later has to
// say what bounds it as a whole; a zero `idle` is the one that means nothing does.
@(private)
conn_read_full :: proc(c: Conn, buf: []u8, b: ^Read_Budget, clock := loop.tick_now) -> bool {
	got := 0
	for got < len(buf) {
		n, ok := conn_read_budgeted(c, buf[got:], b, clock)
		if !ok {
			return false
		}
		got += n
	}
	return true
}

@(private)
conn_write_all :: proc(c: Conn, buf: []u8) -> bool {
	if c.tls != nil {
		_, err := tlsx.write(c.tls, buf)
		return err == .None
	}
	// `loop.send_tcp` writes the whole buffer or says why not.
	n, err := loop.send_tcp(c.socket, buf)
	return err == nil && n == len(buf)
}

@(private)
now_http_date :: proc(allocator := context.allocator) -> string {
	return http_date(loop.now(), allocator)
}

/*
Split from `now_http_date` so a test can hand it a known instant - such as the
Unix epoch - and check the result against a known-correct literal, rather than
every caller trusting the same clock and weekday table this function itself
uses.

A `now: time.Time = {}` default on `now_http_date` itself would not work for
that: `time.Time{}` and the Unix epoch are the same value, so passing the
epoch explicitly would be indistinguishable from passing nothing.
*/
@(private)
http_date :: proc(clock: time.Time, allocator := context.allocator) -> string {
	// Every `time.Time` converts: its nanoseconds span years 1677 to 2262.
	at, _ := time.time_to_datetime(clock)
	return h2.format_http_date(at, allocator)
}
