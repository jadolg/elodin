package config

import "core:encoding/hex"
import "core:time"
import "elodin:cache"
import "elodin:dns"
import "elodin:logx"
import "elodin:sandbox"

// The logger's own levels, so `log.level` is handed to it as read.
Log_Level :: logx.Level

Log_Config :: struct {
	level:   Log_Level,
	queries: bool,
	file:    string,
}

Listener :: struct {
	enabled:           bool,
	address:           string,
	port:              int,
	cert_file:         string,
	key_file:          string,
	/*
	UDP only: readers, each an event loop with a socket of its own on the same
	port.

	Everything a datagram costs before the rate limiter can see it - the
	`recvfrom`, the allow-list compare, the siphash of the source prefix -
	happens on the loop that read it, so one reader is one core's worth of
	drain rate for the whole server. Past it the kernel's receive queue
	overflows and datagrams are dropped by the socket rather than by anything
	this server decides, which is where its fairness properties stop applying:
	the thing choosing whose queries are served is the queue rather than the
	budget. Measured on a four-core VM, one reader drains 2.3M datagrams a
	second and a flood of two million still cost 4% of arrivals to the queue -
	see `bench/results/2026-09-03-udp-readers.md`, which also says why the
	reader count could not be shown to help on that hardware.

	Each reader binds the same address and port with `SO_REUSEPORT`, so the
	kernel hands each socket its own receive queue and spreads arriving
	datagrams between them by a hash of the 4-tuple. The drain rate then scales
	with readers instead of being one loop's, which is how BIND and Unbound
	scale the same path.

	Zero derives one per usable CPU, to a ceiling - see `sizing.odin`. What it
	does not do is make one client's flood somebody else's problem in a smaller
	way: a flood from a single source port hashes to a single reader, which is
	the good case, while one from many source ports is spread over all of them
	exactly as legitimate traffic is. This is headroom, not a defence; a
	publicly reachable resolver wants a packet filter in front of it.

	And headroom is all it is claimed to be. The bench could not show a second
	reader draining more than one on the machine it ran on, the load generator
	there sharing the cores with the server and loopback charging the sender for
	the delivery; what it did show is a single reader already keeping up with
	everything that machine could offer. `elodin_udp_receive_drops_total` is what
	says whether a particular instance is near its own ceiling.
	*/
	readers:           int,
	/*
	UDP only: what each reader asks the kernel for as a socket receive buffer.

	This is the burst that can arrive while every reader is busy and still be
	answered rather than dropped by the socket. Named rather than inherited so
	that the figure is one an operator can see and change; the kernel clamps it
	to `net.core.rmem_max`, which is 208 KiB on an untuned Linux, and the
	startup line says what was actually granted.
	*/
	receive_buffer:    int,
	// DoH only.
	path:              string,
	// DoH only: the path an iPhone, iPad or Mac downloads its encrypted-DNS
	// configuration profile (.mobileconfig) from. Empty turns it off; when it is
	// set, the profile is served on the DoH listener alongside `path`, signed
	// with this listener's own `cert_file` - so there is nothing further to
	// configure, and only the hosts that certificate covers can be asked for.
	mobileconfig_path: string,
}

Listeners :: struct {
	udp: Listener,
	tcp: Listener,
	dot: Listener,
	doh: Listener,
}

/*
Whether anything that has connections is listening.

UDP has none - it reads datagrams and keeps no per-client state - so a server
with only that has no connection table, and `max_connections` and the share of it are
figures about nothing. Both the startup line and `--check` ask this before saying
anything about them, through one procedure so the two cannot disagree about when
the subject exists.
*/
stream_listeners_enabled :: proc(l: Listeners) -> bool {
	return l.tcp.enabled || l.dot.enabled || l.doh.enabled
}

Upstream_Kind :: enum u8 {
	UDP,
	TCP,
	TLS,
	HTTPS,
}

Upstream_Spec :: struct {
	name:      string,
	kind:      Upstream_Kind,
	// Dial target. For HTTPS this is the resolved host of `url`.
	address:   string,
	port:      int,
	// SNI and certificate name. Defaults to `address` when it is a hostname.
	hostname:  string,
	// HTTPS only.
	url:       string,
	path:      string,
	// Addresses used to resolve `hostname` when it is not an IP literal.
	bootstrap: []string,
	verify:    bool,
	// The file gave `name:`; otherwise it is what `describe_upstream` built.
	named:     bool,
}

Strategy :: enum u8 {
	// Try servers in configured order, moving on when one fails.
	Failover,
	// Same, but the starting point advances on every query.
	Round_Robin,
	// Query every server at once and take the first usable answer.
	Race,
}

Upstream_Config :: struct {
	strategy:     Strategy,
	timeout:      time.Duration,
	attempts:     int,
	servers:      []Upstream_Spec,
	bootstrap:    []string,
	max_idle:     int,
	idle_timeout: time.Duration,
	/*
	The zones that do not go to `servers` above, and where each of them goes
	instead. Empty on a server that forwards everything to one place.

	Always empty on a route's own `upstream` below: routes do not nest, and
	`load_upstream_zones` refuses a `zones` key inside one rather than reading it and
	doing nothing with it. The field is here rather than beside it because a
	route is a whole upstream configuration in its own right - its own
	strategy, timeout and server list - and that is the type `make_group`
	takes.
	*/
	zones:        []Zone_Route,
}

/*
One zone-to-upstream route: the names it claims, and the servers that answer
them.

This is dnsmasq's `server=/corp.example/10.0.0.1`, unbound's `forward-zone`,
blocky's `conditionalMapping` and AdGuard Home's `[/corp.example/]10.0.0.1`. A
network that runs its own DNS for its own zone - a domain controller for
`corp.example`, a router authoritative for `home.arpa.` - has no other way to
keep those names resolving while everything else goes to a public resolver.
Without it the choice is a public upstream that has never heard of the zone, or
an internal upstream that has to recurse the whole Internet.

`domains` are canonical: lowercased, with the root dot, matched at or below on
label boundaries. So `corp.example.` claims `corp.example.` itself and
everything under it, and `dev.corp.example.` in a second route wins over it for
the names it covers, longest match first. That is what `server=/corp.example/`
means to a dnsmasq operator and what a zone name looks like to everybody else.

What a route implies, beyond where the query goes, is in `resolve_query` and
`rebind_reads_answer`: a routed zone holds local data under a public parent, so
the chain walk is off for it (unless the operator anchored the zone themselves)
and the rebinding guard lets its private addresses through. Both follow from the
same statement the route makes, which is that this zone is served here rather
than out there.
*/
Zone_Route :: struct {
	domains:  []string,
	upstream: Upstream_Config,
}

/*
The smallest byte budget worth starting with.

A cache that cannot hold one maximal answer - 64 KiB of wire and about twice
that again in the offsets and TTLs beside it - would refuse every large response
while still answering, which is a cache that has quietly stopped working on the
records that most want caching. Anything under this is a misconfiguration rather
than a small cache, so it is refused at load rather than discovered in
production.
*/
MIN_CACHE_BYTES :: 1024 * 1024

/*
The bounds on `server.max_udp_response`, and where it sits by default.

512 is what a client that sent no OPT record gets and the smallest response any
resolver has to be able to send, so there is nothing below it to choose.
`dns.MAX_EDNS_UDP_SIZE` (4096) is the largest buffer this server will believe a
client's OPT record about, and so the largest ceiling there is any point setting.
*/
MIN_UDP_RESPONSE :: dns.MAX_UDP_SIZE
MAX_UDP_RESPONSE :: dns.MAX_EDNS_UDP_SIZE
DEFAULT_MAX_UDP_RESPONSE :: dns.EDNS_UDP_SIZE

/*
The most reader threads `listeners.udp.readers` will accept.

Well past what any of this buys: a reader is a core's worth of drain rate, and
past the core count the threads contend for the same cores while each still
holds a receive buffer of its own. The ceiling is here so that a mistyped figure
fails `--check` instead of asking the OS for thousands of threads at startup,
not because 64 is a number anybody should need.
*/
MAX_UDP_READERS :: 64

/*
The bounds on `listeners.udp.receive_buffer`, and where it sits by default.

The floor is one maximum-sized datagram: a buffer that cannot hold one query is
a socket that drops traffic no matter how idle the server is. The ceiling is
past anything a kernel will grant without `net.core.rmem_max` being raised to
match, and exists for the same reason `MAX_UDP_READERS` does. 1 MiB is what
elodin has always asked for, and on an untuned Linux the kernel clamps it to
`net.core.rmem_max` - 208 KiB - which the startup line then reports.
*/
MIN_UDP_RECEIVE_BUFFER :: 64 * 1024
MAX_UDP_RECEIVE_BUFFER :: 1 << 30
DEFAULT_UDP_RECEIVE_BUFFER :: 1 << 20

Cache_Config :: struct {
	enabled:       bool,
	max_entries:   int,
	max_bytes:     int,
	min_ttl:       u32,
	max_ttl:       u32,
	negative_ttl:  u32,
	serve_stale:   bool,
	/*
	How long a client waits for the refresh of an expired entry before it is
	handed the expired bytes instead.

	RFC 8767 section 5's client response timer, and the whole of what makes
	`serve_stale` worth switching on. Without it the fallback is reached only
	once `upstream.resolve` has waited out its budget of two `timeout`s, which
	is ten seconds with the defaults. A glibc stub gives up after five
	(`RES_TIMEOUT`) and systemd-resolved sooner, so in the outage the setting
	exists for - an upstream that is unreachable rather than answering - the
	expired answer would arrive after the client had already failed (issue
	#164).

	1.8 seconds is the figure section 5 recommends, and it is chosen against the
	stub rather than against the upstream: it has to leave the answer a margin
	to reach a resolver that gives up at five. Raising it buys more chances for
	the refresh to answer this client itself; lowering it serves expired data
	sooner and more often.

	The refresh is not cancelled when the timer fires. It carries on on a fiber
	of its own and writes whatever it gets to the cache, so the
	entry is refreshed even though this client was answered from it - which is
	the other half of what section 5 asks for. One refresh per cache key is in
	flight at a time, so a popular expired name does not put an upstream query
	on the wire per client; see `server/refresh.odin`.

	Zero turns the timer off: the client waits out the whole upstream budget,
	and the expired entry is served only once that has failed. Kept as an
	escape hatch for an operator who would rather wait than be handed data
	known to be out of date.

	Read only while `serve_stale` is on. With nothing held for the name there is
	no answer to cut the wait short for, and a timer that fired would leave the
	client with nothing.
	*/
	stale_timeout: time.Duration,
	/*
	Refresh an entry in the background when a query reaches it in the last
	tenth of its lifetime, so a name that keeps being asked for does not make
	one client in every TTL wait for the upstream. See `cache.claim_prefetch`.
	*/
	prefetch:         bool,
	/*
	Seconds. An entry stored with a shorter lifetime is left to expire: a
	short-lived answer is refreshed about as often as it is asked for anyway,
	and on a small box those are the names that would cost the most upstream
	queries for the least gain. Zero prefetches everything.
	*/
	prefetch_min_ttl: u32,
}

Block_Response :: enum u8 {
	NX_Domain,
	No_Data,
	Zero_IP,
	Custom_IP,
	Refused,
}

List_Format :: enum u8 {
	Auto,
	Hosts,
	Domains,
	Adblock,
}

Block_List :: struct {
	name:    string,
	url:     string,
	file:    string,
	format:  List_Format,
	enabled: bool,
	// The file gave `name:`; otherwise it is the url up to its query, or the file.
	named:   bool,
}

Blocking_Config :: struct {
	enabled:     bool,
	response:    Block_Response,
	custom_ipv4: [4]u8,
	custom_ipv6: [16]u8,
	block_ttl:   u32,
	lists:       []Block_List,
	allow_lists: []Block_List,
	rules:       []string,
	allow_rules: []string,
	refresh:     time.Duration,
	cache_dir:   string,
}

Dnssec_Config :: struct {
	/*
	Whether answers are validated before they are served.

	On, because a resolver that forwards signatures without checking them gives
	the answers an authority they have not earned. The cost is that an upstream
	which cannot return DNSSEC records makes every signed zone unresolvable
	rather than merely unverified, so anything talking to such an upstream has
	to turn this off deliberately.
	*/
	enabled:              bool,
	/*
	Anchors to start from, in DS presentation form. Empty uses the root keys
	IANA publishes, which are compiled in.
	*/
	trust_anchors:        []string,
	// NSEC3 records asking for more iterations than this are not computed. A
	// denial made only of such records leaves the zone insecure rather than
	// letting it set the validator an arbitrary amount of work (RFC 9276).
	max_nsec3_iterations: int,
	/*
	Chain-of-trust walks that may be waiting on an upstream at once.

	The chain walk is the one part of validation that waits on the network on
	behalf of the query it is validating, once per label of the name being
	walked. Nothing about the name is this server's to choose, so without a
	bound a client picking names whose upper labels are fresh holds every query
	it may have in flight there, each for up to `dnssec.MAX_LOOKUPS_PER_QUERY`
	round trips (issue #356).
	Past this many, a walk reads the caches and answers SERVFAIL where it would
	have gone upstream, which is what an upstream that did not answer already
	produces - and that covers every cold name while it binds, unsigned ones
	included, since a zone cannot be known to be unsigned without the DS lookup
	that shows it.

	For the queries counted in `server.max_pending` - UDP, DoH over HTTP/2 and
	cache refreshes; the connections have `max_connection_walks`.

	Zero, the default, is `server.max_pending` less a reserved quarter of it, so
	that quarter cannot be held inside a walk - it turns over in a round trip
	rather than in the thirty a walk may take. It is exposed because the cost of
	the number being too small is real - a resolver whose honest cache-miss load
	is above it turns the surplus into SERVFAIL - and it is not a number anybody
	here can know. `elodin_dnssec_queries_shed_total` says the bound was reached
	- not why, since an attack and honest saturation are the same from in here -
	and is how an operator finds out they may need a bigger one. A smaller one is
	how they cap the upstream volume a flood can provoke, which the reservation
	does not.
	*/
	max_chain_walks:      int,
	/*
	The same, for the queries in a connection's own place: one per TCP or DoT
	connection, and every DoH query over HTTP/1.1.

	A bound of its own because those queries are not counted in
	`server.max_pending` - one per connection, so `max_connections` bounds
	them - and a share of either figure is wrong for the
	other: a share of `max_pending` lets the connections take every walk, and a
	share of both together leaves the queries in flight no reserve. Zero derives
	it from `server.max_connections` the way `max_chain_walks` is derived from
	`max_pending`: 384 against the default 512 connections.

	It exists because `server.max_connections` is the wrong lever for the job an
	operator would reach for it to do. Lowering `max_chain_walks` caps the
	upstream volume a flood can provoke over UDP and HTTP/2; without this, the
	only way to cap the same thing on the stream transports would be to cut how
	many clients may connect at all, which is a price for legitimate traffic
	that has nothing to do with DNSSEC.
	*/
	max_connection_walks: int,
	/*
	Zones whose keys - or whose lack of them - may be remembered at once.

	The chain of trust is walked per question, so without this every delegation
	a client asks about would be re-established from the root; with it, an apex
	is established once and reused until its TTL runs out. What sizes it is the
	hierarchy this resolver's traffic actually touches, which for a busy
	forwarder is thousands of zones and for a household is dozens.

	Zero, the default, is `dnssec.DEFAULT_MAX_CACHED_ZONES`. Exposed because it
	is the one dial on how much memory validation may hold: an entry is a zone
	name and its keys, bounded at `dnssec.MAX_CACHED_ZONE_KEY_BYTES` apiece, so
	the ceiling is that times this. A box with a gigabyte and a validator that
	must not grow past a slice of it sets this; anyone else leaves it alone.
	Past the bound the coldest zone is evicted rather than the cache emptied,
	so a smaller number costs upstream lookups and nothing else (issue #336).
	*/
	max_cached_zones:     int,
	/*
	Whether this server tells a trust anchor's zone which anchor keys it
	trusts, as RFC 8145 sections 4.2 and 5.2 say a validating resolver SHOULD:
	an `edns-key-tag` option on every DNSKEY lookup for that zone, and a
	`_ta-<tags>` Key Tag query once its keys validate and are cached. The
	zone's operators read them to pace a key rollover. On; Unbound's
	`trust-anchor-signaling`, which sends the Key Tag query, is on by default.
	*/
	trust_anchor_signaling: bool,
}

/*
Discovery of Designated Resolvers (RFC 9462): what this server answers when a
client asks `_dns.resolver.arpa` for an encrypted endpoint to move to.

`name` is the hostname a client is to connect to and check the certificate of -
the SVCB TargetName - and empty, the default, designates nothing, so the probe
is answered NODATA and the client stays on Do53. Off by default because only the
operator knows which name their certificate covers, and a designation the
certificate does not cover moves a client to an endpoint it cannot verify, which
is worse than designating nothing. Each enabled DoT and DoH listener whose
certificate covers the name is designated; see `server/ddr.odin`.
*/
DDR_Config :: struct {
	// Canonical, lowercase, trailing dot.
	name: string,
}

Cookie_Config :: struct {
	/*
	Whether clients that send a DNS cookie get one back (RFC 7873).

	On, because it costs one hash per query and takes the client-facing path
	from "guess the transaction ID and the source port" to "guess a 64-bit
	value you were never shown". Clients that do not use cookies are unaffected;
	nothing is added to an answer whose query did not ask for it.
	*/
	enabled:         bool,
	/*
	Whether a UDP query carrying a cookie must show a valid server cookie
	before it is answered.

	Off, because turning it on costs every new client an extra round trip: the
	first query is answered with BADCOOKIE and a cookie to come back with. Worth
	it while a spoofing attempt is actually under way, which is the case RFC
	7873 section 5.2.3 has it for. Queries with no cookie at all, and queries
	over TCP, DoT or DoH, are unaffected either way.

	Needs `enabled`: what it demands is a cookie this server issued, and with
	that off there are none. The pair is refused rather than quietly ignored,
	since it is turned on while an attack is under way and that is the wrong
	moment to find out it was never in force.
	*/
	require:         bool,
	/*
	Whether elodin presents a cookie of its own to plain UDP and TCP upstreams.

	On, and independent of `enabled`: one setting is about the clients asking us,
	this one is about the servers we ask. It is the same protection in the other
	direction — an off-path attacker forging an answer to one of our queries has
	to guess 64 bits it has never seen, on top of the transaction ID and the
	source port. A forged datagram that fails the check is ignored rather than
	answered, so the genuine reply is still waited for. Once a server has issued
	a cookie it owes one on every reply after it; a server that has never sent
	one does not implement them, and the exchange carries on without.

	Independent of `enabled` in the other respect too: the client's own cookie is
	taken off the query before it is forwarded whichever of the two is set, since
	it is the client's secret rather than something to spend on an upstream.

	Only queries that already carry an OPT record get a cookie, because adding
	one would mean an EDNS negotiation the client never asked for. With DNSSEC
	validation on — the default — every query this server forwards carries one.

	DoT and DoH upstreams are left out: the transport already authenticates the
	server, which is more than a cookie establishes.
	*/
	upstream:        bool,
	/*
	The secret cookies are keyed by, as 32 hex characters. Empty draws a random
	one at startup and replaces it about daily (RFC 7873 section 7.1), which is
	right for a single instance and wrong for several behind one address: each
	would reject the cookies the others handed out.

	A configured secret is never replaced by elodin, since the other members of
	the set have to change it in step; RFC 7873 section 7.1 has it changed at
	least every 36 days. A reload that changes it still accepts cookies under
	the one before for `COOKIE_ROLLOVER_GRACE` seconds.

	Applies to the cookies handed to clients. The client cookies sent upstream
	are drawn at random per upstream and are not derived from this.
	*/
	secret:          string,
	/*
	A second secret, accepted on the cookies clients return and never issued
	under, in the same form as `secret`. It is what RFC 9018 section 5's
	three-stage change of a shared secret needs: the new secret goes here on
	every member first, then swaps places with `secret`, then the old one is
	removed once every member has issued under the new one for
	`COOKIE_MAX_AGE`. Needs `secret`.
	*/
	previous_secret: string,
}

COOKIE_SECRET_LEN :: 16

/*
Read `cookies.secret` or `cookies.previous_secret` into the bytes it stands for.

Lives here rather than beside the server that uses it so that `--check` and
startup agree by construction. Two parsers written to the same rule are two
parsers that can drift, and the shape of that bug is a configuration `--check`
passes and the resolver then refuses to start on.
*/
parse_cookie_secret :: proc(text: string, out: ^[COOKIE_SECRET_LEN]u8) -> bool {
	if len(text) != COOKIE_SECRET_LEN * 2 {
		return false
	}
	for i in 0 ..< COOKIE_SECRET_LEN {
		out[i] = hex.decode_sequence(text[i * 2:i * 2 + 2]) or_return
	}
	return true
}

Rewrite_Kind :: enum u8 {
	A,
	AAAA,
	CNAME,
	MX,
	TXT,
	SRV,
	// Answer the query as if the name were blocked.
	Block,
}

/*
One record a rule answers with, in the shape the encoder wants it.

The fields are a flat union rather than a tagged one: `kind` says which of them
mean anything, and the rest are zero. A `union` would cost a second dispatch in
`apply_rewrite` and buy nothing - there are seven kinds, the widest is sixteen
bytes, and the whole table is read once per matching query.

`name` is the one field several kinds share, being the same thing in each: a
CNAME's target, an MX's exchange, an SRV's target. `preference` and `priority`
are separate for the same reason they have separate names in RFC 1035 section
3.3.9 and RFC 2782 - one is a mail router's rank and the other is a service
instance's, and a reader of a config file should not have to know they happen to
be the same width.
*/
Rewrite_Answer :: struct {
	kind:       Rewrite_Kind,
	v4:         [4]u8,
	v6:         [16]u8,
	// CNAME target, MX exchange, SRV target. Canonical, lowercase, trailing dot.
	name:       string,
	// MX (RFC 1035 section 3.3.9).
	preference: u16,
	// SRV (RFC 2782).
	priority:   u16,
	weight:     u16,
	port:       u16,
	// TXT, one <character-string> per element, each at most 255 bytes.
	strings:    []string,
}

Rewrite :: struct {
	// Canonical, lowercase, trailing dot. Wildcards are stored as the suffix
	// they match, so "*.lan." is held as "lan." with wildcard set.
	domain:   string,
	wildcard: bool,
	answers:  []Rewrite_Answer,
	ttl:      u32,
	/*
	Whether this rule's addresses may be answered in the reverse direction too.

	`load_rewrites` sets it, so it is true unless the rule says `ptr: false` -
	and, as with `ttl`, a `Rewrite` built anywhere but the loader has to say so
	itself. The reverse of a rewrite is the operator's own mapping read
	backwards (see `server/reverse.odin`), which is what they meant for a rule
	naming a host and not for one sinking a name at a machine that has a name
	of its own: `ads.example.com -> 192.168.1.10`, a block page served off the
	router, would otherwise take the router's reverse with it. This is how a
	rule says it is the second kind.
	*/
	ptr:      bool,
}

Server_Config :: struct {
	/*
	Per-connection read timeout for TCP, DoT and DoH clients.

	Also what a TCP or DoT client that sends edns-tcp-keepalive is told, since it
	is the idle timeout that connection actually has - see `attach_keepalive` in
	`src/server/keepalive.odin`, where RFC 7828 requires the two to be the same
	number.
	*/
	client_timeout:             time.Duration,
	/*
	Hold event loop i to the i-th CPU the process may run on; with more loops
	than CPUs none is pinned. Off by default (#610).

	A loop that goes idle in `epoll_wait` and wakes can be queued by the
	scheduler on the CPU another loop is running on, and then waits out that
	loop's slice - about 3 ms - with every connection it serves behind it. A
	pinned loop never queues behind another. What it gives up is moving: a loop
	held to a CPU that another process is keeping busy stays there. So it is for
	a machine whose CPUs are elodin's, as the same setting is opt-in in
	PowerDNS (`cpu-map`), dnsdist, nginx and HAProxy.
	*/
	pin_loops:                  bool,
	// Stream connections - TCP, DoT and DoH together - that may exist at once,
	// for the whole server. How much of it one client may hold is
	// `max_connections_per_prefix`.
	max_connections:            int,
	/*
	The most of `max_connections` any one client prefix may hold at once.

	`max_connections` is one budget for the whole server, and on its own it says
	nothing about how that budget is shared. Nothing else bounds a client's share
	either: `rate_limit` bounds how fast a prefix may *open* connections and how
	many queries it may ask over them, and neither of those is how long it keeps
	one - a client inside its arrival budget can hold every connection it is
	given, and `client_timeout` reclaiming an idle one after ten seconds is a delay
	rather than a limit to somebody willing to open another. Without this the answer
	to "how many of my 512 connections can one stranger have" is "all of them", and
	no configured limit says otherwise.

	Kept per prefix - /24 and /64 - rather than per address, which is the
	granularity `rate_limit` keeps its budgets at and for the same reason: an
	attacker picks addresses freely inside the range they have, so a per-address
	cap is one they can multiply by picking another. `client_prefix` in
	`src/server/ratelimit.odin` is what both this and the response budget ask, so
	the two cannot come to different views of who a client is.

	Zero derives half of `max_connections`: an even split with everybody else, and
	far above what any real client network holds at once. Anything at or above
	`max_connections` is no cap at all - one client may have the whole table.

	Note what a prefix is on a private network. Every device on a 192.168.1.0/24
	LAN is one client to this setting, sharing one cap between them, so a resolver
	serving more devices than half its table wants the figure raised - or
	`max_connections` raised underneath it. On a public instance the opposite is
	true and the default is the point: a stranger's /24 gets half the table at
	most, whatever it does.

	And note what it does not bound, which is an actor. A prefix is not a person:
	an attacker holding a /48 has 65,536 /64s to take a share from, so on IPv6 the
	table can still be filled out of enough prefixes - two of them, against a
	share of half. What the figure buys there is cost rather than impossibility,
	and lowering it is what raises the cost: a share of 16 makes a table of 512
	thirty-two prefixes' work instead of two. Same granularity, and the same
	limitation, as `rate_limit` - deliberately, so that the two agree about who a
	client is. See `client_prefix`.
	*/
	max_connections_per_prefix: int,
	/*
	Queries that may be in flight at once before new ones are turned away.

	A query is counted from the moment it is admitted until its answer is
	built, which is when it holds what this bounds: its fiber's stack and
	scratch, and the buffers its answers are read into. An answer waiting for
	its client to read it is held against its connection instead, as the
	server's `STREAM_MAX_IN_FLIGHT` and `STREAM_MAX_ANSWER_BYTES` say, and past
	the connection's share against a pool of one answer at its largest for each
	place here (`answer_pool_size`). Past this
	point the server is behind, and taking more only adds latency to answers
	whose clients have already given up. DNS clients retry, so shedding is the
	better failure: it keeps latency bounded for the queries that are still
	being served instead of making every one of them slow.

	Zero derives it from memory: an eighth of what this process may use,
	divided by what one query can come to hold (`QUERY_MEMORY_BYTES`), between
	`MIN_DERIVED_PENDING` and `MAX_DERIVED_PENDING`. That is some four hundred on
	a 1 GiB machine and three thousand on 8 GiB - against a 20 ms upstream,
	twenty thousand and a hundred and fifty thousand cache misses a second.

	It bounds what runs on a fiber of its own: a UDP query, whose datagram is
	dropped past it, an HTTP/2 DoH request, which is answered 503 - there is a
	client on an open connection there to tell - a TCP or DoT query beside its
	connection's own place, which waits for that place past it, and a refresh.
	A connection's own place - one query per TCP or DoT connection, and every
	HTTP/1.1 DoH one - is bounded by `max_connections` instead.
	*/
	max_pending:                int,
	/*
	Requests that may decode past `dns.REQUEST_ORDINARY_DECODE` at once,
	process-wide. Not a key: derived at load from memory
	(`derive_heavy_decodes`), held for the life of the process, and printed in
	the sizing line so it can be read. See `dns.REQUEST_ORDINARY_DECODE`.
	*/
	heavy_decodes:              int,
	/*
	Account the process switches to once the listeners have bound.

	Binding a port below 1024 is the only privileged thing elodin does, and it
	is over within a second of starting. Everything after it parses data that
	came off the network, so an operator who started the process as root has
	every reason to want it to be somebody else by the time that begins. A name
	or a numeric uid; empty leaves the process as it started.
	*/
	user:                       string,
	// Group to go with `user`. Empty takes the user's primary group.
	group:                      string,
	/*
	How far the process narrows itself before it serves: `.Basic` by default.
	See `sandbox.Mode` and the Sandbox section of `docs/install.md`. Set once,
	at startup.
	*/
	sandbox:                    sandbox.Mode,
	/*
	Networks a query is accepted from, in CIDR form. See `acl.odin`.

	Defaults to the local networks, so an installation nobody has configured
	serves the machine and the network it is on rather than the internet. An
	empty list is no restriction, for a resolver that is meant to be public.
	*/
	allow_from:                 []Prefix,
	/*
	The largest UDP response this server will send, whatever the client asked
	for.

	A client advertises a buffer size in its OPT record, and an attacker
	spoofing a victim's address advertises the largest one it can get away with:
	that number is the amplification factor. A 40-byte query claiming 4096 buys
	roughly a hundredfold, and the rate limiter's per-/24 budget is denominated
	in it - 500 responses a second at 4096 is about 2 MB/s aimed at one network,
	and at 1232 about 600 KB/s.

	1232 is the DNS Flag Day 2020 figure and what most resolvers advertise now.
	It costs a TC bit, and a retry over TCP, on any answer between it and what
	the client asked for. Measured against the survey in `bench/results/`, that
	is no A or AAAA answer at all and five DNSKEY answers out of 129, so the
	cost against real traffic is close to nothing and the ceiling it removes is
	one only a zone built to fill it ever reached.

	Raise it, up to 4096, on a network whose path MTU is known to carry large
	datagrams and where the resolver is not reachable by anyone who would abuse
	it. Below 512 there is nothing sensible to send, so that is the floor.
	*/
	max_udp_response:           int,
	/*
	What this server says about itself: the CHAOS TXT answers to version.bind,
	version.server, hostname.bind and id.server, and the `Server` field on the
	HTTP answers DoH and the metrics endpoint send. See `Identity`.
	*/
	identity:                   Identity,
	// The text `Identity.Text` answers with: printable ASCII, from 1 to
	// `dns.MAX_CHARACTER_STRING` bytes.
	identity_text:              string,
	rate_limit:                 Rate_Limit_Config,
	// The machine the load measured, and which sizes were derived from it. Not
	// a setting: filled in at load so startup and `--check` can report it. A
	// reload keeps the startup one, which sized what it cannot resize.
	sizing:                     Sizing,
}

// The bare words `server.identity` takes for `Identity.Version` and `Identity.Off`.
IDENTITY_VERSION :: "version"
IDENTITY_OFF :: "off"

/*
`server.identity`.

`Version` answers the CHAOS names with the build and sends `Server:
elodin/<version>`, for a LAN where telling a monitoring tool the build is the
point. `Text` answers every CHAOS name with `Server_Config.identity_text` and
sends no `Server` field. `Off` refuses the CHAOS names as any other non-IN class
is refused, and sends no `Server` field: RFC 4892 sections 3 and 5 ask that
server identification be easy to disable, and RFC 9110 section 10.2.4 that an
origin not send needlessly fine-grained detail in `Server`.
*/
Identity :: enum u8 {
	Version,
	Text,
	Off,
}

/*
Response rate limiting.

`responses_per_second` is per client prefix - /24 for IPv4, /64 for IPv6 -
because an attacker spoofing a victim's address picks freely within their range,
so a per-address budget would only be spread across it. `slip` answers at most
every Nth query over the budget with a truncated response rather than dropping
it, which tells a real client to come back over TCP where the handshake proves
the address an answer would go to; 0 drops them all. At most, because those
answers have a budget of their own - see below.

The figure is charged four times over, not once: each prefix gets it for
datagrams, again for queries read off a connection, again for the connections it
opens, and again for datagrams a valid server cookie rescues once the datagram
budget is empty - and no budget can be spent from another's side. Deliberately,
and not to be quietly consolidated - a UDP source address is written by whoever
sent the datagram, so one shared budget let a spoofed flood naming a prefix close
the TCP, DoT and DoH connections of the clients who live in it, and would let the
same flood stop them opening one. `ratelimit.odin` is where that is argued out. The
cost is that a client using every way in can draw four times the figure, half
of it only over a completed handshake from an address that is therefore real,
and a quarter only with a valid server cookie.

The third of those is what bounds a client that asks nothing at all. Opening a
connection costs this server a TLS handshake on DoT and DoH - 205 µs of CPU on the
machine `bench/results/2026-09-03-handshake-floods.md` was taken on - and a client
that dials, handshakes and hangs up reaches neither budget of answers, while
holding each connection too briefly for `max_connections_per_prefix` to notice.
Uncharged, 32 such dialers drew 6,922 handshakes a second and 1.4 of four cores,
and took a sixth of the answers from a DoT client in an unrelated prefix. The whole
figure rather than a share of it, because a connection is what a query is asked
over: a client entitled to `responses_per_second` queries on connections has to be
able to open that many, or `dig +tcp` and every stub that reconnects per lookup
would be held below the budget an operator set.

Which makes this one figure three bounds, and the third has a burst worth sizing.
A prefix banks two seconds of each pool, so it may open twice this many
connections at once and then this many a second - and unlike answers, arrivals
come in bursts: every device on a network reconnects together when this resolver
restarts or a link comes back. That burst is bounded by how many devices share a
prefix, which at the shipped 500 is a figure no real network reaches. An operator
who tunes this far *below* the default is the one who has to check it against
their device count rather than against their query rate; `client_timeout` sets the
steady arrival rate underneath it, at about one device in ten per second.

`slip` applies to UDP alone: a truncated answer is an instruction to ask again over
TCP, so it has nothing to say to a client that is already on a connection.
Over-budget queries end a TCP or DoT connection instead; DoH answers 429 and keeps
it, a refusal that costs a TLS handshake being dearer than the answer it withheld.

The truncated answers have a budget too, an eighth of the figure below and at least
one a second, so `slip` is "at most one in N" and not "one in N of whatever
arrives". Uncharged, their number is a fixed fraction of the attack rate with no
ceiling in it - a flood of two million datagrams a second makes half a million
truncated answers a second at the address it names, on a configuration that says
500 - and each of those writes comes off the loop reading the UDP socket, at the
expense of every other client's queries. An eighth, rather than the whole
figure, because a truncated answer is an invitation and not an answer: a client that
takes it moves onto a connection, whose budget a datagram flood cannot empty.

What this does not bound is how much of the server one client *occupies*. What is
charged here is arriving and asking, both of which are rates; how long a connection
is held once it has been paid for is `max_connections_per_prefix`, keyed to the same
prefix so the two agree about who a client is.

Nor is any of it a defence against a botnet. Every budget here is per prefix, so an
actor with addresses in n of them has n of every figure, and on IPv6 a routine /48
is 65,536 /64s. A publicly reachable instance wants a per-source connection rate
limit in front of it as well - see docs/public-resolver.md.

What the datagram figure is denominated in is `response_size_estimate`, which is
the other half of what it means: the count bounds sendings, and an answer larger
than the estimate is charged as several of them, so the bytes one prefix can be
made to receive stop depending on which question was asked. Unset it is
`server.max_udp_response`, and every answer costs one token.

`overrides` is what makes the figures above defaults rather than the only answer.
See `Rate_Limit_Override`.
*/
Rate_Limit_Config :: struct {
	enabled:                bool,
	responses_per_second:   int,
	/*
	What one datagram costs the budget above, in bytes of answer.

	`responses_per_second` counts sendings, and what a reflection victim
	receives is bytes. Between a ~100-byte NODATA and a full 1232-byte DNSSEC
	answer that is a twelvefold spread in what one prefix can be made to
	receive out of the same figure, and which end of it the answers land on is
	the attacker's to pick by picking the question. This is the unit that turns
	the count back into a quantity: an answer larger than this is charged
	`ceil(size / response_size_estimate)` tokens instead of one, so a prefix's
	datagram budget bounds `responses_per_second * response_size_estimate`
	bytes a second whatever is asked for.

	Unset it is `server.max_udp_response`, which is the largest datagram this
	server will send - so every answer costs exactly one token and nothing
	changes for a configuration that does not write it. Set it smaller to
	choose the quantity directly: at the shipped 500 and a 1232-byte ceiling,
	`response_size_estimate: 128` is a bound of about 64 KB/s at one /24 rather
	than 600 KB/s, and 500 small answers a second are still 500.

	AdGuard DNS's `response_size_estimate` is the same setting with the same
	arithmetic, and 1KB is what it ships.

	UDP only: the datagram pool, and the cookie rescue pool for an answer a
	valid server cookie admitted, so a prefix holding a cookie can receive the
	figure above twice over. A connection has no size worth charging - the
	handshake already settled where the client is, so what its budget bounds is
	the work behind an answer rather than the traffic - and a
	truncated slip reply is never weighed at all, since it is sent from the read
	loop before there is an answer to weigh. It is a header and the question
	echoed back - 30-odd bytes for an ordinary name, 271 for a maximal one - and
	what bounds how many of them a prefix gets is `slip`'s own pool, on top of
	the figure above rather than inside it.
	*/
	response_size_estimate: int,
	slip:                   int,
	overrides:              []Rate_Limit_Override,
}

/*
The floor under `server.rate_limit.response_size_estimate`.

The smallest answer this server sends is a header, a question and an OPT record
- 60-odd bytes for a short name. An estimate under that is one where every
answer there is costs more than one token, so `responses_per_second` stops being
a number of responses at all and becomes a byte budget with an arbitrary
multiplier in front of it. An operator who wants fewer responses has
`responses_per_second` itself for that, and it says what it means.

The ceiling is `MAX_UDP_RESPONSE`, since a datagram cannot exceed it: anything at
or above `server.max_udp_response` charges one token per answer, which is what
leaving this unset already does.
*/
MIN_RESPONSE_SIZE_ESTIMATE :: 64

/*
A network whose budgets are not the defaults above.

The unit every budget here is kept in is a /24 or a /64, because that is the
granularity an attacker picks addresses within. The consequence is that the unit
means two incompatible things depending on where this server is: on a LAN a /24
is a household or an office, and the shipped 500 responses a second is "far past
what the busiest of those asks for". On the internet a /24 behind carrier-grade
NAT is thousands of subscribers, and 500 a second is what they get between them.
One figure cannot be right for both, and only the file can say which one a
given prefix is.

So a prefix can be named and given its own. Everything else stays on the
defaults, which is the shape `allow_from` already has, and the vocabulary is
the same.

What the slip does about this without an override is real but bounded, and the
bound is worth knowing before deciding not to write one. A prefix over its
datagram budget has at most every `slip`th over-limit query answered truncated,
which sends that client to TCP - where it is served out of a budget of its own,
so it keeps resolving one round trip slower. That holds while the prefix's
*total* stays inside the two budgets together. Past that it does not: the stream
pool is `responses_per_second` as well, and a client that opens a connection per
query spends the arrival budget too, so a /24 asking more than about twice the
figure is a /24 being refused rather than delayed however the slip is set. A busy
carrier NAT reaches that.

`slip` per entry because the two settings are one decision rather than two. A
public prefix wants a large budget and often `slip: 0` - a truncated answer is an
invitation to open a connection, and an operator who has concluded that nobody
legitimate is behind the address being flooded does not want to send one. A LAN
wants the small budget and `slip: 2`. Those are two coherent shapes, and an
override is where one of them can be written down for the network it applies to.

Left out, an entry inherits `slip` from the figure above rather than defaulting to
0 or to 2: an operator naming a network to raise its budget has said nothing about
its truncated answers, and the safe reading of silence is the setting they already
chose.

**Not finer than the accounting.** An override on an IPv4 network longer than /24,
or an IPv6 one longer than /64, is refused at load. Every address in a /24 shares
one bucket, so a /28 or a /32 entry could only ever be applied to the whole /24
that contains it - which is not what the operator wrote, and is the kind of
surprise a startup error is cheaper than.

No `response_size_estimate` per entry. That one is a property of what this server
sends rather than of who it is sending to - the largest datagram it will put on
the wire is one figure for the whole process - so an override changes how many
answers a network gets and not what one of them costs.

Not a security control either way. Raising a prefix's budget raises what this
server will send to it and what it will spend on it, which is the operator's
decision to make about a network they know something about. Lowering one is the
sharper instrument: a prefix that is being used for reflection can be given a
figure of its own without narrowing what every other client gets.
*/
Rate_Limit_Override :: struct {
	prefix:               Prefix,
	responses_per_second: int,
	slip:                 int,
}

/*
How many networks `server.rate_limit.overrides` may name.

The limiter indexes a bucket's figures with one byte, because that is what the
bucket's padding had going spare, so 255 overrides plus the default is what it
can address - `RRL_MAX_OVERRIDES` in `src/server/ratelimit.odin` reads this and
asserts that it still fits.

It is a ceiling on a mistake rather than a limit anyone reaches. The setting
exists to name the handful of prefixes whose meaning of "a client" differs from
the rest; a file that names hundreds is a routing table in the wrong place, and
is better told so at startup than truncated silently.
*/
MAX_RATE_LIMIT_OVERRIDES :: 255

/*
Refusing an upstream answer that points a public name into private address space.

The reasoning for the whole feature is in `src/server/rebind.odin`; what is
decided here is the default, and it is the part of this that can go wrong for
somebody who never read either file.

Off, which is where dnsmasq (`--stop-dns-rebind`), AdGuard Home and Unbound
(`private-address`) all put their version of it too. The reason to follow them
is not deference - it is that the deployment this program is written for is the
one most likely to do the exact thing the guard refuses, and to do it on
purpose. A box on a LAN that every device points at is commonly the same box
running split horizon: a public zone whose names answer with a LAN address, an
upstream that is the operator's own internal server, a homelab whose
`nas.example.com` is `192.168.1.50` by design. On by default, every one of those
names becomes NODATA the moment the operator upgrades - not degraded, gone, and
looking exactly like a name that does not exist - for a configuration that was
never wrong. A security default that breaks working resolution for a large share
of the people it ships to is one they will turn off in a hurry and with a bad
taste, rather than one they will leave on.

So the guard ships off and is turned on by the operator who wants it, which is
the same shape dnsmasq and the others chose. `dnssec.enabled` defaults the other
way in this tree, and the difference is real: an upstream that cannot return
DNSSEC records is a misconfiguration to fix, whereas a public name answering with
a private address is, for this program's audience, a supported and ordinary
thing to be doing. The two are not the same trade.

None of that lowers what the guard is worth to the operator who is not running
split horizon: it is one line to enable, the failure it prevents is silent and
the refusal it produces is loud - a `warn` naming the address and both settings
that would allow it, a `rebind=` counter, a query-log line - and `allow_domains`
exists so that even an operator who does run split horizon can turn it on and
name the zones that are allowed to answer privately. docs/rebinding.md recommends
enabling it, in exactly those terms.
*/
Rebind_Config :: struct {
	enabled:        bool,
	/*
	Names whose answers may carry private addresses, each covering itself and
	everything below it - dnsmasq's `--rebind-domain-ok`.

	Matched against the question, not against the owner name of the offending
	record. A CNAME into an exempt zone therefore exempts nothing: the browser's
	origin is the name it asked for, and that is the name whose answer is being
	trusted. The other way round is what an operator means - `home.example`
	listed here covers `nas.home.example` however many CNAMEs the answer takes
	to reach an address.
	*/
	allow_domains:  []string,
	/*
	Whether 127.0.0.0/8 and ::1 are allowed through - dnsmasq's
	`--rebind-localhost-ok`.

	Off, because loopback is the address a rebinding attack most wants: a
	service bound to 127.0.0.1 is one its author believed only local processes
	could reach, and is therefore the one least likely to authenticate. The
	names that legitimately resolve there are few and usually the operator's
	own, which `allow_domains` covers by name rather than by opening the range
	for everything.
	*/
	allow_loopback: bool,
}

/*
The Prometheus endpoint.

Off, because a resolver that opens a second port nobody asked for is a resolver
that has widened its own attack surface on an operator's behalf. Everything it
would serve is already in the `msg=stats` log line, so nothing is lost by
leaving it off, and turning it on costs the process one thread and whatever a
scrape reads.

`address` defaults to loopback rather than to the `0.0.0.0` the DNS listeners
use. These numbers are not secret in the way an answer is, but they do describe
a network - query rates, block rates, which upstreams are up - and there is no
authentication in front of them, so the default is the interface a local scraper
or a sidecar reaches and nothing else. Binding it wider is a deliberate act and
is said so in the log.

9153 is the port CoreDNS uses for the same thing, which is what a scrape config
in an existing cluster already expects.
*/
Metrics_Config :: struct {
	enabled: bool,
	address: string,
	port:    int,
	path:    string,
}

/*
The names the RFCs reserve on the forward side, answered here instead of being
forwarded. `special_use_zones` holds the table these keys switch.

`enabled` is the whole table. `localhost.` and `invalid.` have no key of their
own under it and are not meant to grow one; the four that do - `onion.`,
`local.`, `test.` and `home.arpa.` - each name a deployment where the upstream
really is the right place to ask.

`onion` is on, and off means the upstream is a Tor-aware resolver. `local`,
`test` and `home_arpa` are off, and on means nothing here serves them: they are
the reserved names that sites genuinely do run - an Active Directory domain
under `.local`, an internal `.test`, a home network's own zone under
`home.arpa.`. Those three need `enabled`, and setting one with `enabled` off is
refused at load rather than left looking like a protection that is on. `onion`
needs it as well, but that pair cannot be written down: it is on by default, so
`enabled: false` on its own already says everything the contradiction would
have.

`home_arpa` stops a leak rather than a wrong answer, which makes it the odd one
of the four. Off - the default - the zone is forwarded, which is what a network
whose router answers it needs, and `is_locally_served` keeps the reply out of
the public chain of trust so it arrives insecure instead of Bogus. On, the names
are answered here and never leave the building, which is what RFC 8375 section 3
asks of a resolver on a network with nothing serving the zone. Both deployments
are real and only the operator knows which one they are running, so this is a
key rather than a default. It closes the leak for the second of them and does
nothing for the first, which is the whole of what it claims.

The first of them has `Zone_Route`: a route for `home.arpa.` pointed at the
router sends the names there rather than to a public resolver, which closes the
leak for a network that does have a local authority and is the arrangement RFC
8375 is actually describing. This key stays for the network that has none - a
route needs somewhere to route to.

Two details of the shape, both from RFC 8375 section 4 item 4.B and both argued
in `localzones.odin`. The zone is served empty rather than absent, so the apex
answers NODATA, its SOA and its NS, and only the names inside it are NXDOMAIN -
`arpa.` publishes a signed delegation for `home.arpa.`, and a client that can
prove the name exists should not be told by this server that it does not. And
the `DS` at that apex is forwarded even with the key on, since the proof that
the delegation carries no DS lives in `arpa.` and a validating client below here
needs it to conclude insecure rather than broken.

`private_reverse` is the reverse-side sibling, and on (issue #321): the RFC 6303
and RFC 7793 reverse zones for private, CGNAT, loopback and link-local space are
served here as empty zones, the way Unbound's default `local-zone`s, BIND's
`empty-zones-enable` and dnsmasq's `--bogus-priv` serve them. Forwarded, every
LAN PTR tells a public upstream which private addressing the client's network
uses, and fetches AS112's NXDOMAIN for it. It can default on where `home_arpa`
cannot because the network whose router answers those PTRs has a way to say so
that outranks the key rather than fighting it: an `upstream.zones` route over
the zone (or over any name in it) is sent to the route, and so is a zone the
operator anchored in `dnssec.trust_anchors`. Off hands every one of those names
back to `upstream.servers`. Same `DS` carve-out at each apex, for
the same reason.
*/
Special_Use_Config :: struct {
	enabled:         bool,
	onion:           bool,
	local:           bool,
	test:            bool,
	home_arpa:       bool,
	private_reverse: bool,
}

/*
A zone the special-use table answers before anything is forwarded, whether
`on` in this configuration, and the key that answers it, for a refusal.
*/
Special_Zone :: struct {
	zone:   string,
	on:     bool,
	reason: string,
}

/*
The name RFC 6761 section 6.3 reserves, with everything under it.
`dns.name_at_or_below` gives both halves of what section 6.3 describes - the
name itself and any name ending in `.localhost.` - from one entry.
*/
LOCALHOST_ZONE :: "localhost."
// The infrastructure zone the reverse trees and `home.arpa.` sit under (RFC 3172).
ARPA_ZONE :: "arpa."
// RFC 8375's forward zone for a home network's own names.
HOME_ARPA_ZONE :: "home.arpa."
// RFC 7686's zone for Tor's onion services.
ONION_ZONE :: "onion."
/*
The DDR zone (RFC 9462 section 4), which the server answers itself before
anything is forwarded, so no route can reach it and no `ddr.name` may be in it.
*/
RESOLVER_ARPA :: "resolver.arpa."

/*
The zones `server.special_use_zone` answers, and that
`check_route_reachable` refuses a route under, read from the one list.

`localhost.` and `invalid.` have no key of their own: with the table on at all
they are answered there, which is what RFC 6761 asks for.

`private_reverse` is absent: `special_use_zone` stands its empty zones down for
a routed name, so a route under one of those reverse zones is the way to send it
to a router, not a route that never fires.
*/
special_use_zones :: proc(c: Special_Use_Config) -> [6]Special_Zone {
	return {
		{LOCALHOST_ZONE, true, "special_use.enabled answers localhost. here (RFC 6761)"},
		{"invalid.", true, "special_use.enabled answers invalid. here (RFC 6761)"},
		{ONION_ZONE, c.onion, "special_use.onion answers onion. here"},
		{"local.", c.local, "special_use.local answers local. here"},
		{"test.", c.test, "special_use.test answers test. here"},
		{HOME_ARPA_ZONE, c.home_arpa, "special_use.home_arpa answers home.arpa. here"},
	}
}

Config :: struct {
	log:         Log_Config,
	server:      Server_Config,
	listeners:   Listeners,
	upstream:    Upstream_Config,
	cache:       Cache_Config,
	blocking:    Blocking_Config,
	dnssec:      Dnssec_Config,
	cookies:     Cookie_Config,
	ddr:         DDR_Config,
	rebind:      Rebind_Config,
	metrics:     Metrics_Config,
	rewrites:    []Rewrite,
	special_use: Special_Use_Config,
}

// `server.max_connections` when the file does not say.
DEFAULT_MAX_CONNECTIONS :: 512

default_config :: proc() -> Config {
	c: Config
	c.log = Log_Config {
		level   = .Info,
		queries = false,
	}
	c.server = default_server()
	c.listeners = default_listeners()
	c.upstream = Upstream_Config {
		strategy     = .Failover,
		timeout      = 5 * time.Second,
		attempts     = 2,
		max_idle     = 8,
		idle_timeout = 30 * time.Second,
	}
	c.cache = default_cache()
	c.blocking = Blocking_Config {
		enabled     = true,
		response    = .NX_Domain,
		custom_ipv4 = {0, 0, 0, 0},
		block_ttl   = 60,
		refresh     = 24 * time.Hour,
		cache_dir   = "/var/cache/elodin",
	}
	c.dnssec = Dnssec_Config {
		enabled              = true,
		max_nsec3_iterations = 100,
		// Derived from `server.max_pending` at load; see the field.
		max_chain_walks      = 0,
		max_connection_walks = 0,
		// Zero takes `dnssec.DEFAULT_MAX_CACHED_ZONES`; see the field.
		max_cached_zones     = 0,
		trust_anchor_signaling = true,
	}
	c.cookies = Cookie_Config {
		enabled  = true,
		require  = false,
		upstream = true,
	}
	c.rebind = Rebind_Config {
		// Off, and with nothing exempt. See the type: the deployment this is
		// written for routinely and legitimately points a public name at a
		// private address - split horizon, a homelab whose public zone answers
		// with a LAN address - so on by default would break resolution for a
		// large share of its own operators on upgrade. It is one line to turn on.
		enabled        = false,
		allow_loopback = false,
	}
	c.special_use = default_special_use()
	c.metrics = Metrics_Config {
		enabled = false,
		address = "127.0.0.1",
		port    = 9153,
		path    = "/metrics",
	}
	return c
}

// The `server` section's defaults.
@(private)
default_server :: proc() -> Server_Config {
	return Server_Config {
		client_timeout             = 10 * time.Second,
		sandbox                    = .Basic,
		max_connections            = DEFAULT_MAX_CONNECTIONS,
		// Zero, and worked out from `max_connections` at load: an operator who
		// raises the table expects one client's share to move with it, and a
		// figure written here would stay at half of the default table for ever.
		max_connections_per_prefix = 0,
		// Zero, worked out at load from the memory this machine actually has.
		max_pending                = 0,
		// The local networks, and nothing else: a resolver that has not been
		// configured must not be an open one. See `DEFAULT_ALLOW_FROM`.
		allow_from                 = DEFAULT_ALLOW_FROM,
		// The DNS Flag Day 2020 figure. See the field, and the measurement in
		// bench/results/2026-08-06-edns-response-sizes.md.
		max_udp_response           = DEFAULT_MAX_UDP_RESPONSE,
		/*
		On by default, and generous.

		A resolver that answers anything from anywhere is an amplifier, and the
		default has to be a bound rather than an invitation to configure one.
		Five hundred responses a second to one /24 is far past what a household
		or an office behind one NAT asks for - the busiest of those is a few
		dozen - and far under what makes reflection worth an attacker's
		bandwidth. Every second query past it comes back truncated rather than
		dropped - up to the 62 a second those answers have a budget of their
		own for - so a client that really is that busy keeps resolving, over
		TCP.
		*/
		rate_limit                 = Rate_Limit_Config{enabled = true, responses_per_second = 500, slip = 2},
	}
}

// The `listeners` section's defaults.
@(private)
default_listeners :: proc() -> (l: Listeners) {
	l.udp = Listener {
		enabled        = true,
		address        = "0.0.0.0",
		port           = dns.DEFAULT_PORT,
		// Zero, and worked out from the machine at load, for the reason
		// `max_pending` is: one reader per usable CPU is a property of the
		// box rather than a number anybody wants to maintain, and a figure
		// written here would be one on every machine that installs this.
		readers        = 0,
		receive_buffer = DEFAULT_UDP_RECEIVE_BUFFER,
	}
	l.tcp = Listener {
		enabled = true,
		address = "0.0.0.0",
		port    = dns.DEFAULT_PORT,
	}
	l.dot = Listener {
		enabled = false,
		address = "0.0.0.0",
		port    = dns.DOT_DEFAULT_PORT,
	}
	l.doh = Listener {
		enabled           = false,
		address           = "0.0.0.0",
		port              = dns.DOH_DEFAULT_PORT,
		path              = "/dns-query",
		// On by default once DoH itself is: an iOS or macOS device points at this
		// resolver by installing the profile served here, and the file gives away
		// nothing the DoH URL does not already. Set it to "" to withhold it.
		mobileconfig_path = "/apple-doh.mobileconfig",
	}
	return l
}

// The `cache` section's defaults.
@(private)
default_cache :: proc() -> Cache_Config {
	return Cache_Config {
		enabled       = true,
		max_entries   = 10000,
		max_bytes     = cache.DEFAULT_MAX_BYTES,
		min_ttl       = 0,
		max_ttl       = cache.DEFAULT_MAX_TTL,
		negative_ttl  = 300,
		serve_stale   = false,
		// RFC 8767 section 5's recommended client response timer. It costs
		// nothing while `serve_stale` is off, which is the default.
		stale_timeout = 1800 * time.Millisecond,
		prefetch      = true,
		// BIND's eligibility figure (`prefetch 2 9`).
		prefetch_min_ttl = 9,
	}
}

// The `special_use` section's defaults.
@(private)
default_special_use :: proc() -> Special_Use_Config {
	return Special_Use_Config {
		enabled   = true,
		// On: an upstream that can answer a `.onion` name is a Tor-aware
		// resolver somebody stood up deliberately, and turning this off is how
		// they say so.
		onion     = true,
		// Off. See `Special_Use_Config`: these are reserved names that working
		// networks serve today, and answering them here would take a site's own
		// hostnames away on an upgrade.
		local     = false,
		test      = false,
		home_arpa = false,
		// On. See `Special_Use_Config`: a router that answers these has a route,
		// which wins, and everything else would fetch AS112's NXDOMAIN.
		private_reverse = true,
	}
}
