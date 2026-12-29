package server

import "core:crypto"
import "core:crypto/siphash"
import "core:encoding/endian"
import "core:mem"
import "core:net"
import "core:sync"
import "core:time"
import "elodin:config"
import "elodin:dns"
import "elodin:logx"
import "elodin:loop"
import "elodin:netx"
import "elodin:quote"

/*
DNS cookies, on the side facing the clients (RFC 7873, RFC 9018).

The transaction ID and a randomised source port give an off-path attacker about
32 bits to guess before it can pass a forged answer off as ours. A cookie adds
64 bits it cannot see at all: a client that has talked to us once holds a token
only this server could have produced, and an answer that comes back without it
is not from here.

The token is not stored. It is recomputed from the client's own cookie, its
address and a timestamp, keyed by a secret this process holds, so remembering
clients costs nothing and there is no table for a flood of them to fill. The
timestamp bounds how long a cookie stays usable if it does leak.

Cookies on the upstream side are a separate matter and are not done here; a
client's cookie is never forwarded - `upstream_query` carries none of the
client's options but `edns-key-tag` - since it belongs to the client and this server, and would
fail against anyone else's secret.
*/

// Defined with the setting it is read from, so `--check` and startup cannot
// disagree about what a usable secret looks like.
COOKIE_SECRET_LEN :: config.COOKIE_SECRET_LEN
// Version, three reserved bytes, a four-byte timestamp and an eight-byte hash.
COOKIE_SERVER_LEN :: 16
COOKIE_REPLY_LEN :: dns.COOKIE_CLIENT_LEN + COOKIE_SERVER_LEN
COOKIE_VERSION :: 1
// Where the server cookie's timestamp sits, past its version and reserved
// bytes, and the client and server cookie up to its hash, which the hash covers
// (RFC 9018 section 4).
COOKIE_TIME_AT :: dns.COOKIE_CLIENT_LEN + 4
COOKIE_HEAD_LEN :: COOKIE_TIME_AT + 4

// The longest client address a cookie is bound to: an IPv6 one.
COOKIE_IP_MAX :: size_of(net.IP6_Address)

/*
How far either side of now a timestamp may sit, in seconds (RFC 9018 section
4.3). An hour of history keeps a client that asks something once an hour from
paying for a fresh handshake every time; five minutes ahead covers the clock
skew between machines in an anycast set.
*/
COOKIE_MAX_AGE :: 3600
COOKIE_MAX_SKEW :: 300

/*
How long, in seconds, a cookie under the secret just rolled out of issue is
still accepted: RFC 7873 section 7.1's default, within its range of 1 to 300.
*/
COOKIE_ROLLOVER_GRACE :: 150

/*
How many secrets are held: the one issued and the ones before it while their
grace runs. A rollover writes the oldest, three behind the one in use, whose
grace ended a whole lifetime ago; reloads that change the secret retire one
each, and a fourth inside one grace ends the first's early.
*/
COOKIE_SECRET_SLOTS :: 4

Cookie_Secret :: struct {
	key:   [COOKIE_SECRET_LEN]u8,
	// Until when, in the cookies' own seconds, cookies under it are accepted
	// once it is no longer issued (RFC 7873 section 7.1); zero for the one
	// issued and for a slot never filled. Atomic.
	until: u32,
}

/*
The secrets themselves and their rollover, apart from the keeper so that a
reload which leaves `cookies.secret` alone shares them with the generation it
replaces: two copies would each roll on their own while both were answering.
*/
Cookie_Secrets :: struct {
	slots:     [COOKIE_SECRET_SLOTS]Cookie_Secret,
	// Counts the rollovers; the slot issued under is this modulo the slots.
	// Atomic.
	epoch:     u32,
	// When a drawn secret is next replaced; zero for a configured one, which
	// the operator rolls. On the boot clock, so a step of the wall clock
	// neither delays nor hastens it. Atomic.
	next_roll: loop.Moment,
	// Held by the thread replacing the secret. Atomic.
	rolling:   bool,
	/*
	Set by a reload that replaced these: the new generation's, which every
	keeper still holding these issues under from then on and checks as well, so
	a query a retiring generation answers after the grace here neither hands
	out a cookie the new generation refuses nor refuses one it issued. Not
	owned: a newer generation outlives an older one. Atomic.
	*/
	successor: ^Cookie_Secrets,
}

Cookie_Keeper :: struct {
	secrets:      ^Cookie_Secrets,
	// `cookies.previous_secret`: accepted, never issued.
	accepted:     [COOKIE_SECRET_LEN]u8,
	has_accepted: bool,
	// Answer a UDP query that cannot show a valid server cookie with BADCOOKIE
	// instead of an answer.
	require:      bool,
}

Cookie_Verdict :: enum u8 {
	// No COOKIE option, so none goes back either.
	Absent,
	// A COOKIE option of a length no client should have sent.
	Malformed,
	/*
	A COOKIE option from an address the hash cannot be taken over, so there is
	nothing to bind a cookie to and nothing to check one against.

	Kept apart from `Absent` because the client did send one. Both mean no
	cookie goes back, but only one of them means `require` has nothing to
	enforce, and folding them together would make that setting fail open on the
	single input it cannot verify.
	*/
	Unbindable,
	// A client cookie with nothing behind it, or one we cannot vouch for.
	Unproven,
	// Ours, for this address, and not yet stale.
	Valid,
}

Cookie_Request :: struct {
	verdict: Cookie_Verdict,
	client:  [dns.COOKIE_CLIENT_LEN]u8,
	// The client address, in the 4 or 16 bytes the hash is taken over.
	ip:      [COOKIE_IP_MAX]u8,
	ip_len:  int,
}

/*
Set the server's cookie keeper up, and its secrets unless it shares `prev`'s.

Returns false when a configured secret cannot be read, which is worth refusing
to start over: silently falling back to a random one would leave the members of
an anycast set handing out cookies none of the others would accept.
*/
start_cookies :: proc(
	l: ^Live,
	// The running keeper, on a reload.
	prev: ^Cookie_Keeper = nil,
	// Whether `cookies.secret` is what it was when `prev` was built. Its
	// secrets are then shared, so no client has to be issued a new cookie;
	// otherwise new ones are built with room for `take_over_cookie_secrets` to
	// carry `prev`'s in once the reload can no longer fail.
	keep := false,
) -> bool {
	if !l.cfg.cookies.enabled {
		return true
	}
	k := new(Cookie_Keeper)
	if k == nil {
		logx.errorf("cookies: no memory for the cookie keeper")
		return false
	}
	k.require = l.cfg.cookies.require
	if l.cfg.cookies.previous_secret != "" {
		if !config.parse_cookie_secret(l.cfg.cookies.previous_secret, &k.accepted) {
			logx.errorf("cookies.previous_secret must be %d hex characters", COOKIE_SECRET_LEN * 2)
			mem.zero_explicit(k, size_of(Cookie_Keeper))
			free(k)
			return false
		}
		k.has_accepted = true
	}

	if prev != nil && keep {
		k.secrets = prev.secrets
	} else {
		sec := new(Cookie_Secrets)
		if sec == nil {
			logx.errorf("cookies: no memory for the cookie secrets")
			mem.zero_explicit(k, size_of(Cookie_Keeper))
			free(k)
			return false
		}
		if prev != nil {
			sec.epoch = 1
		}
		issued := &sec.slots[sec.epoch]
		if l.cfg.cookies.secret != "" {
			if !config.parse_cookie_secret(l.cfg.cookies.secret, &issued.key) {
				logx.errorf("cookies.secret must be %d hex characters", COOKIE_SECRET_LEN * 2)
				mem.zero_explicit(sec, size_of(Cookie_Secrets))
				free(sec)
				mem.zero_explicit(k, size_of(Cookie_Keeper))
				free(k)
				return false
			}
		} else {
			crypto.rand_bytes(issued.key[:])
			sec.next_roll = cookie_roll_after(loop.moment_now())
		}
		k.secrets = sec
	}

	l.cookies = k
	logx.infof("cookies: enabled (require=%v)", k.require)
	return true
}

/*
Carry the secrets of the generation a reload replaces into the new one's, which
nothing can read yet, and stop the old ones rolling: the secret the old
generation issues under is accepted for `COOKIE_ROLLOVER_GRACE` from now, and
the ones before it for the rest of their own grace (RFC 7873 section 7.1).
Called once the reload can no longer fail, so a reload that is refused leaves
the running secrets rolling; their `successor` is set once the new generation
is current.

Stopped, because the old generation answers on until its queries drain, and a
secret it drew after this would be one the new generation never learns.
*/
take_over_cookie_secrets :: proc(sec, old: ^Cookie_Secrets) {
	for {
		if _, won := sync.atomic_compare_exchange_strong(&old.rolling, false, true); won {
			break
		}
		sync.cpu_relax()
	}
	sync.atomic_store(&old.next_roll, 0)
	epoch := sync.atomic_load(&old.epoch)
	// The new secrets issue from slot 1, so slot 0 is one back and the slots
	// below it wrap round to the top.
	for back in u32(0) ..< COOKIE_SECRET_SLOTS - 1 {
		sec.slots[(COOKIE_SECRET_SLOTS - back) % COOKIE_SECRET_SLOTS] = old.slots[(epoch - back) % COOKIE_SECRET_SLOTS]
	}
	sec.slots[0].until = cookie_now() + COOKIE_ROLLOVER_GRACE
	sync.atomic_store(&old.rolling, false)
}

// The moment a secret drawn at `at` is next replaced.
@(private)
cookie_roll_after :: proc(at: loop.Moment) -> loop.Moment {
	return loop.moment_add(at, time.Duration(dns.cookie_secret_lifetime()) * time.Second)
}

// Free the keeper. Its secrets are a part of their own; see `stop_cookie_secrets`.
stop_cookies :: proc(l: ^Live) {
	if l.cookies == nil {
		return
	}
	mem.zero_explicit(l.cookies, size_of(Cookie_Keeper))
	free(l.cookies)
	l.cookies = nil
}

// Free the keeper's secrets, ahead of `stop_cookies`.
stop_cookie_secrets :: proc(l: ^Live) {
	if l.cookies == nil || l.cookies.secrets == nil {
		return
	}
	mem.zero_explicit(l.cookies.secrets, size_of(Cookie_Secrets))
	free(l.cookies.secrets)
	l.cookies.secrets = nil
}

/*
Read the client's COOKIE option and decide what it is worth.

`client` is the peer's address as the listener wrote it, "host:port". The port
changes from one query to the next, so only the host goes into the hash.
*/
inspect_cookie :: proc(k: ^Cookie_Keeper, m: dns.Message, client: string) -> (req: Cookie_Request) {
	raw, found := dns.find_edns_option(m, .Cookie)
	if !found || k == nil {
		return {}
	}
	if len(raw) != dns.COOKIE_CLIENT_LEN && (len(raw) < dns.COOKIE_MIN_LEN || len(raw) > dns.COOKIE_MAX_LEN) {
		return Cookie_Request{verdict = .Malformed}
	}

	n, parsed := cookie_client_ip(client, req.ip[:])
	if !parsed {
		// Nothing to bind a cookie to, so there is no cookie to give - but the
		// client did send one, and `require` has to turn that away rather than
		// wave it through for want of an address to check it against.
		logx.debugf("cookies: %q is not an address a cookie can be bound to", quote.Quoted(client))
		return Cookie_Request{verdict = .Unbindable}
	}
	req.ip_len = n
	copy(req.client[:], raw[:dns.COOKIE_CLIENT_LEN])

	req.verdict = .Unproven
	if len(raw) > dns.COOKIE_CLIENT_LEN && verify_cookie(k, raw, req, cookie_now()) {
		req.verdict = .Valid
	}
	return req
}

/*
Whether a datagram carries a server cookie this server issued to its source
address, read off the wire ahead of any parse.

A valid one is proof that the sender received a datagram this server sent to
that address, so an answer to it is going to whoever asked and cannot be part of
a reflection attack. That is what the UDP read loop asks this for: a datagram
the datagram pool would refuse is charged to a pool of its own instead if it
proves its source. See `datagram_rate_check`.

Only a full 24-byte cookie can be valid, and everything short of the hash is
checked before the hash is taken, so a datagram with none costs an OPT walk and
one with a forged one costs a SipHash over at most 32 bytes for each secret it
could be under: the one issued, any still inside its grace, and
`cookies.previous_secret`. `handle_query`
reads the same option again through `inspect_cookie`, which is what decides what
the answer carries; this decides only which budget pays for it.
*/
cookie_proves_source :: proc(k: ^Cookie_Keeper, datagram: []u8, client: net.Endpoint) -> bool {
	if k == nil {
		return false
	}
	raw := dns.peek_edns_option(datagram, .Cookie) or_return
	req: Cookie_Request
	req.ip_len = cookie_address_bytes(client.address, req.ip[:]) or_return
	return verify_cookie(k, raw, req, cookie_now())
}

/*
Whether a query has to be turned away with BADCOOKIE before the name is looked
up at all.

Asked as "the client sent a cookie and it is not one of ours", rather than as a
list of the verdicts that fail. A verdict this server cannot vouch for is one it
should refuse, and enumerating them the other way round would let an address
the hash cannot be taken over walk straight past `require`.

Only UDP is checked; the stream transports already made the client prove it can
receive at the address it claims.
*/
cookie_must_be_refused :: proc(k: ^Cookie_Keeper, req: Cookie_Request, proto: Protocol) -> bool {
	if k == nil || !k.require || proto != .UDP {
		return false
	}
	return req.verdict != .Absent && req.verdict != .Valid
}

/*
The rcode for a query with no question, and whether it is a request for a server
cookie and nothing else.

RFC 7873 section 5.4 extends QUERY, on a server with cookies enabled, to a
message with an empty question section and a COOKIE option. It is answered with
no records and a valid server cookie - which `attach_cookie` adds as it does to
every answer - and NOERROR when the query held a client cookie alone or a valid
server cookie, BADCOOKIE when the server cookie it held is not one of ours. Both
are SHALLs, so the second is kept although BIND answers it NOERROR too.

Ahead of `cookies.require` and not subject to it, as in BIND: nothing is looked
up, so there is nothing for it to protect, and the answer is a header, an OPT
record and the cookie, no larger than the BADCOOKIE `require` would send.

Anything else without exactly one question stays FORMERR: a server with cookies
off and a client whose address no cookie can be bound to have none to give, and
a malformed cookie was refused before this was asked.
*/
cookie_priming_rcode :: proc(msg: dns.Message, req: Cookie_Request) -> (rcode: dns.Rcode, priming: bool) {
	if len(msg.question) != 0 || (req.verdict != .Unproven && req.verdict != .Valid) {
		return .Form_Err, false
	}
	// `.Unproven` is a client cookie alone as well as a server cookie that did
	// not check out, and only the second is BADCOOKIE.
	raw, _ := dns.find_edns_option(msg, .Cookie)
	if req.verdict == .Unproven && len(raw) > dns.COOKIE_CLIENT_LEN {
		return .Bad_Cookie, true
	}
	return .No_Error, true
}

/*
Put this server's cookie into an answer that is already encoded.

Every response to a client that sent a cookie carries a fresh one. RFC 9018
section 4.3 only asks for a new one once the old is half an hour old, but
minting one costs a single hash and it keeps the timestamp a client holds as
young as its last query.
*/
attach_cookie :: proc(
	k: ^Cookie_Keeper,
	wire: []u8,
	req: Cookie_Request,
	query: dns.Message,
	limit: int,
	advertise: u16,
	// What the request has taken out of its arena reading messages, for the
	// rebuild and the refit below. See `dns.REQUEST_DECODE_BUDGET`.
	spent: ^int,
	allocator: mem.Allocator,
) -> []u8 {
	// Named as the two verdicts that earn a cookie rather than the ones that do
	// not, so a verdict added later gets none until someone says otherwise.
	if k == nil || (req.verdict != .Unproven && req.verdict != .Valid) {
		return wire
	}
	cookie := make_cookie(k, req, cookie_now())
	/*
	`advertise` is whatever the answer is going out reporting, worked out once by
	the caller.

	Only a record minted here can be affected: `ensure_edns_option` passes this
	to `make_opt` for an answer from an upstream that dropped EDNS, and leaves an
	existing OPT record's class alone. On UDP that is the ceiling, and
	`handle_query` writes it again over the top a moment later, so the value is
	belt and braces there. On the stream transports nothing writes it again, and
	it is the client's own figure, the only one available on a transport where
	this server has no payload size to report.
	*/
	out, ok := dns.ensure_edns_option(wire, .Cookie, cookie[:], advertise, allocator, spent)
	if !ok {
		// Nothing to do but send the answer as it is; a client that gets no
		// cookie back reads it as a server that does not do them.
		return wire
	}
	/*
	An answer the cookie will not fit into is sent without one.

	The other way round - cut the answer so the cookie fits behind it - reads as
	the safer trade and is not. Twenty-eight bytes of option against a datagram
	already inside the client's buffer buys a client that is told to throw a
	complete answer away and ask again over TCP, which is where it would have
	got its cookie in any case: `cookies.require` gates UDP alone, so a retry
	there is never turned away for want of one.

	And it would not buy even that. The record the cookie goes into is itself
	what overflows, so there is nothing behind it to drop: setting TC for a
	record that then cannot be re-added hands the client a complete answer with
	TC set, no OPT record and no cookie - the outcome ruled out above as the
	wrong trade, arrived at by accident, plus a wasted round trip on top.

	So the cookie is abandoned and the answer goes as it stands, which is what
	`match_client_opt` does with an OPT record it cannot mint, for the same
	reason: an answer that fits is worth more to the client than the EDNS
	parameters it would have carried. What that costs a `cookies.require` client
	is the refresh on an answer this size and not its cookie - a client with
	none is turned away with BADCOOKIE and a fresh one long before it reaches an
	answer, and the one it holds is good for `COOKIE_MAX_AGE` of asking again.
	An answer that had to be truncated for its own size keeps the OPT record it
	arrived with, since `encode_message` keeps room for that behind a cut it is
	already making; what the client does not get there is the fresh cookie, and
	it is on its way to TCP for the answer anyway.

	Reached often, because an answer is packed against the client's own ceiling
	and not that less the upstream's options, so one whose slack would have been
	the length of an option list fills the datagram and the cookie is what will
	not fit. Only on
	an answer that had to be cut for that datagram - the room the options were
	holding came out of a record, and the record is what it goes back to - so
	what the client gains is a record it would not have been sent and what it
	gives up is the refresh on a cookie it already holds.

	Refitted rather than returned, so the ceiling is held by the one procedure
	that holds it whatever produced the answer. That is a no-op by
	construction and not by luck: `match_client_opt` fits every answer before
	this runs, and nothing here shortens one.
	*/
	if len(out) > limit {
		return fit_response(wire, limit, query, spent, allocator)
	}
	return out
}

@(private)
make_cookie :: proc(k: ^Cookie_Keeper, req: Cookie_Request, now: u32) -> (out: [COOKIE_REPLY_LEN]u8) {
	// A local copy because a parameter's array fields cannot be sliced: they are
	// not addressable. Not a defensive copy, and not one to tidy away.
	binding := req
	copy(out[:dns.COOKIE_CLIENT_LEN], binding.client[:])
	out[dns.COOKIE_CLIENT_LEN] = COOKIE_VERSION
	// The reserved bytes after the version go zeroed, as this version sends them.
	endian.unchecked_put_u32be(out[COOKIE_TIME_AT:], now)

	sec := latest_secrets(k.secrets)
	hash := cookie_hash(issuing_secret(sec, now, loop.moment_now()).key, out[:COOKIE_HEAD_LEN], binding.ip[:binding.ip_len])
	copy(out[COOKIE_HEAD_LEN:], hash[:])
	return out
}

/*
The secret cookies are issued under at `now` (the cookies' seconds) and `at`
(the boot clock), replacing a drawn one first when its lifetime is up. One
thread does the replacing; the others go on issuing under the secret in force
until it is done.
*/
@(private)
issuing_secret :: proc(sec: ^Cookie_Secrets, now: u32, at: loop.Moment) -> ^Cookie_Secret {
	due := sync.atomic_load(&sec.next_roll)
	if due != 0 && at >= due {
		if _, won := sync.atomic_compare_exchange_strong(&sec.rolling, false, true); won {
			if sync.atomic_load(&sec.next_roll) == due {
				epoch := sync.atomic_load(&sec.epoch)
				next := &sec.slots[(epoch + 1) % COOKIE_SECRET_SLOTS]
				// Out of the grace before the key changes under a reader.
				sync.atomic_store(&next.until, 0)
				crypto.rand_bytes(next.key[:])
				sync.atomic_store(&sec.slots[epoch % COOKIE_SECRET_SLOTS].until, now + COOKIE_ROLLOVER_GRACE)
				sync.atomic_store(&sec.epoch, epoch + 1)
				sync.atomic_store(&sec.next_roll, cookie_roll_after(at))
			}
			sync.atomic_store(&sec.rolling, false)
		}
	}
	return &sec.slots[sync.atomic_load(&sec.epoch) % COOKIE_SECRET_SLOTS]
}

@(private)
verify_cookie :: proc(k: ^Cookie_Keeper, raw: []u8, req: Cookie_Request, now: u32) -> bool {
	/*
	Exactly 24 bytes, or nothing is checked at all (RFC 9018 section 4.4). The
	length is what makes the hash input an injective function of its parts: a
	longer cookie from an IPv4 client could otherwise be hashed to the same 32
	bytes as a shorter one from an IPv6 client, and each would verify as the
	other.
	*/
	if len(raw) != COOKIE_REPLY_LEN {
		return false
	}
	if raw[dns.COOKIE_CLIENT_LEN] != COOKIE_VERSION {
		return false
	}
	ts := endian.unchecked_get_u32be(raw[COOKIE_TIME_AT:])
	// Serial arithmetic, so the window still works either side of 2106.
	age := i32(now - ts)
	if age > COOKIE_MAX_AGE || age < -COOKIE_MAX_SKEW {
		return false
	}
	// The reserved bytes go in as they arrived; another server in the set may
	// have set them, and this one is not the judge of that.
	binding := req // As in `make_cookie`: the parameter's arrays are not sliceable.
	ip := binding.ip[:binding.ip_len]
	for sec := k.secrets; sec != nil; sec = sync.atomic_load(&sec.successor) {
		if cookie_signed_under(sec, raw, ip, now) {
			return true
		}
	}
	return k.has_accepted && cookie_signed_by(k.accepted, raw, ip)
}

// The secrets `sec` hands issuing on to, `sec` itself until a reload has
// replaced them.
@(private)
latest_secrets :: proc(sec: ^Cookie_Secrets) -> ^Cookie_Secrets {
	sec := sec
	for next := sync.atomic_load(&sec.successor); next != nil; next = sync.atomic_load(&sec.successor) {
		sec = next
	}
	return sec
}

// Whether a cookie is signed by the secret `sec` issues under, or by one it
// retired that is still inside its grace.
@(private)
cookie_signed_under :: proc(sec: ^Cookie_Secrets, raw: []u8, ip: []u8, now: u32) -> bool {
	epoch := sync.atomic_load(&sec.epoch)
	if cookie_signed_by(sec.slots[epoch % COOKIE_SECRET_SLOTS].key, raw, ip) {
		return true
	}
	/*
	RFC 7873 section 7.1: a secret's cookies stay correct for a grace after it
	is replaced. Every slot back, for reloads that change the secret inside the
	grace of a rollover or of each other. Signed, so a reader whose `now` was
	taken a moment before the rollover's still finds it; bounded, so a clock
	stepped back by more than the skew cookies already allow does not stretch
	it.
	*/
	for back in u32(1) ..< COOKIE_SECRET_SLOTS {
		retired := &sec.slots[(epoch - back) % COOKIE_SECRET_SLOTS]
		until := sync.atomic_load(&retired.until)
		left := i32(until - now)
		if until != 0 && left >= 0 && left <= COOKIE_ROLLOVER_GRACE + COOKIE_MAX_SKEW && cookie_signed_by(retired.key, raw, ip) {
			return true
		}
	}
	return false
}

// Whether a 24-byte cookie's hash is the one `secret` gives it for `ip`.
@(private)
cookie_signed_by :: proc(secret: [COOKIE_SECRET_LEN]u8, raw: []u8, ip: []u8) -> bool {
	hash := cookie_hash(secret, raw[:COOKIE_HEAD_LEN], ip)
	return crypto.compare_constant_time(hash[:], raw[COOKIE_HEAD_LEN:]) == 1
}

/*
SipHash-2-4 over the client cookie, the server cookie's header and the client's
address, keyed by the server secret (RFC 9018 section 4.4). `head` is the first
`COOKIE_HEAD_LEN` bytes of the cookie: the client cookie, the version, the
reserved bytes and the timestamp.
*/
@(private)
cookie_hash :: proc(secret: [COOKIE_SECRET_LEN]u8, head: []u8, ip: []u8) -> (out: [siphash.DIGEST_SIZE]u8) {
	buf: [COOKIE_HEAD_LEN + COOKIE_IP_MAX]u8
	n := copy(buf[:], head)
	n += copy(buf[n:], ip)

	key := secret
	siphash.sum_bytes_to_buffer_2_4(buf[:n], key[:], out[:])
	return out
}

/*
The client's address as the bytes the hash covers.

Four for IPv4, sixteen for IPv6, which is also what fixes the length of the
hash input at 20 or 32 bytes.

`::ffff:a.b.c.d` is hashed as the sixteen bytes it arrived as, deliberately, and
this is the one place that answers the mapping question that way - `netx.unmap_bytes`
undoes it for the rate limiter and for loopback, and `config.address_bytes` for
the ACL. What is being decided here is only whether a cookie this server issued
came back from the address it was issued to, and a client returns to the socket
it was talking to, which reports its address the same way both times. Unmapping
would be harmless and would invalidate every cookie in flight at the upgrade, so
it is not worth doing for tidiness.
*/
@(private)
cookie_client_ip :: proc(client: string, out: []u8) -> (n: int, ok: bool) {
	endpoint := netx.parse_endpoint(client) or_return
	return cookie_address_bytes(endpoint.address, out)
}

/*
`cookie_client_ip` for an address the caller already holds, which is what the
UDP read loop has: the source as `recv_udp` reported it, before anything has
turned it into a string. The same bytes whichever way in, or a cookie issued on
one path would not verify on the other.
*/
@(private)
cookie_address_bytes :: proc(address: net.Address, out: []u8) -> (n: int, ok: bool) {
	if address == nil {
		return 0, false
	}
	bytes, v6 := netx.address_bytes(address)
	n = 16 if v6 else 4
	copy(out[:n], bytes[:n])
	return n, true
}

@(private)
cookie_now :: proc() -> u32 {
	return u32(time.time_to_unix(loop.now()))
}
