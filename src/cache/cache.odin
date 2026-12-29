package cache

import "base:runtime"
import "core:crypto"
import "core:crypto/siphash"
import "core:mem"
import "core:sync"
import "core:time"
import "elodin:dns"
import "elodin:loop"

/*
An LRU answer cache.

Entries hold the upstream response exactly as it arrived on the wire, together
with the byte offsets of every TTL field. Serving a hit is a copy plus a handful
of u32 writes, which keeps the original name compression intact and avoids a
decode/encode round trip on the hot path.
*/

Entry :: struct {
	/*
	How long each of the arrays that follow the entry is: one block on the heap
	holds the entry, its TTLs, their offsets, the key and the wire, in that
	order (issue #599). Read them through `ttls_of`, `offsets_of`, `key_of` and
	`wire_of`.

	One block, because each block costs a pointer and a size word and is
	rounded to 16 bytes, 32 at the least: on an A answer four more would be a
	third of what the entry takes. And lengths rather than slices, because a
	slice is 16 bytes and these fit in two. A key is at most `KEY_MAX` and a
	message at most `dns.MAX_MESSAGE`, which `put` checks, and there are fewer
	TTLs than bytes in the message.
	*/
	ttl_count:   u16,
	key_len:     u16,
	wire_len:    u16,
	/*
	On the moment clock, not the wall clock (issue #557): a TTL is a duration,
	and a step of the wall clock would otherwise expire the whole cache at once
	or serve every answer past its TTL for the length of the step.
	*/
	inserted:    loop.Moment,
	expires:     loop.Moment,
	/*
	When the first RRSIG in the message stops verifying, or zero for a message
	that carries none. Neither the entry nor its stale window outlives it: see
	`signatures_lapse` and `deadline`.

	A moment too: what the expiration leaves is read off the wall clock once, at
	insert, and held as a duration from then on - the TTL RFC 4035 section 5.3.3
	has a validator set, "the difference of the RRSIG RR's Signature Expiration
	time and the current time" at the time it accepts the RRset.
	*/
	signed_until: loop.Moment,
	/*
	What the caller had decided about this answer when it stored it, in whatever
	numbering the caller keeps - see `put` and `get`. Zero for a caller that does
	not keep one, which reads as "decided under nothing you would recognise" and
	so is never mistaken for current.
	*/
	checked:     u64,
	/*
	Which entry this is, counted up once per insert and never reused.

	`note_checked` writes to an entry a caller read some microseconds earlier, and
	between the two the key may have been replaced by another query's answer.
	Without something to tell the two apart, that write would put one answer's
	verdict on another answer's bytes - and if the replacement was stored under
	older rules than the writer's, the entry would then be trusted under rules
	nothing had matched it against.
	*/
	serial:      u64,
	/*
	Whether the answer section redirects anywhere: it holds a CNAME. A DNAME
	always arrives with one, so is not looked for separately - see `redirects`.

	Noted at insert, where the message is decoded anyway, so that a caller whose
	interest is in where an answer leads can be told on the way out that there is
	nowhere for this one to lead. Nearly every entry is an address and answers
	that question with no work at all; the ones that do redirect are the only ones
	worth decoding again. The cache makes nothing of it itself.
	*/
	redirects:   bool,
	/*
	The entry is a refusal this server reached - a `Bogus` verdict, or a reply
	whose names ran past `dns.NAME_BUDGET` - and not an answer it was given: the
	bytes are its own SERVFAIL, and what they say is that the question could not
	be answered rather than what the answer is.

	Nothing here has to tell a caller so, because a refusal is stored under a key
	of its own (`make_key`'s `kind`) and is looked up only by a caller that came
	for one. What this is read for is the entry's own lifetime: `put` gives
	it `BOGUS_TTL` rather than anything the message carried, and `deadline`
	refuses it the stale window an answer gets.
	*/
	bogus:       bool,
	/*
	What the caller decided when it last looked, under the number in `checked`.

	An answer refused at the last walk is refused on the next hit too, until the
	caller's number moves and the walk is owed again. Without this the refusal
	would have to be re-derived every time - the entry cannot be stamped as
	checked, because a stamp says "serve it", so the walk would come round on
	every hit for as long as the entry lived. Dropping the entry instead trades
	that for an upstream query per client query, which is the more expensive half
	of the same choice.

	Meaningless while `recheck` is set; the caller is being asked to decide again
	and this is what it decided last time.

	A byte in whatever numbering the caller keeps, as `checked` is a number in
	whatever numbering the caller keeps. Zero is "nothing was decided", which is
	what an entry nobody has walked reads as.
	*/
	refused:     u8,
	/*
	An RFC 8914 extended error the answer goes out with, or zero.

	Kept beside the bytes rather than in them because the OPT record in a
	stored answer is the upstream's and is emptied on the way out, which is
	what keeps an upstream's options from reaching a client. A code this
	server chose about the answer - that it was served insecure because a
	zone's NSEC3 iteration count is past the ceiling - is ours, and a hit
	has to say it as the answer that filled the entry did.
	*/
	ede:         u16,
	/*
	A hit near expiry has already been handed this entry's prefetch; see
	`claim_prefetch`.

	One per entry, never reset: the answer a refresh brings back is a new entry
	with a flag of its own - unless it ends no later than this one, when `put`
	hands it this one's. What this holds off is the refresh that failed. The
	entry it left behind is still inside its window, and without the flag every
	hit until it expires would start another refresh - an upstream query per
	client query, against an upstream that is already failing.
	*/
	prefetched:  bool,
	prev, next:  ^Entry,
}

/*
What `get` found, beside the bytes themselves.

Returned as one value rather than three so that the shape of a hit can grow
without every caller having to spell out the parts it does not use.
*/
Hit :: struct {
	// The entry had expired and `serve_stale` kept it. See `get`.
	stale:   bool,
	/*
	The answer redirects somewhere, and the number it was stored with is not the
	one the caller looked it up with - so whatever the caller decided about where
	it leads, it decided under rules it now says have changed. An answer with
	nowhere to lead never sets this, whatever the numbers say: there is nothing
	for the caller to look at again.
	*/
	recheck: bool,
	/*
	What the caller decided about these bytes last time, when `recheck` is clear.

	Read it only then: with `recheck` set the verdict is out of date by
	definition, which is what `recheck` says.
	*/
	refused: u8,
	// The entry's extended error; see `Entry.ede`.
	ede:     u16,
	// Which entry the bytes came out of, for `note_checked`.
	serial:   u64,
	// The entry is near its expiry and this caller is the one to refresh it.
	// See `claim_prefetch`.
	prefetch: bool,
	// The entry's `signed_until`. A caller that holds a stale hit while it
	// waits on an upstream reads it again before serving it, since the wait can
	// outlast the signature.
	signed_until: loop.Moment,
	// How long the entry is, which a copy `get` cut to `fit` is shorter than.
	wire_len:     int,
}

Stats :: struct {
	hits:              u64,
	misses:            u64,
	/*
	Stale answers that reached a client, which only the caller knows about.

	`get` lends an expired entry out without knowing whether it will be used -
	the resolver asks an upstream first and serves what it was lent only if that
	fails - so the count is made there, through `note_stale_served`, once there
	is something to count.
	*/
	stale:             u64,
	inserts:           u64,
	evictions:         u64,
	// Answers `get` handed over that the caller then refused; see `note_withheld`.
	withheld:          u64,
	// Refreshes started ahead of an entry's expiry, and those of them that left
	// the entry as it was. Counted by the caller, which is what runs them; see
	// `note_prefetch`.
	prefetches:        u64,
	prefetch_failures: u64,
}

/*
One lock's worth of the cache: its own table, its own LRU list, and its own
share of the limits (issue #582).

Every lookup takes a lock, and a lock every loop thread takes moves its line
between cores on every query, so it lowers the total rate as threads are
added. A key always lands in the same shard (`shard_for`), and two lookups in
different shards share no line - which is what the alignment is for.

The limits are split, not shared, which is Unbound's slabhash (`msg-cache-slabs`,
each slab given `maxmem / slabs`): a shard evicts only its own least recently
used entry, and needs no word with the others to do it. The shares add up to
exactly `max_entries` and `max_bytes` (`split`), so the bound an operator set is
still the bound on the whole. What the split gives up is a single LRU order:
the entry evicted is the oldest of its shard, not of the cache. The shard is
picked by a keyed hash, so a flood of names lands evenly and the shards fill
together; nobody outside can aim names at one shard to empty it faster than
the flood empties the whole cache.

`max_entries` and `max_bytes` are written with every shard locked, by
`reconfigure`, and read under this shard's lock.
*/
Shard :: struct #align(64) {
	mu:          sync.Mutex,
	entries:     map[string]^Entry,
	head, tail:  ^Entry,
	max_entries: int,
	max_bytes:   int,
	// What the entries currently hold, by `entry_bytes`.
	bytes:       int,
	/*
	Last number handed to an entry here; see `Entry.serial`. Never reset, so an
	entry's identity under a key is not reused within the life of the process:
	a key lands in one shard at a time, a serial is only ever compared under
	its key, and `reshard` starts every shard past the highest number any of
	them handed out. Per shard rather than per cache so that a store bumps no
	line the other shards' lookups read.
	*/
	serials:     u64,
	// This shard's part of `Stats`; `stats` adds them up.
	hits:        u64,
	misses:      u64,
	inserts:     u64,
	evictions:   u64,
}

Cache :: struct {
	/*
	Every shard there can be, of which the first `1 << shard_bits` are in use
	(see `shard_count`) and the rest are empty. All of them, so that a reload
	that changes how many are in use moves entries and never the shards: a
	lookup on its way to a lock is never left holding one that has been freed.
	*/
	shards:       [MAX_SHARDS]Shard,
	/*
	log2 of the number of shards in use, for `shard_for`. Written by `reshard`
	with every shard locked, and read again by `lock_shard` once it holds one,
	so a lookup that raced a reload knows it locked the wrong shard.
	*/
	shard_bits:   uint,
	// Keys `shard_for`'s hash.
	seed:         [16]u8,
	/*
	The whole cache's limits, as configured; each shard holds its share. The
	TTLs and flags below are written by `reconfigure` with every shard locked,
	so a reader holding any one shard's lock sees them settled.
	*/
	max_entries:  int,
	max_bytes:    int,
	min_ttl:      u32,
	max_ttl:      u32,
	negative_ttl: u32,
	serve_stale:  bool,
	// See `claim_prefetch`.
	prefetch:     bool,
	prefetch_min: time.Duration,
	allocator:    mem.Allocator,
	// The counters only callers bump, atomically and outside any shard; the
	// rest of `Stats` is the shards'.
	stale, withheld, prefetches, prefetch_failures: u64,
	// Which cache this is, never reused within the process; see `identity`.
	id:           u64,
}

// The last number `make_cache` handed out.
@(private)
caches_made: u64

// TTL handed out with a stale answer so the client comes back soon.
STALE_TTL :: 30

/*
How long past its expiry an entry is kept when `serve_stale` is on.

Expired data is worth keeping for the outage it is there to cover and not much
longer. An address that changed months ago is not a better answer than SERVFAIL,
and without a bound the last copy of every name ever looked up would sit here
for the life of the process waiting for an upstream to have a bad minute. RFC
8767 section 5 asks for such a cap and puts it in the region of one to three
days; a day is the short end of that, which suits a forwarder whose entries are
somebody else's to begin with.

Deliberately not a configuration key. What an operator turns on is
`cache.serve_stale`, and the useful answer to "how long" is a property of what
stale data is for rather than of a deployment - so the setting stays one
question rather than two, and this is the answer to the second.
*/
MAX_STALE :: 24 * time.Hour

/*
How long a failed DNSSEC verdict is remembered, and a reply refused for names
past `dns.NAME_BUDGET`. See `Entry.bogus`.

Without it, a question whose answer does not validate costs an upstream exchange
every time anybody asks it - a name with a broken signature is then the cheapest
thing on the Internet to make this server do work for, and every one of those
queries is also a line in the log. RFC 4035 section 4.7 allows a bogus answer to
be cached with a short TTL for exactly that reason; Unbound does it under
`val-bogus-ttl`, sixty seconds by default, and BIND caches the SERVFAIL itself
under `servfail-ttl`.

Short, because a verdict is not an answer. What produces most of them is an
operator midway through a key rollover, and the resolver has to notice that the
zone is working again within a minute rather than within the day `max_ttl`
allows. A minute is also what makes the memory worth having: at any query rate
worth defending against, it is the difference between one upstream exchange and
hundreds of thousands.

Deliberately not a configuration key, for the reason `MAX_STALE` is not: it is a
property of what a verdict is good for rather than of a deployment, and an
operator who does not want it cached at all turns the cache off.
*/
BOGUS_TTL :: 60

/*
What the cache may hold when the operator has not said.

A count on its own is not a bound on memory. An entry holds the response as it
arrived - up to 64 KiB, since a query over TCP, DoT or DoH is answered with the
whole message rather than a 512-byte UDP one - plus an offset and a TTL for
every record in it, six bytes against the eleven of the smallest record, so a
response packed with minimal records costs about half its wire size again. Ten
thousand of those is on the order of 1 GB for a setting that reads like a
modest cache, and an attacker serving maximal answers from a zone it controls
needs only distinct names to walk elodin there.
The end of that is the resolver being killed for the memory it took, which on a
box where elodin is the system resolver takes name resolution with it.

64 MiB is far above what a working set of ordinary answers needs - the default
ten thousand entries take a few megabytes in practice, table included - and far
below what the count alone would allow.
*/
DEFAULT_MAX_BYTES :: 64 * 1024 * 1024

// The longest any entry lives when `Options.max_ttl` is zero: a day.
DEFAULT_MAX_TTL :: 86400

Options :: struct {
	max_entries:  int,
	max_bytes:    int,
	min_ttl:      u32,
	max_ttl:      u32,
	negative_ttl: u32,
	serve_stale:  bool,
	/*
	Hand a hit near expiry the refresh of its entry, and the shortest lifetime,
	in seconds, an entry has to have been stored with to be given one. See
	`claim_prefetch`.
	*/
	prefetch:         bool,
	prefetch_min_ttl: u32,
}

/*
How many shards a cache gets, and the least each one is given.

The most a 64-byte line per shard is worth: past the number of loop threads a
box like this runs, more shards only fragment the budget. Unbound's default is
four slabs; a power of two either way, so a hash picks one with a shift.
*/
MAX_SHARDS :: 16
/*
A shard is only worth having if its share is a working cache on its own, so a
small cache stays one shard and keeps one LRU order, which is all its size
needs. A few hundred entries keep a shard's eviction close to the whole
cache's, and the default ten thousand still comes to sixteen shards; a
megabyte holds the largest entry a response can make (64 KiB of wire plus its
offsets and TTLs) several times over, so the split never refuses an answer the
whole budget would have taken. A reload counts the shards again (`reshard`),
so no share falls below either floor.
*/
MIN_SHARD_ENTRIES :: 256
MIN_SHARD_BYTES :: 1024 * 1024

// The largest power of two up to `MAX_SHARDS` that leaves every shard its
// minimum share of both limits.
@(private)
shard_count :: proc(max_entries, max_bytes: int) -> int {
	n := MAX_SHARDS
	for n > 1 && (max_entries / n < MIN_SHARD_ENTRIES || max_bytes / n < MIN_SHARD_BYTES) {
		n /= 2
	}
	return n
}

// A cache with `opts`, on `allocator`; nil when it does not fit.
make_cache :: proc(opts: Options, allocator := context.allocator) -> ^Cache {
	c, err := new(Cache, allocator)
	if err != nil {
		return nil
	}
	c.allocator = allocator
	c.id = sync.atomic_add(&caches_made, 1) + 1
	crypto.rand_bytes(c.seed[:])
	for &s in c.shards {
		/*
		Not reserved at `max_entries`: a slot is 32 bytes, so a count raised
		until `max_bytes` binds - a million is 32 MiB of table - would be paid
		for in full at startup whether the cache ever filled. It grows in steps
		as entries arrive and is charged to the budget as it does - see
		`table_bytes`. Not made at all until the first insert, so an empty
		cache of sixteen shards holds no tables.
		*/
		s.entries.allocator = allocator
	}
	apply_options(c, opts)
	return c
}

// How many shards are in use.
@(private)
shards_in_use :: proc(c: ^Cache) -> int {
	return 1 << sync.atomic_load(&c.shard_bits)
}

/*
The shard `key` lives in. The hash is SipHash keyed with `Cache.seed`, which is
random per cache, so which names share a shard is not something a client can
work out and aim at; a seeded fast hash such as XXH3 makes no such promise.
*/
@(private)
shard_for :: proc(c: ^Cache, key: string, bits: uint) -> ^Shard {
	if bits == 0 {
		return &c.shards[0]
	}
	h := siphash.sum_bytes_2_4(transmute([]u8)key, c.seed[:])
	return &c.shards[h >> (64 - bits)]
}

/*
Lock the shard `key` lives in and return it.

The number of shards can change under a lookup that has not yet got its lock
(`reshard`), and the shard it hashed to is then not where the key lives. A
reshard holds every lock while it changes the number, so once this holds one
and reads the same number again, the number stays until it lets go. A lookup
that raced a reload goes round once more; every other one reads a line nobody
writes, twice.
*/
@(private)
lock_shard :: proc(c: ^Cache, key: string) -> ^Shard {
	for {
		bits := sync.atomic_load(&c.shard_bits)
		s := shard_for(c, key, bits)
		sync.mutex_lock(&s.mu)
		if sync.atomic_load(&c.shard_bits) == bits {
			return s
		}
		sync.mutex_unlock(&s.mu)
	}
}

/*
Shard `i`'s part of `total` across `n`: the floor, and one more for the first
`total % n`, so the parts add up to exactly `total`. `shard_count` keeps every
part at or above its floor.
*/
@(private)
split :: proc(total, n, i: int) -> int {
	return total / n + (1 if i < total % n else 0)
}

@(private)
lock_all :: proc(c: ^Cache) {
	// Always in index order, and only here: no other path holds two at once.
	for &s in c.shards {
		sync.mutex_lock(&s.mu)
	}
}

@(private)
unlock_all :: proc(c: ^Cache) {
	for &s in c.shards {
		sync.mutex_unlock(&s.mu)
	}
}

/*
Which cache `c` is, or 0 for none: a number no other cache in this process has
had or will have. For a caller holding on to something about one cache across a
point where it may have been destroyed and another made, which an address
cannot tell apart - the allocator may hand the new one the old one's memory.
*/
identity :: proc(c: ^Cache) -> u64 {
	return c.id if c != nil else 0
}

/*
Take new limits and lifetimes in place, keeping what is stored.

A configuration reload that changes the `cache` section lands here rather than
on a new cache, so the answers already held survive it. Smaller limits evict
down to themselves now rather than at the next insert, which on a quiet server
could be a while. A lifetime applies to answers stored from here on: the ones
already held keep the one they were stored with, and the caller that needs them
judged afresh moves its policy number instead (see `make_key`).
*/
reconfigure :: proc(c: ^Cache, opts: Options) {
	if c == nil {
		return
	}
	lock_all(c)
	defer unlock_all(c)
	apply_options(c, opts)
	for &s in c.shards {
		evict_over_limits(c, &s)
		shrink_table(&s)
	}
}

/*
Every shard is locked, or none is shared yet.

The shards are counted again from the new limits, and the entries moved if the
count changed: a count kept from larger limits would split smaller ones below
the floors `shard_count` holds every share to, and refuse answers the whole
budget has room for.
*/
@(private)
apply_options :: proc(c: ^Cache, opts: Options) {
	c.max_entries = max(opts.max_entries, 1)
	sync.atomic_store(&c.max_bytes, opts.max_bytes if opts.max_bytes > 0 else DEFAULT_MAX_BYTES)
	n := shard_count(c.max_entries, c.max_bytes)
	// The shares first: `reshard` evicts against them as it moves entries.
	for &s, i in c.shards {
		s.max_entries = split(c.max_entries, n, i) if i < n else 0
		s.max_bytes = split(c.max_bytes, n, i) if i < n else 0
	}
	if n != shards_in_use(c) {
		reshard(c, n)
	}
	// The three lifetimes and the byte budget atomically: `put` reads them
	// before it takes a lock, and `ttl_ceiling` without one.
	sync.atomic_store(&c.min_ttl, opts.min_ttl)
	sync.atomic_store(&c.max_ttl, opts.max_ttl if opts.max_ttl > 0 else DEFAULT_MAX_TTL)
	sync.atomic_store(&c.negative_ttl, opts.negative_ttl)
	c.serve_stale = opts.serve_stale
	c.prefetch = opts.prefetch
	c.prefetch_min = time.Duration(opts.prefetch_min_ttl) * time.Second
}

/*
Spread the entries over `n` shards. Every shard is locked.

A reload's work, under every lock, as the eviction and table shrink beside it
already are: a pass over the entries and an insert each. Taken from the old
shards' tails in turn, a step at a time, so each new shard's list keeps the
order every old one had and interleaves them, which is as close to one LRU
order as the shards ever kept.

Each shard evicts against its new share as entries arrive, oldest first, so it
ends holding the most recently used of what it was sent, and no table grows
past what the new limits hold: a reload from a million entries to three
hundred never indexes the million in one shard on the way down. The old
tables go first, emptied, for the same reason, and so that a table sized for
the old limits is not charged against the new ones.
*/
@(private)
reshard :: proc(c: ^Cache, n: int) {
	old := shards_in_use(c)
	cursors: [MAX_SHARDS]^Entry
	serials: u64
	for i in 0 ..< old {
		s := &c.shards[i]
		cursors[i] = s.tail
		serials = max(serials, s.serials)
		// The entries stay where they are in memory; only the indexes go,
		// tables and all.
		clear(&s.entries)
		shrink_table(s)
		s.head, s.tail = nil, nil
		s.bytes = 0
	}
	bits: uint
	for n > 1 << bits {
		bits += 1
	}
	sync.atomic_store(&c.shard_bits, bits)
	for moved := true; moved; {
		moved = false
		for i in 0 ..< old {
			e := cursors[i]
			if e == nil {
				continue
			}
			cursors[i] = e.prev
			to := shard_for(c, key_of(e), bits)
			to.entries[key_of(e)] = e
			push_front(to, e)
			to.bytes += entry_bytes(e)
			evict_over_limits(c, to)
			moved = true
		}
	}
	for &s in c.shards {
		s.serials = serials
		shrink_table(&s)
	}
}

destroy :: proc(c: ^Cache) {
	if c == nil {
		return
	}
	for &s in c.shards {
		for _, e in s.entries {
			free_entry(c, e)
		}
		delete(s.entries)
	}
	free(c, c.allocator)
}

// What an entry under a `make_key` key is: the answer to its question, or a
// refusal of one this server reached and remembers for `BOGUS_TTL` (`Entry.bogus`).
Key_Kind :: enum u8 {
	Answer,
	// A `Bogus` verdict; see `server.remember_bogus_verdict`.
	Bogus,
	// A reply whose names run past `dns.NAME_BUDGET`; see `server.refuse_over_budget`.
	Over_Budget,
}

// Longest key `make_key` builds: a presentation name plus `KEY_TAIL`.
KEY_MAX :: dns.MAX_NAME_PRESENTATION + KEY_TAIL
// What follows the name in a key: type, class, the three flags and the policy number.
KEY_TAIL :: 15

// How many bytes `make_key` writes for `name`, so a caller can hand it a buffer
// of exactly that.
key_size :: proc(name: string) -> int {
	return min(len(name), KEY_MAX - KEY_TAIL) + KEY_TAIL
}

/*
Build a lookup key for a question.

`dnssec_ok` is part of the key because a resolver may return a different answer
set depending on the DO bit, and serving one to the other would be wrong.

`checking_disabled` is part of it for a sharper reason: a client that sets CD
gets whatever the upstream said, validated or not, and that answer must never
come back out of the cache for a client that asked us to check.

Whether the query carried an OPT record at all is deliberately not part of it,
because `server.upstream_query` puts an OPT record on every forwarded query
whatever the client sent, so the reply has one. Keying on it would double the
entries for every name a mixed client population asks about to no end: whether a
client is handed an OPT record is decided per request on the way out, by
`server.match_client_opt`, and what is stored here is an answer either kind of
client can be served from.

`kind` is the one thing in here that is not part of the question. It says the
entry is a refusal this server reached rather than an answer to it, and each
kind is a key of its own for a reason the caller could not get any other way: an
entry replaces what is under its key, so a refusal sharing the answer's key would
throw away the expired answer `serve_stale` is holding for that name - and the
two are wanted at once. The refusal is what the next minute of queries is
answered with; the expired answer is what covers the upstream being down after
that minute runs out. See `Key_Kind`.

`policy` is not part of the question either. It is the caller's number for the
rules an answer was judged by before it was stored - which upstream asked,
whether it was validated, whether rebind protection looked at it - and an entry
stored under one number is never found under another. A configuration reload
that changes those rules moves the number, and the answers judged under the old
ones stop being served at once, including one a request still in flight under
the old rules stores after the reload. See `server.Live.policy`.
*/
make_key :: proc(
	buf: []u8,
	name: string,
	type: dns.Type,
	class: dns.Class,
	dnssec_ok: bool,
	checking_disabled := false,
	kind := Key_Kind.Answer,
	policy: u64 = 0,
) -> string {
	folded, _ := dns.fold_into(name[:min(len(name), len(buf) - KEY_TAIL)], buf) // fits: sliced to the buffer
	n := len(folded)
	buf[n] = u8(u16(type) >> 8)
	buf[n + 1] = u8(u16(type))
	buf[n + 2] = u8(u16(class) >> 8)
	buf[n + 3] = u8(u16(class))
	buf[n + 4] = 1 if dnssec_ok else 0
	buf[n + 5] = 1 if checking_disabled else 0
	buf[n + 6] = u8(kind)
	for i in 0 ..< 8 {
		buf[n + 7 + i] = u8(policy >> uint(56 - 8 * i))
	}
	return string(buf[:n + KEY_TAIL])
}

/*
Look a response up.

On a hit the returned bytes, unless `copy_stale` or `copy_refused` withheld
them (below), are a fresh copy owned by `allocator`, with TTLs
already counted down and the transaction ID left at whatever the cached message
had; callers set the ID and re-case the question themselves.

`hit.stale` says the entry had expired and `serve_stale` kept it. Those bytes are
not an answer to send on sight: RFC 8767 section 5 has the refresh attempted
first and expired data used only once that attempt has failed, which is also
what the setting promises the operator - an answer from an expired entry if the
upstream is down. The caller carries on as it would for a miss, asks again for
the bytes once that has failed, and calls `note_stale_served` if it serves them.

`checked_against` is the caller's number for whatever it decides about answers
before storing them - see `put`. An entry stored under a different one, and with
somewhere to redirect to, comes back as `hit.recheck`: the cache is not saying
the answer is wrong, only that nothing has looked at it under the rules the
caller says are current. A caller with no such notion leaves this at zero, gets
`recheck` on nothing it stored at zero as well, and pays nothing for the
mechanism.

`probe` is a lookup that is not the query's own, and it is counted in neither
direction. The one caller is the refusal a question was answered with
(`make_key`'s `kind`), which is looked for only once the answer cache has
already been asked and has already counted what it found - so counting this too
would put two lookups in `elodin_cache_misses_total` for one query and take the
identity an operator reads these numbers by, that hits and misses are what the
queries came to, away from them. What a refusal costs shows as `bogus=` or
`failed=` and in the query log, which is where a refusal belongs; nothing about it is an answer
this cache served.

`prefetch` is the caller saying it will refresh the entry if told to, and it is
what `hit.prefetch` is claimed with - see `claim_prefetch`. A caller that would
not act on it leaves it off, since the claim is the entry's one chance.

`copy_stale` and `copy_refused` say which hits the caller will not read the
bytes of: an expired entry it forwards past and reads only if the upstream
fails, and an entry whose recorded refusal is current (`refused` set, no
`recheck`) that it refuses from the flags alone, expired or not. Either comes
back found, with `hit` filled in and `wire` nil. The copy is up to 64 KB taken
under the shard's lock, so a lookup that throws it away costs every other
lookup in that shard the wait.

`fit` is the most bytes the answer can go out in, or zero for no bound. An
entry larger than that is copied as `dns.cut_to_fit` cuts it, so a hit costs
what can reach the client rather than what the entry holds (issue #797): the
records left out could not be sent, or are additional data the answer may go
without. Not for a `hit.recheck`, whose caller reads
the whole answer against the rules.
*/
get :: proc(
	c: ^Cache,
	key: string,
	allocator := context.allocator,
	checked_against: u64 = 0,
	probe := false,
	prefetch := false,
	copy_stale := true,
	copy_refused := true,
	fit := 0,
) -> (
	wire: []u8,
	hit: Hit,
	ok: bool,
) {
	if c == nil {
		return nil, {}, false
	}
	s := lock_shard(c, key)
	defer sync.mutex_unlock(&s.mu)

	e, found := s.entries[key]
	if !found {
		if !probe {
			s.misses += 1
		}
		return nil, {}, false
	}

	now := loop.moment_now()
	if now > deadline(c, e) {
		remove_entry(c, s, e)
		if !probe {
			s.misses += 1
		}
		return nil, {}, false
	}

	hit.serial = e.serial
	hit.recheck = e.redirects && e.checked != checked_against
	hit.refused = e.refused
	hit.ede = e.ede
	hit.signed_until = e.signed_until
	hit.wire_len = int(e.wire_len)

	stale := now > e.expires
	copies := (copy_stale || !stale) && (copy_refused || hit.recheck || e.refused == 0)
	elapsed := u32(max(0, time.duration_seconds(time.Duration(now - e.inserted))))
	out: []u8
	offsets, ttls := offsets_of(e), ttls_of(e)
	kept := int(e.wire_len)
	if copies && fit > 0 && !hit.recheck && kept > fit {
		out, kept = dns.cut_to_fit(wire_of(e), fit, allocator)
	}
	if copies && kept < int(e.wire_len) {
		// The TTLs past the cut are not in `out`, and its OPT record is.
		n := 0
		for n < len(offsets) && int(offsets[n]) < kept {
			n += 1
		}
		offsets, ttls = offsets[:n], ttls[:n]
	} else if copies {
		/*
		A copy that cannot be had is a miss: the query goes on to an upstream.
		Found with no bytes would read as a hit the caller asked not to have
		copied, and the stale branch below would write TTLs into nothing.
		*/
		alloc_err: mem.Allocator_Error
		out, alloc_err = make([]u8, e.wire_len, allocator)
		if alloc_err != nil {
			if !probe {
				s.misses += 1
			}
			return nil, {}, false
		}
		copy(out, wire_of(e))
	}

	if stale {
		// A stale answer goes out with a short fixed TTL rather than a
		// counted-down one, which would already have reached zero. Bounded by
		// `max_ttl` like everything else this cache hands out: an operator who
		// set a ceiling below thirty seconds meant it, and the fixed figure is
		// there to bring the client back soon rather than to be a floor.
		stale_ttl := min(u32(STALE_TTL), c.max_ttl)
		// And no longer than its signatures have left: `deadline` keeps the
		// stale window inside them, and the figure a copy carries stays there
		// too (RFC 4034 section 3.1.5).
		stale_ttl = min(stale_ttl, signature_left(e.signed_until, now))
		if copies {
			for off in offsets {
				dns.write_ttl_at(out, int(off), stale_ttl)
			}
		}
		/*
		A miss, because that is what it is to the caller: the lookup was not
		answered here, and the query goes on to an upstream exactly as an
		unknown name would. Counting it a hit would put it in
		`elodin_cache_hits_total`, whose help text says the lookups it counts
		were answered from the cache, while the same query is counted forwarded
		one package away.
		*/
		if !probe {
			s.misses += 1
		}
		hit.stale = true
	} else {
		// `min_ttl` floors what records claim, not what their signatures allow
		// (RFC 4034 section 3.1.5): no copy is told to hold one past it.
		if copies {
			dns.patch_ttls(out, offsets, ttls, elapsed, min(c.min_ttl, signature_left(e.signed_until, now)))
		}
		if !probe {
			s.hits += 1
		}
		hit.prefetch = prefetch && claim_prefetch(c, e, now)
	}

	// An expired entry moves to the front along with the fresh ones. Something
	// is asking for this name, so it is the last thing to drop when the cache
	// has to make room - and if the upstream for it is down, it is also the only
	// answer for that name there is.
	move_to_front(s, e)
	return out, hit, true
}

/*
Does the answer section send the client somewhere else? See `Entry.redirects`.

A CNAME and nothing else. A DNAME redirects too, in the sense that matters to a
client, but the caller's walk follows the CNAME that RFC 6672 section 3.1 has
the responder synthesize alongside it rather than deriving the target from the
DNAME itself - so an entry flagged here for a DNAME with no CNAME beside it
would be handed back for a walk that has nothing to look at, once per reload,
forever. The two definitions have to be the same one or the flag stops meaning
what it says.
*/
@(private)
redirects :: proc(msg: dns.Message) -> bool {
	for r in msg.answer {
		#partial switch r.type {
		case .CNAME:
			return true
		}
	}
	return false
}

/*
Is this record the answer to the question the message was asked?

Both halves matter. The type, because a CNAME is a redirection only while the
client wanted something else - ask for the CNAME itself and resolution stops
there (RFC 1034 section 4.3.2 step 3a), so the record is data at the very name a
name error beside it denies. And the owner, because a redirection reached from
somewhere else is not the answer to this question: the DNAME covering
`a.sub.example.com.` sits at `sub.example.com.`, an ancestor, and reading it as
the answer would cost the entry for every `QTYPE=DNAME` question under a DNAME.

The class along with them, because a record in another class is not data at the
name this question asked about either - the classes are separate trees, and a
`CH` record sitting at the owner name says nothing about the `IN` name a name
error beside it denies.
*/
@(private)
answers_the_question :: proc(msg: dns.Message, rec: dns.Record) -> bool {
	if len(msg.question) == 0 {
		return false
	}
	q := msg.question[0]
	if q.class != rec.class {
		return false
	}
	if q.type != rec.type && q.type != .ANY {
		return false
	}
	return dns.name_equal_fold(q.name, rec.name)
}

/*
Is this response a denial - NXDOMAIN, or NODATA with or without a CNAME chain
in front of it (RFC 2308 sections 2.1 and 2.2)? What `put` keeps for the SOA
figure, and refuses without one; DoH's `Cache-Control` reads it for the same
reason.
*/
denial :: proc(msg: dns.Message) -> bool {
	return dns.rcode_of(msg) == .NX_Domain || len(msg.answer) == 0 || stops_short(msg)
}

/*
Does the answer section speak about the question at all? Empty, it denies it;
otherwise a record has to sit at the question name, in its class, which is
where `stops_short` starts its walk. A section holding only records at other
names, or in another class, answers nothing that was asked (RFC 1034 section
4.3.2), so it is no word from the upstream that an expired copy stopped
holding (issue #419).
*/
concerns_question :: proc(msg: dns.Message) -> bool {
	if len(msg.question) == 0 || len(msg.answer) == 0 {
		return true
	}
	q := msg.question[0]
	for r in msg.answer {
		if (q.class == .ANY || r.class == q.class) && dns.name_equal_fold(r.name, q.name) {
			return true
		}
	}
	return false
}

/*
How many CNAME hops `stops_short` follows past the question name before it reads
the answer as a chain that never ends. Four times the sixteen that the server's
own chain check (`server.MAX_CHAIN_NAMES`) and the validator's
(`dnssec.MAX_CNAME_CHAIN`) follow, so any chain those checks pass is walked to
its end and kept by the rule for answers. With blocking and validation off a
longer chain is served as the upstream sent it, and past this bound it reads as
a denial: kept only with a SOA, which costs the entry and never the answer. A
recursive upstream gives up on a chain long before this. One scan of the answer
section per name, so the walk costs at most sixty-five passes over a section
the decoder has already bounded, however the upstream wrote it.
*/
@(private)
CHAIN_NAMES_MAX :: 64

/*
Does the answer section fail to reach the type asked for? That is NODATA after
a CNAME (RFC 2308 section 2.2), and `put` keeps it as the denial it is.

A walk, not a scan for the type: from the question name, along the CNAME each
name reached owns, until a record of the type asked for is found there. A name
owning several CNAMEs is a broken answer (RFC 1034 section 3.6.2), and the walk
follows the last of them; a wrong pick costs the entry and never the answer. A
record of that type anywhere else in the section is not the answer - an upstream
that appends `x.other.example. A` to a chain that stops short has not answered
`www A` - and nor is a DNAME, whose CNAME is what the walk follows (RFC 6672
section 3.1): a DNAME is the answer only where it is the type asked for at a
name the walk reaches. A CNAME or ANY question is answered at the question name
itself (RFC 1034 section 4.3.2 step 3a), which the first pass sees.

A section with nothing at the question name concerns no part of the question
and reads as a denial too, as does a chain too long to follow: either costs the
entry at most - without a SOA it is not kept - and never the client's answer.
*/
@(private)
stops_short :: proc(msg: dns.Message) -> bool {
	if len(msg.question) == 0 || len(msg.answer) == 0 {
		return false
	}
	q := msg.question[0]
	// No chain has more hops than the section has CNAMEs; any further is a
	// loop, and stopping there keeps a padded section from buying passes.
	hops := 0
	for r in msg.answer {
		if r.type == .CNAME {
			hops += 1
		}
	}
	name := q.name
	for _ in 0 ..= min(hops, CHAIN_NAMES_MAX) {
		target := ""
		for r in msg.answer {
			// A QCLASS ANY question is answered in whatever class holds the name.
			if (q.class != .ANY && r.class != q.class) || !dns.name_equal_fold(r.name, name) {
				continue
			}
			if r.type == q.type || q.type == .ANY {
				return false
			}
			if r.type == .CNAME {
				if v, is_name := r.data.(dns.Rdata_Name); is_name {
					target = v.name
				}
			}
		}
		if target == "" {
			return true
		}
		name = target
	}
	return true
}

// The class the response was asked in. `IN` where there is no question to read
// it from, which is the class every path into this cache asks in.
@(private)
question_class :: proc(msg: dns.Message) -> dns.Class {
	if len(msg.question) == 0 {
		return .IN
	}
	return msg.question[0].class
}

/*
Say that the entry under `key` has been looked at again, and found to stand.

Without this a caller whose numbering has moved on is told `recheck` on every hit
for the rest of the entry's life, which is the per-hit cost the flag exists to
avoid - it would only have moved it from every hit to every hit after a change.

`checked` is the caller's number *at the time it did the work*, not the newest
one it knows of, so an entry that was looked at under one set of rules is never
credited to the set that replaced it while the caller was busy.

`serial` is the one `get` handed back with the bytes, and nothing is written
unless the entry under this key is still that one. The key alone would not do:
another query may have replaced the answer in between, and stamping its bytes
with a verdict reached on the bytes they displaced is how an answer nobody
matched comes to look as though somebody had.
*/
note_checked :: proc(c: ^Cache, key: string, serial: u64, checked: u64, refused: u8) {
	if c == nil {
		return
	}
	s := lock_shard(c, key)
	defer sync.mutex_unlock(&s.mu)
	e, found := s.entries[key]
	if !found || e.serial != serial {
		return
	}
	/*
	Never backwards.

	A caller reads its number, spends some microseconds deciding, and writes it
	back here. Two of them can interleave: the one that read the older number can
	be the one that writes last, and it would then put the stamp back to a number
	another query has already moved past - re-arming `recheck` for every hit
	until somebody walks the entry again and wins the race. It settles itself on
	the next hit, so what this costs is work rather than correctness, but the
	guard is a comparison.

	Equality is not an update either: two queries stamping the same number agree
	about the verdict by construction, having decided under the same rules.
	*/
	if checked <= e.checked {
		return
	}
	e.checked = checked
	e.refused = refused
}

/*
Drop an entry a caller has decided is of no use to it.

Guarded by `serial` for the same reason `note_checked` is: between the caller
reading the bytes and reaching this, another query's answer may have taken the
key, and dropping that one would throw away a good entry on the strength of a
verdict about bytes it has nothing to do with.

Not counted an eviction. That number is what the bound pushed out to make room,
and an operator reading a rising eviction count is asking whether the cache is
too small; this is an entry that turned out to be unusable, which is a different
question and a rarer one.
*/
forget :: proc(c: ^Cache, key: string, serial: u64) {
	// No entry is numbered zero, so there is nothing to look for or lock over.
	if c == nil || serial == 0 {
		return
	}
	s := lock_shard(c, key)
	defer sync.mutex_unlock(&s.mu)
	if e, found := s.entries[key]; found && e.serial == serial {
		remove_entry(c, s, e)
	}
}

/*
Count bytes the cache produced that the caller decided not to serve.

`get` cannot know: it hands over an answer and the caller may then refuse it -
for a chain that leads somewhere listed, or one it could not finish checking.
Left unrecorded, `elodin_cache_hits_total` and the resolver's `cached` drift
apart with nothing to account for the gap.

A counter of its own rather than a hit taken back off `hits`: a counter that
goes down is read by Prometheus as a reset, and the window is real - `get`
increments under its shard's lock and releases it, and the caller's decode and walk
happen before the correction would land, so a scrape falling between the two
sees the higher figure and the next sees the lower. It would discard the
accumulated rate for the series every time an answer was withheld. Both
numbers only ever rise. Not that `hits - withheld` is what was served,
though: a withheld stale lend is counted here and was counted a miss by `get`,
so the subtraction is only exact where `serve_stale` is off.

Counted for a stale lend as well as a fresh hit, and those were counted a miss
by `get` rather than a hit - which is right either way, because what this counts
is not hits but answers the caller was given and did not use.
*/
note_withheld :: proc(c: ^Cache) {
	if c == nil {
		return
	}
	sync.atomic_add(&c.withheld, 1)
}

/*
The ceiling this cache puts on a TTL, for an answer that is not coming out of it.

`put` bounds what it stores, so everything served from an entry is bounded
already; a forwarded answer is bounded by the caller, and this is the figure to
bound it by. Reported rather than read off the configuration because the two are
not the same number: `make_cache` reads an unset `max_ttl` as a day, and a
caller that went to the configuration would apply zero. With no cache the
setting is not in play, and the ceiling is `dns.TTL_CAP` (RFC 8767 section 4).
*/
ttl_ceiling :: proc(c: ^Cache) -> u32 {
	if c == nil {
		return dns.TTL_CAP
	}
	// Atomic, being read outside the shard locks `reconfigure` writes it under.
	return sync.atomic_load(&c.max_ttl)
}

/*
Whether this hit is the one to refresh `e` before it expires, marking the entry
as handed out if so.

A hit inside the last tenth of the lifetime the entry was stored with, which is
Unbound's `prefetch` rule. No RFC covers refreshing ahead of expiry, and of the
resolvers that do it this is the rule that suits a forwarder asked at a steady
rate: a name asked every fifteen seconds with a ten-minute TTL is certain to be
asked inside a sixty-second window, where BIND's fixed two seconds (`prefetch 2
9`) is missed more often than it is hit. It needs no record of how popular an
entry is, because the query is the evidence: a name nobody asks for near its
expiry is not refreshed, and expires as it always has.

Not for an entry stored with less than `prefetch_min_ttl`, which is BIND's
eligibility figure made the operator's to set - a five-second record would
otherwise be refreshed on nearly every query that reached it. The lifetime is
the one this cache gave the entry, after `min_ttl`, `max_ttl` and
`negative_ttl`, since that is what decides how often it would be fetched anyway.

Never for a verdict, which is looked up only as a probe and whose one minute is
the point of it. And once per entry: see `Entry.prefetched`.

The caller holds the entry's shard's lock.
*/
@(private)
claim_prefetch :: proc(c: ^Cache, e: ^Entry, now: loop.Moment) -> bool {
	if !c.prefetch || e.prefetched || e.bogus {
		return false
	}
	lifetime := time.Duration(e.expires - e.inserted)
	if lifetime < c.prefetch_min || time.Duration(e.expires - now) > lifetime / 10 {
		return false
	}
	e.prefetched = true
	return true
}

/*
Count a refresh a caller started on `hit.prefetch`, and one that then left the
entry as it was; see `Stats.prefetches`.

Here rather than in `get`, which only hands the claim out: whether a refresh
runs at all is the caller's, which may have no room for one.
*/
note_prefetch :: proc(c: ^Cache) {
	if c == nil {
		return
	}
	sync.atomic_add(&c.prefetches, 1)
}

note_prefetch_failed :: proc(c: ^Cache) {
	if c == nil {
		return
	}
	sync.atomic_add(&c.prefetch_failures, 1)
}

/*
Whether `key` now holds an entry other than the one numbered `serial`, that
lives past it.

What says a prefetch worked, read off the cache rather than off the answer it
got: an upstream can answer and still leave nothing storable - a SERVFAIL, a
zero TTL - and then the old entry is what the next client meets. An entry
evicted since reads as not renewed too, since nothing replaced it either. So
does a replacement that ends when the old entry would have, which `put` marks
by handing it the old entry's spent claim.
*/
renewed :: proc(c: ^Cache, key: string, serial: u64) -> bool {
	if c == nil {
		return false
	}
	s := lock_shard(c, key)
	defer sync.mutex_unlock(&s.mu)
	e, found := s.entries[key]
	return found && e.serial != serial && !e.prefetched
}

// Count a stale answer that a caller went on to serve; see `Stats.stale`.
note_stale_served :: proc(c: ^Cache) {
	if c == nil {
		return
	}
	sync.atomic_add(&c.stale, 1)
}

/*
Store a response.

Returns false when the message should not be cached at all: truncated answers,
transient failures, a name the decoder left unread, and anything whose effective
TTL works out as zero.

`checked` is the caller's own note of what it had decided about this answer, kept
with the entry and handed back by `get` as `recheck` once the caller says its
numbering has moved on. The cache does not read it: what it counts is a number
the caller recognises, and a caller with nothing to say leaves it at zero, which
`get` will always report as out of date rather than silently current.

`supersedes` is the serial of an expired entry under `key` the caller holds as
its `serve_stale` fallback (issue #419). It is forgotten when this refuses an
*answer*: a TTL of 0 (RFC 2181 section 8), a denial without a SOA (RFC 2308
section 5), an entry too large for the cache, one holding a name the decoder
left unread (`dns.holds_unread_name`). Each is the upstream's word that
the old copy no longer holds, though none can be kept. A refusal of what is not
an answer - a failure rcode, a truncated reply, an NXDOMAIN that contradicts
its own answer section, an answer section with nothing at the question name
(`concerns_question`), a lapsed signature, bytes that will not scan - leaves
it, since covering those is what RFC 8767 keeps it for. `forget` checks the
serial, so an entry stored meanwhile stays; zero matches nothing.

`bogus` is the caller saying the bytes are a refusal it reached itself rather
than an answer somebody sent: a SERVFAIL, which is otherwise one of the
transient failures above and refused, and which is all the flag admits - an
answer handed in with it set is refused like any other message whose rcode does
not belong. It is stored for `BOGUS_TTL`. See `Entry.bogus`.
*/
put :: proc(
	c: ^Cache,
	key: string,
	wire: []u8,
	msg: dns.Message,
	checked: u64 = 0,
	refused: u8 = 0,
	bogus := false,
	ede: u16 = 0,
	supersedes: u64 = 0,
) -> bool {
	// A key fits the `u16` `Entry` holds its length in: every one `make_key`
	// builds is at most `KEY_MAX`. The wire's is `scan_ttl_offsets`'s to refuse.
	if c == nil || len(wire) < dns.HEADER_SIZE || len(key) > KEY_MAX {
		return false
	}
	if msg.flags.tc {
		return false
	}
	rcode := dns.rcode_of(msg)
	/*
	A transient failure is not an answer to remember - except the one this
	server reached itself, which is `bogus`: a SERVFAIL built here because the
	answer did not validate or ran past the name budget, whose whole point is not
	to have to ask again. Its
	lifetime is `BOGUS_TTL` and nothing the sender chose, which is what keeps a
	verdict about somebody else's broken zone from being that zone's to extend.
	*/
	if bogus {
		/*
		And it really is the refusal it says it is.

		The flag is the caller's word that these bytes are a verdict it reached
		itself, and it turns off more than the rcode gate below: the lifetime
		stops being read from the message, so neither `negative_ttl` nor the
		`min_ttl` floor reaches the entry. Set over an answer, that would pin
		the answer for `BOGUS_TTL` under none of the rules an answer is kept
		by - so what the flag admits is the one rcode this cache would
		otherwise never keep, and nothing else.
		*/
		if rcode != .Serv_Fail {
			return false
		}
	} else {
		#partial switch rcode {
		case .No_Error, .NX_Domain:
		case:
			return false
		}
	}

	/*
	An NXDOMAIN whose answer section holds data is not an answer to remember.

	RFC 2308 section 2.1 lets a name error carry CNAME records and nothing else:
	the rcode speaks for the last name in the chain, and any other record type
	sitting there is the header contradicting the section beneath it. A
	well-behaved server does not send one.

	What sends one is an attacker. Take a zone's own signed answer - the TLSA
	record for a mail host, say - rewrite the low nibble of byte 3, and the
	records and their signatures are untouched and still verify. `validate_answer`
	refuses that outright, which is where the harm is actually closed; this is
	the same shape stopped one layer further out, on the paths no validator
	runs on. Cached, it is far worse than forwarded: the negative branch below
	reads the lifetime from an SOA, and the one the zone's own denials carry
	would do - up to `negative_ttl`, five minutes by default, of every client
	asking that question being told the name does not exist, from one packet.

	Refused rather than repaired. Which half of the contradiction the sender
	meant is not knowable here, and the entry has to be one or the other to be
	given a lifetime at all. The response still reaches the client that caused
	the fetch; what it does not do is outlive it.

	The exemption for a redirection is only good while the client wanted
	something else. Ask for the CNAME itself and that record is the answer, not
	a hop on the way to one (RFC 1034 section 4.3.2 step 3a stops the walk when
	the query type matches), so it is data at the very name the rcode denies -
	and entries are keyed by type, so what a spoofed packet would take away is
	`name/CNAME` for the whole of `negative_ttl`.
	*/
	if rcode == .NX_Domain {
		for rec in msg.answer {
			#partial switch rec.type {
			// An RRSIG rides on whatever it covers and an OPT is transport
			// with no owner name at all. Neither is data at any name, so
			// neither can be the record a name error contradicts - not even
			// when it is the type that was asked about. `dig RRSIG` at a name
			// that is a CNAME is answered with the chain and the signature
			// over it, which is the everyday NXDOMAIN-after-a-CNAME with its
			// proof attached, and refusing to remember those would send every
			// repeat of that question back to the upstream.
			case .RRSIG, .OPT:
			// A DNAME and the CNAME it synthesizes are the redirection itself
			// (RFC 6672 section 3.4.1), and the rcode beside them speaks for
			// the name they lead to rather than for the one asked about -
			// unless the redirection is itself the answer, below.
			case .CNAME, .DNAME:
				/*
				And unless it is in another class, which is not a redirection
				this question could follow: the classes are separate trees, so
				a `CH` record in the answer to an `IN` question is not a hop on
				the way to anything and is data at the denied name like any
				other type here. Refused rather than exempted - the whole of
				this guard is that a name error carries the chain and nothing
				else, and a record from another tree is not the chain.
				*/
				if rec.class != question_class(msg) || answers_the_question(msg, rec) {
					return false
				}
			case:
				return false
			}
		}
	}

	// The expired copy the refusals below forget, unless the answer section
	// is about some other name, which `stops_short` would read as a denial.
	// Asked only when there is a copy to forget: most stores name none.
	stale := supersedes if supersedes != 0 && concerns_question(msg) else 0

	// The wall clock is read here only, for the signatures' absolute
	// expiration; everything the entry stores is on the moment clock. The
	// moment is read first, so the expiration it carries is never late.
	now := loop.moment_now()
	wall := loop.now()
	now_unix := time.time_to_unix(wall)
	signed_left, signed := dns.signatures_lapse(wire, u32(now_unix))
	// A message whose signature has already lapsed is not stored at all, past
	// `min_ttl`, which is a floor on what records claim and not on what their
	// signatures allow. A live one caps the lifetime below, at the expiration
	// second. Above the SOA check, so a lapsed denial keeps the copy too.
	if signed && signed_left == 0 {
		return false
	}
	// A name the decoder refused may be read out of a TTL, which every hit
	// rewrites, so each client would be sent a different one (issue #892).
	if dns.holds_unread_name(msg) {
		forget(c, key, stale)
		return false
	}

	/*
	A denial without a SOA is not an answer to remember either.

	RFC 2308 section 5: "Negative responses without SOA records SHOULD NOT be
	cached". The SOA is the only thing in a denial that says how long it holds,
	and without one every client is told the name is empty because one
	upstream stumbled once: a rate-limited authoritative, a middlebox, or a
	server that did not recurse and answered with a referral, whose NS records
	in the authority section this cache would otherwise serve as a NODATA.
	dnsmasq and BIND remember nothing without the SOA; neither does this.

	Refused here rather than left to the zero lifetime below, which `min_ttl`
	would lift into a stored entry; `negative_ttl` must not stand in for a
	missing SOA either, since that would hold the denial for five minutes by
	default.

	NODATA after a redirection is a denial too (RFC 2308 section 2.2): an answer
	section holding a CNAME or DNAME chain that never reaches the type asked for
	says nothing is there, and read as data it would be held for the chain's own
	TTL - up to `max_ttl` - with no SOA behind it at all.
	*/
	negative := !bogus && denial(msg)
	soa_ttl: u32
	if negative {
		has_soa: bool
		soa_ttl, has_soa = dns.negative_ttl(msg)
		if !has_soa {
			forget(c, key, stale)
			return false
		}
	}

	// Both lists are copied into the entry's block, or the put is refused.
	offsets, scan_ok := dns.scan_ttl_offsets(wire, c.allocator)
	if !scan_ok {
		return false
	}
	defer delete(offsets, c.allocator)
	ttls := dns.read_ttls(wire, offsets, c.allocator)
	defer delete(ttls, c.allocator)
	// A list `read_ttls` could not allocate is empty, and the block is not
	// zeroed: an entry stored from it would serve whatever was there.
	if len(ttls) != len(offsets) {
		return false
	}

	/*
	`max_ttl` applied to the stored figures, not only to the entry's lifetime.

	Every copy this cache serves is `wire_of(e)` with `ttls_of(e)` counted down
	into it by `patch_ttls`, so bounding the array here bounds what every client is told
	for as long as the entry lives, and the hot path stays the copy plus a
	handful of u32 writes it was. Capping in `get` instead would put a second
	comparison in that loop for a figure that cannot change after the insert.

	Without this the setting bounds only how long the answer is held *here*: the
	client is handed the upstream's own number and goes on holding the record
	long after this cache has dropped it, which is the half of a poisoned answer
	that outlives the poisoning. It is why dnsmasq's `--max-ttl`, Unbound's
	`cache-max-ttl` and BIND's `max-cache-ttl` all rewrite the TTL in the answer
	they hand out. The mirror of `min_ttl`, which reaches the client as well -
	`patch_ttls` takes it as a floor - so the pair says the same kind of
	thing in both directions.

	And no longer than its signatures. RFC 4034 section 3.1.5: an RRSIG "MUST
	NOT be used for authentication after the expiration date", and a DO client
	handed one past it - with the AD bit it was stored with - finds this server
	the broken hop. An answer nothing here validated - the client set CD, or
	validation is off - would otherwise go out telling it to hold the signatures
	for the upstream's figure. `signed_left` is no bound at all for a message
	that carries none.
	*/
	// Read once each, atomically: this runs outside the shard locks
	// `reconfigure` writes them under.
	min_ttl := sync.atomic_load(&c.min_ttl)
	max_ttl := sync.atomic_load(&c.max_ttl)
	negative_ttl := sync.atomic_load(&c.negative_ttl)
	for &t in ttls {
		t = min(t, max_ttl, signed_left)
	}

	effective: u32
	if bogus {
		// Bounded by the ceiling like everything else here, and not raised by
		// `min_ttl`: that floor is how long the shortest *answer* is good for,
		// and stretching a verdict to meet it would hold a zone broken past the
		// minute this is allowed to.
		effective = min(u32(BOGUS_TTL), max_ttl)
	} else {
		if negative {
			/*
			And no longer than the answer section. A denial after a CNAME
			carries the chain, which `get` counts down like any answer, so
			outliving it would serve the CNAME at zero, or at `min_ttl`, for
			the rest of the SOA figure. The answer section alone: the SOA's own
			TTL already bounds `soa_ttl`, and a short-lived record elsewhere -
			a zero-TTL one in additional, say - is no reason to forget the
			denial. Read off the decoded records, through `dns.sane_ttl`
			as `read_ttls` reads them, so nothing depends on where in `ttls`
			the section starts; an OPT there is transport, not a TTL.
			*/
			effective = soa_ttl
			for r in msg.answer {
				if r.type != .OPT {
					effective = min(effective, dns.sane_ttl(r.ttl))
				}
			}
			if negative_ttl > 0 {
				effective = min(effective, negative_ttl)
			}
		} else {
			v, has := dns.min_ttl(ttls)
			effective = v if has else 0
		}
		effective = clamp(effective, min_ttl, max_ttl)
	}
	if effective == 0 {
		forget(c, key, stale)
		return false
	}

	/*
	An entry that could not fit on its own is not cached at all.

	Storing it would mean evicting everything else to make room it still does not
	have, so the cache would empty itself for one answer and then drop that too.
	Nothing an operator can set makes this reachable with real answers: the
	smallest budget worth configuring is orders of magnitude past the 64 KiB a
	response can be. "On its own" is in its shard's share, which `shard_count`
	keeps at a megabyte or more. Checked against the whole budget here, before
	anything is copied, and against the share once the shard is locked, since a
	reload may change the share in between.
	*/
	size := sizeof_entry(len(key), len(wire), len(offsets))
	if size > sync.atomic_load(&c.max_bytes) {
		forget(c, key, stale)
		return false
	}

	// Unzeroed: everything past the entry's own fields is copied over below.
	block, alloc_err := mem.alloc_bytes_non_zeroed(
		block_len(len(key), len(wire), len(offsets)),
		align_of(Entry),
		c.allocator,
	)
	if alloc_err != nil {
		return false
	}
	e := (^Entry)(raw_data(block))
	e^ = {}
	e.ttl_count = u16(len(offsets))
	e.key_len = u16(len(key))
	e.wire_len = u16(len(wire))
	copy(ttls_of(e), ttls)
	copy(offsets_of(e), offsets)
	copy(key_bytes(e), key)
	copy(wire_of(e), wire)
	e.redirects = redirects(msg)
	e.bogus = bogus
	e.checked = checked
	e.refused = refused
	e.ede = ede
	e.inserted = now
	e.expires = loop.moment_add(now, time.Duration(effective) * time.Second)
	if signed {
		// The expiration second itself, which `wall` is a fraction past the
		// whole second `signed_left` counts from.
		past_second := time.diff(time.unix(now_unix, 0), wall)
		e.signed_until = loop.moment_add(now, time.Duration(signed_left) * time.Second - past_second)
		if e.expires > e.signed_until {
			e.expires = e.signed_until
		}
	}

	s := lock_shard(c, key)
	if size > s.max_bytes {
		sync.mutex_unlock(&s.mu)
		free_entry(c, e)
		forget(c, key, stale)
		return false
	}
	defer sync.mutex_unlock(&s.mu)

	if old, exists := s.entries[key]; exists {
		/*
		A replacement that ends no later than what it replaces inherits a spent
		prefetch claim. That is what a prefetch gets back from an upstream that
		is a cache itself: its copy counted down alongside ours, so the answer
		carries the time ours had left and the renewal ends when the old entry
		would have. Re-armed, the new entry would be refreshed again in its own
		last tenth, and again, for the same instant - upstream queries that buy
		nothing. Kept spent, it expires as it would have, and `renewed` reads it
		as the prefetch that did not help. A second's slack for the whole seconds
		a TTL is counted in.
		*/
		if old.prefetched && time.Duration(e.expires - old.expires) <= time.Second {
			e.prefetched = true
		}
		remove_entry(c, s, old)
	}
	s.serials += 1
	e.serial = s.serials
	s.entries[key_of(e)] = e
	push_front(s, e)
	s.bytes += size
	s.inserts += 1

	// Both bounds, because the count alone is not one: see DEFAULT_MAX_BYTES. The
	// entry just inserted was refused above if it could not fit by itself, and
	// is kept here in case the table it just grew is what tips the total over.
	evict_over_limits(c, s, e)
	return true
}

// Evict from the shard's tail until both its bounds hold, or `keep` is all that
// is left. The caller holds `s.mu`.
@(private)
evict_over_limits :: proc(c: ^Cache, s: ^Shard, keep: ^Entry = nil) {
	for (len(s.entries) > s.max_entries || s.bytes + table_bytes(s) > s.max_bytes) && s.tail != nil && s.tail != keep {
		remove_entry(c, s, s.tail)
		s.evictions += 1
		// Removing a key never resizes the table, so it is charged at its peak
		// until it is shrunk. A reload that lowers `max_bytes` below the table
		// the old budget grew would otherwise evict every entry to pay for it.
		shrink_table(s)
	}
}

/*
Give back what the table grew to hold entries that have since gone.

A map only ever grows on insert, so without this a cache that filled once would
keep the table for its peak for the life of the process. Called where many
entries can go at once: a sweep, a reload, an eviction that drains it.

Only once the table is under a quarter full. Odin would halve it below three
eighths, and that is where a table at the byte budget sits after the doubling
an insert made and the eviction that paid for it: halved by one sweep, it is
regrown by the next few inserts, so every sweep would rehash the shard under
its lock twice and evict to pay for the table again. The caller holds `s.mu`.
*/
@(private)
shrink_table :: proc(s: ^Shard) {
	if len(s.entries) * 4 >= cap(s.entries) {
		return
	}
	// An empty shard gives the table back whole, which `shrink` would keep at
	// its smallest: a few hundred bytes, times sixteen shards, for nothing.
	if len(s.entries) == 0 {
		allocator := s.entries.allocator
		delete(s.entries)
		s.entries = nil
		s.entries.allocator = allocator
		return
	}
	_, _ = shrink(&s.entries)
}

// Drop everything, e.g. after a configuration reload.
clear_all :: proc(c: ^Cache) {
	if c == nil {
		return
	}
	for &s in c.shards {
		sync.mutex_lock(&s.mu)
		for _, e in s.entries {
			free_entry(c, e)
		}
		clear(&s.entries)
		shrink_table(&s)
		s.head, s.tail = nil, nil
		s.bytes = 0
		sync.mutex_unlock(&s.mu)
	}
}

/*
Remove every entry that has run out of use. Called periodically so a cache that
stops being queried does not hold memory indefinitely.

Expiry is not that point when `serve_stale` is on: `main.maintenance_loop` runs
this every thirty seconds, so sweeping at expiry would leave an expired entry
alive for half a minute at most - and an upstream that has been down for half a
minute is one nothing has noticed yet. The setting would only ever work in the
window before the next tick, which is the window in which it is needed least.
See `deadline`.
*/
sweep :: proc(c: ^Cache) -> (removed: int) {
	if c == nil {
		return 0
	}
	// A shard at a time, so lookups in the others carry on meanwhile.
	for &s in c.shards {
		sync.mutex_lock(&s.mu)
		now := loop.moment_now()
		e := s.tail
		for e != nil {
			prev := e.prev
			if now > deadline(c, e) {
				remove_entry(c, &s, e)
				removed += 1
			}
			e = prev
		}
		// Whether or not this sweep removed anything: `get` drops an expired
		// entry it meets first, and `forget` takes entries too.
		shrink_table(&s)
		sync.mutex_unlock(&s.mu)
	}
	return
}

len_entries :: proc(c: ^Cache) -> (n: int) {
	if c == nil {
		return 0
	}
	// Every lock at once: a reshard between two shards would move entries
	// into one already counted, or out of one not yet counted.
	lock_all(c)
	defer unlock_all(c)
	for &s in c.shards {
		n += len(s.entries)
	}
	return
}

// What the entries and the tables hold, counted the way the bound counts it.
bytes_used :: proc(c: ^Cache) -> (n: int) {
	if c == nil {
		return 0
	}
	// Every lock at once, as in `len_entries`.
	lock_all(c)
	defer unlock_all(c)
	for &s in c.shards {
		n += s.bytes + table_bytes(&s)
	}
	return
}

stats :: proc(c: ^Cache) -> (out: Stats) {
	if c == nil {
		return {}
	}
	out.stale = sync.atomic_load(&c.stale)
	out.withheld = sync.atomic_load(&c.withheld)
	out.prefetches = sync.atomic_load(&c.prefetches)
	out.prefetch_failures = sync.atomic_load(&c.prefetch_failures)
	for &s in c.shards {
		sync.mutex_lock(&s.mu)
		out.hits += s.hits
		out.misses += s.misses
		out.inserts += s.inserts
		out.evictions += s.evictions
		sync.mutex_unlock(&s.mu)
	}
	return
}

// Whole seconds before `signed_until` - an entry's, or a hit's - or no bound
// for one that is zero, an entry that carries no RRSIG.
signature_left :: proc(signed_until, now: loop.Moment) -> u32 {
	if signed_until == 0 {
		return max(u32)
	}
	return u32(max(0, time.duration_seconds(time.Duration(signed_until - now))))
}

/*
When an entry stops being of any use.

Its expiry, or `MAX_STALE` past it while stale serving is on, and never past its
first RRSIG's expiration - the point past
which the entry is neither a valid answer nor a fallback worth keeping. `get`
and `sweep` both read it from here, because an entry one of them keeps and the
other refuses is either memory held for a day for nothing or an answer served
from data too old to serve, depending on which of the two runs first.

A verdict has no life past its expiry, whatever `serve_stale` says. The stale
window is there to cover an upstream outage with an answer, and a verdict is not
an answer: the caller refuses to serve an expired one - see
`server.resolve_query` - so a day of stale window would be a day of an entry
nothing can ever be served from, holding a slot and its bytes against the
answers that can. Every name somebody breaks for a minute would leave one
behind.

The caller holds the entry's shard's lock.
*/
@(private)
deadline :: proc(c: ^Cache, e: ^Entry) -> loop.Moment {
	if !c.serve_stale || e.bogus {
		return e.expires
	}
	// The stale window is for an upstream outage, not for signatures that no
	// longer verify: it ends where they do (RFC 4034 section 3.1.5).
	stale := loop.moment_add(e.expires, MAX_STALE)
	if e.signed_until != 0 && stale > e.signed_until {
		return e.signed_until
	}
	return stale
}

/*
What one entry takes from the heap.

The entry itself, a TTL and an offset for every record, the key and the
response as it arrived - one block, charged as the heap sizes it rather than as
asked for (issue #531): a flood of distinct names leaves nothing but small
entries, on which the heap's header and rounding are a large share. The entry's
slot in the map is charged with the table, in `table_bytes`.
*/
@(private)
sizeof_entry :: proc(key_len, wire_len, ttl_count: int) -> int {
	return heap_block(block_len(key_len, wire_len, ttl_count), align_of(Entry))
}

// The one block an entry is: see `Entry.ttl_count`.
@(private)
block_len :: proc(key_len, wire_len, ttl_count: int) -> int {
	return size_of(Entry) + ttl_count * (size_of(u32) + size_of(u16)) + key_len + wire_len
}

// What follows the entry in its block. `Entry` is a multiple of its 8-byte
// alignment in size, so the TTLs after it are aligned, and the `u16` offsets
// after those.
@(private)
tail :: #force_inline proc "contextless" (e: ^Entry) -> [^]u8 {
	return ([^]u8)(e)[size_of(Entry):]
}

@(private)
ttls_of :: #force_inline proc "contextless" (e: ^Entry) -> []u32 {
	return ([^]u32)(tail(e))[:e.ttl_count]
}

@(private)
offsets_of :: #force_inline proc "contextless" (e: ^Entry) -> []u16 {
	return ([^]u16)(tail(e)[int(e.ttl_count) * size_of(u32):])[:e.ttl_count]
}

@(private)
key_bytes :: #force_inline proc "contextless" (e: ^Entry) -> []u8 {
	return tail(e)[int(e.ttl_count) * (size_of(u32) + size_of(u16)):][:e.key_len]
}

@(private)
key_of :: #force_inline proc "contextless" (e: ^Entry) -> string {
	return string(key_bytes(e))
}

// The answer as it was stored, its TTLs as they arrived.
wire_of :: #force_inline proc "contextless" (e: ^Entry) -> []u8 {
	return raw_data(key_bytes(e))[e.key_len:][:e.wire_len]
}

/*
What the map's table takes from the heap: all of it, used or not, because it
grows by doubling and is the same allocation whether a slot is filled. That is
a key, a value and a hash per slot, at most three quarters full - over forty
bytes an entry, a fifth of what the smallest entries cost.
*/
@(private)
table_bytes :: proc(s: ^Shard) -> int {
	if cap(s.entries) == 0 {
		return 0
	}
	return heap_block(int(runtime.map_total_allocation_size_from_value(s.entries)), runtime.MAP_CACHE_LINE_SIZE)
}

/*
What a block of `n` bytes at `align` takes from the C heap through Odin's heap
allocator, which is what the cache's allocator is outside tests.

Odin asks malloc for `align - 1` more bytes and a pointer to align the block
and find its start again; glibc adds its own size word and rounds the chunk to
16 bytes, with 32 the least it hands out. A block past the mmap threshold - the
table, from about four thousand slots under the 128 KiB the service file pins -
is rounded to a page instead, which this does not model: under 3% of a block
that size with 4 KiB pages, up to half on a 64 KiB-page kernel. Nothing is
allocated for nothing.
*/
@(private)
heap_block :: proc(n: int, align := 8) -> int {
	if n == 0 {
		return 0
	}
	asked := n + max(align, size_of(rawptr)) - 1 + size_of(rawptr)
	return max(32, (asked + size_of(uint) + 15) &~ 15)
}

@(private)
entry_bytes :: proc(e: ^Entry) -> int {
	return sizeof_entry(int(e.key_len), int(e.wire_len), int(e.ttl_count))
}

/*
Take an entry out of the cache entirely: the list, the map, the byte total, the
memory.

Every removal goes through here. Doing it by hand at each call site
is how a byte total drifts from what is actually held, and a bound computed from
a drifting total is not a bound.

The caller holds `s.mu`.
*/
@(private)
remove_entry :: proc(c: ^Cache, s: ^Shard, e: ^Entry) {
	unlink(s, e)
	// Before `free_entry`, which frees the string the map is keyed on.
	delete_key(&s.entries, key_of(e))
	s.bytes -= entry_bytes(e)
	free_entry(c, e)
}

@(private)
free_entry :: proc(c: ^Cache, e: ^Entry) {
	mem.free_with_size(e, block_len(int(e.key_len), int(e.wire_len), int(e.ttl_count)), c.allocator)
}

@(private)
push_front :: proc(s: ^Shard, e: ^Entry) {
	e.prev = nil
	e.next = s.head
	if s.head != nil {
		s.head.prev = e
	}
	s.head = e
	if s.tail == nil {
		s.tail = e
	}
}

@(private)
unlink :: proc(s: ^Shard, e: ^Entry) {
	if e.prev != nil {
		e.prev.next = e.next
	} else if s.head == e {
		s.head = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else if s.tail == e {
		s.tail = e.prev
	}
	e.prev, e.next = nil, nil
}

@(private)
move_to_front :: proc(s: ^Shard, e: ^Entry) {
	if s.head == e {
		return
	}
	unlink(s, e)
	push_front(s, e)
}
