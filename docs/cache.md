# Cache

```yaml
cache:
  enabled: true
  max_entries: 10000
  max_bytes: 64MiB       # a count of entries is not a bound on memory
  min_ttl: 0
  max_ttl: 24h
  negative_ttl: 300      # cap for NXDOMAIN / NODATA (RFC 2308)
  serve_stale: false     # answer from an expired entry if the upstream is down
  stale_timeout: 1.8s    # how long a client waits for the refresh first
  prefetch: true         # refresh a popular entry before it expires
  prefetch_min_ttl: 9    # seconds; shorter-lived entries are left to expire
```

Answers are stored as the wire bytes the upstream sent, with their TTLs
rewritten in place on each hit.

- **Size.** Both bounds apply, because the upstream decides how large an entry
  is (up to 64 KiB over a stream transport). Passing either evicts the least
  recently used entries. `max_bytes` is heap: each entry's allocation as the
  allocator rounds it, and the table that indexes them, which grows as entries
  arrive and is given back by the periodic sweep and by a reload once it is
  under a quarter full, so a raised `max_entries` costs nothing until it fills.
  An entry is one allocation: the answer, its key and its TTLs. An A answer
  takes about 280 bytes with its slot in the table, and an NXDOMAIN for a name
  nobody asks twice about 320. `cache_bytes=` in the stats line and
  `elodin_cache_bytes` report the same figure.
- **Shards.** A cache large enough is split into up to 16 shards, each with its
  own lock, so loop threads looking up different names do not wait on each
  other. A name's shard comes from a hash with a random key. Each shard gets an
  equal share of both bounds, at least 256 entries and 1 MiB (the shares add up
  to exactly `max_entries` and `max_bytes`), and evicts its own least recently
  used entries. The default 10,000 entries make 16 shards; under 512 entries
  or 2 MiB the cache is one shard. A reload that changes the bounds counts the
  shards again and moves the entries it keeps, with lookups held for the
  length of the move.
- **`max_ttl`** caps every upstream answer, forwarded or cached, and how long an
  entry is kept. It does not touch answers elodin writes itself, which carry
  `blocking.block_ttl` or a rewrite's own `ttl`. With `enabled: false`,
  forwarded answers are capped at 7 days (604800 seconds), the cap RFC 8767
  section 4 recommends.
- **`min_ttl`** is a floor on the copies served from an entry.
- **Entry lifetime.** An entry lives for the smallest TTL in its message; a
  negative one for the SOA's figure, capped by `negative_ttl` and by any
  shorter TTL in its answer section. NODATA after a CNAME or DNAME chain that
  never reaches the type asked for is negative (RFC 2308 section 2.2). A denial
  with no SOA is not kept (RFC 2308 section 5). Each record still goes out with
  its own TTL up to the ceiling, so a client's copy need not expire when this
  cache's does.
- A TTL with its top bit set is read as a positive number, not as zero (RFC
  8767 section 4), and capped like any other.
- An RRset whose records arrive with different TTLs goes out, and is cached,
  with the lowest of them on every record (RFC 2181 section 5.2), forwarded
  answers included. An RRset is the records next to each other with one owner,
  type and class in one section. An RRSIG right after it, covering its type,
  goes out with the same TTL (RFC 4034 section 3); other RRSIGs keep their own.
- **Signed answers.** An entry carrying RRSIGs, in any section, is kept no longer
  than the first of them stays valid, and no copy, fresh, stale or forwarded, is
  told a longer TTL. `min_ttl` extends neither. One whose signature has already
  expired is not kept (RFC 4034 section 3.1.5).
- **Replies with an unreadable name.** A reply holding a name elodin
  [does not read](protocol-support.md) because of where its compression pointer
  leads is not kept, whether the name owns a record or is in its data.
- **Replies too costly to read.** A reply whose names, written out, come to more
  than 640 KiB (a few kilobytes of compression pointers at long binary names
  reach that) can't be stored. With the cache on it is refused rather than
  fetched again for every repeat: SERVFAIL with RFC 8914 extended error 0,
  `upstream answer over the name budget`, logged `outcome=failed
  detail=answer-over-budget:<upstream>`, and the refusal is remembered for 60
  seconds, so repeats are refused without asking the upstream
  (`detail=answer-over-budget:cache`), as a [DNSSEC failure](dnssec.md#logging)
  is. A question [`rebind`](rebinding.md) checks gets that check's NODATA
  (`outcome=blocked detail=unreadable`) instead, and one DNSSEC validates is
  refused as a DNSSEC failure. With the cache off it is handled as any reply
  that won't read in full.

## Prefetching

Without it, the first query after a popular name's entry expires waits a whole
upstream round trip, once per TTL. With `prefetch` on, a query that reaches an
entry in the last tenth of its lifetime is answered from the cache at once, and
the entry is refreshed in the background (Unbound's `prefetch` rule).

- **Only names being asked for.** An entry nobody queries near its expiry is not
  refreshed. Each entry gets one refresh: if it leaves the entry unrenewed (no
  answer, or nothing storable) the entry expires as it would have, and with
  `serve_stale` the stale path takes over from there.
- **Caching upstreams.** A public resolver's copy counts down alongside this
  one, so a prefetch can come back with the seconds this entry already had left.
  Such a renewal ends when the old entry would have: it counts as a prefetch
  failure and is not refreshed again. A high failure share against such an
  upstream means it is handing back counted-down TTLs, not that it is failing.
- **Cost.** A name asked for steadily is fetched about 11% more often (at 90% of
  its TTL rather than after it), and at most once per lifetime.
- **`prefetch_min_ttl`** leaves entries stored with a shorter lifetime (after
  `min_ttl`, `max_ttl` and `negative_ttl`) to expire. Short-lived names (CDNs,
  load balancers) cause most of the upstream traffic already, so on a small host
  raising it to `60` removes most of the added load and keeps prefetching for
  everything that lives a minute or more. `0` prefetches every entry. It must not
  be above `max_ttl`.
- RD=0 queries are answered from the entry without starting a refresh.
- **Bounds.** A refresh shares `serve_stale`'s slots: one per name at a time, and
  at most a quarter of `server.max_pending` (and 64) at once. With none free, or
  with every [place to wait on an upstream](sizing.md#waiting-on-an-upstream)
  taken, the entry is left to expire.
- **Counting.** A prefetch is not a client query: it is in neither
  `elodin_answers_total`, the cache hit and miss counts nor the query log. It
  counts in `elodin_cache_prefetches_total` (and
  `elodin_cache_prefetch_failures_total` when it left the entry unrenewed), and
  its exchange in the upstream and DNSSEC series.

## Identical queries in flight

Identical questions (the same cache key) that miss while the first is still out
go to the upstream once. The first forwards and the rest wait for it:

- **NOERROR or NXDOMAIN** is served to the waiters as a cache hit, even one the
  cache will not keep, such as a zero TTL. TTLs are the upstream's; `min_ttl`
  does not raise them. With the cache off, these are shared only as in the next
  point.
- **Any other outcome** (another rcode, or no answer from any server after every
  attempt, which gives the expired copy or SERVFAIL) goes only to waiters whose
  upstream message was byte for byte the first one's, ID aside. elodin builds
  that message from the question alone ([What reaches the
  upstream](edns.md#what-reaches-the-upstream)), so every waiter matches unless
  a reload in between changed whether the question is validated (DNSSEC
  settings, trust anchors, zone routes); those ask for themselves.
- **A cached refusal** (a DNSSEC failure, a reply too costly to read, or a CNAME
  into a blocked name) refuses
  the waiters without asking. Exceptions: a list reload during the wait that
  lifted the listing serves the answer; an entry evicted or expired meanwhile
  makes them ask once more, coalesced among themselves and on a fresh budget.
- **Cap.** A query counted in `server.max_pending` arriving when a quarter of it
  is already waiting asks for itself, as does one for a question whose 16 slots
  of the 4,096 that track questions in flight are all taken. Queries on a
  connection are not counted:
  `server.max_connections` bounds them.
- **Logging.** Queries given the first one's outcome, or refused from its cached
  refusal, count in `elodin_answers_coalesced_total`; those that asked do not.
  The query log shows `outcome=cached detail=coalesced` for a shared answer,
  `outcome=failed detail=upstream-coalesced` for a shared failure, or
  `detail=stale` where an expired copy was served.

## Serving stale answers

With `serve_stale`, an entry is kept for a day past its expiry, or until its
first RRSIG expires if that is sooner, and used when a fresh answer cannot be
got:

- The query goes upstream as a miss would. If nothing has come back after
  `stale_timeout` (RFC 8767 section 5's client response timer), the expired copy
  goes out with a 30-second TTL, or what its RRSIGs have left if that is less,
  and the refresh carries on in the background and caches what it gets. An
  answer the cache will not keep (a TTL of 0, a denial without a SOA, an
  unreadable name in a record's data, a private address `rebind` refuses) drops the expired copy instead, so the next query
  waits for the upstream. A SERVFAIL, a REFUSED, a truncated or unreadable
  reply, one whose signatures have lapsed, one whose answer section holds
  nothing at the name asked about, or no reply leaves the copy in place. A copy
  whose RRSIGs expired during the wait is not served: the client waits for the
  refresh, up to the upstream budget, and gets SERVFAIL if that fails too.
- One refresh per name runs at a time; clients arriving meanwhile get the expired
  copy at once.
- Keep `stale_timeout` under the client's own timeout (glibc gives up at five
  seconds, systemd-resolved sooner). `0` waits out the full upstream budget of
  two `upstream.timeout`s (ten seconds by default), by which time most clients
  have failed.
- An upstream that answers, SERVFAIL included, has answered: the client gets that
  reply. `serve_stale` covers an unreachable upstream, not a refusal.
- A query with RD clear is never answered from an expired copy: it makes no
  refresh for that copy to stand in for, and gets REFUSED as a miss does (RFC
  8767 section 5).
