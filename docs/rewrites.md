# Rewrites

```yaml
rewrites:
  - domain: nas.home
    answer: 192.168.1.50
  - domain: "*.lan"
    answers: [192.168.1.10, "fd00::10"]
  - domain: old.example.com
    answer: new.example.com    # a name becomes a CNAME
  - domain: telemetry.example.com
    answer: block              # answered as if it were on a blocklist
```

- Rewrites are matched before everything else, the block lists included.
- Wildcards match subdomains only: `*.lan` covers `host.lan`, not `lan`.
  Quote them: unquoted, `*` starts a YAML alias and the file is refused.
  A wildcard on the root (`*.`, or `*` alone) would match every name and is
  refused.
- Names are compared ignoring ASCII case only. Ordinary spaces around a name
  are trimmed.
- A domain or answer name holding a character outside ASCII is refused, and
  the error names it (`U+00FC`). A client asks for an international name in
  punycode, so write `bücher.lan` as `xn--bcher-kva.lan`; delete a no-break
  space, zero-width space or BOM pasted with the name. A name of raw octets is
  written in `\DDD` escapes (`b\195\188cher.lan`).
- `ttl` sets the answer's TTL: 0 to 2147483647 seconds (RFC 2181 §8), as a
  number or a duration such as `5m`; the default is 300 seconds.

**CNAMEs are followed.** The answer carries the target's records after the
alias, looked up as if the client had asked for the target: another rewrite, the
block lists, the cache, then the upstream. (glibc and musl report a bare CNAME
answer as not found.)

- A chain stops at the first name it has already passed, or after 8 aliases.
- With RD clear, the target's records are added only if this server has them
  without asking an upstream.
- A refused target leaves the alias alone as the answer.
- A target that is not a rewrite gets its own query log line. Metrics count the
  query once, by the target's outcome, or as rewritten where the target was
  refused or is a special-use name.

## Other record types

An answer may be a type and its RDATA, spelled as in a zone file:

```yaml
rewrites:
  - domain: example.com
    answers:
      - "MX 10 mail.example.com"       # preference, then the host
      - "MX 20 backup.example.com"
      - 'TXT "v=spf1 include:_spf.example.com -all"'
  - domain: _sip._tcp.example.com
    answer: "SRV 0 5 5060 sip.example.com"   # priority, weight, port, target
  - domain: nas.home
    answers: ["A 192.168.1.50", "AAAA fd00::50"]
```

- Types: `A`, `AAAA`, `CNAME`, `MX`, `TXT` and `SRV`, fields in their RFC order.
- The short forms still work: a bare address is A or AAAA, a bare name is a
  CNAME, `block` sinks the name. A type token counts only when something follows
  it, so `answer: mx` is a CNAME to the host `mx`.
- TXT unquoted is one string to the end of the line. Quoted, it is a sequence of
  strings (`'TXT "part one" "part two"'`), which anything over 255 bytes needs,
  that being the per-string limit. Inside quotes `\"` is a quote and `\\` a
  backslash; numeric escapes (`\065`) are not read.
- MX exchanges and SRV targets get no address in the additional section; clients
  ask for it themselves.

**A rule holding only MX, TXT and SRV records is additive.** It answers the
types it lists, and every other type at that name is looked up as if the rule
were not there (later rules, then the upstream). This is dnsmasq's `--mx-host`
and `--txt-record`: a real domain keeps its website while you add mail records.
Add an address, a name or `block` to the rule and it answers for the whole name,
so types it has no record of are NODATA.

**Names a rule makes exist.** A name above a rule (`b.example` for a rule on
`a.b.example`), a wildcard rule's own domain (`example` for `*.example`), and
the types an additive rule does not answer are looked up upstream. If the
upstream answers NXDOMAIN, the client gets NODATA with the upstream's SOA: the
name exists here, and a client that caches a name error drops every name below
it too (RFC 8020). A signed NXDOMAIN (one carrying NSEC or NSEC3, or validated
here) is passed on as it is, as is one whose CNAME chain cannot be followed to
its end or runs past 32 records. A reload that changes `rewrites` keeps the
answer cache, so such an answer already cached keeps its rcode until it expires,
as any cached answer does (see [cache](cache.md)).

**CNAME constraints.** A CNAME must be the only record in its rule, and there may
be only one (RFC 2181 section 10.1). Put other records on the name it points at.
`block` is not a record and is allowed beside it.

**Config errors**, each naming the rule and failing `--check`:

- a type with bad RDATA (`MX ten mail.example.com`);
- a type this does not answer (`PTR nas.home`, `NS ns1.internal`);
- any other answer with a space in it that does not start with a type;
- a CNAME beside another record;
- a host name the wire cannot carry, in `domain` or an answer: a label over 63
  bytes or a name over 255;
- a TXT record over 64999 bytes of RDATA, or a rule whose records cannot all go
  in one 65535-byte message. Each record is charged its RDATA, a 255-byte owner
  name and its 10-byte header against the 65264 bytes left once the message's
  header and a question of the longest name are written, so a TXT record within
  its own limit always fits on its own. `block` is not a record and is not
  charged. A record that fits on its own may still leave no room for the CNAME
  in front of it when another rule's CNAME is chased to it; that answer is sent
  truncated.

## Reverse lookups

A rule that hands out an address also answers its PTR, with the rule's TTL:
`nas.home` above answers `50.1.168.192.in-addr.arpa`, so `nslookup 192.168.1.50`
returns `nas.home`. This matches dnsmasq and AdGuard Home and needs no
configuration. Other types at a synthesised name are NODATA with an SOA, not
forwarded.

No PTR is synthesised for:

- a wildcard rule, which has no one name to point back at;
- a rule with `answer: block`;
- a rule the forward direction never reaches (shadowed by an earlier wildcard or
  an earlier rule with the same `domain:`), unless the shadowing rule hands out
  the same address;
- an address outside RFC 1918, RFC 3927 link-local, `fd00::/8` unique-local and
  RFC 4291 IPv6 link-local. A public address's PTR belongs to its owner; loopback
  and `0.0.0.0` are excluded as sinkholes.

Precedence:

- An address named by several rules gets the first rule's name in file order.
- A rule written for the reverse name itself wins outright.
- A `dnssec.trust_anchors` entry over the reverse zone turns synthesis off for
  the names it covers while `dnssec.enabled` is on, since a synthesised answer
  is unsigned and a validating client below you holding the same anchor would
  get SERVFAIL.

**Watch out:** if you sink a name by pointing it at a LAN host (a block page on
the router), that host's reverse becomes the sunk name. Say so with
`ptr: false`:

```yaml
rewrites:
  - domain: ads.example.com
    answer: 192.168.1.10
    ptr: false               # keep .10's own reverse
```

The rule keeps its forward answer and stops claiming the address. File order
settles it too, and `answer: block` or the [sink lists](blocking.md#sink-lists)
sink a name without an address to reverse.

**Watch out:** reverse answers make your local names sweepable. Anyone the
[client allow list](access-control.md#who-may-ask) admits can walk RFC 1918
reverse space and collect them, as with dnsmasq and AdGuard Home. The allow list
defaults to local networks only; if yours is wide, keep that in mind.
