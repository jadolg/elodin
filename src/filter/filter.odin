package filter

import "core:mem"
import "core:mem/virtual"
import "core:strings"
import "core:sync"
import "elodin:brlock"
import "elodin:dns"

/*
Domain matching for sink lists.

Every rule is stored once, keyed by the domain it names (see table.odin), with
flags saying what the rule covers:

  - Apex        the domain itself           (hosts entries, "example.com")
  - Subdomains  everything below it         ("*.example.com")

An adblock rule such as `||example.com^` sets both. A lookup therefore costs one
table probe for the apex plus one probe per parent label, which is bounded by the
domain's depth rather than by the size of the list.
*/

Rule_Flag :: enum u8 {
	Apex,
	Subdomains,
	// The entry is followed by `$dnstype` filter ids (table.odin), and `Apex`
	// and `Subdomains` say what it covers for every type.
	Typed,
}

// What covers a name: nothing, only a `$dnstype` rule, or a rule for every type.
Coverage :: enum u8 {
	None,
	Typed,
	Any,
}

Rule_Flags :: bit_set[Rule_Flag;u8]

Decision :: enum u8 {
	None,
	Blocked,
	Allowed,
}

// Longest domain normalised on the stack: the longest a name's presentation
// form can be.
@(private)
MAX_NORMALISED :: dns.MAX_NAME_PRESENTATION

Set :: struct {
	names:     Table,
	// What `$badfilter` rules have taken back, kept so a rule arriving later -
	// further down the list, or from the next one - is cancelled too.
	cancelled: map[string]Rule_Flags,
	// How many `$badfilter` rules were taken, so one that adds nothing can be
	// told from one that was skipped.
	cancels:   int,
	// Every distinct `$dnstype` filter a rule here has, by the id a `.Typed`
	// table entry holds, and the ids by content; see `type_intern`.
	filters:    [dynamic]Type_Filter,
	filter_ids: map[string]u32,
	// `/re/` rules, matched after the name tables; `engine_match` says when, and
	// regex.odin what bounds them.
	regexes:       [dynamic]Regex_Rule,
	// The patterns `regexes` holds, so a line is checked against them in one
	// probe rather than a scan: past the budget every line still asks.
	regex_held:    map[string]^Held_Regex,
	// What they cost, in `regex_cost`'s units: program bytes and class entries.
	regex_bytes:   int,
	// Patterns turned away because `regex_bytes` was already at its budget.
	regex_refused: int,
	// Names refused only for an international name's characters past ASCII,
	// written in UTF-8 rather than punycode (#400), so the loader can say so; see
	// `rule_key` for which characters those are.
	not_ascii:     int,
	// What `regex_add` parses and trial-compiles into, emptied after each call:
	// a fresh arena a pattern cost a map and unmap, 4 µs a line.
	regex_scratch: virtual.Arena,
	arena:     virtual.Arena,
	allocator: mem.Allocator,
	// Names any rule covers, for any type, plus the regex patterns held.
	count:     int,
	// Rules taken, as `parse_list` counts them, and of those the ones that
	// cover a whole top-level domain or more: a name rule on one label that
	// covers what is below it, or a pattern matching both `BROAD_PROBES`.
	taken:     int,
	broad:     int,
	// An allocation building the set failed, so it lacks a rule or a
	// `$badfilter` it was given; see `set_whole`.
	out_of_memory: bool,
	/*
	The operator's own rules of this set's kind, or nil: in a block set the
	ones no list's allow rule lifts, and in an allow set the ones that lift any
	block. `engine_match` says how. Destroyed and trimmed with this set.
	*/
	own:           ^Set,
}

Engine :: struct {
	// Taken by every match, so a striped lock rather than an `RW_Mutex`: see
	// `brlock` for what one word all the readers write costs.
	lock:       brlock.Lock,
	block:      ^Set,
	allow:      ^Set,
	/*
	Which rule sets these are, counted up on every swap.

	A number rather than a timestamp: what a caller needs of it is only whether
	it is the same one it saw last, and two swaps inside one clock tick are a
	thing a reload loop can do. Zero is "no list has ever been loaded", which is
	what a caller that has never asked can stamp its own work with and be sure of
	being told to ask again.

	It exists for answers held somewhere else. A decision this engine makes about
	a name is made afresh every time it is asked, so nothing here needs it; a
	decision *cached* elsewhere - the resolver keeps whole answers, matched
	against the lists when they were stored - has no other way to notice that the
	lists it was matched against are gone.
	*/
	generation: u64,
	// Rule counts. What was asked and what was blocked is the server's to
	// count, once per query, and a shared counter here would be written by every
	// thread on every match.
	stats:      Stats,
}

Stats :: struct {
	block_rules: int,
	allow_rules: int,
}

// An empty set, or nil when there is no memory for one.
set_make :: proc() -> ^Set {
	s, err := new(Set)
	if err != nil {
		return nil
	}
	if virtual.arena_init_growing(&s.arena) != nil {
		free(s)
		return nil
	}
	s.allocator = virtual.arena_allocator(&s.arena)
	if !table_init(&s.names, context.allocator) || !set_init(s) {
		set_destroy(s)
		return nil
	}
	return s
}

// The containers `s` keeps in `s.allocator`; false when there is no memory for
// them.
@(private)
set_init :: proc(s: ^Set) -> bool {
	s.cancelled = make(map[string]Rule_Flags, s.allocator)
	s.filter_ids = make(map[string]u32, s.allocator)
	s.regexes = make([dynamic]Regex_Rule, s.allocator)
	s.regex_held = make(map[string]^Held_Regex, s.allocator)
	// The zero filter, which a `.Typed` entry's id 0 names.
	err: mem.Allocator_Error
	s.filters, err = make([dynamic]Type_Filter, 1, s.allocator)
	return err == nil && map_insert(&s.filter_ids, "\x00", 0) != nil
}

/*
Whether `s` holds every rule and `$badfilter` it was given: false once an
allocation building it has failed, when it must not be swapped in.
*/
set_whole :: proc(s: ^Set) -> bool {
	return !s.out_of_memory && !s.names.out_of_memory
}

set_destroy :: proc(s: ^Set) {
	if s == nil {
		return
	}
	set_destroy(s.own)
	table_destroy(&s.names)
	virtual.arena_destroy(&s.regex_scratch)
	virtual.arena_destroy(&s.arena)
	free(s)
}

/*
Add a rule for `domain`, reporting whether the set now covers it.

`domain` is taken as written by the list author; it is lowercased and stripped
of any trailing dot before being stored. A name no query can spell is refused,
and so is a rule a `$badfilter` has wholly cancelled, and a name past the 4 GiB
of names a set holds (`table_insert`), or one there is no memory to hold, which
leaves the set not whole (`set_whole`). A rule for only some query types
(`types`, from `$dnstype`) is refused when the name's rules would then list more
than MAX_RULE_TYPES of them.
*/
set_add :: proc(s: ^Set, domain: string, flags: Rule_Flags, types := ANY_TYPE) -> (stored: bool) {
	buf: [MAX_NORMALISED]u8
	key, ok, not_ascii := rule_key(domain, buf[:])
	if !ok {
		s.not_ascii += int(not_ascii)
		return false
	}
	add := flags - s.cancelled[key]
	if add == {} {
		return false
	}
	existing := table_entry(&s.names, key)
	held := entry_held(existing, len(key))
	switch {
	case type_is_any(types) && existing != nil:
		existing^ += add
		stored = true
	case type_is_any(types):
		stored = table_insert(&s.names, key, add)
	case:
		stored = typed_add(s, key, existing, add, types)
	}
	if stored && !held {
		s.count += 1
	}
	if stored {
		s.taken += 1
		s.broad += int(.Subdomains in add && strings.index_byte(key, '.') < 0)
	}
	return
}

/*
Take back what a rule for `domain` with `flags` would add, whether that rule is
already in the set or arrives after this.

ponytail: rules are stored merged per name, so this cancels the coverage rather
than one rule's text - `||x^$badfilter` also lifts a hosts entry for `x`, and
`||x^$important,badfilter` lifts a plain `||x^`, and `*.x$badfilter` (or
`||*.x^$badfilter`) narrows a `||x^` to its apex, where AdGuard would lift only the
rule written the same way. Keep rule texts per name if that ever matters.
*/
set_cancel :: proc(s: ^Set, domain: string, flags: Rule_Flags) {
	buf: [MAX_NORMALISED]u8
	key, ok, not_ascii := rule_key(domain, buf[:])
	if !ok {
		s.not_ascii += int(not_ascii)
		return
	}
	s.cancels += 1
	if existing, found := s.cancelled[key]; found {
		s.cancelled[key] = existing + flags
	} else {
		cancel_store(s, key, flags)
	}
	if existing := table_entry(&s.names, key); existing != nil {
		held := entry_held(existing, len(key))
		existing^ -= flags
		if .Typed in existing^ {
			ids := typed_ids(existing, len(key))
			for flag in flags {
				ids[int(flag)] = 0
			}
			typed_ids_store(existing, len(key), ids)
		}
		if held && !entry_held(existing, len(key)) {
			s.count -= 1
		}
	}
}

/*
`set_add` for a rule covering only some types: merged into what the name's other
such rules cover, one filter for its apex and one for below it. An anchor the
table covers for every type already takes nothing more, and one whose rules add
up to every type (`~A` and `~AAAA`) is covered for every type, as a plain rule
covers it. `entry` is `key`'s, or nil.
*/
@(private)
typed_add :: proc(s: ^Set, key: string, entry: ^Rule_Flags, flags: Rule_Flags, types: Type_Filter) -> bool {
	entry := entry
	add := flags - (entry^ if entry != nil else {})
	if add == {} {
		return true
	}
	ids: [2]u32
	if entry != nil && .Typed in entry^ {
		ids = typed_ids(entry, len(key))
	}
	buf: [2 * MAX_RULE_TYPES]u16
	every: Rule_Flags
	for flag in add {
		merged := type_union(s.filters[ids[int(flag)]], types, buf[:]) or_return
		if type_is_any(merged) {
			every += {flag}
			ids[int(flag)] = 0
		} else {
			ids[int(flag)] = type_intern(s, merged) or_return
		}
	}
	switch {
	case entry == nil:
		table_insert(&s.names, key, {.Typed}) or_return
		entry = table_entry(&s.names, key)
	case .Typed not_in entry^:
		entry = table_retype(&s.names, key)
		if entry == nil {
			return false
		}
	}
	entry^ += every
	typed_ids_store(entry, len(key), ids)
	return true
}

// Record that `key` is cancelled for `flags`; with no memory to, set
// `out_of_memory` instead.
@(private)
cancel_store :: proc(s: ^Set, key: string, flags: Rule_Flags) {
	held, err := strings.clone(key, s.allocator)
	if err != nil || map_insert(&s.cancelled, held, flags) == nil {
		s.out_of_memory = true
	}
}

// Whether any rule covers the name of `entry` (nil for none), for any type:
// what `count` counts.
@(private)
entry_held :: proc(entry: ^Rule_Flags, key_len: int) -> bool {
	if entry == nil {
		return false
	}
	return entry^ & {.Apex, .Subdomains} != {} || (.Typed in entry^ && typed_ids(entry, key_len) != {})
}

// What covers `name` for `qtype` as `flag` says: the table, for every type, or
// a `$dnstype` filter its entry holds.
@(private)
covers :: proc(s: ^Set, name: string, flag: Rule_Flag, qtype: dns.Type) -> Coverage {
	entry := table_entry(&s.names, name)
	switch {
	case entry == nil:
		return .None
	case flag in entry^:
		return .Any
	case .Typed in entry^ && type_matches(s.filters[typed_ids(entry, len(name))[int(flag)]], qtype):
		return .Typed
	}
	return .None
}

/*
Whether a `$dnstype` rule covers `normalised` for some type, whichever it is: its
own entry's apex, or a parent's subdomains.
*/
@(private)
set_covers_some_type :: proc(s: ^Set, normalised: string) -> bool {
	if s == nil || s.names.used == 0 {
		return false
	}
	flag, rest := Rule_Flag.Apex, normalised
	for rest != "" {
		if entry := table_entry(&s.names, rest); entry != nil && .Typed in entry^ && typed_ids(entry, len(rest))[int(flag)] != 0 {
			return true
		}
		idx := strings.index_byte(rest, '.')
		if idx < 0 {
			break
		}
		flag, rest = .Subdomains, rest[idx + 1:]
	}
	return false
}

/*
What covers `normalised` for `qtype`: its own entry's apex, or a parent's
subdomains. A rule for every type is looked for past one for some, so a block
can say which it was.
*/
set_cover :: proc(s: ^Set, normalised: string, qtype: dns.Type) -> (best: Coverage) {
	if s == nil || s.names.used == 0 {
		return .None
	}
	best = covers(s, normalised, .Apex, qtype)
	rest := normalised
	for best != .Any {
		idx := strings.index_byte(rest, '.')
		if idx < 0 {
			break
		}
		rest = rest[idx + 1:]
		if rest == "" {
			break
		}
		best = max(best, covers(s, rest, .Subdomains, qtype))
	}
	return
}

// Starts empty; rule sets arrive via `engine_swap` once a load completes, so a
// server can come up and answer before its lists have finished downloading.
engine_make :: proc() -> ^Engine {
	return new(Engine)
}

engine_destroy :: proc(e: ^Engine) {
	if e == nil {
		return
	}
	set_destroy(e.block)
	set_destroy(e.allow)
	free(e)
}

// Swap in freshly built rule sets, returning the old ones for the caller to
// destroy once no in-flight query can still be reading them. Neither may be a
// set already swapped in: each is trimmed before the lock, which would move
// slots under a query reading them.
engine_swap :: proc(e: ^Engine, block, allow: ^Set) -> (old_block, old_allow: ^Set) {
	// Before the lock: a set is done growing once it is swapped in, and this
	// copies its slots, which no query should wait on.
	for set in ([]^Set{block, allow, own(block), own(allow)}) {
		if set != nil {
			table_trim(&set.names)
		}
	}
	brlock.write_lock(&e.lock)
	defer brlock.write_unlock(&e.lock)
	old_block, old_allow = e.block, e.allow
	e.block, e.allow = block, allow
	// An atomic read-modify-write, not a plain read and an atomic store: the
	// write lock keeps other *writers* out and says nothing about the
	// lock-free readers in `engine_generation`, so a plain load here would be
	// one half of a race with them.
	sync.atomic_add(&e.generation, 1)
	e.stats.block_rules = set_count(block)
	e.stats.allow_rules = set_count(allow)
	return
}

// `s.own`, or nil when `s` is.
@(private)
own :: proc(s: ^Set) -> ^Set {
	return s.own if s != nil else nil
}

// The rules `s` and `s.own` hold; none for nil.
set_count :: proc(s: ^Set) -> int {
	if s == nil {
		return 0
	}
	return s.count + set_count(s.own)
}

/*
Which rule sets `engine_match` is answering from at the moment.

A caller that takes this number before matching, and stamps it onto what it
stores, cannot credit its result to a set that arrived after the match began: it
stamps the older number and is told to match again, which is the harmless
direction. `engine_swap` publishes the sets before it moves the number, both
under the write lock, so a reader that has seen the new number is matching
against the new sets.

Read without taking the lock; see below for why the write side makes that safe.
*/
engine_generation :: proc(e: ^Engine) -> u64 {
	if e == nil {
		return 0
	}
	/*
	Read without the lock, which the write side makes safe: `generation` is only
	ever moved inside `engine_swap`, under the write lock, by one atomic add. So
	an atomic load sees either the number before that add or the number after
	it, which is exactly what the read lock guarantees and is all a caller
	needs - the stamp it then writes is compared for equality, never ordered
	against another reader's.

	Worth the paragraph because this is on the hot path: it runs once per query
	on top of the read locks `engine_match` takes for the question and for each
	name in the chain, and `engine_walk` takes for a chain to walk, and a lock
	round trip here would be one more per query for a number that only a list
	reload changes.
	*/
	return sync.atomic_load(&e.generation)
}

/*
Decide what to do with a query name.

`name` may be in either wire-presentation form ("ads.example.com.") or plain
form; both normalise to the same key. Allow rules take precedence, matching how
Pi-hole and AdGuard treat their allowlists, within each of two tiers asked in
turn: the operator's own rules (`Set.own`), then the lists'. So the operator's
allow rules lift any block, and a list's allow rule lifts only the lists'
blocks, never the operator's (#802). With `own_only` only the operator's are
asked.

The regex rules come after the name tables, which settle most names in a few
probes. An allow regex still has to be asked about a name the block table lists,
and about one nothing blocks, since `Allowed` exempts an answer from the CNAME
walk; a block regex only about a name no table has blocked for every type.

`qtype` is the type the client asked for, which a `$dnstype` rule is matched
against. `typed_only`, when given, is set on a block to whether the name keeps
other types: only such rules made it, or a `$dnstype` allow rule that may lift
it exempts some of its types. Then the answer must not say it has none (RFC 8020
section 2), and the caller answers NODATA for NXDOMAIN.
*/
engine_match :: proc(e: ^Engine, name: string, qtype: dns.Type, typed_only: ^bool = nil, own_only := false) -> Decision {
	buf: [MAX_NORMALISED]u8
	key, ok := normalise(name, buf[:])
	if !ok {
		return .None
	}

	stripe := brlock.read_lock(&e.lock)
	defer brlock.read_unlock(&e.lock, stripe)
	return match_key(e, key, qtype, typed_only, own_only)
}

// `engine_match` for a normalised name, under the read lock.
@(private)
match_key :: proc(e: ^Engine, key: string, qtype: dns.Type, typed_only: ^bool, own_only: bool) -> Decision {
	own_allow := own(e.allow)
	decision := tier_match(own(e.block), own_allow, nil, key, qtype, typed_only)
	if decision == .Blocked && typed_only != nil && typed_only^ && !own_only {
		// The operator's block is for some types, but the lists may block the
		// rest with nothing to exempt one, and then the name keeps none.
		lists_typed: bool
		if tier_match(e.block, e.allow, own_allow, key, qtype, &lists_typed) == .Blocked && !lists_typed {
			typed_only^ = false
		}
	}
	if decision != .None || own_only {
		return decision
	}
	return tier_match(e.block, e.allow, own_allow, key, qtype, typed_only)
}

/*
What one tier's `block` and `allow` say of `key`. `also_allow`, the operator's
allow rules when these are the lists', may also exempt some of a blocked name's
types for `typed_only`.
*/
@(private)
tier_match :: proc(block, allow, also_allow: ^Set, key: string, qtype: dns.Type, typed_only: ^bool) -> Decision {
	if set_cover(allow, key, qtype) != .None {
		return .Allowed
	}
	listed := set_cover(block, key, qtype)
	if regex_lookup(allow, key, qtype, first = true) != .None {
		return .Allowed
	}
	// Past a block for some types, the regexes are asked only for whether it
	// was one for every type, which only `typed_only` wants to know.
	if listed == .None || (listed == .Typed && typed_only != nil) {
		listed = max(listed, regex_lookup(block, key, qtype, first = typed_only == nil))
	}
	if listed == .None {
		return .None
	}
	if typed_only != nil {
		typed_only^ = listed == .Typed || allows_some_type(allow, key, qtype) || allows_some_type(also_allow, key, qtype)
	}
	return .Blocked
}

// Whether a `$dnstype` rule in `allow` covers `key` for some type.
@(private)
allows_some_type :: proc(allow: ^Set, key: string, qtype: dns.Type) -> bool {
	// The zero filter alone in `filters`: the set holds no `$dnstype` rule
	// (`type_keep`), and most never do.
	return(
		allow != nil &&
		len(allow.filters) > 1 &&
		(set_covers_some_type(allow, key) || regex_lookup(allow, key, qtype, some_type = true) != .None) \
	)
}

// Which rules the names an answer's CNAMEs lead to are matched against, for
// `engine_walk`.
Walk :: enum u8 {
	// Every rule: no allow rule covers the question.
	All,
	// Only the operator's: a list's allow rule covers the question, which lifts
	// only the lists' rules, and the operator has block rules.
	Own,
	// None: the operator's allow rule covers the question, or a list's does
	// and the operator has no block rule.
	Nothing,
}

/*
What the names an answer to `name` leads to are still matched against
(`Walk`): an allow rule on the question exempts the whole answer from the
rules it may lift.
*/
engine_walk :: proc(e: ^Engine, name: string, qtype: dns.Type) -> Walk {
	buf: [MAX_NORMALISED]u8
	key, ok := normalise(name, buf[:])
	if !ok {
		return .All
	}

	stripe := brlock.read_lock(&e.lock)
	defer brlock.read_unlock(&e.lock, stripe)
	switch {
	case match_key(e, key, qtype, nil, false) != .Allowed:
		return .All
	case set_count(own(e.block)) > 0 && match_key(e, key, qtype, nil, true) != .Allowed:
		return .Own
	}
	return .Nothing
}

engine_stats :: proc(e: ^Engine) -> Stats {
	stripe := brlock.read_lock(&e.lock)
	defer brlock.read_unlock(&e.lock, stripe)
	return e.stats
}

// A query spells a control or non-ASCII byte as \DDD, so a rule holding one raw
// can never match; and a slash marks a line the parser mis-split. `not_ascii`
// says a byte past ASCII is all that refused it, so its punycode form would match:
// every such character is one `dns.idn_holds` admits. Any other, or ASCII no
// label holds (`*`, `:`), has no punycode form a stub sends.
// Nor can a key with an empty label (`.com`, `a..com`, `a..`, `a。。com`): only the
// root label is empty (RFC 1035 section 3.1), and `normalise` has stripped it; nor
// an ASCII key the wire cannot carry (a label past 63 bytes, a name past 255, a
// broken escape), which `dns.encode_name` judges as it does for config names.
@(private)
rule_key :: proc(domain: string, buf: []u8) -> (key: string, ok: bool, not_ascii: bool) {
	key, ok = normalise(domain, buf)
	if !ok {
		return
	}
	for c in transmute([]u8)key {
		if c == '/' || c <= 0x20 || c == 0x7f {
			return "", false, false
		}
		not_ascii ||= c >= 0x80
	}
	if !not_ascii {
		// A query name is `decode_name`'s spelling, so the key must come back
		// from the wire as written: that refuses what `encode_name` refuses, a
		// last dot (the root again, `normalise` having had one), and an escape
		// a query never spells (`\.`, `\097`, `\065`).
		// Written before read, so not zeroed: this runs once per list line.
		wire: [dns.MAX_NAME_WIRE]u8 = ---
		n, err := dns.encode_name(key, wire[:])
		back: [dns.MAX_NAME_PRESENTATION + 1]u8 = ---
		arena: mem.Arena
		mem.arena_init(&arena, back[:])
		spelt, _, derr := dns.decode_name(wire[:n], 0, mem.arena_allocator(&arena))
		if err != .None || derr != .None || dns.name_trim_root(spelt) != key {
			return "", false, false
		}
		return
	}
	// The full stops below end a label as `.` does, so two in a row, one first,
	// or one before the root dot `normalise` stripped, leave an empty label its
	// punycode form would hold too. A label's ASCII stays as it is in punycode,
	// so it alone may not pass the wire's 63 and 255 bytes.
	after_stop := true
	label, wire := 0, 1
	before := '.'
	for r in key {
		stop := r == '.' || r == 0x3002 || r == 0xff0e || r == 0xff61
		if stop && after_stop {
			return "", false, false
		}
		after_stop = stop
		if stop || r < 0x80 {
			label = 0 if stop else label + 1
			wire += 1
			if label > dns.MAX_LABEL_LEN || wire > dns.MAX_NAME_WIRE {
				return "", false, false
			}
		}
		switch r {
		case 'a' ..= 'z', '0' ..= '9', '-', '_', '.':
		case:
			// Any other ASCII is a symbol, which `idn_holds` refuses too.
			if !dns.idn_holds(r, before) {
				return "", false, false
			}
		}
		before = '.' if stop else r
	}
	if after_stop && strings.has_suffix(domain, ".") {
		return "", false, false
	}
	return "", false, true
}

@(private)
normalise :: proc(name: string, buf: []u8) -> (out: string, ok: bool) {
	s := dns.name_trim_root(name)
	if len(s) == 0 {
		return "", false
	}
	return dns.fold_into(s, buf)
}
