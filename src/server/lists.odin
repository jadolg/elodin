package server

import "base:runtime"
import "core:fmt"
import "core:hash"
import "core:os"
import "core:path/filepath"
import "core:strings"
import "core:sync"
import "core:sys/linux"
import "core:sys/posix"
import "core:time"
import "elodin:config"
import "elodin:dns"
import "elodin:filter"
import "elodin:logx"
import "elodin:quote"
import "elodin:sandbox"
import "elodin:loop"
import "elodin:upstream"

/*
Loading and refreshing sink lists.

Remote lists are cached on disk. A refresh that fails falls back to the cached
copy, so a network outage cannot silently turn blocking off. Where there is no
copy either, a refresh keeps the rules already in effect rather than swapping in
a set that lacks a list it had (#411); see `reload_filters_from`.
*/

FETCH_TIMEOUT :: 30 * time.Second
/*
The whole download, redirects included (#445): `FETCH_TIMEOUT` bounds one read,
and a host sending a little just inside it could otherwise hold the refresh -
and every rebuild after it, a reload's change to the rules included, which
waits for it (see `Rebuild`) - for as long as the body limit allows.
Five minutes is a 64 MB list, the most `fetch_url` accepts, at under 2 Mbit/s.
*/
FETCH_DEADLINE :: 5 * time.Minute

/*
How soon a refresh that could not bring every list up to date is tried again,
doubling on each further failure up to `blocking.refresh` (#411), so a list one
outage kept from loading is not out of effect, or out of date, for a whole
interval - a day by default.
*/
REFRESH_RETRY_FIRST :: 1 * time.Minute
/*
The longest a retry waits, whatever `blocking.refresh` says. `small-device.yaml`
refreshes weekly, and a box that boots during a long outage gets its lists
within the hour of the network coming back, not hours after.
*/
REFRESH_RETRY_MAX :: 1 * time.Hour

// How one list fared in a load.
List_Load :: enum u8 {
	// Downloaded, read from its file, or served from a cached copy still
	// inside the refresh window.
	Current,
	// The download failed and a cached copy older than the window stood in, or
	// a later build of the rebuild read the list again: what it read cannot be
	// told from an older copy (`load_lists`).
	Stale,
	// Neither the source nor a cached copy could be read: it adds nothing.
	Unavailable,
	// The download arrived holding no rules and there is no copy: it adds
	// nothing, but is empty rather than lost, so it holds nothing back.
	Empty,
	// There was no memory to read it or to hold its rules, or it was left out
	// for that: it adds nothing, and is retried.
	No_Memory,
}

/*
Build a fresh pair of rule sets from the configuration.

Returns them ready to hand to `filter.engine_swap`, the operator's own rules
in each one's `own` set; the caller is responsible for destroying whatever that
swap displaces. When `loads` is given it has one
slot per list, `blocking.lists` then `blocking.allowlists`, and says how each
one fared.

`passes`, by the same slots when given, carries what earlier builds of one
rebuild did (`List_Pass`): a list left out is not loaded and is `.No_Memory` in
`loads`. `whole` is false when there was no memory to build the sets whole: to
read a list, or to hold a rule. The lists after the one that ran out, and the
operator's rules, are not tried; the one that ran out is `.No_Memory` in `loads`
(`ran_out_of_memory` finds it). Both sets are nil when there is no memory to
make them.
*/
build_filter_sets :: proc(
	cfg: ^config.Config,
	allow_network: bool,
	loads: []List_Load = nil,
	passes: []List_Pass = nil,
) -> (
	block, allow: ^filter.Set,
	whole: bool,
) {
	move_query_named_caches(cfg)
	for &load in loads {
		load = .No_Memory
	}
	block, allow = make_filter_sets()
	if block == nil {
		return nil, nil, false
	}
	whole = load_lists(cfg, block, allow, allow_network, loads, passes) && add_operator_rules(cfg, block, allow)
	return
}

// An empty pair of sets with their `own` sets, or nils when there is no memory
// for them.
@(private)
make_filter_sets :: proc() -> (block, allow: ^filter.Set) {
	block, allow = filter.set_make(), filter.set_make()
	if block != nil && allow != nil {
		block.own, allow.own = filter.set_make(), filter.set_make()
		if block.own != nil && allow.own != nil {
			return
		}
	}
	filter.set_destroy(block)
	filter.set_destroy(allow)
	return nil, nil
}

// The list in slot `i` of a rebuild's `loads`: `blocking.lists`, then
// `blocking.allow_lists`, which are `allow`.
@(private)
list_at :: proc(cfg: ^config.Config, i: int) -> (list: config.Block_List, allow: bool) {
	if lists := len(cfg.blocking.lists); i >= lists {
		return cfg.blocking.allow_lists[i - lists], true
	}
	return cfg.blocking.lists[i], false
}

// What the builds of one rebuild have done with a list so far.
List_Pass :: struct {
	// There was no memory for it: it is not loaded again in this rebuild.
	left_out: bool,
	// An earlier build read it, downloading as that one could, and found
	// `found`. A later one reads its copy rather than download again.
	read:     bool,
	found:    List_Load,
}

// The set a list's block rules land in: an allowlist's entries always land in
// the allow set, whatever syntax the file happens to use.
@(private)
list_target :: proc(block, allow: ^filter.Set, as_allowlist: bool) -> ^filter.Set {
	return allow if as_allowlist else block
}

/*
Parse `list`'s cached copy into the sets in place of a download that holds no
rules, which is not cached and has added nothing to them. `text` is the download
on the way in and the copy on the way out, for the caller to free; `not_ascii` is
the download's count of names skipped. `.Empty` where there is no copy: the
download arrived and holds nothing, so the list is empty, not lost, and does not
hold the other lists back as `reload_filters_from` holds them for a list it
cannot reach. It stays not current, and so retried.
*/
@(private)
parse_copy_instead :: proc(
	cfg: ^config.Config,
	list: config.Block_List,
	block, allow: ^filter.Set,
	as_allowlist: bool,
	text: ^string,
	not_ascii: int,
) -> (
	load: List_Load,
	added, copy_not_ascii: int,
) {
	logx.warnf("list %s: the download holds no rules, so it is not cached", list.name)
	// A download of nothing but international names is one to name.
	warn_not_ascii(list.name, not_ascii)
	delete(text^)
	text^, load = cached_copy(cfg, list, .Stale)
	#partial switch load {
	case .No_Memory:
		return
	case .Unavailable:
		return .Empty, 0, 0
	}
	added, _, copy_not_ascii = parse_list_text(list_target(block, allow, as_allowlist), allow, text^, list.format)
	if !filter.set_whole(block) || !filter.set_whole(allow) {
		return .No_Memory, 0, 0
	}
	return
}

/*
Load every list not left out into the sets, saying in `loads` how each fared
in this build; false at the first that is `.No_Memory`. One no earlier build
read downloads as `allow_network` says. One read before reads its copy, which is
`.Stale`: whether it is the download the earlier read saved cannot be told, and
it may be older. One whose download held no rules and had no copy stays
`.Empty`; one the earlier read downloaded with no copy to read again, which it
could not save (a `cache_dir` that cannot be written), is downloaded again.
*/
@(private)
load_lists :: proc(cfg: ^config.Config, block, allow: ^filter.Set, allow_network: bool, loads: []List_Load, passes: []List_Pass) -> bool {
	for i in 0 ..< len(cfg.blocking.lists) + len(cfg.blocking.allow_lists) {
		read := passes != nil && passes[i].read
		if passes != nil && passes[i].left_out {
			continue
		}
		list, as_allow := list_at(cfg, i)
		// One that ran out the first time has not been said of yet.
		again := read && passes[i].found != .No_Memory
		load := load_one_list(cfg, list, block, allow, allow_network && !read, as_allow, again = again)
		switch {
		case !read:
			if passes != nil {
				passes[i].read, passes[i].found = true, load
			}
		case load == .Current:
			load = .Stale
		case load == .Unavailable && passes[i].found == .Empty:
			load = .Empty
		case load == .Unavailable && allow_network && passes[i].found == .Current:
			load = load_one_list(cfg, list, block, allow, true, as_allow)
		}
		if loads != nil {
			loads[i] = load
		}
		if load == .No_Memory {
			return false
		}
	}
	return true
}

// The slot of the list a build that was not whole ran out of memory on, or -1
// when it ran out elsewhere: the first `.No_Memory` not left out, since every
// list before it was loaded.
@(private)
ran_out_of_memory :: proc(loads: []List_Load, passes: []List_Pass) -> int {
	for load, i in loads {
		if load == .No_Memory && !passes[i].left_out {
			return i
		}
	}
	return -1
}

/*
Add `blocking.rules` and `blocking.allow_rules` to the `own` sets of `block`
and `allow`, which no list's allow rule or `$badfilter` reaches; false when
there was no memory to hold them, and the sets are not whole. The operator's
`$badfilter` cancels what the lists added as well.
*/
@(private)
add_operator_rules :: proc(cfg: ^config.Config, block, allow: ^filter.Set) -> bool {
	for rule in cfg.blocking.rules {
		add_operator_rule(block, allow, rule, rule) or_return
	}
	for rule in cfg.blocking.allow_rules {
		// Entries here are allow rules whether or not they carry the @@ prefix.
		text := rule
		if !strings.has_prefix(text, "@@") {
			prefixed, err := strings.concatenate({"@@", rule}, context.temp_allocator)
			if err != nil {
				return false
			}
			text = prefixed
		}
		add_operator_rule(block, allow, text, rule) or_return
	}
	return true
}

// `add_operator_rules` for one rule, `text` as parsed and `rule` as written;
// false when there was no memory to hold it.
@(private)
add_operator_rule :: proc(block, allow: ^filter.Set, text, rule: string) -> bool {
	cancels := block.own.cancels + allow.own.cancels
	takes := operator_rule_takes(block.own, allow.own, text)
	if block.own.cancels + allow.own.cancels > cancels {
		filter.parse_rule(block, allow, text)
	}
	// A rule refused for want of memory is no rule to warn of.
	for set in ([]^filter.Set{block, allow, block.own, allow.own}) {
		if !filter.set_whole(set) {
			return false
		}
	}
	if !takes {
		warn_rule_adds_nothing(rule)
	}
	return true
}

/*
A list the file names only by a url with a query was cached, before #487, under
the whole url, so the file name held whatever key the query carried. Each such
copy moves to the name the list goes by now, or is removed when that url's copy
is there already: the key leaves `cache_dir`, and a box that boots offline still has the
list. A file that is some list's own cache under its current name is left alone,
and so is a disabled list's copy: nothing loads that list, and its name may be
another list's, which would then load its rules. Where there is no memory to
spell a name whole, nothing more is moved or removed: a name spelt short may be
another list's copy. The copies left move at the next load.
*/
@(private)
move_query_named_caches :: proc(cfg: ^config.Config) {
	dry: bool
	temp := dns.Dry_Watch{context.temp_allocator, &dry}
	context.temp_allocator = dns.dry_watch_allocator(&temp)
	lists := [][]config.Block_List{cfg.blocking.lists, cfg.blocking.allow_lists}
	current := cache_files_in_use(lists)
	// Whether a copy that may be due to move was held back for want of memory.
	held: bool
	moves: for set in lists {
		for list in set {
			// A url with neither query nor fragment is the list's name: its copy
			// is under the name it goes by now.
			if list.url == "" || list.file != "" || !list.enabled || list.named || config.url_name(list.url) == list.url {
				continue
			}
			// Spelt short, a name may read as some list's current copy, or as
			// none there: either skips the list, and nothing is done before the
			// check below, but its copy may be one held back.
			old := config.list_cache_name(list.url)
			old_path := cache_file_path(cfg, old)
			if current[old] || !cache_file_exists(old_path) {
				held ||= dry
				continue
			}
			names, _ := cache_names(cfg, list) // lint:allow a refusal sets `dry`, checked below
			// A copy under the current name that is of another url - one with no
			// query an earlier build cached there - is moved over, not kept.
			ours := copy_is_of(list, names)
			kept := ours && cache_file_exists(names.copy)
			// Before the remove or rename the names steer, which are not undone.
			if dry {
				held = true
				break moves
			}
			if kept {
				if err := os.remove(old_path); err != nil {
					logx.warnf("list %s: cannot remove the cached copy named by its url's query (%v)", list.name, err)
				}
				continue
			}
			// Named by this very url, so it is this url's copy. Unmarked for want of
			// memory, it moves at the next load; for any other reason it moves all
			// the same, so the key leaves `cache_dir`, and reads as no url's
			// download.
			source_tmp, ferr := stage_source(names)
			if ferr != nil {
				warn_cache_unwritable(cfg, names.source, ferr)
				if no_memory(ferr) {
					held = true
					break moves
				}
			}
			land_copy(cfg, list, names, ours, old_path, source_tmp)
		}
	}
	if held {
		logx.warnf("blocking: there is no memory to name the cached copies; those named by a url's query move at the next load")
	}
}

// The cache file names `lists` go by now, in the temp allocator.
@(private)
cache_files_in_use :: proc(lists: [][]config.Block_List) -> map[string]bool {
	current := make(map[string]bool, context.temp_allocator)
	for set in lists {
		for list in set {
			current[config.list_cache_file(list)] = true
		}
	}
	return current
}

// What a pair of sets, and their `own` sets, hold. Said of the sets being
// swapped in, so that a refresh `reload_filters_from` drops does not log a
// count nothing is enforcing.
@(private)
log_filter_sets :: proc(block, allow: ^filter.Set) {
	logx.infof(
		"filter: %d block rules (%d regex), %d allow rules (%d regex)",
		filter.set_count(block),
		len(block.regexes) + len(block.own.regexes),
		filter.set_count(allow),
		len(allow.regexes) + len(allow.own.regexes),
	)
	// The operator's refused rules each have their own warning.
	if refused := block.regex_refused + allow.regex_refused; refused > 0 {
		logx.warnf(
			"filter: %d regex rules skipped: a set holds %d of regex cost (compiled bytes, plus one for each character or range a class lists), and the lists loaded first used it up",
			refused,
			filter.MAX_REGEX_TOTAL,
		)
	}
}

/*
Whether the operator's rule added a rule or, as a `$badfilter`, took one back.
Looking for `badfilter` in the text instead would let a skipped one, such as
`$important, badfilter` or `$third-party,badfilter`, cancel nothing unremarked.
*/
@(private)
operator_rule_takes :: proc(block, allow: ^filter.Set, text: string) -> bool {
	cancels := block.cancels + allow.cancels
	return filter.parse_rule(block, allow, text) > 0 || block.cancels + allow.cancels > cancels
}

// A list skipping what it cannot honour is routine; the operator's own rule
// doing nothing is worth a word, since one that did block may now be skipped.
@(private)
warn_rule_adds_nothing :: proc(rule: string) {
	// A dnsmasq route has its own warning at startup.
	if !strings.has_prefix(strings.trim_space(rule), "server=/") {
		logx.warnf("blocking rule %q adds nothing: it carries a modifier DNS cannot honour or a $dnstype this engine cannot read, that takes its name past %d types, or that needs one set of types past the %d the rules above it left room for, is cosmetic, is a wildcard or path rule, is a regex this engine cannot run as AdGuard Home does (see docs/blocking.md), over %d compiled bytes or over %d written to compile it, or no longer fits the regex budget, names no domain, a $badfilter cancels it, or its name is not ASCII (write an international name in punycode, xn--...)", quote.Quoted(rule), filter.MAX_RULE_TYPES, filter.MAX_TYPE_FILTERS, filter.MAX_REGEX_PROGRAM, filter.MAX_REGEX_WORK)
	}
}

@(private)
// Load `list` into the sets, saying how it fared. `again` is a list an earlier
// build of the rebuild read and said so of, which this does not say again.
load_one_list :: proc(
	cfg: ^config.Config,
	list: config.Block_List,
	block, allow: ^filter.Set,
	allow_network: bool,
	as_allowlist: bool,
	again := false,
) -> List_Load {
	// A disabled list is expected to add nothing, which is not a failure.
	if !list.enabled {
		return .Current
	}

	text, load, downloaded := list_contents(cfg, list, allow_network)
	#partial switch load {
	case .Unavailable:
		if !again {
			logx.warnf("list %s: unavailable, skipping it", list.name)
		}
		return load
	case .No_Memory:
		return load
	}
	defer delete(text)

	allowed, broad := allow.taken, allow.broad
	added, held_rules, not_ascii := parse_list_text(list_target(block, allow, as_allowlist), allow, text, list.format)
	// What the text holds is not known, so a download neither replaces the
	// copy nor is said to hold no rules.
	if !filter.set_whole(block) || !filter.set_whole(allow) {
		return .No_Memory
	}
	/*
	A download replaces the cached copy only once it has been parsed and found
	to hold rules (#317), so an empty file mid-publish or an error page served
	as a 200 never becomes the copy every later fallback reads. Pi-hole falls
	back to its cached copy on an empty download likewise.
	*/
	if downloaded && held_rules {
		save_cached_copy(cfg, list, text)
	} else if downloaded {
		load, added, not_ascii = parse_copy_instead(cfg, list, block, allow, as_allowlist, &text, not_ascii)
		if load == .No_Memory || load == .Empty {
			return load
		}
	}
	if !again {
		logx.infof("list %s: %d rules, %d allow", list.name, added, allow.taken - allowed)
		warn_not_ascii(list.name, not_ascii)
		warn_broad_allow(list.name, allow.broad - broad)
	}
	return load
}

/*
A list's allow rule lifts every list's blocks, though not the operator's own
(`filter.engine_match`), so one that covers a whole top-level domain or every
name all but turns the lists off: worth a word, as nothing else would show it.
*/
@(private)
warn_broad_allow :: proc(name: string, broad: int) {
	if broad > 0 {
		logx.warnf("list %s: %d allow rules lift a whole top-level domain or every name from the lists' blocks", name, broad)
	}
}

/*
A stub asks for an international name in punycode (RFC 5891 section 5), and
a query spells any other byte past ASCII as \DDD, so such an entry can never
match. AdGuard Home's urlfilter refuses it likewise; converting it needs the
IDNA2008 and NFC tables RFC 5891 section 5 asks of a lookup.
*/
@(private)
warn_not_ascii :: proc(name: string, skipped: int) {
	if skipped > 0 {
		logx.warnf("list %s: %d names skipped as not ASCII; %s", name, skipped, dns.IDN_HINT)
	}
}

/*
Parse a list's text into the sets, and say whether it held rules: it added some,
took some back with `$badfilter`, or had regex rules refused because the lists
before it used up the budget. `added` alone would read a list of `$badfilter`
rules, or of regexes past the budget, as empty: never cached, never current.

`not_ascii` is how many of its names were refused as international names
written in UTF-8 (`filter.Set.not_ascii`).
*/
@(private)
parse_list_text :: proc(block, allow: ^filter.Set, text: string, format: config.List_Format) -> (added: int, held_rules: bool, not_ascii: int) {
	// An allowlist parses into the allow set as both targets: count it once.
	skipped :: proc(block, allow: ^filter.Set) -> int {
		return block.not_ascii + (0 if allow == block else allow.not_ascii)
	}
	cancels := block.cancels + allow.cancels
	before := skipped(block, allow)
	refused := block.regex_refused + allow.regex_refused
	// config.List_Format and filter.Format are declared in the same order so a
	// list's configured format maps straight across.
	added = filter.parse_list(block, allow, text, filter.Format(format))
	held_rules = added > 0 || block.cancels + allow.cancels > cancels || block.regex_refused + allow.regex_refused > refused
	not_ascii = skipped(block, allow) - before
	return
}

/*
A list's text, and how current it is. `downloaded` is true when it has just been
fetched and is not yet what the cache holds.
*/
@(private)
list_contents :: proc(
	cfg: ^config.Config,
	list: config.Block_List,
	allow_network: bool,
) -> (
	text: string,
	load: List_Load,
	downloaded: bool,
) {
	if list.file != "" {
		data, err := os.read_entire_file(list.file, context.allocator)
		if err != nil {
			// What was read before the error is handed back with it.
			delete(data)
		}
		if err == .Out_Of_Memory {
			logx.warnf("list %s: there is no memory to read %q", list.name, quote.Quoted(list.file))
			return "", .No_Memory, false
		}
		if err != nil {
			logx.warnf("list %s: cannot read %q (%v)%s", list.name, quote.Quoted(list.file), err, sandbox.refusal_hint(err, write = false))
			return "", .Unavailable, false
		}
		return string(data), .Current, false
	}
	if list.url == "" {
		return "", .Unavailable, false
	}

	// Without the network the cached copy is all there is, and --no-fetch asks
	// for exactly that, so it is not held against the load.
	load = .Current
	if allow_network {
		fresh, fetch := fetch_list(cfg, list)
		switch fetch {
		case .Fetched:
			return fresh, .Current, true
		case .Cache_Is_Fresh:
			if text, load = cached_copy(cfg, list, .Current); load != .Unavailable {
				return
			}
			// A fresh copy that cannot stand in - unreadable, or a page an
			// earlier build cached - is downloaded over. Otherwise the list
			// stays out of effect until the copy ages past the window, every
			// retry meanwhile skipping the download as fresh.
			if fresh, fetch = fetch_list(cfg, list, ignore_fresh = true); fetch == .Fetched {
				return fresh, .Current, true
			}
			return "", .Unavailable, false
		case .Failed:
			load = .Stale
		}
	}
	text, load = cached_copy(cfg, list, load)
	return
}

/*
The cached copy of a downloaded list, as `load` when it can be read, and
`.No_Memory` when an allocation naming, fingerprinting or reading it was
refused: what those find with no memory - a path cut short, a fingerprint not
read - is no verdict on the copy.
*/
@(private)
cached_copy :: proc(cfg: ^config.Config, list: config.Block_List, load: List_Load) -> (string, List_Load) {
	dry: bool
	heap := dns.Dry_Watch{context.allocator, &dry}
	temp := dns.Dry_Watch{context.temp_allocator, &dry}
	text: string
	got: List_Load
	{
		context.allocator = dns.dry_watch_allocator(&heap)
		context.temp_allocator = dns.dry_watch_allocator(&temp)
		text, got = read_cached_copy(cfg, list, load)
	}
	if dry {
		delete(text)
		logx.warnf("list %s: there is no memory to read the cached copy", list.name)
		return "", .No_Memory
	}
	return text, got
}

// `cached_copy`, on the allocators it watches.
@(private)
read_cached_copy :: proc(cfg: ^config.Config, list: config.Block_List, load: List_Load) -> (string, List_Load) {
	names, named := cache_names(cfg, list)
	if !named {
		return "", .Unavailable
	}
	cache_path := names.copy
	// A copy of another query is another list: `?category=ads` does not stand
	// in for `?category=malware`.
	if !copy_is_of(list, names) {
		// A fingerprint that is refused is not one of another url.
		if why := fingerprint_refusal(names.source); why != "" {
			logx.warnf("list %s: the fingerprint at %s is not read: %s", list.name, names.source, why)
		} else if cache_file_exists(cache_path) {
			logx.infof("list %s: the cached copy at %s is of another url", list.name, cache_path)
		}
		return "", .Unavailable
	}
	data, why, read := read_cache_file(cache_path, context.allocator)
	if !read {
		// There, and not read: say why, or a copy restored from a hard-link
		// backup, or put in place as a symlink, is just "unavailable".
		if why != "" {
			logx.warnf("list %s: the cached copy at %s is not read: %s", list.name, cache_path, why)
		}
		return "", .Unavailable
	}
	// A page an earlier build cached before downloads were checked (#317).
	if begins_with_markup(string(data)) {
		logx.warnf("list %s: the cached copy at %s is a web page, not a list", list.name, cache_path)
		delete(data)
		return "", .Unavailable
	}
	// An empty download an earlier build cached (#317), or a copy its in-place
	// write truncated before a crash (#411): no list either.
	if strings.trim(string(data), " \t\r\n") == "" {
		logx.warnf("list %s: the cached copy at %s is empty", list.name, cache_path)
		delete(data)
		return "", .Unavailable
	}
	logx.infof("list %s: using the cached copy at %s", list.name, cache_path)
	return string(data), load
}

/*
Write `text` as `list`'s cached copy, beside its url's fingerprint. Where there is
no memory to spell their names whole, or to read the fingerprint there, nothing
is written, and the copy before it, if any, is left as it was: a name spelt
short is another list's file, or one outside `cache_dir`.
*/
@(private)
save_cached_copy :: proc(cfg: ^config.Config, list: config.Block_List, text: string) {
	names, named := cache_names(cfg, list)
	// Read before anything is written: after a refusal, whose the fingerprint is
	// is not known.
	dry: bool
	temp := dns.Dry_Watch{context.temp_allocator, &dry}
	ours: bool
	{
		context.temp_allocator = dns.dry_watch_allocator(&temp)
		ours = named && copy_is_of(list, names)
	}
	if !named || dry {
		logx.warnf("list %s: there is no memory to name the cached copy; it is not saved", list.name)
		return
	}
	// filepath.dir returns a slice of its argument rather than a new string, so
	// there is nothing here to free.
	if dir := filepath.dir(names.copy); dir != "" {
		make_directories(dir)
	}
	// Both on disk before anything there goes, so a write that fails leaves the
	// copy there as it was, beside its own fingerprint.
	tmp, serr := stage_cache_file(names.copy, transmute([]byte)text)
	if serr != nil {
		warn_cache_unwritable(cfg, names.copy, serr)
		return
	}
	source_tmp, ferr := stage_source(names)
	// With no fingerprint of its own, the copy lands only beside this url's one
	// there: a named list's copy with none reads as the copy of any url the list
	// is given.
	if ferr != nil {
		warn_cache_unwritable(cfg, names.source, ferr)
		if !ours || !cache_file_exists(names.source) {
			os.remove(tmp)
			return
		}
	}
	if !land_copy(cfg, list, names, ours, tmp, source_tmp) {
		os.remove(tmp)
	}
}

/*
Put this url's copy, at `from`, and its fingerprint, staged at `source_tmp` (""
for none), at `names`. Another url's copy and fingerprint there, where `ours` is
false, are cleared first, and the fingerprint lands before the copy, so that a
stop at any point leaves no copy beside another url's fingerprint. False where
the copy did not land; the staged fingerprint is removed where it did not.
*/
@(private)
land_copy :: proc(cfg: ^config.Config, list: config.Block_List, names: Cache_Names, ours: bool, from, source_tmp: string) -> bool {
	landed := ours || clear_other_copy(list, names)
	if landed && source_tmp != "" {
		if err := os.rename(source_tmp, names.source); err != nil {
			warn_cache_unwritable(cfg, names.source, err)
			landed = false
		}
	}
	if !landed {
		if source_tmp != "" {
			os.remove(source_tmp)
		}
		return false
	}
	if err := os.rename(from, names.copy); err != nil {
		warn_cache_unwritable(cfg, names.copy, err)
		return false
	}
	return true
}

/*
Remove the copy at `names` and its fingerprint, which are not this url's, before
this url's fingerprint and copy go there. The copy goes first, so a stop between
the two leaves no copy beside that fingerprint. False where either is there
still.
*/
@(private)
clear_other_copy :: proc(list: config.Block_List, names: Cache_Names) -> bool {
	for path in ([]string{names.copy, names.source}) {
		if err := os.remove(path); err != nil && err != .Not_Exist {
			logx.warnf("list %s: cannot remove another url's cached copy at %s (%v)", list.name, path, err)
			return false
		}
	}
	return true
}

// Stage the fingerprint of `names`' url beside where it goes, for a url with a
// query; "" for a url with none.
@(private)
stage_source :: proc(names: Cache_Names) -> (tmp: string, err: os.Error) {
	if !names.fingerprinted {
		return "", nil
	}
	return stage_cache_file(names.source, transmute([]byte)names.fingerprint)
}

// Where `list`'s cached copy and its fingerprint are, and the fingerprint of its url.
@(private)
Cache_Names :: struct {
	copy, source, fingerprint: string,
	// False for a url with no query, which has no fingerprint.
	fingerprinted:             bool,
}

/*
The names of `list`'s cached copy, or false where an allocation spelling them was
refused: a name spelt short is another list's file, or one outside `cache_dir`.
*/
@(private)
cache_names :: proc(cfg: ^config.Config, list: config.Block_List) -> (names: Cache_Names, ok: bool) {
	dry: bool
	temp := dns.Dry_Watch{context.temp_allocator, &dry}
	context.temp_allocator = dns.dry_watch_allocator(&temp)
	names.copy = list_cache_path(cfg, list)
	names.source = source_path(names.copy)
	names.fingerprint, names.fingerprinted = source_of(list)
	return names, !dry
}

/*
A list whose url has a query is cached under a name without it, so the copy of
`?category=ads` would read as fresh for `?category=malware`, or for a rotated
key. A fingerprint of the url as sent goes in a file beside the copy, and only a
copy whose fingerprint matches is fresh, or stands in when a download fails;
any other is another list's, and is downloaded over. The fingerprint is never logged, and
the file name the log does show holds no part of the query. A url with no query
is the list its name says, and has none; a copy beside a fingerprint is of a url
with a query, so it is not fresh for one without.
*/
@(private)
source_of :: proc(list: config.Block_List) -> (src: string, has: bool) {
	sent := config.url_sent(list.url)
	if sent == config.url_name(list.url) {
		return "", false
	}
	return fmt.tprintf("%016x\n", hash.fnv64a(transmute([]byte)sent)), true
}

@(private)
source_path :: proc(cache_path: string) -> string {
	return fmt.tprintf("%s.src", cache_path)
}

/*
Whether the cached copy `names` names was downloaded from the url `list` names
now. A copy with no fingerprint is of a url with no query, or of a list the file
names: a build before #487 cached that under its name and wrote none.
*/
@(private)
copy_is_of :: proc(list: config.Block_List, names: Cache_Names) -> bool {
	if !cache_file_exists(names.source) {
		return !names.fingerprinted || list.named
	}
	if !names.fingerprinted {
		return false
	}
	data, _, read := read_cache_file(names.source, context.temp_allocator) // lint:allow why is `fingerprint_refusal`'s to report
	return read && string(data) == names.fingerprint
}

// Why the fingerprint at `source` is there and not read, or "" when it is read
// or not there; see `read_cache_file`.
@(private)
fingerprint_refusal :: proc(source: string) -> string {
	_, why, _ := read_cache_file(source, context.temp_allocator) // lint:allow only the reason is wanted
	return why
}

// When the file at `path` was modified, if it is a regular file.
@(private)
plain_cache_file :: proc(path: string) -> (modified: time.Time, ok: bool) {
	st: posix.stat_t
	if posix.stat(strings.clone_to_cstring(path, context.temp_allocator), &st) != .OK || !posix.S_ISREG(st.st_mode) {
		return {}, false
	}
	return time.unix(i64(st.st_mtim.tv_sec), i64(st.st_mtim.tv_nsec)), true
}

/*
Read a file of the list cache, if it is a regular file. O_NONBLOCK so a FIFO put
there does not hold the start. `why` says why a file that is there was not
read, and is empty for one that is not there. A root start that drops reads
the cache only after the drop (#755), so a link there reads nothing the
process could not open by name.
*/
@(private)
read_cache_file :: proc(path: string, allocator := context.allocator) -> (data: []byte, why: string, ok: bool) {
	// `core:sys/linux`'s flags, not `core:sys/posix`'s: those are the x86
	// values on every architecture.
	lfd, errno := linux.open(strings.clone_to_cstring(path, context.temp_allocator), {.NONBLOCK, .CLOEXEC})
	#partial switch errno {
	case .NONE:
	case .ENOENT:
		return nil, "", false
	case:
		return nil, fmt.tprintf("it cannot be opened (%v)", errno), false
	}
	defer linux.close(lfd)
	fd := posix.FD(lfd)
	st: posix.stat_t
	if posix.fstat(fd, &st) != .OK {
		return nil, "it cannot be read", false
	}
	if !posix.S_ISREG(st.st_mode) {
		return nil, "it is not a regular file", false
	}
	// No download is larger, so neither is a copy elodin wrote.
	if st.st_size > upstream.MAX_HTTP_BODY {
		return nil, "it is larger than any download", false
	}
	/*
	Read from the descriptor itself. `os.new_file` would wrap it, but panics
	where it cannot name it through /proc - a chroot without one - which would
	stop the start over a copy it can do without. A file that holds more or less
	than the size fstat gave is being written in place, and is refused rather
	than loaded part-written; the byte past that size is what shows more.
	*/
	out, merr := make([]byte, int(st.st_size) + 1, allocator)
	if merr != nil {
		return nil, "there is no memory to read it", false
	}
	n := 0
	for n < len(out) {
		rest := len(out) - n
		got := int(posix.read(fd, &out[n], uint(rest)))
		if got < 0 && posix.errno() == .EINTR {
			continue
		}
		if got < 0 {
			delete(out, allocator)
			return nil, fmt.tprintf("it cannot be read (%v)", posix.errno()), false
		}
		if got == 0 {
			break
		}
		n += got
	}
	if n != int(st.st_size) {
		delete(out, allocator)
		return nil, "its size changed while it was read", false
	}
	return out[:n], "", true
}

@(private)
Fetch :: enum u8 {
	Fetched,
	Cache_Is_Fresh,
	Failed,
}

@(private)
fetch_list :: proc(cfg: ^config.Config, list: config.Block_List, ignore_fresh := false) -> (text: string, fetch: Fetch) {
	// Skip the download when the cached copy is still within the refresh window.
	if !ignore_fresh && cache_is_fresh(cfg, list) {
		return "", .Cache_Is_Fresh
	}

	logx.infof("list %s: downloading %s", list.name, config.url_name(list.url))
	body, ferr := upstream.fetch_url(list.url, cfg.upstream.bootstrap, FETCH_TIMEOUT, FETCH_DEADLINE, context.allocator)
	if ferr != .None {
		logx.warnf("list %s: download failed (%v)", list.name, ferr)
		return "", .Failed
	}
	if begins_with_markup(string(body)) {
		// A captive portal's login page, or a mirror's error page served as a
		// 200 (#317). AdGuard Home refuses a list that opens `<html` or
		// `<!doctype` the same way.
		logx.warnf("list %s: the download is a web page, not a list", list.name)
		delete(body)
		return "", .Failed
	}
	return string(body), .Fetched
}

/*
Whether `list`'s cached copy is its url's and within the refresh window. Fresh
only as a copy `read_cache_file` will read: one it would refuse, read as fresh,
would be neither downloaded again nor loaded. Not fresh where an allocation
deciding it was refused: a name spelt short may be another list's fresh copy.
*/
@(private)
cache_is_fresh :: proc(cfg: ^config.Config, list: config.Block_List) -> bool {
	dry: bool
	temp := dns.Dry_Watch{context.temp_allocator, &dry}
	context.temp_allocator = dns.dry_watch_allocator(&temp)
	names, named := cache_names(cfg, list)
	modified, plain := plain_cache_file(names.copy)
	fresh := named && plain && time.diff(modified, loop.now()) < cfg.blocking.refresh && copy_is_of(list, names)
	return fresh && !dry
}

/*
Whether a download opens with markup. No list format this reads puts `<` first
on a line - hosts, domains, dnsmasq and adblock rules all begin otherwise - so a
body whose first non-blank byte is one is a page, not a list. Only ASCII blanks
are skipped: `strings.trim_space` would skip Unicode ones too.
*/
@(private)
begins_with_markup :: proc(body: string) -> bool {
	// A UTF-8 byte order mark is no blank, but a page may open with one.
	rest := strings.trim_left(strings.trim_prefix(body, filter.BOM), " \t\r\n")
	return strings.has_prefix(rest, "<")
}

/*
Write `body` whole to the temporary file beside `path`, on disk, and return its
name, for a rename over `path` to replace the copy there so that a crash at any
point leaves the old one or the new one whole on disk, never a truncated file
(#411). Nothing is left there where it fails.

A write in place truncates the copy first, and a power cut mid-write - on the
router or SD-card board `small-device.yaml` is for - leaves a partial list the
next start without a network would load as the whole of it. rename(2) replaces
the name atomically. The temporary name ends in `.tmp`, which no
`config.list_cache_file` result or fingerprint file does, so it cannot be another
list's.
*/
@(private)
stage_cache_file :: proc(path: string, body: []byte) -> (string, os.Error) {
	// Spelt short, it would be another file, in the cache or the working
	// directory, which the create below removes when it is there.
	tmp, aerr := strings.concatenate({path, ".tmp"}, context.temp_allocator)
	if aerr != nil {
		return "", aerr
	}
	/*
	Created afresh, O_EXCL, which fails on a symlink rather than following it.
	One already there - left by a stop mid-write, or planted - is removed and
	the create tried once more, which fails, writing nothing elsewhere, if one
	is put back in between.
	*/
	flags :: os.File_Flags{.Write, .Create, .Excl}
	perms :: os.Permissions_Read_All + {.Write_User}
	// No name is returned with an error: what is there is not this write's,
	// and a caller would rename it in.
	f, oerr := os.open(tmp, flags, perms)
	if oerr == .Exist {
		if rerr := os.remove(tmp); rerr != nil {
			return "", rerr
		}
		f, oerr = os.open(tmp, flags, perms)
	}
	if oerr != nil {
		return "", oerr
	}
	_, err := os.write(f, body)
	if err == nil {
		err = os.sync(f)
	}
	if cerr := os.close(f); err == nil {
		err = cerr
	}
	if err != nil {
		os.remove(tmp)
		return "", err
	}
	return tmp, nil
}

@(private)
list_cache_path :: proc(cfg: ^config.Config, list: config.Block_List) -> string {
	return cache_file_path(cfg, config.list_cache_file(list))
}

/*
`file` in `cache_dir`, spelt in the temp allocator, so that a refusal is one a
`dns.Dry_Watch` over it sees: `filepath.join` spells in `core:os`'s own arena,
and returns "" when that arena cannot grow.
*/
@(private)
cache_file_path :: proc(cfg: ^config.Config, file: string) -> string {
	if cfg.blocking.cache_dir == "" {
		return file
	}
	return strings.concatenate({strings.trim_right(cfg.blocking.cache_dir, "/"), "/", file}, context.temp_allocator)
}

/*
Whether a file of the cache is at `path`, its name spelt in the temp allocator,
so that a refusal is one a `dns.Dry_Watch` over it sees: `os.exists` spells in
`core:os`'s own arena, and reads false when that arena cannot grow.
*/
@(private)
cache_file_exists :: proc(path: string) -> bool {
	return linux.access(strings.clone_to_cstring(path, context.temp_allocator), linux.F_OK) == .NONE
}

/*
Report an unwritable cache directory once, not once per list.

Losing the on-disk cache is not fatal: the lists were downloaded and are in
effect. It only means the next start has to download them again instead of
falling back to a copy on disk, so it warrants one clear line rather than a
warning per list that reads like a failure to block anything.
*/
@(private)
cache_warned: bool

// Whether `err` is a refused allocation, which says nothing of the file or the
// directory it was for.
@(private)
no_memory :: proc(err: os.Error) -> bool {
	_, refused := err.(runtime.Allocator_Error)
	return refused
}

@(private)
warn_cache_unwritable :: proc(cfg: ^config.Config, cache_path: string, err: os.Error) {
	if no_memory(err) {
		logx.warnf("list cache: there is no memory to write %s", cache_path)
		return
	}
	if sync.atomic_exchange(&cache_warned, true) {
		return
	}
	logx.warnf(
		"blocking.cache_dir %q is not writable (%v)%s; lists are loaded but will be re-downloaded on each start",
		quote.Quoted(cfg.blocking.cache_dir),
		err,
		sandbox.refusal_hint(err, write = true),
	)
}

// Create `path` and every directory above it that is missing; an existing
// directory is not an error, and nothing is reported. Each is a prefix of
// `path`, sliced rather than spelt, so none is made short for want of memory.
make_directories :: proc(path: string) {
	for i in 1 ..< len(path) {
		if path[i] == '/' && path[i - 1] != '/' {
			_ = os.make_directory(path[:i])
		}
	}
	if path != "" {
		_ = os.make_directory(path)
	}
}

/*
Reload every list `cfg` names and swap the result in.

`cfg` is a rebuild's copy of the configuration rather than a pin on its
generation; see `Rebuild` and `rebuild_rules`. The old rule sets are destroyed
only after the swap returns them, at which point no new query can reach them.

A list that loaded last time and is unavailable now - no download and no
readable cached copy, say a cleared tmpfs `cache_dir` during an outage - would
have the swap take its rules out of effect until the next refresh a day later
(#411). The new sets are dropped instead and the ones in effect kept, whole: they
cannot be patched per list, being one merged set, and holding each list's text
in memory to rebuild from would double the footprint on the small devices this
runs on. A list that never loaded does not hold the others back, and neither does
a `file:` list: that one is the operator's own, and one deleted to lift its
blocks has to lift them, where a download is lost to the network.

A list there is no memory to read or hold is taken the same way, whatever its
kind (#765): one that loaded before holds the refresh back, and one that never
did is left out and the others built again without it (`build_what_fits`), so
no list is ever in effect cut short. With no memory for the operator's rules or
the sets themselves, a list that never loaded is left out first, the last one
loaded (`leave_out_newest`), and with none left to leave out the rebuild is
dropped; with no memory to record which lists loaded, it is dropped too, unless
no rule is in effect.

`current` is false when some list is unavailable or stood in for by a stale copy,
or the sets could not be built whole for want of memory, so the caller retries
sooner than the interval; see `retry_after`.
*/
reload_filters_from :: proc(s: ^Server, cfg: ^config.Config, allow_network: bool) -> (current: bool) {
	s.rules_no_memory = false
	loads, lerr := make([]List_Load, len(cfg.blocking.lists) + len(cfg.blocking.allow_lists))
	defer delete(loads)
	passes, perr := make([]List_Pass, len(loads))
	defer delete(passes)
	block, allow: ^filter.Set
	whole: bool
	if lerr == nil && perr == nil {
		block, allow, whole = build_what_fits(s, cfg, allow_network, loads, passes)
	} else {
		warn_no_memory(s)
	}
	if !whole {
		s.rules_no_memory = true
		filter.set_destroy(block)
		filter.set_destroy(allow)
		return false
	}

	current = true
	// Left out: retried whatever kind of list it is, and whatever holds the
	// refresh back below.
	for load in loads {
		if load == .No_Memory {
			s.rules_no_memory = true
			current = false
		}
	}
	settled, keep := lists_hold_back(s, cfg, loads)
	if keep {
		filter.set_destroy(block)
		filter.set_destroy(allow)
		return false
	}
	current &&= settled
	if !record_loaded(s, cfg, loads) {
		s.rules_no_memory = true
		current = false
		// With no rule in effect the sets are better in effect than not, and
		// the retry records them.
		if rules_in_effect(s) {
			warn_no_memory(s)
			filter.set_destroy(block)
			filter.set_destroy(allow)
			return false
		}
	}

	old_block, old_allow := filter.engine_swap(s.filters, block, allow)

	/*
	The answer cache is left as it is.

	Its entries were matched against the sets just displaced, and some of them -
	the ones whose answer leads somewhere else - have to be matched again before
	they are served. They carry the generation `engine_swap` has just moved past,
	which is what asks for that; see `serve_from_cache`. Emptying the cache here
	would do the same job in one line and take every unrelated entry with it,
	buying a burst of upstream traffic on every refresh interval to re-learn
	answers nothing was wrong with.
	*/

	// In-flight queries hold a read lock across their match, which the swap
	// waited on, so nothing can still be reading the displaced sets.
	filter.set_destroy(old_block)
	filter.set_destroy(old_allow)
	// Once the old sets are gone, so the line says the rebuild is over. Only a
	// rebuild swaps the sets, one at a time, so these are still the ones in effect.
	log_filter_sets(block, allow)
	return
}

/*
Whether the lists a build could not bring up to date leave it `settled`, and
whether one of them is to `keep` the rules in effect: a list that loaded before
and is unavailable now. A `file:` list holds neither back, and a list left out
for want of memory is the caller's to count.
*/
@(private)
lists_hold_back :: proc(s: ^Server, cfg: ^config.Config, loads: []List_Load) -> (settled, keep: bool) {
	settled = true
	for load, i in loads {
		if load == .Current || load == .No_Memory {
			continue
		}
		list, as_allow := list_at(cfg, i)
		// A retry is for a download. A missing `file:` list is the operator's
		// to put back, and retrying it would rebuild every set hourly for good.
		if list.file != "" {
			continue
		}
		settled = false
		if load == .Unavailable && s.lists_loaded[list_key(list, as_allow)] {
			logx.warnf("list %s: loaded before and unavailable now; keeping the rules already in effect", list.name)
			return false, true
		}
	}
	return
}

/*
Build the sets, leaving out each list there is no memory for that never loaded
(`lists_loaded`) and building the others again without it, as AdGuard Home goes
on with the filters that load. Where one that loaded before ran out, or the
operator's rules did, a list that never loaded is left out first, the last one
loaded, since those hold no rule in effect and may be what took the memory.
`passes` says which were. A build after the first downloads only the lists no
earlier one reached (`load_lists`). Not `whole`, saying why, when one that
loaded before or the operator's rules ran out with no list left to leave out,
or the sets themselves did; the sets are then the caller's to destroy.
*/
@(private)
build_what_fits :: proc(
	s: ^Server,
	cfg: ^config.Config,
	allow_network: bool,
	loads: []List_Load,
	passes: []List_Pass,
) -> (
	block, allow: ^filter.Set,
	whole: bool,
) {
	for {
		block, allow, whole = build_filter_sets(cfg, allow_network, loads, passes)
		if whole || block == nil {
			break
		}
		i := ran_out_of_memory(loads, passes)
		list: config.Block_List
		as_allow: bool
		if i >= 0 {
			list, as_allow = list_at(cfg, i)
		}
		switch {
		case i >= 0 && !s.lists_loaded[list_key(list, as_allow)]:
			logx.warnf("list %s: there is no memory to hold it; building the other lists without it", list.name)
			passes[i].left_out = true
		case leave_out_newest(s, cfg, loads, passes):
		case i >= 0:
			logx.warnf("list %s: loaded before and there is no memory to hold it now; keeping the rules already in effect", list.name)
			return
		case:
			warn_no_memory(s)
			return
		}
		filter.set_destroy(block)
		filter.set_destroy(allow)
	}
	if !whole {
		warn_no_memory(s)
	}
	return
}

/*
Leave out the last list the last build loaded that has not loaded before,
saying so, to make room for the ones that have and the operator's own rules;
false when there is none.
*/
@(private)
leave_out_newest :: proc(s: ^Server, cfg: ^config.Config, loads: []List_Load, passes: []List_Pass) -> bool {
	#reverse for load, i in loads {
		list, as_allow := list_at(cfg, i)
		// Only one that put rules in the sets takes memory from the others.
		if (load != .Current && load != .Stale) || passes[i].left_out || !list.enabled || s.lists_loaded[list_key(list, as_allow)] {
			continue
		}
		logx.warnf("list %s: left out, to make room for the lists already in effect and the operator's rules", list.name)
		passes[i].left_out = true
		return true
	}
	return false
}

/*
Record in `lists_loaded` which lists are in the sets about to be swapped in,
built aside and swapped whole: a list missing from it would not hold a later
refresh back when it is unavailable. False, leaving it as it was, when there is
no memory to.
*/
@(private)
record_loaded :: proc(s: ^Server, cfg: ^config.Config, loads: []List_Load) -> bool {
	loaded: map[u64]bool
	for load, i in loads {
		list, as_allow := list_at(cfg, i)
		// An empty or disabled list contributed nothing, so it has nothing to
		// keep later. Only a load is recorded: two entries for one source share
		// a key, and the one that loaded is the one whose rules are in effect.
		if list.enabled && (load == .Current || load == .Stale) && map_insert(&loaded, list_key(list, as_allow), true) == nil {
			delete(loaded)
			return false
		}
	}
	delete(s.lists_loaded)
	s.lists_loaded = loaded
	return true
}

// Whether any rule is in effect, from a list or the operator's own.
@(private)
rules_in_effect :: proc(s: ^Server) -> bool {
	stats := filter.engine_stats(s.filters)
	return stats.block_rules + stats.allow_rules > 0
}

// Say that a rebuild was dropped for want of memory, and what is in effect.
@(private)
warn_no_memory :: proc(s: ^Server) {
	if rules_in_effect(s) {
		logx.warnf("filter: there is no memory to build the rule sets; keeping the rules already in effect")
	} else {
		logx.warnf("filter: there is no memory to build the rule sets; no rules are in effect until a retry succeeds")
	}
}

/*
A list as `lists_loaded` knows it: where it is fetched from, and which kind of
list it is. A list keeps its history wherever a reload moves it, and a new one
starts with none, which is what it would have at startup.
*/
list_key :: proc(list: config.Block_List, allow: bool) -> u64 {
	// Hashed a part at a time, which needs no memory to spell the key.
	kind := [2]u8{u8(allow), 0}
	h := hash.fnv64a(kind[:])
	h = hash.fnv64a(transmute([]byte)list.url, h)
	h = hash.fnv64a([]byte{0}, h)
	return hash.fnv64a(transmute([]byte)list.file, h)
}

/*
How long to wait before the next refresh after one that was not `current`:
`REFRESH_RETRY_FIRST` after the first, doubling after each one since, and never
longer than the interval itself or `REFRESH_RETRY_MAX`. `retry` is the wait just
served, zero when the refresh before this one was current.
*/
refresh_retry :: proc(retry, interval: time.Duration) -> time.Duration {
	if retry <= 0 {
		return min(REFRESH_RETRY_FIRST, interval)
	}
	return min(retry * 2, interval, REFRESH_RETRY_MAX)
}

/*
The wait before the next rebuild after one that was `current` or not: zero for
none sooner than the interval. One that was not current is tried again only
where a list it lacked can come back, which needs the network (`no_fetch`
false) and refreshes (`refresh` above zero); one without the memory to be whole
(`no_memory`) is tried again whatever those say, at most REFRESH_RETRY_MAX
apart, since what it lacked was memory and the rules in effect may be none.
`retry` is the wait just served, as `refresh_retry` takes it.
*/
retry_after :: proc(current, no_memory, no_fetch: bool, refresh, retry: time.Duration) -> time.Duration {
	switch {
	case current:
		return 0
	case no_memory:
		return refresh_retry(retry, refresh if refresh > 0 else REFRESH_RETRY_MAX)
	case no_fetch || refresh <= 0:
		return 0
	}
	return refresh_retry(retry, refresh)
}

/*
Whether a rebuild the maintenance loop starts downloads: never under `no_fetch`,
and where refreshes are off (`refresh` zero) only one a reload asks for. The
loop starts no other there but a retry for want of memory (`refresh_due`),
which reads the copies on disk, as refreshes off asks.
*/
rebuild_fetches :: proc(no_fetch, after_reload: bool, refresh: time.Duration) -> bool {
	return !no_fetch && (after_reload || refresh > 0)
}

// How long after the last refresh the next one is due.
refresh_wait :: proc(retry, interval: time.Duration) -> time.Duration {
	return retry if retry > 0 else interval
}

/*
Whether a refresh is due `since` the last one. Where refreshes run, with the
network (`no_fetch` false) and `refresh` above zero, once the retry or the
interval has been waited; where they do not, only a retry for want of memory
(`no_memory`, `retry_after`), so a retry a download's failure left pending
before a reload turned refreshes off does not run.
*/
refresh_due :: proc(no_fetch, no_memory: bool, refresh, retry, since: time.Duration) -> bool {
	if (no_fetch || refresh <= 0) && !(no_memory && retry > 0) {
		return false
	}
	return since >= refresh_wait(retry, refresh)
}
