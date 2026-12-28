package config

// The `blocking` section: its lists, rules and the answer a blocked name gets.

import "core:fmt"
import "core:net"
import "elodin:dns"
import "elodin:quote"
import "elodin:netx"
import "elodin:yaml"

@(private)
parse_v4 :: proc(l: ^Loader, s: string, path: string, dst: ^[4]u8) {
	addr := netx.parse_address(s)
	if v4, is_v4 := addr.(net.IP4_Address); is_v4 {
		dst^ = cast([4]u8)v4
		return
	}
	errorf(l, "%s: %q is not an IPv4 address", path, quote.Quoted(s))
}

@(private)
parse_v6 :: proc(l: ^Loader, s: string, path: string, dst: ^[16]u8) {
	if bytes, is_v6 := netx.address_bytes(netx.parse_address(s)); is_v6 {
		dst^ = bytes
		return
	}
	errorf(l, "%s: %q is not an IPv6 address", path, quote.Quoted(s))
}

@(private)
load_block_lists :: proc(l: ^Loader, n: ^yaml.Node, path: string) -> []Block_List {
	// `items` answers nil for a single value or a mapping, which would read
	// `lists: https://...` as no lists at all.
	if !yaml.is_null(n) && n.kind != .Sequence {
		errorf(l, "%s: expected a list, with a \"-\" in front of each entry", path)
		return nil
	}
	entries := yaml.items(n)
	if len(entries) == 0 {
		return nil
	}
	out := make([dynamic]Block_List, 0, len(entries), l.allocator)
	for e, i in entries {
		bl: Block_List
		ok: bool
		if e == nil || e.kind == .Scalar {
			bl, ok = block_list_from_text(l, e, path, i)
		} else {
			bl, ok = block_list_from_map(l, e, fmt.tprintf("%s[%d]", path, i))
		}
		if ok {
			append(&out, bl)
		}
	}
	return out[:]
}

// A list entry written as its url or file alone, `path[i]`; false where it is refused, which is said.
@(private)
block_list_from_text :: proc(l: ^Loader, e: ^yaml.Node, path: string, i: int) -> (bl: Block_List, ok: bool) {
	bl.enabled = true
	s, is_text := yaml.as_string(e)
	// A bare `-` or `- ""` names nothing to read, and would otherwise be
	// counted as a list by `--check` and load no rules at startup.
	if !is_text || s == "" {
		errorf(l, "%s[%d]: needs either a url or a file", path, i)
		return {}, false
	}
	if !is_http_url(s) {
		bl.file = s
		bl.name = s
		return bl, true
	}
	if !url_is_valid(s) {
		errorf(l, "%s[%d]: %s", path, i, LIST_URL_RULE)
		return {}, false
	}
	bl.url = s
	bl.name = url_name(s)
	return bl, true
}

// A list entry written as a mapping, at `item_path`; false where it is refused, which is said.
@(private)
block_list_from_map :: proc(l: ^Loader, e: ^yaml.Node, item_path: string) -> (bl: Block_List, ok: bool) {
	bl.enabled = true
	if !check_keys(l, e, item_path, "name", "url", "file", "enabled", "format") {
		return {}, false
	}
	opt_string(l, e, "name", &bl.name, item_path)
	bl.named = bl.name != ""
	opt_string(l, e, "url", &bl.url, item_path)
	opt_string(l, e, "file", &bl.file, item_path)
	opt_bool(l, e, "enabled", &bl.enabled, item_path)
	if f: string; opt_string(l, e, "format", &f, item_path) {
		switch dns.name_fold(f, context.temp_allocator) {
		case "auto":
			bl.format = .Auto
		case "hosts":
			bl.format = .Hosts
		case "domains", "domain", "plain":
			bl.format = .Domains
		case "adblock", "abp":
			bl.format = .Adblock
		case:
			errorf(l, "%s.format: unknown format %q (want auto, hosts, domains or adblock)", item_path, quote.Quoted(f))
		}
	}
	if bl.url == "" && bl.file == "" {
		errorf(l, "%s: needs either a url or a file", item_path)
		return {}, false
	}
	// A file is `file:`, so a url is a list host's: http or https.
	if bl.url != "" && (!url_is_valid(bl.url) || !is_http_url(bl.url)) {
		errorf(l, "%s.url: %s", item_path, LIST_URL_RULE)
		return {}, false
	}
	if bl.name == "" {
		bl.name = url_name(bl.url) if bl.url != "" else bl.file
	}
	return bl, true
}

@(private)
load_blocking :: proc(l: ^Loader, cfg: ^Config) {
	n := yaml.get(l.root, "blocking")
	if n == nil {
		return
	}
	check_keys(
		l,
		n,
		"blocking",
		"enabled",
		"block_ttl",
		"refresh",
		"cache_dir",
		"response",
		"custom_ipv4",
		"custom_ipv6",
		"lists",
		"allowlists",
		"rules",
		"allow",
	)
	opt_bool(l, n, "enabled", &cfg.blocking.enabled, "blocking")
	opt_ttl(l, n, "block_ttl", &cfg.blocking.block_ttl, "blocking")
	opt_duration(l, n, "refresh", &cfg.blocking.refresh, "blocking")
	opt_string(l, n, "cache_dir", &cfg.blocking.cache_dir, "blocking")

	load_block_response(l, n, cfg)
	if s: string; opt_string(l, n, "custom_ipv4", &s, "blocking") {
		parse_v4(l, s, "blocking.custom_ipv4", &cfg.blocking.custom_ipv4)
	}
	if s: string; opt_string(l, n, "custom_ipv6", &s, "blocking") {
		parse_v6(l, s, "blocking.custom_ipv6", &cfg.blocking.custom_ipv6)
	}

	cfg.blocking.lists = load_block_lists(l, yaml.get(n, "lists"), "blocking.lists")
	cfg.blocking.allow_lists = load_block_lists(l, yaml.get(n, "allowlists"), "blocking.allowlists")

	opt_string_list(l, n, "rules", &cfg.blocking.rules, "blocking", "rules")
	opt_string_list(l, n, "allow", &cfg.blocking.allow_rules, "blocking", "rules")
}

// `blocking.response`: the mode a blocked name is answered with.
@(private)
load_block_response :: proc(l: ^Loader, n: ^yaml.Node, cfg: ^Config) {
	response: string
	has_response := opt_string(l, n, "response", &response, "blocking")
	// `null` names a mode as well as YAML's empty value: written bare, it is the
	// mode, which `opt_string` reads as the key left out.
	if r := yaml.get(n, "response"); !has_response && r != nil && r.kind == .Scalar && r.scalar != "" && r.scalar != "~" {
		response, has_response = r.scalar, true
	}
	if !has_response {
		return
	}
	switch dns.name_fold(response, context.temp_allocator) {
	case "nxdomain", "nx_domain":
		cfg.blocking.response = .NX_Domain
	case "nodata", "no_data", "empty":
		cfg.blocking.response = .No_Data
	case "zeroip", "zero_ip", "null":
		cfg.blocking.response = .Zero_IP
	case "custom", "custom_ip":
		cfg.blocking.response = .Custom_IP
	case "refused":
		cfg.blocking.response = .Refused
	case:
		errorf(l, "blocking.response: unknown mode %q (want nxdomain, nodata, zeroip, custom or refused)", quote.Quoted(response))
	}
}

// A list url, which the fetcher reads with either scheme and no other.
@(private)
is_http_url :: proc(s: string) -> bool {
	return has_scheme(s, "http://") || has_scheme(s, "https://")
}

// A list url goes into a request line and `Host` the same way.
@(private)
LIST_URL_RULE :: "a list url must be an http:// or https:// url of visible ASCII, its host present, with no userinfo and any port 0 to 65535 in digits"
