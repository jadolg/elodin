package yaml

import "core:mem"
import "core:strings"
import "elodin:dns"
import "elodin:netx"

/*
A pragmatic YAML subset, sized for configuration files.

Supported: block mappings and sequences, nested structures by indentation,
plain / single-quoted / double-quoted scalars, flow sequences and mappings
([a, b] and {k: v}), block scalars (| and >, with the - and + chomping
indicators and an indentation indicator, read as YAML 1.2.2 section 8.1 reads
them), and comments.

Not supported: anchors and aliases, tags, multiple documents in one stream,
complex (?) keys, and multi-line plain scalars.

All but multiple documents are refused, as a parse error naming their line. A
complex `?` key and a multi-line plain scalar do not fit the "one key, one
value, indentation decides nesting" shape every line is read against. Anchors,
aliases and tags start with an indicator no plain scalar may start with (YAML
1.2.2 section 7.3.3), so `file: &f /tmp/x.log` and `domain: *.lan` are refused
by `plain_first_ok` rather than read as the text they hold. The same section
keeps `: ` out of a plain scalar, a `:` from ending a value, and the flow
indicators out of one inside a flow collection, so `a: b: c`, `[x: y]` and
`[fe80::]`, which YAML reads as mappings or refuses, are refused here too.
A quote opens a quoted scalar only where a scalar starts (`Quote_State`), so
the `'` in `a: don't # c` is text and the comment after it is still dropped.

Document markers are skipped rather than acted on: `scan_lines` drops any line
that is exactly `---` or `...`, so a file holding several documents is read as
one. A key a later document repeats at the top level is refused as a duplicate,
like any other key written twice; keys it does not repeat are added to the
first document's rather than rejected. That is the one case where the reading
differs from YAML's without saying so, and it is kept because a leading `---`
is common and harmless in a single-document file.
*/

Kind :: enum u8 {
	Scalar,
	Sequence,
	Mapping,
}

Node :: struct {
	kind:    Kind,
	// Scalar payload. `quoted` suppresses the null/bool/number interpretation
	// that bare scalars get, so "null" stays the string "null".
	scalar:  string,
	quoted:  bool,
	seq:     [dynamic]^Node,
	// `keys` preserves document order; `fields` is the lookup index.
	keys:    [dynamic]string,
	fields:  map[string]^Node,
}

Error :: struct {
	line: int,
	msg:  string,
}

MAX_DEPTH :: 200

// What `parse` reports when its allocator refused a request.
OUT_OF_MEMORY :: "there is no memory to read the document"

@(private)
Line :: struct {
	indent:   int,
	text:     string,
	num:      int,
	// A block scalar's body line, which scan_block_scalar took verbatim.
	verbatim: bool,
	// The input ends on this line, with no line break after it.
	no_break: bool,
}

@(private)
Parser :: struct {
	lines:     [dynamic]Line,
	pos:       int,
	depth:     int,
	allocator: mem.Allocator,
	err:       Maybe(Error),
}

// U+FEFF in UTF-8.
BYTE_ORDER_MARK :: "\xef\xbb\xbf"

// A `---` or `...` line, which this parser reads as the edge of a document.
@(private)
is_document_marker :: proc(line: string) -> bool {
	return line == "---" || line == "..."
}

/*
The document in `src` as a tree allocated from `allocator`, or the first error
in it with its line. Where `allocator` refuses any request the parse made, the
error is `OUT_OF_MEMORY` and no tree comes back: a refused append, map insert or
builder write drops what it was given without a word, and a tree built short
reads as a document without what it could not store.
*/
parse :: proc(src: string, allocator := context.allocator) -> (root: ^Node, err: Maybe(Error)) {
	watch := dns.kept_watch(allocator)
	if watch == nil {
		return nil, Error{0, OUT_OF_MEMORY}
	}
	p := Parser {
		allocator = dns.dry_watch_allocator(&watch.watch),
	}
	p.lines = make([dynamic]Line, 0, 64, p.allocator)
	defer delete(p.lines)

	// The line list is short where a request was refused, so a line error is
	// about another document than this one: the refusal comes first.
	if scan_err := scan_lines(&p, src); scan_err != nil {
		if watch.dry {
			return nil, Error{0, OUT_OF_MEMORY}
		}
		return nil, scan_err
	}

	if len(p.lines) == 0 {
		root = new_mapping(&p)
	} else {
		root = parse_block(&p, p.lines[0].indent)
	}
	if watch.dry {
		return nil, Error{0, OUT_OF_MEMORY}
	}
	if e, has := p.err.?; has {
		return nil, e
	}
	if p.pos < len(p.lines) {
		return nil, Error{p.lines[p.pos].num, "unexpected indentation"}
	}
	return root, nil
}

// A tab where indentation is expected (YAML 1.2.2 section 6.1).
@(private)
TAB_INDENT_MSG :: "tabs may not be used for indentation"

// The first line of `s` and what follows its line break. A break is CR LF, CR or
// LF (YAML 1.2.2 section 5.4, `b-break`); `broken` is false for a last line the
// input ends without one.
@(private)
take_line :: proc(s: string) -> (line: string, rest: string, broken: bool) {
	idx := strings.index_any(s, "\r\n")
	if idx < 0 {
		return s, "", false
	}
	if s[idx] == '\r' && idx + 1 < len(s) && s[idx + 1] == '\n' {
		return s[:idx], s[idx + 2:], true
	}
	return s[:idx], s[idx + 1:], true
}

@(private)
leading_spaces :: proc(s: string) -> int {
	n := 0
	for n < len(s) && s[n] == ' ' {
		n += 1
	}
	return n
}

@(private)
scan_lines :: proc(p: ^Parser, src: string) -> Maybe(Error) {
	num := 0
	rest := src
	// The first line, and the one after a `---` or `...`, may open a document.
	document_start := true
	for len(rest) > 0 || num == 0 {
		num += 1
		line: string
		line, rest, _ = take_line(rest)
		// YAML 1.2.2 section 9.1.1: each document may open with a byte order
		// mark, which is not content. One anywhere else is.
		// And one may sit ahead of a `---`, as a file run on behind another
		// with `cat` has it.
		if document_start || is_document_marker(strings.trim_right(strings.trim_prefix(line, BYTE_ORDER_MARK), " \t")) {
			line = strings.trim_prefix(line, BYTE_ORDER_MARK)
			document_start = false
		}
		line = strings.trim_right(line, " \t")

		indent := leading_spaces(line)
		if indent < len(line) && line[indent] == '\t' {
			return Error{num, TAB_INDENT_MSG}
		}

		body := line[indent:]
		if len(body) == 0 || body[0] == '#' {
			continue
		}
		if is_document_marker(body) {
			document_start = true
			continue
		}

		body = strip_comment(body)
		body = strings.trim_right(body, " \t")
		if len(body) == 0 {
			continue
		}
		append(&p.lines, Line{indent = indent, text = body, num = num})

		// Everything above treats the line as YAML. A block scalar's body is
		// not YAML but content, so it is taken verbatim instead.
		if parent, header, opens := opens_block_scalar(body, indent); opens {
			scan_block_scalar(p, &rest, &num, parent, header) or_return
		}
		if len(rest) == 0 {
			break
		}
	}
	return nil
}

@(private)
Block_Header :: struct {
	folded: bool,
	// `-`, `+`, or 0 for clip.
	chomp:  byte,
	// The indentation indicator, 1-9, or 0 where the content's own first line
	// sets the indentation.
	indent: int,
}

// `s` read as a block scalar header (YAML 1.2.2 section 8.1.1): `|` or `>`, then
// at most one chomping indicator and at most one indentation indicator, in
// either order. Its comment is already stripped.
@(private)
block_header :: proc(s: string) -> (h: Block_Header, ok: bool) {
	if len(s) == 0 || (s[0] != '|' && s[0] != '>') || len(s) > 3 {
		return {}, false
	}
	h.folded = s[0] == '>'
	for c in transmute([]byte)s[1:] {
		switch {
		case (c == '-' || c == '+') && h.chomp == 0:
			h.chomp = c
		case c >= '1' && c <= '9' && h.indent == 0:
			h.indent = int(c - '0')
		case:
			return {}, false
		}
	}
	return h, true
}

// Reports the indentation a block scalar's body must exceed, and its header,
// when `body` is a line whose value opens one. `- key: |` nests the block under
// the entry's content column, which is the same rewrite parse_sequence
// performs, while `- |` nests it under the dash itself: the block is the
// entry's own value.
@(private)
opens_block_scalar :: proc(body: string, indent: int) -> (parent: int, header: Block_Header, opens: bool) {
	text, col := body, indent
	dash_col := -1
	for is_sequence_entry(text) {
		dash_col = col
		text, col = strings.trim_space(text[1:]), entry_content_col(text, col)
	}
	if h, ok := block_header(text); ok {
		return dash_col if dash_col >= 0 else 0, h, dash_col >= 0
	}
	colon := find_key_colon(text) or_return
	h := block_header(strings.trim_space(text[colon + 1:])) or_return
	return col, h, true
}

/*
Takes a block scalar's body verbatim: a `#` in it is text rather than a
comment, and a blank line is a blank line rather than a separator to drop.

Each body line goes into `p.lines` at the block's indentation with that much
stripped, so what follows it - more spaces, a tab, trailing spaces - is its
text. An empty line, one with no more than the block's indentation of spaces,
is a line of no text (YAML 1.2.2 section 8.1.1.1 and `l-empty`). The block's
indentation is the header's indicator past `parent`, else the first content
line's, and a leading empty line deeper than that line is refused.

The body runs until a content line short of that indentation, or not past
`parent`; the empty lines before it are the block's own, which keep chomping
(section 8.1.1.2) counts. A tab where indentation is expected is refused, as
it is everywhere (section 6.1).
*/
// Where `scan_block_scalar` is in a block: its indentation, -1 until known, and
// the empty lines it has read but not yet placed.
@(private)
Block_Scan :: struct {
	parent:       int,
	block_indent: int,
	pending:      int,
	pending_num:  int,
	deepest:      int,
	deepest_num:  int,
}

@(private)
scan_block_scalar :: proc(p: ^Parser, rest: ^string, num: ^int, parent: int, header: Block_Header) -> Maybe(Error) {
	b := Block_Scan {
		parent       = parent,
		block_indent = parent + header.indent if header.indent > 0 else -1,
	}
	for len(rest^) > 0 {
		body, after, broken := take_line(rest^)
		line_num := num^ + 1
		indent := leading_spaces(body)
		if indent == len(body) && (b.block_indent < 0 || indent <= b.block_indent) {
			block_empty_line(&b, indent, line_num, broken)
			rest^, num^ = after, line_num
			continue
		}
		if block_line_ends(&b, body, indent, line_num) or_return {
			break
		}
		place_pending(p, &b, b.block_indent)
		append(&p.lines, Line{indent = b.block_indent, text = body[b.block_indent:], num = line_num, verbatim = true, no_break = !broken})
		rest^, num^ = after, line_num
	}
	// The empty lines that end the block are its own, for `+` to keep. A block
	// with no content line has no indentation of its own, so they go just past
	// `parent`, where every line of the block sits.
	place_pending(p, &b, b.block_indent if b.block_indent >= 0 else parent + 1)
	return nil
}

// An empty line is its line break (`l-empty`), so spaces that end the input
// without one are not a line.
@(private)
block_empty_line :: proc(b: ^Block_Scan, indent, line_num: int, broken: bool) {
	if !broken {
		return
	}
	if b.pending == 0 {
		b.pending_num = line_num
	}
	b.pending += 1
	if b.block_indent < 0 && indent > b.deepest {
		b.deepest, b.deepest_num = indent, line_num
	}
}

// Whether a line with text ends the block, setting the block's indentation
// from the first content line.
@(private)
block_line_ends :: proc(b: ^Block_Scan, body: string, indent, line_num: int) -> (ends: bool, err: Maybe(Error)) {
	if b.block_indent < 0 && indent > b.parent {
		b.block_indent = indent
		if b.deepest > b.block_indent {
			return false, Error{b.deepest_num, "a block scalar's leading empty line has more spaces than its first line"}
		}
	}
	if b.block_indent >= 0 && indent >= b.block_indent {
		return false, nil
	}
	// A line of no more than spaces and tabs is dropped by `scan_lines`, so a tab
	// in its indentation is refused here, where it is still seen.
	if body[indent] == '\t' {
		return false, Error{line_num, TAB_INDENT_MSG}
	}
	return true, nil
}

@(private)
place_pending :: proc(p: ^Parser, b: ^Block_Scan, indent: int) {
	for _ in 0 ..< b.pending {
		append(&p.lines, Line{indent = indent, text = "", num = b.pending_num, verbatim = true})
		b.pending_num += 1
	}
	b.pending = 0
}

/*
Tracks quoting across a line for the scanners that split it before any scalar
is parsed: strip_comment, find_key_colon and parse_flow's item scanner. They
have to agree, or one reads a quote the next does not.

A quote opens a quoted scalar only where a scalar starts (YAML 1.2.2 sections
7.3.1 and 7.3.2): at the start of the text, after a `- `, `? ` or `: `
indicator, or after a flow collection's `[`, `{` or `,`. Anywhere else it is
text in a plain scalar - `don't`, `5"` - and taking it for an opening quote
would hide the comment or separator behind it.
*/
@(private)
Quote_State :: struct {
	in_single, in_double: bool,
	// The next byte that is not whitespace starts a scalar.
	at_start:             bool,
	// Flow collections open, so `,` is a separator rather than text.
	depth:                int,
}

// Steps over the byte at `i`, returning how many bytes it took and whether
// they sat inside quotes; callers act on a byte only when it did not.
@(private)
quote_step :: proc(q: ^Quote_State, s: string, i: int) -> (n: int, quoted: bool) {
	c := s[i]
	if q.in_single {
		// `''` is an escaped quote inside single quotes, not a close and reopen.
		if c == '\'' {
			if i + 1 < len(s) && s[i + 1] == '\'' {
				return 2, true
			}
			q.in_single = false
		}
		return 1, true
	}
	if q.in_double {
		// A backslash escapes the byte after it, `\"` included, so both are
		// stepped over: otherwise an escaped quote closes the scalar early.
		if c == '\\' {
			return 2, true
		}
		if c == '"' {
			q.in_double = false
		}
		return 1, true
	}
	if c == ' ' || c == '\t' {
		return 1, false
	}
	start := q.at_start
	q.at_start = false
	followed_by_space := blank_or_end(s, i + 1)
	switch c {
	case '\'', '"':
		if start {
			q.in_single, q.in_double = c == '\'', c == '"'
			return 1, true
		}
	case '[', '{':
		if start || q.depth > 0 {
			q.depth += 1
			q.at_start = true
		}
	case ']', '}':
		if q.depth > 0 {
			q.depth -= 1
		}
	case ',':
		q.at_start = q.depth > 0
	case '-', '?':
		q.at_start = start && followed_by_space
	case ':':
		q.at_start = followed_by_space
	}
	return 1, false
}

// A `#` only opens a comment when it follows whitespace and sits outside quotes.
@(private)
strip_comment :: proc(s: string) -> string {
	q := Quote_State {
		at_start = true,
	}
	for i := 0; i < len(s); {
		n, quoted := quote_step(&q, s, i)
		if !quoted && s[i] == '#' && (i == 0 || s[i - 1] == ' ' || s[i - 1] == '\t') {
			return s[:i]
		}
		i += n
	}
	return s
}

// A node of `kind`, or nil where the allocator refused it, which `parse` reports
// with no tree: the parse ends there, so no line is read into the nil, and
// `parse_flow`, which reads within a line, stops on it.
@(private)
new_node :: proc(p: ^Parser, kind: Kind) -> ^Node {
	n := new(Node, p.allocator)
	if n == nil {
		p.pos = len(p.lines)
		return nil
	}
	n.kind = kind
	return n
}

@(private)
new_mapping :: proc(p: ^Parser) -> ^Node {
	n := new_node(p, .Mapping)
	if n == nil {
		return nil
	}
	n.keys = make([dynamic]string, 0, 8, p.allocator)
	n.fields = make(map[string]^Node, 8, p.allocator)
	return n
}

@(private)
new_sequence :: proc(p: ^Parser) -> ^Node {
	n := new_node(p, .Sequence)
	if n == nil {
		return nil
	}
	n.seq = make([dynamic]^Node, 0, 8, p.allocator)
	return n
}

@(private)
new_scalar :: proc(p: ^Parser, value: string, quoted: bool) -> ^Node {
	n := new_node(p, .Scalar)
	if n == nil {
		return nil
	}
	n.scalar = value
	n.quoted = quoted
	return n
}

@(private)
fail :: proc(p: ^Parser, line: int, msg: string) -> ^Node {
	if _, has := p.err.?; !has {
		p.err = Error{line, msg}
	}
	p.pos = len(p.lines)
	return new_scalar(p, "", false)
}

@(private)
is_sequence_entry :: proc(text: string) -> bool {
	return text == "-" || (len(text) >= 2 && text[0] == '-' && (text[1] == ' ' || text[1] == '\t'))
}

// The column a `- ` entry's content starts at. parse_sequence rewrites the
// entry to this column and opens_block_scalar nests a block body under it, so
// the two have to derive it the same way or they disagree about the block.
@(private)
entry_content_col :: proc(text: string, indent: int) -> int {
	col := indent + 1
	for col < indent + len(text) && text[col - indent] == ' ' {
		col += 1
	}
	return col
}

@(private)
parse_block :: proc(p: ^Parser, indent: int) -> ^Node {
	p.depth += 1
	defer p.depth -= 1
	if p.depth > MAX_DEPTH {
		line := p.lines[p.pos].num if p.pos < len(p.lines) else 0
		return fail(p, line, "too deeply nested")
	}
	if p.pos >= len(p.lines) {
		return new_scalar(p, "", false)
	}
	if is_sequence_entry(p.lines[p.pos].text) {
		return parse_sequence(p, indent)
	}
	return parse_mapping(p, indent)
}

@(private)
parse_mapping :: proc(p: ^Parser, indent: int) -> ^Node {
	node := new_mapping(p)

	for p.pos < len(p.lines) {
		line := p.lines[p.pos]
		if line.indent < indent {
			break
		}
		if line.indent > indent {
			return fail(p, line.num, "unexpected indentation inside a mapping")
		}
		if is_sequence_entry(line.text) {
			break
		}

		colon, ok := find_key_colon(line.text)
		if !ok {
			return fail(p, line.num, "expected 'key: value'")
		}
		raw_key := strings.trim_space(line.text[:colon])
		key, kerr := unquote_scalar(p, raw_key, line.num, key = true)
		if kerr {
			return fail(p, line.num, "malformed key")
		}
		// Refused rather than last-one-wins, which would drop the first in
		// silence: a setting the operator can see in the file doing nothing.
		if key in node.fields {
			return fail(p, line.num, strings.concatenate({"duplicate key \"", key, "\": a mapping names each key once"}, p.allocator))
		}
		rest := strings.trim_space(line.text[colon + 1:])
		p.pos += 1

		child := parse_value(p, rest, indent, line.num)
		if _, has := p.err.?; has {
			return node
		}
		append(&node.keys, key)
		node.fields[key] = child
	}
	return node
}

@(private)
parse_sequence :: proc(p: ^Parser, indent: int) -> ^Node {
	node := new_sequence(p)

	for p.pos < len(p.lines) {
		line := p.lines[p.pos]
		if line.indent < indent {
			break
		}
		if line.indent > indent {
			return fail(p, line.num, "unexpected indentation inside a sequence")
		}
		if !is_sequence_entry(line.text) {
			break
		}

		rest := strings.trim_space(line.text[1:])
		if rest == "" {
			p.pos += 1
			if p.pos < len(p.lines) && p.lines[p.pos].indent > indent {
				append(&node.seq, parse_block(p, p.lines[p.pos].indent))
			} else {
				append(&node.seq, new_scalar(p, "", false))
			}
			continue
		}

		// `- |` and `- >`: the entry's value is a block scalar, like the value
		// of any other key. A line that merely starts with `|` or `>` — `- |x` —
		// is not a valid block header, and parse_block_scalar rejects it rather
		// than reading it as the plain scalar "|x".
		if len(rest) > 0 && (rest[0] == '|' || rest[0] == '>') {
			p.pos += 1
			append(&node.seq, parse_block_scalar(p, rest, line.num))
			if _, has := p.err.?; has {
				return node
			}
			continue
		}

		// `- key: value` starts a mapping whose body may continue on following
		// lines aligned with `key`. Rewrite the entry as a plain line at that
		// column and let the block parser take it from there.
		_, is_map := find_key_colon(rest)
		if is_map || is_sequence_entry(rest) {
			content_col := entry_content_col(line.text, line.indent)
			p.lines[p.pos] = Line{indent = content_col, text = rest, num = line.num}
			append(&node.seq, parse_block(p, content_col))
			if _, has := p.err.?; has {
				return node
			}
			continue
		}

		p.pos += 1
		append(&node.seq, parse_flow_or_scalar(p, rest, line.num))
	}
	return node
}

// Handles the right-hand side of `key:`, which may be inline or a nested block.
@(private)
parse_value :: proc(p: ^Parser, rest: string, indent: int, line_num: int) -> ^Node {
	if rest == "" {
		if p.pos < len(p.lines) && p.lines[p.pos].indent > indent {
			return parse_block(p, p.lines[p.pos].indent)
		}
		// A sequence may also sit at the same column as its parent key.
		if p.pos < len(p.lines) && p.lines[p.pos].indent == indent && is_sequence_entry(p.lines[p.pos].text) {
			return parse_sequence(p, indent)
		}
		return new_scalar(p, "", false)
	}
	if rest[0] == '|' || rest[0] == '>' {
		return parse_block_scalar(p, rest, line_num)
	}
	return parse_flow_or_scalar(p, rest, line_num)
}

@(private)
parse_block_scalar :: proc(p: ^Parser, header: string, line_num: int) -> ^Node {
	// Anything but a header - `|x`, `|+x`, `| x`, `|0` - is invalid YAML, and is
	// refused here rather than misread, `|+x` as `|+` with a byte dropped.
	h, ok := block_header(header)
	if !ok {
		return fail(p, line_num, "invalid block scalar header: `|` or `>` takes at most one of `-` or `+` and one indentation indicator 1-9; quote a value that only starts with `|` or `>`")
	}
	start := p.pos
	for p.pos < len(p.lines) && p.lines[p.pos].verbatim {
		p.pos += 1
	}
	return new_scalar(p, block_text(p, p.lines[start:p.pos], h), true)
}

/*
The value of a block scalar whose body is `lines` (as scan_block_scalar left
them: stripped of the block's indentation, an empty line being one of no text),
per YAML 1.2.2 section 8.1. A literal block keeps every line break. A folded
one (section 8.1.3 and 6.5) joins two lines of text with a space, writes the
empty lines between them as breaks instead, and keeps every break next to a
more-indented line, one starting with a space or tab. The last content line's
break and the empty lines after it are chomped (section 8.1.1.2): strip drops
both, clip keeps the break, keep keeps both. A last line that ends the input
has no break to keep (`b-chomped-last`).
*/
@(private)
block_text :: proc(p: ^Parser, lines: []Line, h: Block_Header) -> string {
	last := len(lines) - 1
	for last >= 0 && lines[last].text == "" {
		last -= 1
	}
	b := strings.builder_make(p.allocator)
	empties := 0
	prev := ""
	for l, i in lines[:last + 1] {
		if l.text == "" {
			empties += 1
			continue
		}
		breaks := empties
		if i > empties {
			breaks += 1
			if h.folded && !more_indented(prev) && !more_indented(l.text) {
				breaks -= 1
				if empties == 0 {
					strings.write_byte(&b, ' ')
				}
			}
		}
		for _ in 0 ..< breaks {
			strings.write_byte(&b, '\n')
		}
		strings.write_string(&b, l.text)
		prev, empties = l.text, 0
	}
	switch h.chomp {
	case '-':
	case '+':
		// One per empty line after the last content line, and that line's own.
		kept := len(lines) - last - 1
		if last >= 0 && !lines[last].no_break {
			kept += 1
		}
		for _ in 0 ..< kept {
			strings.write_byte(&b, '\n')
		}
	case:
		if last >= 0 && !lines[last].no_break {
			strings.write_byte(&b, '\n')
		}
	}
	return strings.to_string(b)
}

// A folded block's more-indented line (YAML 1.2.2 `s-nb-spaced-text`), whose
// line breaks are kept rather than folded.
@(private)
more_indented :: proc(text: string) -> bool {
	return len(text) > 0 && (text[0] == ' ' || text[0] == '\t')
}

@(private)
parse_flow_or_scalar :: proc(p: ^Parser, text: string, line_num: int) -> ^Node {
	if len(text) > 0 && (text[0] == '[' || text[0] == '{') {
		node, consumed, ok := parse_flow(p, text, line_num)
		if !ok {
			return fail(p, line_num, "malformed flow collection")
		}
		if strings.trim_space(text[consumed:]) != "" {
			return fail(p, line_num, "trailing content after flow collection")
		}
		return node
	}
	value, bad := unquote_scalar(p, text, line_num)
	if bad {
		return fail(p, line_num, "malformed quoted scalar")
	}
	quoted := is_quoted(text)
	return new_scalar(p, value, quoted)
}

@(private)
parse_flow :: proc(p: ^Parser, text: string, line_num: int) -> (node: ^Node, consumed: int, ok: bool) {
	p.depth += 1
	defer p.depth -= 1
	if p.depth > MAX_DEPTH {
		fail(p, line_num, "too deeply nested")
		return nil, 0, false
	}
	closing := byte(']') if text[0] == '[' else byte('}')
	is_seq := text[0] == '['
	node = new_sequence(p) if is_seq else new_mapping(p)
	if node == nil {
		return nil, 0, false
	}

	// Entries are separated by exactly one `,`, and one may trail the last:
	// `[,x]`, `[x,,y]` and `[[a] [b]]` are not YAML.
	i := 1
	want_entry := true
	for {
		for i < len(text) && (text[i] == ' ' || text[i] == '\t') {
			i += 1
		}
		if i >= len(text) {
			return nil, 0, false
		}
		if text[i] == closing {
			return node, i + 1, true
		}
		if text[i] == ',' {
			if want_entry {
				return nil, 0, false
			}
			want_entry = true
			i += 1
			continue
		}
		if !want_entry {
			return nil, 0, false
		}
		want_entry = false
		// Any other bracket here closes a collection this one never opened, as
		// in `[1, 2}`. It has to be rejected on the spot: `flow_entry` stops an
		// item on a closer without consuming it, so leaving it would park the
		// loop on that byte and append an empty item forever.
		if text[i] == ']' || text[i] == '}' {
			return nil, 0, false
		}

		used := flow_entry(p, node, text[i:], line_num) or_return
		i += used
	}
}

/*
Add the entry `text` starts with to `node`, the flow collection it sits in, and
say how many bytes of `text` it took: a nested collection, or a scalar or
`key: value` ending at the `,` or closer after it. False when it is malformed.
*/
@(private)
flow_entry :: proc(p: ^Parser, node: ^Node, text: string, line_num: int) -> (used: int, ok: bool) {
	is_seq := node.kind == .Sequence
	if text[0] == '[' || text[0] == '{' {
		child: ^Node
		child, used = parse_flow(p, text, line_num) or_return
		if !is_seq {
			return 0, false
		}
		append(&node.seq, child)
		return used, true
	}

	// Inside this collection already, so the item ends at a `,` or a closer
	// back at depth 1.
	q := Quote_State {
		at_start = true,
		depth    = 1,
	}
	for used < len(text) {
		c := text[used]
		if !q.in_single && !q.in_double && q.depth == 1 && (c == ',' || c == ']' || c == '}') {
			break
		}
		n, _ := quote_step(&q, text, used)
		used += n
	}
	if used > len(text) {
		return 0, false
	}
	item := strings.trim_space(text[:used])
	if is_seq {
		append(&node.seq, flow_scalar(p, item, line_num) or_return)
		return used, true
	}
	return used, flow_pair(p, node, item, line_num)
}

// Add `item`, a `key: value` entry of flow mapping `node`, to it; false when it
// is malformed.
@(private)
flow_pair :: proc(p: ^Parser, node: ^Node, item: string, line_num: int) -> bool {
	colon := find_key_colon(item) or_return
	key, kbad := unquote_scalar(p, strings.trim_space(item[:colon]), line_num, flow = true, key = true)
	if kbad {
		return false
	}
	val_text := strings.trim_space(item[colon + 1:])
	// As in `parse_mapping`. `fail` keeps the first message, so this one is
	// what the caller's "malformed flow collection" gives way to.
	if key in node.fields {
		fail(p, line_num, strings.concatenate({"duplicate key \"", key, "\": a mapping names each key once"}, p.allocator))
		return false
	}
	append(&node.keys, key)

	// A flow map's value may itself be a flow collection, as in
	// `{answers: [a, b]}`.
	if len(val_text) > 0 && (val_text[0] == '[' || val_text[0] == '{') {
		child, used := parse_flow(p, val_text, line_num) or_return
		if strings.trim_space(val_text[used:]) != "" {
			return false
		}
		node.fields[key] = child
		return true
	}
	node.fields[key] = flow_scalar(p, val_text, line_num) or_return
	return true
}

// The scalar node `text`, a flow item or value; false when it is malformed.
@(private)
flow_scalar :: proc(p: ^Parser, text: string, line_num: int) -> (node: ^Node, ok: bool) {
	value, bad := unquote_scalar(p, text, line_num, flow = true)
	if bad {
		return nil, false
	}
	return new_scalar(p, value, is_quoted(text)), true
}

// Finds the ':' that separates a key from its value: it must be followed by a
// space or end the string, and must not sit inside quotes or a flow collection.
@(private)
find_key_colon :: proc(s: string) -> (idx: int, ok: bool) {
	q := Quote_State {
		at_start = true,
	}
	for i := 0; i < len(s); {
		n, quoted := quote_step(&q, s, i)
		// A `:` leaves the depth as it was, so it is read after the step.
		if !quoted && q.depth == 0 && s[i] == ':' && blank_or_end(s, i + 1) {
			return i, true
		}
		i += n
	}
	return 0, false
}

// Whether `s` ends at `i` or holds a space or tab there.
@(private)
blank_or_end :: proc(s: string, i: int) -> bool {
	return i >= len(s) || s[i] == ' ' || s[i] == '\t'
}

// YAML 1.2.2 section 7.3.3 (ns-plain-first): a plain scalar may not start with
// a c-indicator, and may start with `-`, `?` or `:` only when a character it
// could hold follows. In a flow collection that excludes the flow indicators,
// which unquote_scalar refuses anywhere in a flow item.
// This parser has no anchors, aliases, tags or directives, so a plain `&f x` or
// `*.lan` - an anchor and an alias to every other YAML reader - is refused with
// its line rather than read as text.
@(private)
plain_first_ok :: proc(s: string) -> bool {
	switch s[0] {
	case '-', '?', ':':
		return !blank_or_end(s, 1)
	case ',', '[', ']', '{', '}', '#', '&', '*', '!', '|', '>', '\'', '"', '%', '@', '`':
		return false
	}
	return true
}

// Whether `s` is written as a quoted scalar, which is what sets a node's
// `quoted`. A lone quote is not one, so it is checked as a plain scalar.
@(private)
is_quoted :: proc(s: string) -> bool {
	return len(s) >= 2 && (s[0] == '"' || s[0] == '\'')
}

/*
The text scalar `s` stands for: a plain one as written, a quoted one with its
quotes and escapes undone. `bad` when it is malformed; a plain scalar YAML would
read as something else also fails `p` with the reason. `flow` is a flow
collection's item, and `key` a mapping key.
*/
@(private)
unquote_scalar :: proc(p: ^Parser, s: string, line_num: int, flow := false, key := false) -> (out: string, bad: bool) {
	if !is_quoted(s) {
		if !plain_ok(p, s, line_num, flow = flow, key = key) {
			return "", true
		}
		return s, false
	}
	if s[len(s) - 1] != s[0] {
		return "", true
	}
	inner := s[1:len(s) - 1]
	if s[0] == '\'' {
		return unquote_single(p, inner)
	}
	return unquote_double(p, inner)
}

/*
Whether `s` may stand as a plain scalar (YAML 1.2.2 section 7.3.3); when it may
not, `p` fails with the reason and the remedy.
*/
@(private)
plain_ok :: proc(p: ^Parser, s: string, line_num: int, flow, key: bool) -> bool {
	if len(s) > 0 && !plain_first_ok(s) {
		fail(p, line_num, strings.concatenate({"a plain scalar may not start with `", s[:1], "` (YAML 1.2.2 section 7.3.3): quote it"}, p.allocator))
		return false
	}
	// A key is followed by its own `: `, so only a value can end on a `:`
	// that YAML would read as a mapping indicator.
	why := ""
	switch {
	case strings.contains(s, ": ") || strings.contains(s, ":\t"):
		why = "a plain scalar may not hold `: `"
	case !key && strings.has_suffix(s, ":"):
		why = "a plain value may not end in `:`"
	case flow && strings.contains_any(s, "[]{}"):
		why = "a plain scalar in a flow collection may not hold a bracket"
	}
	if why != "" {
		fail(p, line_num, strings.concatenate({why, " (YAML 1.2.2 section 7.3.3): quote it"}, p.allocator))
		return false
	}
	return true
}

// The text between a single-quoted scalar's quotes stands for; `bad` when a
// lone `'` inside it ends the scalar early.
@(private)
unquote_single :: proc(p: ^Parser, inner: string) -> (out: string, bad: bool) {
	if strings.index_byte(inner, '\'') < 0 {
		return inner, false
	}
	// Inside single quotes a `'` is written `''`; a lone one ends the
	// scalar, so `'x' 'y'` is two scalars rather than the text `x' 'y`.
	b := strings.builder_make(p.allocator)
	i := 0
	for i < len(inner) {
		if inner[i] == '\'' {
			if i + 1 >= len(inner) || inner[i + 1] != '\'' {
				return "", true
			}
			strings.write_byte(&b, '\'')
			i += 2
			continue
		}
		strings.write_byte(&b, inner[i])
		i += 1
	}
	return strings.to_string(b), false
}

// The text between a double-quoted scalar's quotes stands for; `bad` when an
// unescaped `"` ends it early or an escape is unknown or cut short.
@(private)
unquote_double :: proc(p: ^Parser, inner: string) -> (out: string, bad: bool) {
	if strings.index_any(inner, "\\\"") < 0 {
		return inner, false
	}
	b := strings.builder_make(p.allocator)
	i := 0
	for i < len(inner) {
		// An unescaped `"` ends the scalar, as in `"x" "y"`.
		if inner[i] == '"' {
			return "", true
		}
		if inner[i] != '\\' {
			strings.write_byte(&b, inner[i])
			i += 1
			continue
		}
		used, ok := write_escape(&b, inner, i + 1)
		if !ok {
			return "", true
		}
		i += 1 + used
	}
	return strings.to_string(b), false
}

/*
Write to `b` the character the escape at `inner[at:]`, just past its `\`, stands
for (YAML 1.2 section 5.7), and say how many bytes of `inner` it took; false for
an escape that is unknown or cut short.
*/
@(private)
write_escape :: proc(b: ^strings.Builder, inner: string, at: int) -> (used: int, ok: bool) {
	if at >= len(inner) {
		return 0, false
	}
	switch inner[at] {
	case 'n':
		strings.write_byte(b, '\n')
	case 't':
		strings.write_byte(b, '\t')
	case 'r':
		strings.write_byte(b, '\r')
	case '0':
		strings.write_byte(b, 0)
	case '\\', '"', '/', ' ', '\t':
		strings.write_byte(b, inner[at])
	case 'a':
		strings.write_byte(b, 0x07)
	case 'b':
		strings.write_byte(b, 0x08)
	case 'e':
		strings.write_byte(b, 0x1b)
	case 'f':
		strings.write_byte(b, 0x0c)
	case 'v':
		strings.write_byte(b, 0x0b)
	case 'N':
		strings.write_rune(b, 0x85)
	case '_':
		strings.write_rune(b, 0xa0)
	case 'L':
		strings.write_rune(b, 0x2028)
	case 'P':
		strings.write_rune(b, 0x2029)
	case 'x', 'u', 'U':
		width := 2 if inner[at] == 'x' else 4 if inner[at] == 'u' else 8
		r := hex_escape(inner, at + 1, width) or_return
		strings.write_rune(b, r)
		return 1 + width, true
	case:
		return 0, false
	}
	return 1, true
}

/*
The code point a `\x`, `\u` or `\U` escape names: exactly `width` hex digits
at `at`. YAML 1.2 section 5.7 makes each a Unicode character, so `\xe9` is "é"
in UTF-8 rather than the byte 0xE9, and a surrogate half or a value past
U+10FFFF is no character at all.
Digits only, where `strconv` would also take a sign or a `_`.
*/
@(private)
hex_escape :: proc(s: string, at, width: int) -> (r: rune, ok: bool) {
	if at + width > len(s) {
		return 0, false
	}
	v: u32
	for c in transmute([]u8)s[at:at + width] {
		d := netx.hex_digit(c) or_return
		v = v * 16 + u32(d)
	}
	// A surrogate half, or past the last code point, is no character.
	return rune(v), v <= 0x10ffff && (v < 0xd800 || v > 0xdfff)
}

