package yaml

import "core:fmt"
import "core:strings"
import "core:testing"
import "elodin:testkit"

/*
A document that reaches every allocation the parse makes: more lines than the
line list's first room, a mapping and a sequence past theirs, a flow sequence
and mapping, quoted scalars with escapes, a literal block with clip chomping and
a folded one.
*/
@(private = "file")
oom_doc :: proc() -> string {
	b := strings.builder_make(context.temp_allocator)
	strings.write_string(&b, "flow: [a, 'b c', {d: e}]\nquoted: \"x\\ty\"\nsingle: 'it''s'\nlit: |\n  one\n  two\nfold: >\n  three\n  four\nlist:\n")
	for i in 0 ..< 12 {
		fmt.sbprintf(&b, "  - item%d\n", i)
	}
	for i in 0 ..< 60 {
		fmt.sbprintf(&b, "k%d: v%d\n", i, i)
	}
	return strings.to_string(b)
}

// Whether `a` and `b` are one tree: kinds, scalars, entries, and keys in order.
@(private = "file")
same_tree :: proc(a, b: ^Node) -> bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.kind != b.kind || a.scalar != b.scalar || a.quoted != b.quoted || len(a.seq) != len(b.seq) || len(a.keys) != len(b.keys) || len(a.fields) != len(b.fields) {
		return false
	}
	for child, i in a.seq {
		if !same_tree(child, b.seq[i]) {
			return false
		}
	}
	for key, i in a.keys {
		if key != b.keys[i] || !same_tree(a.fields[key], b.fields[key]) {
			return false
		}
	}
	return true
}

/*
A parse whose allocator refuses a request reports `OUT_OF_MEMORY` and no tree,
whichever request it is: refused once and served after (a refused append drops
its element and the parse goes on), or refused from there on, as an arena that
has run dry does (a refused node is nil). The nightly fuzz target found the
second as a write through nil (#885).
*/
@(test)
test_parse_refused_memory_is_an_error :: proc(t: ^testing.T) {
	defer free_all(context.temp_allocator)
	doc := oom_doc()
	want, want_err := parse(doc, context.temp_allocator)
	if !testing.expectf(t, want_err == nil && want != nil && len(want.keys) == 66, "the document did not parse whole: %v", want_err) {
		return
	}
	for fail_for in ([?]int{1, max(int)}) {
		refused := 0
		for fail_at := 1; ; fail_at += 1 {
			f := testkit.Fail_Nth{fail_at = fail_at, fail_for = fail_for}
			root, err := parse(doc, testkit.fail_nth(&f))
			if f.seen < fail_at {
				testing.expectf(t, err == nil && same_tree(root, want), "nothing refused, and the parse came back %v", err)
				break
			}
			refused += 1
			e, failed := err.?
			testing.expectf(t, failed && e.msg == OUT_OF_MEMORY && root == nil, "%d refused from request %d: a tree %p and error %v", fail_for, fail_at, root, err)
		}
		testing.expectf(t, refused > 0, "%d refused: no request was", fail_for)
	}
}

/*
A parse refused memory before it reaches a line it would report is refused with
`OUT_OF_MEMORY`, not that line's error: the line list it read is short, so what
it would say of the document is about another one.
*/
@(test)
test_a_refusal_comes_before_a_syntax_error :: proc(t: ^testing.T) {
	doc := strings.concatenate({strings.repeat("k: v\n", 80, context.temp_allocator), "a:\n\tb: c\n"}, context.temp_allocator)
	defer free_all(context.temp_allocator)
	_, whole := parse(doc, context.temp_allocator)
	want, failed := whole.?
	if !testing.expectf(t, failed && want.msg != OUT_OF_MEMORY, "the document does not fail on its tab: %v", whole) {
		return
	}
	refused := 0
	for fail_at := 1; ; fail_at += 1 {
		f := testkit.Fail_Nth{fail_at = fail_at, fail_for = 1}
		_, err := parse(doc, testkit.fail_nth(&f))
		e, has := err.?
		if f.seen < fail_at {
			testing.expectf(t, has && e == want, "nothing refused, and the parse came back %v", err)
			break
		}
		refused += 1
		testing.expectf(t, has && e.msg == OUT_OF_MEMORY, "request %d refused: %v", fail_at, err)
	}
	testing.expect(t, refused > 0, "no request was refused")
}
