package quote

import "base:runtime"
import "core:fmt"
import "core:testing"

@(test)
test_quoted_is_ascii :: proc(t: ^testing.T) {
	cases := []struct {
		text, wanted: string,
	} {
		{"example.com", `"example.com"`},
		// Cyrillic er and a, which read as the Latin "pa" they stand in for.
		{"\u0440\u0430ypal.com", `"\u0440\u0430ypal.com"`},
		// Fullwidth digits, which read as a key tag of 20326.
		{"\uff12\uff10326", `"\uff12\uff10326"`},
		{"m\u00e4il", `"m\u00e4il"`},
		// KELVIN SIGN, which reads as a K.
		{"bloc\u212a", `"bloc\u212a"`},
		{"\U0001f600", `"\U0001f600"`},
		{"a\u202eb\u200bc", `"a\u202eb\u200bc"`},
		{"x\x1b[31m\ty\n", `"x\e[31m\ty\n"`},
		{"bad\xffbyte", `"bad\xffbyte"`},
		{`say "hi" \ bye`, `"say \"hi\" \\ bye"`},
		{"", `""`},
	}
	for c in cases {
		testing.expect_value(t, fmt.tprintf("%q", Quoted(c.text)), c.wanted)
	}
	free_all(context.temp_allocator)
}

// Any other verb, and a width, precision or flag, is refused without the text.
@(test)
test_quoted_takes_only_a_plain_q :: proc(t: ^testing.T) {
	text := Quoted("\u0440\x1b[31m")
	cases := []struct {
		format, wanted: string,
	} {
		{"[%s]", "[%!s(quote.Quoted)]"},
		{"[%v]", "[%!v(quote.Quoted)]"},
		{"[%x]", "[%!x(quote.Quoted)]"},
		{"[%10q]", "[%!q(quote.Quoted)]"},
		{"[%-10q]", "[%!q(quote.Quoted)]"},
		{"[%.2q]", "[%!q(quote.Quoted)]"},
		{"[%#q]", "[%!q(quote.Quoted)]"},
		{"[%+q]", "[%!q(quote.Quoted)]"},
	}
	for c in cases {
		testing.expect_value(t, fmt.tprintf(c.format, text), c.wanted)
	}
	free_all(context.temp_allocator)
}

// Formatted into a buffer with every allocator refusing: what the lines about
// memory are rendered with.
@(test)
test_quoted_needs_no_memory :: proc(t: ^testing.T) {
	buf: [64]u8
	context.allocator = runtime.panic_allocator()
	context.temp_allocator = runtime.panic_allocator()
	got := fmt.bprintf(buf[:], "list %q", Quoted("\u0440ules"))
	testing.expect(t, got == `list "\u0440ules"`, got)
}
