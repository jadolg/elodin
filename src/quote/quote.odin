/*
Text from outside - the configuration, a downloaded list, a peer - quoted for an
operator with every rune past ASCII escaped, as `\uXXXX`.

`fmt`'s `%q` writes a printable rune as itself (as Go's does), so a blocking rule
spelled with Cyrillic letters would be logged looking exactly like the Latin name
it imitates, beside a warning that says its name is not ASCII. Wrapped, a value
formats with `%q` as only ASCII:

	logx.warnf("blocking rule %q adds nothing", quote.Quoted(rule))

`%q` is the only verb it takes, so a wrapped value formatted any other way shows
up as `%!s(...)` rather than unquoted. The formatter writes straight to the
output, so a line rendered with no memory to spare - the lines about memory -
still comes out whole.
*/
package quote

import "base:runtime"
import "core:fmt"
import "core:io"

Quoted :: distinct string

/*
`fmt` takes one set of user formatters for the process, before anything is
formatted; nothing else in elodin registers one.
*/
@(init, private)
register :: proc "contextless" () {
	context = runtime.default_context()
	// For the life of the process.
	fmt.set_user_formatters(new(map[typeid]fmt.User_Formatter))
	err := fmt.register_user_formatter(typeid_of(Quoted), format)
	assert(err == .None, "quote.Quoted has no formatter")
}

@(private)
format :: proc(fi: ^fmt.Info, arg: any, verb: rune) -> bool {
	if verb != 'q' {
		return false
	}
	io.write_quoted_string(fi.writer, string((^Quoted)(arg.data)^), '"', &fi.n, {.ascii_compatible})
	return true
}
