package upstream

import "core:sys/posix"

/*
A refused or reset handshake leaves one end writing to a socket the other has
closed, and that write raises SIGPIPE, whose default disposition kills the
process. The live server ignores it (see main.odin); the test runner does not.
Ignored once for the whole test binary, as main does: the write still fails
through EPIPE, so nothing that relies on the error is masked.
*/
@(init)
ignore_sigpipe_in_tests :: proc "contextless" () {
	posix.sigignore(.SIGPIPE)
}
