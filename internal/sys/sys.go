//go:build unix

// Package sys holds the two calls the standard library has no safe form of:
// who is at the other end of a unix socket, and reading from a terminal without
// showing what is typed. It is the only package that may use unsafe.
package sys

// HideEcho stops the terminal at fd from showing what is typed, until restore
// is called. ok is false if fd is not a terminal.
func HideEcho(fd uintptr) (restore func(), ok bool) {
	old, ok := terminal(fd)
	if !ok {
		return func() {}, false
	}
	quiet := old
	quiet.Lflag &^= echo
	quiet.Lflag |= canonical
	if !setTerminal(fd, quiet) {
		return func() {}, false
	}
	return func() { setTerminal(fd, old) }, true
}

// IsTerminal reports whether fd is a terminal.
func IsTerminal(fd uintptr) bool {
	_, ok := terminal(fd)
	return ok
}
