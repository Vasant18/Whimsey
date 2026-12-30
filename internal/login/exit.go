//go:build unix

package login

import (
	"errors"

	"github.com/Vasant18/whimsey/internal/agentkey"
	"github.com/Vasant18/whimsey/internal/statefs"
)

// The exit codes of cli.md that the helper uses.
const (
	ExitFailed      = 1
	ExitUsage       = 2
	ExitUnconfirmed = 3
	ExitUnreachable = 4
)

type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string { return e.err.Error() }
func (e *exitError) Unwrap() error { return e.err }

func exit(code int, err error) error { return &exitError{code, err} }

// ExitCode is the code the program ends with for an error: 0 for none, 2 for a
// configuration or a file that is refused, 3 for a login or token that does not
// hold, 4 for a destination that cannot be reached, and 1 for anything else.
func ExitCode(err error) int {
	var e *exitError
	var refusal *agentkey.Refusal
	switch {
	case err == nil:
		return 0
	case errors.As(err, &e):
		return e.code
	case errors.As(err, &refusal), errors.Is(err, statefs.ErrNotPrivate):
		return ExitUsage
	}
	return ExitFailed
}
