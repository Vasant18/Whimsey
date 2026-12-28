package connector

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Vasant18/whimsey/internal/safeout"
)

// CheckText refuses outbound text that holds anything a reader cannot see:
// controls other than newline and tab, bidirectional and zero-width
// characters, fillers and blanks. Visible spaces of any width are allowed.
func CheckText(s string) error {
	if !utf8.ValidString(s) {
		return fmt.Errorf("text is not valid UTF-8")
	}
	at := 0
	for _, r := range s {
		at++
		if r != '\n' && r != '\t' && safeout.Invisible(r) && !unicode.Is(unicode.Zs, r) {
			return fmt.Errorf("text holds a character that cannot be seen: %U at character %d", r, at)
		}
	}
	return nil
}

// CheckLine is CheckText for a title, a subject or a name: one line, no tabs.
func CheckLine(s string) error {
	if strings.ContainsAny(s, "\n\t") {
		return fmt.Errorf("text must be a single line without tabs")
	}
	return CheckText(s)
}
