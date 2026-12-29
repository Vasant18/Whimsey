package scan

import (
	"bytes"
	"regexp"
	"unicode/utf8"

	"github.com/Vasant18/whimsey/internal/safeout"
)

// Marker stands where a secret was.
const Marker = "[secret]"

// prefixes start the tokens of a provider.
var prefixes = []string{
	"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
	"xoxa-", "xoxb-", "xoxe-", "xoxo-", "xoxp-", "xoxr-", "xoxs-", "xapp-",
	"ya29.", "1//0", "GOCSPX-", "AKIA", "ASIA",
	"sk_live_", "sk_test_", "rk_live_", "rk_test_", "whsec_",
}

// shapes are the tokens known by their form. The second field lists text of
// which one must be present, so most input is never run through the pattern.
var shapes = []struct {
	pattern *regexp.Regexp
	with    []string
}{
	{regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*-----|\z)`), []string{"PRIVATE KEY"}},
	{regexp.MustCompile(`gh[pousr]_[A-Za-z0-9._-]{16,}`), []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_"}},
	{regexp.MustCompile(`github_pat_[A-Za-z0-9_]{20,}`), []string{"github_pat_"}},
	{regexp.MustCompile(`(?:xox[abeoprs]|xapp)-[A-Za-z0-9-]{16,}`), []string{"xox", "xapp-"}},
	{regexp.MustCompile(`ya29\.[A-Za-z0-9._-]{16,}`), []string{"ya29."}},
	{regexp.MustCompile(`1//0[A-Za-z0-9_-]{20,}`), []string{"1//0"}},
	{regexp.MustCompile(`GOCSPX-[A-Za-z0-9_-]{16,}`), []string{"GOCSPX-"}},
	{regexp.MustCompile(`(?:AKIA|ASIA)[A-Z0-9]{16}`), []string{"AKIA", "ASIA"}},
	{regexp.MustCompile(`(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}`), []string{"_live_", "_test_"}},
	{regexp.MustCompile(`whsec_[A-Za-z0-9]{16,}`), []string{"whsec_"}},
	{regexp.MustCompile(`eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*`), []string{"eyJ"}},
}

func present(text []byte, any []string) bool {
	for _, s := range any {
		if bytes.Contains(text, []byte(s)) {
			return true
		}
	}
	return false
}

// seen is the text without controls and unseen characters, so that none of them
// can break a token's shape, and where each of its bytes came from. Spaces stay:
// they are what ends a token in prose.
func seen(text []byte) (out []byte, from []int) {
	out, from = make([]byte, 0, len(text)), make([]int, 0, len(text))
	for i := 0; i < len(text); {
		r, size := utf8.DecodeRune(text[i:])
		if r == ' ' || !safeout.Invisible(r) || size == 1 && r == utf8.RuneError {
			for k := range size {
				out, from = append(out, text[i+k]), append(from, i+k)
			}
		}
		i += size
	}
	return out, from
}

// Redact replaces text shaped like a known token and counts what it replaced.
// Whatever was hidden inside a token goes with it.
func Redact(text string) (string, int) {
	out, n := []byte(text), 0
	view, from := seen(out)
	for _, s := range shapes {
		if !present(view, s.with) {
			continue
		}
		matches := s.pattern.FindAllIndex(view, -1)
		if matches == nil {
			continue
		}
		next, done := []byte(nil), 0
		for _, m := range matches {
			next = append(append(next, out[done:from[m[0]]]...), Marker...)
			done = from[m[1]-1] + 1
			n++
		}
		out = append(next, out[done:]...)
		view, from = seen(out)
	}
	return string(out), n
}

// Hidden reports a token shape in the text or in any decoding of it. After Redact
// it finds what no part of the text can be replaced for on its own.
func Hidden(text string) (bool, error) {
	found := false
	err := newWork(len(text)).walk([]byte(text), "plain", 0, func(view []byte, _ string) {
		view, _ = seen(view)
		for _, s := range shapes {
			if !found && present(view, s.with) {
				found = s.pattern.Match(view)
			}
		}
	})
	return found, err
}
