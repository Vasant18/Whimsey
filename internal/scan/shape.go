package scan

import (
	"bytes"
	"regexp"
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

// Redact replaces text shaped like a known token and counts what it replaced.
func Redact(text string) (string, int) {
	out, n := []byte(text), 0
	for _, s := range shapes {
		if present(out, s.with) {
			out = s.pattern.ReplaceAllFunc(out, func([]byte) []byte {
				n++
				return []byte(Marker)
			})
		}
	}
	return string(out), n
}

// Hidden reports a token shape that shows only once the text is decoded, where
// no part of the text can be replaced on its own.
func Hidden(text string) (bool, error) {
	found := false
	err := newWork(len(text)).walk([]byte(text), "plain", 0, func(view []byte, encoding string) {
		for _, s := range shapes {
			if encoding != "plain" && !found && present(view, s.with) {
				found = s.pattern.Match(view)
			}
		}
	})
	return found, err
}
