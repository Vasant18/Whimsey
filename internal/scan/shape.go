package scan

import (
	"bytes"
	"regexp"
	"slices"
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
	"sk_live_", "sk_test_", "rk_live_", "rk_test_", "whsec_", "cfut_", "cfat_", "cfk_", "cfoat_",
}

// shapes are the tokens known by their form. with lists text of which one must be
// present, so most input is never run through the pattern. resume says where the
// next search begins after a match, so that a token that starts inside another
// is still found; nil means at the next byte.
var shapes = []struct {
	pattern *regexp.Regexp
	with    []string
	resume  func(match []byte) int
}{
	{regexp.MustCompile(`(?s)-----BEGIN[A-Z0-9 ]*PRIVATE ?KEY[A-Z0-9 ]*-----.*?(?:-----END[A-Z0-9 ]*PRIVATE ?KEY[A-Z0-9 ]*-----|\z)`), []string{"PRIVATE"}, nearEnd},
	{regexp.MustCompile(`gh[pousr]_[A-Za-z0-9._-]{16,}`), []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_"}, nearEnd},
	{regexp.MustCompile(`github_pat_[A-Za-z0-9_]{20,}`), []string{"github_pat_"}, nearEnd},
	{regexp.MustCompile(`(?:xox[abeoprs]|xapp)-[A-Za-z0-9-]{16,}`), []string{"xox", "xapp-"}, nearEnd},
	{regexp.MustCompile(`ya29\.[A-Za-z0-9._-]{16,}`), []string{"ya29."}, nearEnd},
	{regexp.MustCompile(`1//0[A-Za-z0-9_-]{20,}`), []string{"1//0"}, nearEnd},
	{regexp.MustCompile(`GOCSPX-[A-Za-z0-9_-]{16,}`), []string{"GOCSPX-"}, nearEnd},
	{regexp.MustCompile(`(?:AKIA|ASIA)[A-Z0-9]{16}`), []string{"AKIA", "ASIA"}, nil},
	{regexp.MustCompile(`(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{10,}`), []string{"_live_", "_test_"}, nearEnd},
	{regexp.MustCompile(`whsec_[A-Za-z0-9]{16,}`), []string{"whsec_"}, nearEnd},
	// Shorter than Cloudflare issues them, so that a shortened one is still found.
	{regexp.MustCompile(`cf(?:[au]t|k)_[A-Za-z0-9]{16,}`), []string{"cfut_", "cfat_", "cfk_"}, nearEnd},
	// Cloudflare gives only the prefix of Wrangler's, so its characters are a guess.
	{regexp.MustCompile(`cfoat_[A-Za-z0-9._-]{16,}`), []string{"cfoat_"}, nearEnd},
	// A start inside the first part ends where this one did.
	{regexp.MustCompile(`eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*`), []string{"eyJ"},
		func(match []byte) int { return bytes.IndexByte(match, '.') }},
}

// nearEnd is for a pattern that runs on to the first byte it cannot take: a
// start well inside a match ends where it did, so only its last bytes, where a
// prefix could begin and run past the end, are searched again.
func nearEnd(match []byte) int {
	longest := len("github_pat_")
	return len(match) - longest
}

// every is each range of the view that a shape matches, overlapping ones too.
func every(view []byte) (all [][2]int) {
	for _, s := range shapes {
		if !present(view, s.with) {
			continue
		}
		for at := 0; at < len(view); {
			m := s.pattern.FindIndex(view[at:])
			if m == nil {
				break
			}
			start, end := at+m[0], at+m[1]
			all = append(all, [2]int{start, end})
			at = start + 1
			if s.resume != nil {
				at = max(at, start+s.resume(view[start:end]))
			}
		}
	}
	return all
}

// spans are the ranges of the view that any shape covers, overlaps merged.
func spans(view []byte) [][2]int {
	all := every(view)
	slices.SortFunc(all, func(a, b [2]int) int { return a[0] - b[0] })
	var merged [][2]int
	for _, r := range all {
		if last := len(merged) - 1; last >= 0 && r[0] <= merged[last][1] {
			merged[last][1] = max(merged[last][1], r[1])
		} else {
			merged = append(merged, r)
		}
	}
	return merged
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
// can break a token's shape. Spaces stay: they are what ends a token in prose.
// from, if given, takes where each byte that is kept came from.
func seen(text []byte, from *[]int, t *trace) []byte {
	out := make([]byte, 0, len(text))
	for i := 0; i < len(text); {
		// Most text is ASCII, which needs no look-up.
		if c := text[i]; c >= ' ' && c < 0x7f {
			out = append(out, c)
			t.wrote(i, i+1)
			if from != nil {
				*from = append(*from, i)
			}
			i++
			continue
		}
		r, size := utf8.DecodeRune(text[i:])
		if !safeout.Invisible(r) || size == 1 && r == utf8.RuneError {
			out = append(out, text[i:i+size]...)
			for k := range size {
				t.wrote(i+k, i+k+1)
				if from != nil {
					*from = append(*from, i+k)
				}
			}
		}
		i += size
	}
	return out
}

// Shapes are the ranges of the text shaped like a known token, in order and
// apart. Whatever was hidden inside a token belongs to its range.
func Shapes(text string) [][2]int {
	var from []int
	view := seen([]byte(text), &from, nil)
	found := spans(view)
	for i, r := range found {
		found[i] = [2]int{from[r[0]], from[r[1]-1] + 1}
	}
	return found
}

// Redact replaces text shaped like a known token and counts what it replaced.
// Every shape is matched against the whole text before anything is taken out, so
// no replacement can spoil the evidence of another.
func Redact(text string) (string, int) {
	found := Shapes(text)
	if len(found) == 0 {
		return text, 0
	}
	var out []byte
	done := 0
	for _, r := range found {
		out = append(append(out, text[done:r[0]]...), Marker...)
		done = r[1]
	}
	return string(append(out, text[done:]...)), len(found)
}

// Hidden reports a token shape in the text or in any decoding of it. After Redact
// it finds what no part of the text can be replaced for on its own.
func Hidden(text string) (bool, error) {
	found := false
	err := newWork(len(text)).walk([]byte(text), nil, "plain", 0, func(view []byte, _ []wall, _ string) {
		view = seen(view, nil, nil)
		for _, s := range shapes {
			if !found && present(view, s.with) {
				found = s.pattern.Match(view)
			}
		}
	})
	return found, err
}
