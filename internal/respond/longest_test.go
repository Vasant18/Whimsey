package respond

import (
	"encoding/base64"
	"strings"
	"testing"
	"unicode/utf8"
)

func longest(most int, field string, fields ...string) tool {
	t := reads(append(fields, field, "cut")...)
	t.info.Longest = map[string]int{field: most}
	return t
}

func TestAFieldIsCutAtItsOwnLength(t *testing.T) {
	with := longest(10, "list.text", "list.other", "text")
	r := process(t, with, body(map[string]any{
		"text": strings.Repeat("t", 50),
		"list": []any{
			map[string]any{"text": strings.Repeat("a", 11), "other": strings.Repeat("o", 50)},
			map[string]any{"text": strings.Repeat("é", 6)},
			map[string]any{"text": "a" + strings.Repeat("é", 6)},
			map[string]any{"text": strings.Repeat("a", 10)},
			map[string]any{"text": []any{strings.Repeat("b", 12), 7}},
		},
	}))
	want := `{"cut":4,"list":[{"other":"` + strings.Repeat("o", 50) + `","text":"aaaaaaaaaa"},{"text":"ééééé"},` +
		`{"text":"aéééé"},{"text":"aaaaaaaaaa"},{"text":["bbbbbbbbbb",7]}],"text":"` + strings.Repeat("t", 50) + `"}`
	if got := canonical(t, r.Data); got != want || !utf8.ValidString(got) {
		t.Errorf("%s", got)
	}
	if r.Truncated {
		t.Error("a field's own length is not the result's cap")
	}
}

// The search reads the whole text, so nothing at the cut is a part of anything.
func TestAFieldIsSearchedBeforeItIsCut(t *testing.T) {
	const most = 200
	part := strings.Repeat("a1B2c3D4e5", 4)
	token := "ghp_" + part
	for at := most - len(token); at <= most; at++ {
		pad := strings.Repeat(".", at)
		for name, c := range map[string]struct{ text, not string }{
			"a token":       {pad + token + " after", part[:6]},
			"a held secret": {pad + stored + " after", stored[:6]},
			"its base64":    {pad + " " + base64.StdEncoding.EncodeToString([]byte("x "+token)), "eCBnaHBf"},
			// Unseen characters are removed, which brings the rest forward.
			"behind unseen characters": {strings.Repeat("\u200b", most) + pad + token, part[:6]},
		} {
			r := process(t, longest(most, "a"), body(map[string]any{"a": c.text}))
			got := canonical(t, r.Data)
			if strings.Contains(got, c.not) {
				t.Fatalf("%s at %d: %s", name, at, got)
			}
		}
	}
}

// Only what the whole path names is cut.
func TestOnlyTheNamedFieldIsCut(t *testing.T) {
	data := map[string]any{"list": "abcdef", "other": map[string]any{"text": "abcdef"}}
	clip(data, map[string]int{"list.text": 2})
	if got, want := canonical(t, data), `{"cut":0,"list":"abcdef","other":{"text":"abcdef"}}`; got != want {
		t.Errorf("%s", got)
	}
}
