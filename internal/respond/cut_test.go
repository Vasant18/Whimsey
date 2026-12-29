package respond

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/scan"
)

func within(t *testing.T, r Result, limit int) {
	t.Helper()
	if size := len(canonical(t, r.Data)); size > limit {
		t.Errorf("%d bytes, over %d", size, limit)
	}
}

func TestAResultOverItsCapIsCutAndSaysSo(t *testing.T) {
	const limit = 4096
	capped := func(fields ...string) tool {
		with := reads(fields...)
		with.info.MaxResult = limit
		return with
	}

	// One long text is shortened; what is short stays whole.
	long := strings.Repeat("é<", 5000)
	r := process(t, capped("text", "path", "size"), body(map[string]any{"text": long, "path": "a/b", "size": 7}))
	within(t, r, limit)
	m := r.Data.(map[string]any)
	text := m["text"].(string)
	if !r.Truncated || r.FullBytes <= limit || m["path"] != "a/b" || m["size"] != int64(7) || !utf8.ValidString(text) ||
		!strings.HasSuffix(text, "[cut]") || !strings.HasPrefix(long, strings.TrimSuffix(text, "[cut]")) || len(canonical(t, r.Data)) < limit-16 {
		t.Errorf("%v %d %d %v", r.Truncated, r.FullBytes, len(canonical(t, r.Data)), r.Notes)
	}
	if !noted(r, "1 strings shortened, 0 list items and 0 fields left out") {
		t.Errorf("%q", r.Notes)
	}

	// Many short records: the last ones go, and each that stays is whole.
	var list []any
	for i := range 500 {
		list = append(list, map[string]any{"n": i, "title": fmt.Sprintf("record %d", i)})
	}
	r = process(t, capped("n", "title"), body(list))
	within(t, r, limit)
	kept := r.Data.([]any)
	for i, item := range kept {
		if m := item.(map[string]any); len(m) != 2 || m["n"] != int64(i) {
			t.Fatalf("item %d: %v", i, m)
		}
	}
	if !r.Truncated || len(kept) < 50 || !noted(r, fmt.Sprintf("0 strings shortened, %d list items and 0 fields left out", 500-len(kept))) {
		t.Errorf("%d %q", len(kept), r.Notes)
	}

	// A list too long even with short strings.
	var long2 []any
	for range 100 {
		long2 = append(long2, strings.Repeat("y", 1000))
	}
	r = process(t, capped("list", "after"), body(map[string]any{"after": 1, "list": long2}))
	within(t, r, limit)
	got := r.Data.(map[string]any)
	if n := len(got["list"].([]any)); n == 0 || n == 100 || got["after"] != int64(1) || !noted(r, fmt.Sprintf("%d list items", 100-n)) {
		t.Errorf("%d %v %q", n, got["after"], r.Notes)
	}

	// More fields than fit.
	fields, wide := []string{}, map[string]any{}
	for i := range 1000 {
		fields, wide[fmt.Sprint("f", i)] = append(fields, fmt.Sprint("f", i)), i
	}
	r = process(t, capped(fields...), body(wide))
	within(t, r, limit)
	if n := len(r.Data.(map[string]any)); n == 0 || !noted(r, fmt.Sprintf("%d fields left out", 1000-n)) {
		t.Errorf("%d %q", n, r.Notes)
	}

	// Nothing fits.
	with := capped("a")
	with.info.MaxResult = 1
	r = process(t, with, body(map[string]any{"a": "x"}))
	if r.Data != nil && canonical(t, r.Data) != "" || !r.Truncated || !noted(r, "left out") {
		t.Errorf("%+v", r)
	}

	// The default, and exactly at it.
	full := connector.DefaultMaxResult - len(`{"a":""}`)
	r = process(t, reads("a"), body(map[string]any{"a": strings.Repeat("z", full)}))
	if r.Truncated || r.FullBytes != 0 || len(r.Notes) != 0 {
		t.Errorf("at the cap: %+v", r.Notes)
	}
	r = process(t, reads("a"), body(map[string]any{"a": strings.Repeat("z", full+1)}))
	within(t, r, connector.DefaultMaxResult)
	if !r.Truncated || r.FullBytes != connector.DefaultMaxResult+1 {
		t.Errorf("one over: %v %d", r.Truncated, r.FullBytes)
	}
}

// The cut comes after the search, so no half of a secret is left at the edge.
func TestASecretAtTheCutIsNotHalfShown(t *testing.T) {
	with := reads("a", "b")
	with.info.MaxResult = 1000
	for at := 900; at < 1010; at += 3 {
		r := process(t, with, body(map[string]any{"a": strings.Repeat("-", at) + stored + strings.Repeat("-", 100), "b": 1}))
		within(t, r, 1000)
		if len(r.Leaks) == 0 {
			t.Fatalf("at %d: not recorded", at)
		}
	}
}

// Leaving a field out can bring two others together: neither part alone holds a
// whole piece of the secret, and both together do.
func TestWhatTheCutBringsTogetherIsSearched(t *testing.T) {
	with := reads("a", "b", "c")
	with.info.MaxResult = 120
	a := body(map[string]any{"a": stored[:9], "b": strings.Repeat("x", 300), "c": stored[9:18]})
	r, err := Process(with, a, known(t))
	clean(t, r, err)
	if code(err) != model.CodeUpstreamError || len(r.Leaks) == 0 {
		t.Errorf("%v %+v", err, r)
	}
}

func TestASearchThatCostsTooMuchIsARefusal(t *testing.T) {
	for err, want := range map[error]model.Code{
		scan.ErrTooMuch: model.CodeUpstreamError, scan.ErrClosed: model.CodeSealed,
	} {
		got := unreadable(fmt.Errorf("answer: %w", err))
		if got.Code != want || got.Message == unusable {
			t.Errorf("%v: %v", err, got)
		}
	}
}
