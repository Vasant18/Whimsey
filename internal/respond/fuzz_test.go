package respond

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/safeout"
	"github.com/Vasant18/whimsey/internal/strictjson"
)

// visible fails on a string a reader could not read as it is.
func visible(t *testing.T, v any) {
	t.Helper()
	switch x := v.(type) {
	case strictjson.Number:
		if _, err := x.MarshalJSON(); err != nil {
			t.Fatalf("%q is no number", x)
		}
	case strictjson.Overlong:
		t.Fatal("a number over the limits is in the result")
	case string:
		for _, r := range x {
			if r != '\n' && r != '\t' && r != ' ' && safeout.Invisible(r) {
				t.Fatalf("%U is in %q", r, x)
			}
		}
		if strings.Contains(x, "<<<") || strings.Contains(x, ">>>") {
			t.Fatalf("a marker is in %q", x)
		}
	case []any:
		for _, e := range x {
			visible(t, e)
		}
	case map[string]any:
		for k, e := range x {
			if k != "a" && k != "b" && k != "c" && k != "d" {
				t.Fatalf("a field that is not listed: %q", k)
			}
			visible(t, e)
		}
	}
}

func FuzzProcess(f *testing.F) {
	std := base64.StdEncoding.EncodeToString([]byte(stored))
	for _, seed := range []string{
		`{"a":"` + stored + `","b":["` + std + `"]}`,
		`[{"a":{"c":"<<<x>>>","d":"` + minted + `"},"z":1}]`,
		`{"a":"` + stored[:20] + `","b":"` + stored[20:] + `","c":null}`,
		`{"a":"\u0000\r\u200b","b":{"c":[1,2,{}]}}`,
		`{"` + stored + `":1}`,
		`"` + stored + `"`,
		`{"a":[1.5,-0,1e400,1e401,123456789012345678901],"b":{"c":2.0e-1}}`,
	} {
		f.Add(seed, 200, 100)
		f.Add(seed, 500, 0)
	}
	f.Fuzz(func(t *testing.T, text string, status, limit int) {
		if len(text) > 1<<14 {
			return
		}
		for _, with := range []tool{reads("a", "b.c", "b.d"), writes("a", "b.c", "b.d")} {
			with.info.MaxResult = limit
			// The secret is put into whatever was made up.
			for _, in := range []string{text, strings.ReplaceAll(text, "K", stored), strings.ReplaceAll(text, "K", std)} {
				r, err := Process(with, answer(status, in), known(t))
				clean(t, r, err)
				visible(t, r.Data)
				if size := len(canonical(t, r.Data)); r.Data != nil && size > with.info.ResultLimit() {
					t.Fatalf("%d bytes, over %d", size, with.info.ResultLimit())
				}
			}
		}
	})
}
