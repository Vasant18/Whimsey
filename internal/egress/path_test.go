package egress

import (
	"net/url"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/model"
)

var pathValues = []string{
	"a", "a.b", "...", "..a", ".", "..", "", "a/b", "/", "//evil.example", `a\b`, "%2f", "%2e%2e", "a%00",
	"a?b", "a#b", "a;b", ";", "..;", "a b", "a+b", "a:b", "@evil.example", "&=$,", "[x]", "ü",
	"a\x00b", "a\r\nb", "a\tb", "\u202e", "\xff", "\uff0e\uff0e", "\u2215",
}

// onWire checks that a value is refused or stays one segment with that value.
func onWire(t *testing.T, value string) {
	t.Helper()
	e := endpoint{host: "api.example", port: 443, base: []string{"v3"}}
	u, _, err := build(e, model.Request{Method: "GET", Path: []model.Segment{model.Lit("a"), model.Arg(value), model.Lit("z")}}, false)
	if err != nil {
		return
	}
	back, err := url.Parse(u.String())
	if err != nil || back.Host != "api.example" || back.RawQuery != "" || back.Fragment != "" || back.User != nil {
		t.Fatalf("%q: %q", value, u.String())
	}
	parts := strings.Split(u.EscapedPath(), "/")
	if len(parts) != 5 || parts[1] != "v3" || parts[2] != "a" || parts[4] != "z" {
		t.Fatalf("%q: path %q", value, u.EscapedPath())
	}
	got, err := url.PathUnescape(parts[3])
	if err != nil || got != value || parts[3] == "." || parts[3] == ".." {
		t.Fatalf("%q: segment %q", value, parts[3])
	}
}

func TestPathSegmentsCannotEscape(t *testing.T) {
	for _, v := range pathValues {
		onWire(t, v)
	}
	for _, v := range []string{".", "..", "", "a/b", `a\b`, "%2f", "a\r\nb"} {
		if _, _, err := build(endpoint{host: "a.example", port: 443}, get(v), false); err == nil {
			t.Errorf("%q is accepted", v)
		}
	}
	// The same rules hold for what Whimsey itself puts on a base URL.
	joined, err := Join("https://ghe.example/api/v3/", "app", "a/../b?c")
	if err != nil || joined != "https://ghe.example/api/v3/app/a%2F..%2Fb%3Fc" {
		t.Errorf("%q %v", joined, err)
	}
	if _, err := Join("https://ghe.example/api?x=1", "app"); err == nil {
		t.Error("a base URL with a query was joined")
	}
}

func FuzzPathSegment(f *testing.F) {
	for _, v := range pathValues {
		f.Add(v)
	}
	f.Fuzz(onWire)
}
