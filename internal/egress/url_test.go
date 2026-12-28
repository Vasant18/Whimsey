package egress

import (
	"strconv"
	"strings"
	"testing"
)

func itoa(n uint16) string { return strconv.Itoa(int(n)) }

func TestBaseURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://api.github.com":          "api.github.com 443 ",
		"https://api.github.com/":         "api.github.com 443 ",
		"https://api.github.com:443":      "api.github.com 443 ",
		"https://ghe.acme.example/api/v3": "ghe.acme.example 443 api/v3",
		"https://ghe:8443/api/v3/":        "ghe 8443 api/v3",
		"https://10.1.2.3":                "10.1.2.3 443 ",
		"https://[::1]:9000":              "::1 9000 ",
		"https://[0:0::1]":                "::1 443 ",
		"https://a_b.example":             "a_b.example 443 ",
	} {
		e, err := parseBase(in)
		if err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		if got := e.host + " " + itoa(e.port) + " " + strings.Join(e.base, "/"); got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}

func TestBaseURLRefusals(t *testing.T) {
	for _, in := range []string{
		"", "api.github.com", "//api.github.com", "http://api.github.com", "HTTPS://api.github.com",
		"ftp://api.github.com", "https:api.github.com", "https:/api.github.com", "https://",
		"https://user@api.github.com", "https://user:pw@api.github.com", "https://api.github.com@evil.example",
		"https://evil.example\\@api.github.com", "https://api.github.com?a=1", "https://api.github.com#x",
		"https://api.github.com/a?b", "https://API.github.com", "https://api.github.com.",
		"https://.api.github.com", "https://api..github.com", "https://api%2egithub.com",
		"https://api.github.com/%2e%2e", "https://api.github.com/..", "https://api.github.com/a/./b",
		"https://api.github.com//a", "https://api.github.com/a//", "https://api.github.com/a b",
		"https://api.github.com ", " https://api.github.com", "https://api.github.com\n",
		"https://api.github.com:0", "https://api.github.com:65536", "https://api.github.com:0443",
		"https://api.github.com:", "https://2130706433", "https://127.1", "https://0x7f.0.0.1",
		"https://0177.0.0.1", "https://127.0.0.0x1", "https://[::ffff:127.0.0.1]", "https://[fe80::1%25eth0]",
		"https://[127.0.0.1]", "https://::1", "https://exämple.com", "https://a。b",
		"https://" + strings.Repeat("a", 64) + ".example", "https://a.example/" + strings.Repeat("a", 3000),
	} {
		if e, err := parseBase(in); err == nil {
			t.Errorf("%q was read as host %q port %d path %q", in, e.host, e.port, e.base)
		}
	}
}

func FuzzParseBase(f *testing.F) {
	f.Add("https://api.github.com/api/v3")
	f.Add("https://[::1]:1/")
	f.Add("https://a@b")
	f.Fuzz(func(t *testing.T, s string) {
		e, err := parseBase(s)
		if err != nil {
			return
		}
		if strings.ContainsAny(e.host, "@/\\?#% ") || e.host == "" || e.port == 0 {
			t.Fatalf("%q: host %q port %d", s, e.host, e.port)
		}
		// Reading it again from its own parts gives the same place.
		again, err := parseBase(e.origin())
		if err != nil || again.host != e.host || again.port != e.port {
			t.Fatalf("%q: %q reads as %+v, %v", s, e.origin(), again, err)
		}
	})
}
