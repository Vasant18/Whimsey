//go:build unix

package agentlogin

import (
	"net/http"
	"net/url"
	"strconv"
	"testing"
)

// Only an address of a host, with no path, query, user or fragment, is a destination; plain HTTP only to this machine.
func FuzzValidURL(f *testing.F) {
	for _, seed := range []string{"https://example.com", "https://example.com:8443", "http://127.0.0.1:17940", "http://localhost", "http://evil.example",
		"https://u:p@example.com", "https://example.com/", "https://example.com/a", "https://example.com?x", "https://example.com#x", "https://", "http://127.0.0.1:0",
		"http://127.0.0.1:99999", "https://exa mple.com", "HTTPS://example.com", "https://[::1]:1", "http://127.0.0.1.evil.example"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if ValidURL(s) != nil {
			return
		}
		u, err := url.Parse(s)
		if err != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			t.Fatalf("%q was taken", s)
		}
		if u.Scheme == "http" && u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost" {
			t.Fatalf("plain HTTP to %q was taken", s)
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			t.Fatalf("the scheme of %q", s)
		}
	})
}

// What comes back of the headers of Whimsey's answer is three, plain.
func FuzzPlainHeaders(f *testing.F) {
	f.Add("application/json", "no-store", "5", "Set-Cookie", "a=b")
	f.Add("text/html\r\nX: y", "", "-1", "Location", "/")
	f.Add("", "x", "007", "retry-after", "5")
	f.Add("a", "b", "99999", "X-Evil", "c")
	f.Fuzz(func(t *testing.T, contentType, cache, retry, name, value string) {
		in := http.Header{}
		in.Set("Content-Type", contentType)
		in.Set("Cache-Control", cache)
		in.Set("Retry-After", retry)
		in[name] = []string{value}
		out := plain(in)
		for key, values := range out {
			if key != "Content-Type" && key != "Cache-Control" && key != "Retry-After" {
				t.Fatalf("the header %q came back", key)
			}
			if len(values) != 1 || len(values[0]) > 256 || !visible(values[0]) {
				t.Fatalf("%s: %q", key, values)
			}
		}
		if v := out.Get("Retry-After"); v != "" {
			if n, err := strconv.Atoi(v); err != nil || n < 0 || n > 86400 || strconv.Itoa(n) != v {
				t.Fatalf("Retry-After %q", v)
			}
		}
	})
}
