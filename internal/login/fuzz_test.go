//go:build unix

package login

import (
	"bufio"
	"bytes"
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"
)

func FuzzReadMessage(f *testing.F) {
	for _, seed := range []string{
		rpcList, ``, `[]`, `{`, `{"id":1}`, `{"id":null}`, `{"id":1,"id":2}`, `{"method":"tools/call","params":{"name":"whimsey.wait","arguments":{"seconds":5}}}`,
		`{"method":"tools/call","params":{"name":"whimsey.wait","arguments":{"seconds":1.5}}}`, `{"method":"tools/call","params":{"name":"whimsey.wait","arguments":{"seconds":"9"}}}`,
		`{"method":"tools/call","params":{"name":"a\u0000\r\nb"}}`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		m := readMessage(body)
		if m.long && (m.wait < 0 || m.wait > maxWait) {
			t.Fatalf("wait %d", m.wait)
		}
		h := m.headers()
		for name, values := range h {
			if len(values) != 1 {
				t.Fatalf("%s: %q", name, values)
			}
			for _, r := range values[0] {
				if r < ' ' || r == 0x7f || r > 0x7e || !utf8.ValidRune(r) {
					t.Fatalf("%s holds %q", name, values[0])
				}
			}
			if name != "Content-Type" && name != "Accept" && name != "Mcp-Method" && name != "Mcp-Name" && name != "Mcp-Protocol-Version" {
				t.Fatalf("header %s", name)
			}
		}
		// A message that does not read cannot be a short one.
		if !m.ok && !m.long && len(bytes.TrimSpace(body)) > 0 && body[0] == '{' {
			t.Fatalf("an unreadable message is not counted as long: %q", body)
		}
	})
}

func FuzzParseConfig(f *testing.F) {
	f.Add([]byte(`{"schema":"whimsey.login/1","agent":"a","key_file":"/k","state_dir":"/s","agentshield":{"url":"https://a.example","issuer_keys":["sha256:` +
		strings.Repeat("0", 64) + `"]},"whimsey":{"url":"https://w.example","plane":"whimsey"},"scopes":["a:b"],"listen":"127.0.0.1:1"}`))
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"listen":"0.0.0.0:1"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := ParseConfig(data)
		if err != nil {
			return
		}
		// A file that is read has passed every rule of the page.
		if err := c.withDefaults().Validate(); err != nil {
			t.Fatalf("read, but not valid: %v", err)
		}
		if c.Listen != "" && !strings.HasPrefix(c.Listen, "127.0.0.1:") {
			t.Fatalf("listen %q", c.Listen)
		}
		if c.AllScopes == (len(c.Scopes) > 0) {
			t.Fatalf("scopes %v, all %v", c.Scopes, c.AllScopes)
		}
	})
}

// A request is admitted only if every check of the page holds for it.
func FuzzRequestChecks(f *testing.F) {
	w := newWorld(f)
	h := w.helper()
	h.addr = "127.0.0.1:17952"
	h.pairing, h.paired = newPairing([]byte(w.secret)), true
	good := "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:17952\r\nAuthorization: Bearer " + w.secret + "\r\nContent-Type: application/json\r\n\r\n"
	f.Add([]byte(good))
	f.Add([]byte(strings.Replace(good, "Content-Type: application/json", "Content-Type: application/json\r\nOrigin: https://x.example", 1)))
	f.Add([]byte(strings.Replace(good, "POST /mcp", "POST /mcp?x=1", 1)))
	f.Add([]byte(strings.Replace(good, "Bearer ", "bearer ", 1)))
	f.Add([]byte(strings.Replace(good, "Content-Type: application/json", "Content-Type: application/json; charset=utf-8\r\nContent-Encoding: gzip", 1)))
	f.Fuzz(func(t *testing.T, raw []byte) {
		r, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(raw)))
		if err != nil {
			return
		}
		if h.admitted(r) != nil {
			return
		}
		auth := r.Header.Values("Authorization")
		scheme, secret, _ := strings.Cut(auth[0], " ")
		switch {
		case len(auth) != 1, !strings.EqualFold(scheme, "Bearer"), secret != w.secret:
			t.Fatalf("admitted with %q", auth)
		case len(r.Header["Origin"]) != 0:
			t.Fatal("admitted with an Origin")
		case r.Host != h.addr, r.RequestURI != "/mcp", r.Method != http.MethodPost:
			t.Fatalf("admitted %s %s %s", r.Method, r.RequestURI, r.Host)
		case r.Header.Get("Content-Encoding") != "":
			t.Fatal("admitted an encoded body")
		}
	})
}

func FuzzReadLine(f *testing.F) {
	f.Add([]byte("{}\n"))
	f.Add([]byte("a\r\n\n\nb"))
	f.Add(bytes.Repeat([]byte("x"), MaxBody+10))
	f.Fuzz(func(t *testing.T, data []byte) {
		r := bufio.NewReaderSize(bytes.NewReader(data), 16)
		var total int
		for {
			line, err := readLine(r)
			if line != nil && !bytes.Equal(line, tooLargeLine) {
				if len(line) > MaxBody {
					t.Fatalf("a line of %d bytes", len(line))
				}
				if bytes.ContainsAny(line, "\n") {
					t.Fatal("a line break inside a line")
				}
				total += len(line)
			}
			if err != nil {
				break
			}
		}
		if total > len(data) {
			t.Fatal("more than was sent")
		}
	})
}
