package mint

import (
	"strings"
	"testing"
	"time"
)

func printable(b []byte) bool {
	return len(b) >= minToken && len(b) <= maxToken && !strings.ContainsFunc(string(b), func(r rune) bool { return r <= ' ' || r > '~' })
}

func FuzzTokenAnswer(f *testing.F) {
	f.Add([]byte(`{"access_token":"abcdefgh","token_type":"Bearer","expires_in":3600,"refresh_token":"def"}`))
	f.Add([]byte(`{"error":"invalid_grant"}`))
	f.Add([]byte(`{"access_token":"a ","token_type":"bearer","expires_in":1e9}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, data []byte) {
		oauthError(data)
		g, err := parseGrant(data)
		if err != nil {
			return
		}
		if !printable(g.access) || g.lifetime < 0 || g.lifetime > time.Hour {
			t.Fatalf("%q: %q %v", data, g.access, g.lifetime)
		}
	})
}

func FuzzInstallationAnswer(f *testing.F) {
	f.Add([]byte(`{"token":"abcdefgh","expires_at":"2026-06-01T00:00:00Z","permissions":{"issues":"read","metadata":"read"},"repository_selection":"selected","repositories":[{"full_name":"acme/support"}]}`))
	f.Add([]byte(`{"repositories":null,"permissions":[],"repository_selection":1}`))
	f.Add([]byte(`[]`))
	f.Add([]byte(`{"token":"abcdefgh","expires_at":"2026-06-01T00:00:00Z","permissions":{"a":""},"repository_selection":"selected","repositories":[{"full_name":"acme/support"}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		token, _, err := parseInstallation(data, "acme/support", map[string]string{"issues": "read"})
		if err != nil {
			return
		}
		if !printable(token) {
			t.Fatalf("%q: token %q", data, token)
		}
		// Whatever is accepted gives no more than was asked.
		o, err := parseObject(data)
		if err != nil {
			t.Fatal(err)
		}
		granted, err := parseObject(o["permissions"])
		if err != nil || len(granted) == 0 {
			t.Fatalf("%q: accepted with no permissions", data)
		}
		for name := range granted {
			level, _, _ := granted.text(name)
			if name != "issues" && name != "metadata" || string(level) != "read" {
				t.Fatalf("%q gives %s %s", data, name, level)
			}
		}
	})
}
