package fakegithub_test

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/fakegithub"
)

var start = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

func fake() (*fakegithub.Server, *clock.Manual) {
	now := clock.NewManual(start)
	s := fakegithub.New(fakegithub.App{ID: 1, InstallationID: 2, Key: &appKey.PublicKey, Account: "acme",
		Permissions: map[string]string{"issues": "write", "contents": "read"}}, now)
	s.Add("a", fakegithub.Repo{Branches: []string{"main"}, Files: map[string]string{"d/f": "x"}})
	s.Add("b", fakegithub.Repo{})
	return s, now
}

func jwt(t *testing.T, alg string, key *rsa.PrivateKey, issuer string, issued, expires time.Time) string {
	t.Helper()
	enc := base64.RawURLEncoding
	text := enc.EncodeToString([]byte(`{"alg":"`+alg+`"}`)) + "." +
		enc.EncodeToString(fmt.Appendf(nil, `{"iss":%q,"iat":%d,"exp":%d}`, issuer, issued.Unix(), expires.Unix()))
	sum := sha256.Sum256([]byte(text))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	must(t, err)
	return text + "." + enc.EncodeToString(signature)
}

func do(s *fakegithub.Server, method, target, bearer, body string) (int, map[string]any) {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.Header.Set("User-Agent", "test")
	if bearer != "" {
		r.Header.Set("Authorization", "Bearer "+bearer)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	var out map[string]any
	json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

const tokens = "/app/installations/2/access_tokens"

func TestTheFakeChecksTheAppJWT(t *testing.T) {
	s, _ := fake()
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	must(t, err)
	good := jwt(t, "RS256", appKey, "1", start.Add(-time.Minute), start.Add(9*time.Minute))
	if status, _ := do(s, "POST", tokens, good, ""); status != 201 {
		t.Fatal(status)
	}
	for name, token := range map[string]string{
		"nothing": "", "another key": jwt(t, "RS256", other, "1", start, start.Add(time.Minute)),
		"another app":       jwt(t, "RS256", appKey, "3", start, start.Add(time.Minute)),
		"another algorithm": jwt(t, "none", appKey, "1", start, start.Add(time.Minute)),
		"expired":           jwt(t, "RS256", appKey, "1", start.Add(-time.Hour), start.Add(-time.Minute)),
		"from the future":   jwt(t, "RS256", appKey, "1", start.Add(time.Minute), start.Add(2*time.Minute)),
		"too long":          jwt(t, "RS256", appKey, "1", start.Add(-time.Minute), start.Add(10*time.Minute)),
		"two parts":         good[:strings.LastIndexByte(good, '.')],
	} {
		if status, _ := do(s, "POST", tokens, token, ""); status != 401 {
			t.Errorf("%s: %d", name, status)
		}
	}
	if status, _ := do(s, "POST", "/app/installations/9/access_tokens", good, ""); status != 404 {
		t.Error("another installation")
	}
}

func TestTheFakeNarrowsAsAsked(t *testing.T) {
	s, now := fake()
	app := jwt(t, "RS256", appKey, "1", start.Add(-time.Minute), start.Add(9*time.Minute))
	for name, body := range map[string]string{
		"a repo not installed":   `{"repositories":["c"]}`,
		"a right not granted":    `{"permissions":{"actions":"write"}}`,
		"more than granted":      `{"permissions":{"contents":"write"}}`,
		"an unknown level":       `{"permissions":{"issues":"admin"}}`,
		"something not expected": `{"repository_ids":[1]}`,
	} {
		if status, _ := do(s, "POST", tokens, app, body); status != 422 {
			t.Errorf("%s: %d", name, status)
		}
	}
	// A request that names nothing gets everything, which a broker must not do.
	status, out := do(s, "POST", tokens, app, "")
	if status != 201 || out["repository_selection"] != "all" {
		t.Fatal(status, out)
	}
	wide, _ := out["token"].(string)
	status, out = do(s, "POST", tokens, app, `{"repositories":["a"],"permissions":{"contents":"read"}}`)
	if status != 201 || out["repository_selection"] != "selected" {
		t.Fatal(status, out)
	}
	narrow, _ := out["token"].(string)
	for _, x := range []struct {
		token, method, target string
		status                int
	}{
		{wide, "GET", "/repos/acme/b/issues", 200},
		{narrow, "GET", "/repos/acme/a/contents/d/f", 200},
		{narrow, "GET", "/repos/ACME/A/contents/d/f?ref=main", 200},
		{narrow, "GET", "/repos/acme/a/contents/d", 200},
		{narrow, "GET", "/repos/acme/a/contents/d%2Ff", 404},
		{narrow, "GET", "/repos/acme/a/contents/d/../d/f", 404},
		{narrow, "GET", "/repos/acme/a/contents/d/f?ref=other", 404},
		{narrow, "GET", "/repos/acme/a/contents/d/f?extra=1", 422},
		{narrow, "GET", "/repos/acme/a/issues", 403},
		{narrow, "GET", "/repos/acme/b/contents/d/f", 404},
		{narrow, "GET", "/repos/other/a/contents/d/f", 404},
		{narrow, "DELETE", "/repos/acme/a/contents/d/f", 404},
		{app, "GET", "/repos/acme/a/contents/d/f", 401},
		{"", "GET", "/repos/acme/a/contents/d/f", 401},
	} {
		if status, _ := do(s, x.method, x.target, x.token, ""); status != x.status {
			t.Errorf("%s %s: %d, want %d", x.method, x.target, status, x.status)
		}
	}
	now.Advance(time.Hour)
	if status, _ := do(s, "GET", "/repos/acme/a/contents/d/f", narrow, ""); status != 401 {
		t.Error("an expired token works")
	}
	if status, _ := do(s, "GET", "/repos/acme/a/contents/d/f", "Bearer", ""); status != http.StatusUnauthorized {
		t.Error(status)
	}
}
