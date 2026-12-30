//go:build unix

package signin

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"testing"
)

const tenant = "00000000-0000-4000-8000-0000000000ab"

func microsoftFile(extra map[string]any) []byte {
	m := map[string]any{"client_id": "11111111-2222-4333-8444-555555555555", "client_secret": "cs-" + strings.Repeat("q9", 8)}
	for k, v := range extra {
		m[k] = v
	}
	b, _ := json.Marshal(m)
	return b
}

func TestAMicrosoftSignInAsksOfTheTenantsOwnAddresses(t *testing.T) {
	a, err := ReadMicrosoftApp(microsoftFile(nil), tenant)
	if err != nil {
		t.Fatal(err)
	}
	base := "https://login.microsoftonline.com/" + tenant + "/oauth2/v2.0/"
	if a.AuthURL != base+"authorize" || a.TokenURL != base+"token" || a.RevokeURL != "" || a.GraphURL != "https://graph.microsoft.com" || !a.Microsoft {
		t.Errorf("%+v", a)
	}
	scopes, err := MicrosoftScopes([]string{"Mail.Read", "Mail.Send"})
	if err != nil {
		t.Fatal(err)
	}
	f, err := Start(a, scopes, "support@acme.example", 0, false)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	u, err := url.Parse(f.URL())
	if err != nil || u.Host != "login.microsoftonline.com" || u.Path != "/"+tenant+"/oauth2/v2.0/authorize" {
		t.Fatal(f.URL())
	}
	q := u.Query()
	sum := sha256.Sum256(f.Verifier())
	if got := strings.Fields(q.Get("scope")); !slices.Equal(got, []string{"openid", "offline_access", "User.Read", "Mail.Read", "Mail.Send"}) {
		t.Error(got)
	}
	if q.Has("access_type") || q.Get("code_challenge") != base64.RawURLEncoding.EncodeToString(sum[:]) || q.Get("code_challenge_method") != "S256" ||
		q.Get("login_hint") != "support@acme.example" || q.Get("prompt") != "consent" || q.Get("response_type") != "code" || q.Get("state") == "" ||
		!strings.HasPrefix(q.Get("redirect_uri"), "http://127.0.0.1:") {
		t.Errorf("%v", q)
	}
	// A Google sign-in is as it was.
	g, err := Start(app(t), []string{scopeURL + "gmail.readonly"}, "support@acme.example", 0, false)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	if gq, _ := url.Parse(g.URL()); gq.Query().Get("access_type") != "offline" || gq.Query().Get("scope") != "openid email "+scopeURL+"gmail.readonly" {
		t.Error(g.URL())
	}
}

func TestAMicrosoftClientFileNamesTheTenantAndNoMore(t *testing.T) {
	for name, c := range map[string]struct {
		file   []byte
		tenant string
	}{
		"common":                    {microsoftFile(nil), "common"},
		"organizations":             {microsoftFile(nil), "organizations"},
		"a tenant in capitals":      {microsoftFile(nil), strings.ToUpper("00000000-0000-4000-8000-0000000000ab")},
		"no tenant":                 {microsoftFile(nil), ""},
		"a path in the tenant":      {microsoftFile(nil), tenant + "/x"},
		"no client":                 {microsoftFile(map[string]any{"client_id": ""}), tenant},
		"no secret":                 {microsoftFile(map[string]any{"client_secret": ""}), tenant},
		"an unknown key":            {microsoftFile(map[string]any{"tenant_id": "x"}), tenant},
		"a clear authority":         {microsoftFile(map[string]any{"authority": "http://login.example"}), tenant},
		"an authority with a path":  {microsoftFile(map[string]any{"authority": "https://login.example/x?y=1"}), tenant},
		"an authority with a slash": {microsoftFile(map[string]any{"authority": "https://login.example/"}), tenant},
		"an authority with a user":  {microsoftFile(map[string]any{"authority": "https://u@login.example"}), tenant},
		"a clear Graph":             {microsoftFile(map[string]any{"graph": "http://graph.example"}), tenant},
		"a Google file":             {clientFile(nil), tenant},
		"not JSON":                  {[]byte("x"), tenant},
		"two objects":               {append(microsoftFile(nil), microsoftFile(nil)...), tenant},
	} {
		if _, err := ReadMicrosoftApp(c.file, c.tenant); err == nil {
			t.Errorf("%s: read", name)
		}
	}
	a, err := ReadMicrosoftApp(microsoftFile(map[string]any{"authority": "https://127.0.0.1:17950", "graph": "https://127.0.0.1:17950"}), tenant)
	if err != nil || a.AuthURL != "https://127.0.0.1:17950/"+tenant+"/oauth2/v2.0/authorize" || a.GraphURL != "https://127.0.0.1:17950" {
		t.Error(a, err)
	}
	for _, bad := range [][]string{nil, {"Mail.Read", "Mail.Read"}, {"mail.read"}, {"Mail.Send Mail.Read"}, {"User.Read"}, {"https://graph.microsoft.com/Mail.Read"}, {"Files.ReadWrite"}, {"gmail.readonly"}} {
		if _, err := MicrosoftScopes(bad); err == nil {
			t.Errorf("%q", bad)
		}
	}
}

func FuzzMicrosoftApp(f *testing.F) {
	f.Add(microsoftFile(nil), tenant)
	f.Add(microsoftFile(map[string]any{"authority": "https://a.example", "graph": "https://b.example"}), tenant)
	f.Add([]byte(`{"client_id":"a","client_secret":"b","authority":"https://x/\n"}`), "common")
	f.Fuzz(func(t *testing.T, data []byte, tenantID string) {
		a, err := ReadMicrosoftApp(data, tenantID)
		if err != nil {
			return
		}
		for _, address := range []string{a.AuthURL, a.TokenURL, a.GraphURL} {
			if !endpoint(address) {
				t.Fatalf("%q", address)
			}
		}
		if !strings.Contains(a.TokenURL, "/"+tenantID+"/oauth2/v2.0/token") || !a.Microsoft || a.RevokeURL != "" {
			t.Fatalf("%+v", a)
		}
	})
}
