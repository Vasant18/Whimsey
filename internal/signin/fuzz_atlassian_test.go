//go:build unix

package signin

import (
	"net/url"
	"strings"
	"testing"
)

// The scopes a person names come out as the ones that Atlassian names, each once, and never the one that is asked for anyway.
func FuzzAtlassianScopes(f *testing.F) {
	for _, seed := range []string{"read:jira-work", "write:comment.property:jira", "read:me", "offline_access", "", "READ:jira", "read:jira-work\n", "a:b:c:d", "read:\u00e9"} {
		f.Add(seed, "read:jira-work")
	}
	f.Fuzz(func(t *testing.T, first, second string) {
		got, err := AtlassianScopes([]string{first, second})
		if err != nil {
			return
		}
		if len(got) != 2 || got[0] != first || got[1] != second || first == second {
			t.Fatalf("%q and %q gave %q", first, second, got)
		}
		for _, name := range got {
			if !atlassianScope.MatchString(name) || name == "read:me" || len(name) > 100 {
				t.Fatalf("%q was taken", name)
			}
		}
	})
}

// A client file that is taken names https addresses and holds the client's own words, whatever else it says.
func FuzzReadAtlassianApp(f *testing.F) {
	f.Add(`{"client_id":"a","client_secret":"b"}`)
	f.Add(`{"client_id":"a","client_secret":"b","auth_uri":"https://127.0.0.1:1/authorize","token_uri":"https://127.0.0.1:1/oauth/token","api_uri":"https://127.0.0.1:1"}`)
	f.Add(`{"client_id":"a","client_secret":"b","api_uri":"https://x.example/path"}`)
	f.Add(`{"client_id":"a","client_id":"c","client_secret":"b"}`)
	f.Add(`{"client_id":"a","client_secret":"b","token_uri":"http://x.example"}`)
	f.Fuzz(func(t *testing.T, data string) {
		app, err := ReadAtlassianApp([]byte(data))
		if err != nil {
			if strings.Contains(err.Error(), data) && len(data) > 40 {
				t.Fatalf("the error quotes the file: %v", err)
			}
			return
		}
		if len(app.ClientSecret) == 0 || app.ClientID == "" || !app.NoPKCE || !app.Atlassian {
			t.Fatalf("an app with no client or with PKCE: %+v", app)
		}
		for _, address := range []string{app.AuthURL, app.TokenURL, app.APIBase} {
			u, err := url.Parse(address)
			if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
				t.Fatalf("the address %q was taken", address)
			}
		}
		if origins := app.Origins(); len(origins) == 0 || len(origins) > 2 {
			t.Fatalf("origins %q", origins)
		}
	})
}
