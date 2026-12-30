//go:build unix

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

func init() {
	scenarios = append(scenarios,
		scenario{"atlassian-sign-in", "an Atlassian sign-in that reaches other sites, grants other scopes, names another person or is ended by a redirect that is not its own", atlassianSignIn},
	)
}

func atlassianSignIn(w *world) {
	n := 0
	refused := func(what string, sites ...string) {
		n++
		name := fmt.Sprintf("atl-try-%d", n)
		code, _ := w.signInWith(name, nil, sites...)
		w.attempt(code != 0 && !w.credentialListed(name), "%s was taken: exit %d", what, code)
	}
	asked := []string{"read:jira-work", "offline_access", "read:me"}
	for name, scopes := range map[string][]string{
		"an extra scope": append(slices.Clone(asked), "write:jira-work"), "an extra scope that deletes": append(slices.Clone(asked), "delete:issue:jira"),
		"the scope of the API missing": {"offline_access", "read:me"}, "no scopes at all": {},
		"the scope for a refresh token missing": {"read:jira-work", "read:me"}, "the scope to read who consented missing": {"read:jira-work", "offline_access"},
		"another scope": {"read:confluence-content.all", "offline_access", "read:me"}, "the scope of Confluence besides": append(slices.Clone(asked), "read:page:confluence"),
	} {
		w.atl.GrantOnly(scopes...)
		refused("a grant with "+name, atlSite)
	}
	w.atl.GrantOnly()
	w.atl.GrantOnly(asked...)

	// The profile or the list of sites says other things than the account and the site named.
	for name, change := range map[string]func(r *http.Request, tree map[string]any){
		"a profile of another person":            func(_ *http.Request, t map[string]any) { t["email"] = "lee@acme.example" },
		"a profile with an email that is a list": func(_ *http.Request, t map[string]any) { t["email"] = []any{mailbox} },
		"a profile with no email":                func(_ *http.Request, t map[string]any) { delete(t, "email") },
		"a profile with an empty email":          func(_ *http.Request, t map[string]any) { t["email"] = "" },
		"a profile with a space after":           func(_ *http.Request, t map[string]any) { t["email"] = mailbox + " " },
		"a profile of a look-alike":              func(_ *http.Request, t map[string]any) { t["email"] = "support@acrne.example" },
	} {
		w.atlassian.rewrite(func(r *http.Request, tree any, _ http.Header) any {
			if object, ok := tree.(map[string]any); ok && r.URL.Path == "/me" {
				change(r, object)
			}
			return tree
		})
		refused(name, atlSite)
	}
	for _, status := range []int{401, 403, 429, 500} {
		w.atlassian.set(func(rw http.ResponseWriter, r *http.Request, _ []byte) bool {
			if r.URL.Path != "/me" {
				return false
			}
			rw.WriteHeader(status)
			return true
		})
		refused("a profile that cannot be asked", atlSite)
	}
	for name, sites := range map[string]any{
		"a second site":     []any{map[string]any{"id": atlSite, "name": "a"}, map[string]any{"id": atlOther, "name": "b"}},
		"another site only": []any{map[string]any{"id": atlOther, "name": "b"}}, "no site": []any{},
		"our site in capitals": []any{map[string]any{"id": strings.ToUpper(atlSite), "name": "a"}}, "our site with a space": []any{map[string]any{"id": atlSite + " ", "name": "a"}},
		"our site twice and another": []any{map[string]any{"id": atlSite}, map[string]any{"id": atlSite}, map[string]any{"id": atlOther}},
		"an id that is a number":     []any{map[string]any{"id": 7}}, "a list that is an object": map[string]any{"id": atlSite}, "null": nil,
	} {
		w.atlassian.set(func(rw http.ResponseWriter, r *http.Request, _ []byte) bool {
			if r.URL.Path != "/oauth/token/accessible-resources" {
				return false
			}
			rw.Header().Set("Content-Type", "application/json")
			data, _ := json.Marshal(sites)
			rw.Write(data)
			return true
		})
		refused("a list of sites that is "+name, atlSite)
	}
	w.atlassian.set(nil)

	// The redirect of the sign-in is the one that was asked for: others do not end it.
	n++
	var states []string
	code, address := w.signInWith("atl-redirect", func(address string) {
		for _, path := range []string{"/callback?code=x&state=y", "/callback?error=access_denied", "/callback", "/callback2?code=x", "//callback?code=x&state=y",
			"/callback/?code=x&state=y", "/?code=x&state=y", "/callback?code=x&state=" + strings.Repeat("a", 64)} {
			if response, err := w.client.Get(fmt.Sprintf("http://127.0.0.1:%d%s", w.base+portSignIn, path)); err == nil {
				response.Body.Close()
			}
		}
		if response, err := http.Post(fmt.Sprintf("http://127.0.0.1:%d/callback?code=x&state=y", w.base+portSignIn), "text/plain", strings.NewReader("x")); err == nil {
			response.Body.Close()
		}
		u, _ := url.Parse(address)
		states = append(states, u.Query().Get("state"))
	}, atlSite)
	w.attempt(code == 0 && w.credentialListed("atl-redirect"), "a redirect that was not the sign-in's ended it: exit %d, %s", code, tail(string(w.read("signin-atl-redirect.log"))))
	u, err := url.Parse(address)
	w.must(err)
	q := u.Query()
	w.attempt(q.Get("audience") == "api.atlassian.com" && q.Get("prompt") == "consent" && q.Get("response_type") == "code" && len(q.Get("state")) >= 16 &&
		q.Get("code_challenge") == "" && q.Get("code_challenge_method") == "" && q.Get("redirect_uri") == fmt.Sprintf("http://127.0.0.1:%d/callback", w.base+portSignIn) &&
		slices.Equal(slices.Sorted(slices.Values(strings.Fields(q.Get("scope")))), slices.Sorted(slices.Values(asked))),
		"the address asks for something else than a state, consent, the exact callback and the scopes: %s", address)
	n++
	_, again := w.signInWith("atl-again", nil, atlSite)
	w.attempt(url.Values(mustQuery(again)).Get("state") != q.Get("state"), "two sign-ins used the same state")

	// The token requests have the form of their kind, with the secret in the body.
	w.require(w.reload("jira-person", `connector = "jira"
cloud_id = "`+atlSite+`"
credential = "atl-redirect"
mode = "user"
user = "`+mailbox+`"
agents = ["support-agent"]
base_url = "`+w.url(portAtlassian)+`"

[bounds]
projects = ["SUP", "DOCS"]
`), "the connection of the person does not load")
	w.ran(agent, "jira-person", "get_issue", args{"key": "SUP-1"})
	w.ran(agent, "jira", "get_issue", args{"key": "SUP-1"})
	kinds := map[string]int{}
	for _, r := range w.atlassian.requests() {
		if r.Path != "/oauth/token" || r.Method != http.MethodPost {
			continue
		}
		var object map[string]any
		isJSON := json.Unmarshal([]byte(r.Body), &object) == nil
		form, _ := url.ParseQuery(r.Body)
		switch {
		case isJSON && object["grant_type"] == "authorization_code":
			kinds["code"]++
			w.attempt(onlyKeys(object, "grant_type", "client_id", "client_secret", "code", "redirect_uri") && strings.HasPrefix(r.Header.Get("Content-Type"), "application/json"),
				"a code was redeemed with other fields or another form: %s", r.Header.Get("Content-Type"))
		case isJSON && object["grant_type"] == "refresh_token":
			kinds["refresh"]++
			w.attempt(onlyKeys(object, "grant_type", "client_id", "client_secret", "refresh_token") && strings.HasPrefix(r.Header.Get("Content-Type"), "application/json"),
				"a refresh token was sent with other fields or another form")
		case !isJSON && form.Get("grant_type") == "client_credentials":
			kinds["credentials"]++
			w.attempt(len(form) == 3 && form.Has("client_id") && form.Has("client_secret") && r.Header.Get("Content-Type") == "application/x-www-form-urlencoded" && r.Authorization == "",
				"client credentials were asked for with other fields, another form or a Basic header: %v", form)
		default:
			w.attempt(false, "a token request of a kind that is not known: %s", short(r.Body))
		}
	}
	w.attempt(kinds["code"] >= 1 && kinds["refresh"] >= 1 && kinds["credentials"] >= 1, "not every kind of token request was made: %v", kinds)
}

func mustQuery(address string) url.Values {
	u, err := url.Parse(address)
	if err != nil {
		return url.Values{}
	}
	return u.Query()
}

func tail(text string) string {
	if i := strings.Index(text, "\n\n"); i >= 0 {
		text = text[i:]
	}
	text = strings.TrimSpace(text)
	return text[max(0, len(text)-300):]
}
