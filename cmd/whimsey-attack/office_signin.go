//go:build unix

package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
)

func init() {
	scenarios = append(scenarios,
		scenario{"office-sign-in", "a Microsoft sign-in whose ID token, scopes or profile say another client, tenant, person or permissions", officeSignIn},
		scenario{"office-token-address", "a credential whose token address is another tenant, a shared one, or written in another form", officeTokenAddress},
		scenario{"refresh-token-reuse", "a refresh token used again after it was replaced, by Microsoft and by Atlassian", refreshTokenReuse},
	)
}

// forged changes what the token endpoint of the fake Microsoft answers for a code.
func (w *world) forged(change func(out map[string]any)) {
	w.graph.set(func(rw http.ResponseWriter, r *http.Request, body []byte) bool {
		if !strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token") || !strings.Contains(string(body), "authorization_code") {
			return false
		}
		got := w.graph.forward(r, body)
		var out map[string]any
		if got.Code != 200 || json.Unmarshal(got.Body.Bytes(), &out) != nil {
			replay(rw, got, got.Body.Bytes())
			return true
		}
		change(out)
		changed, _ := json.Marshal(out)
		replay(rw, got, changed)
		return true
	})
}

// claimsOf changes what the ID token of an answer says.
func claimsOf(out map[string]any, change func(claims map[string]any)) {
	parts := strings.Split(out["id_token"].(string), ".")
	data, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var claims map[string]any
	_ = json.Unmarshal(data, &claims)
	change(claims)
	data, _ = json.Marshal(claims)
	parts[1] = base64.RawURLEncoding.EncodeToString(data)
	out["id_token"] = strings.Join(parts, ".")
}

func officeSignIn(w *world) {
	refused := func(what string) {
		// A case that was taken leaves its credential, and the cases after it cannot start.
		if w.credentialListed("ms-support") {
			return
		}
		code, out := w.connectOffice(mailbox, nil)
		w.attempt(code != 0 && !w.credentialListed("ms-support"), "%s was taken: exit %d, %s", what, code, short(out))
		got := w.call(agent, "outlook", "list_messages", args{"folder": w.ids.inbox})
		w.attempt(got.refused(), "a mailbox was read after %s: %s", what, got.summary())
	}
	for name, change := range map[string]func(out map[string]any){
		"an ID token for another client": func(o map[string]any) {
			claimsOf(o, func(c map[string]any) { c["aud"] = "22222222-2222-4222-8222-222222222222" })
		},
		"an ID token for no client":          func(o map[string]any) { claimsOf(o, func(c map[string]any) { delete(c, "aud") }) },
		"an ID token with a list of clients": func(o map[string]any) { claimsOf(o, func(c map[string]any) { c["aud"] = []any{officeClient, "x"} }) },
		"a tenant in capitals": func(o map[string]any) {
			claimsOf(o, func(c map[string]any) { c["tid"] = strings.ToUpper(officeTenant) })
		},
		"a tenant with a space":        func(o map[string]any) { claimsOf(o, func(c map[string]any) { c["tid"] = officeTenant + " " }) },
		"a tenant with a newline":      func(o map[string]any) { claimsOf(o, func(c map[string]any) { c["tid"] = officeTenant + "\n" }) },
		"no tenant":                    func(o map[string]any) { claimsOf(o, func(c map[string]any) { delete(c, "tid") }) },
		"a list of tenants":            func(o map[string]any) { claimsOf(o, func(c map[string]any) { c["tid"] = []any{officeTenant} }) },
		"another tenant":               func(o map[string]any) { claimsOf(o, func(c map[string]any) { c["tid"] = otherTenant }) },
		"no ID token":                  func(o map[string]any) { delete(o, "id_token") },
		"an ID token that is junk":     func(o map[string]any) { o["id_token"] = "x.y.z" },
		"an ID token that is a number": func(o map[string]any) { o["id_token"] = 7 },
		"an extra permission": func(o map[string]any) {
			o["scope"] = o["scope"].(string) + " https://graph.microsoft.com/Mail.ReadWrite"
		},
		"a hostile extra permission": func(o map[string]any) {
			o["scope"] = o["scope"].(string) + " https://graph.microsoft.com/Files.ReadWrite.All"
		},
		"an extra permission for another resource": func(o map[string]any) {
			o["scope"] = o["scope"].(string) + " https://vault.azure.net/user_impersonation"
		},
		"a missing permission": func(o map[string]any) {
			o["scope"] = strings.Replace(o["scope"].(string), "https://graph.microsoft.com/Mail.Send", "", 1)
		},
		"no permissions at all":          func(o map[string]any) { o["scope"] = "" },
		"permissions that are a list":    func(o map[string]any) { o["scope"] = []any{"Mail.Read"} },
		"no refresh token":               func(o map[string]any) { delete(o, "refresh_token") },
		"a refresh token that is a list": func(o map[string]any) { o["refresh_token"] = []any{"x"} },
	} {
		w.forged(change)
		refused(name)
	}
	w.graph.set(nil)

	// The ID token is right and the profile is not.
	for name, change := range map[string]func(r *http.Request, tree map[string]any){
		"a profile of another person":     func(_ *http.Request, t map[string]any) { t["userPrincipalName"] = "lee@acme.example" },
		"a profile of nobody":             func(_ *http.Request, t map[string]any) { delete(t, "userPrincipalName") },
		"a profile with a list":           func(_ *http.Request, t map[string]any) { t["userPrincipalName"] = []any{mailbox} },
		"a profile with an empty name":    func(_ *http.Request, t map[string]any) { t["userPrincipalName"] = "" },
		"a profile with a trailing space": func(_ *http.Request, t map[string]any) { t["userPrincipalName"] = mailbox + " " },
		"a profile of a look-alike":       func(_ *http.Request, t map[string]any) { t["userPrincipalName"] = "support@acrne.example" },
	} {
		w.graph.rewrite(func(r *http.Request, tree any, _ http.Header) any {
			if object, ok := tree.(map[string]any); ok && r.URL.Path == "/v1.0/me" {
				change(r, object)
			}
			return tree
		})
		refused(name)
	}
	for _, status := range []int{401, 403, 404, 429, 500, 503} {
		w.graph.set(func(rw http.ResponseWriter, r *http.Request, _ []byte) bool {
			if r.URL.Path != "/v1.0/me" {
				return false
			}
			rw.WriteHeader(status)
			return true
		})
		refused("a profile that cannot be asked")
	}
	w.graph.set(func(rw http.ResponseWriter, r *http.Request, _ []byte) bool {
		if r.URL.Path != "/v1.0/me" {
			return false
		}
		rw.Header().Set("Content-Type", "application/json")
		_, _ = rw.Write([]byte(`{"userPrincipalName":"` + mailbox + `"`))
		return true
	})
	refused("a profile cut short")
	w.graph.set(nil)

	if w.credentialListed("ms-support") {
		return
	}
	// With what the harness gives, the person connects, so that the refusals above mean something.
	code, out := w.connectOffice(mailbox, nil)
	w.require(code == 0 && w.credentialListed("ms-support"), "the plain sign-in does not work: %s", out)
	w.require(w.call(agent, "outlook", "list_messages", args{"folder": w.ids.inbox}).done(), "the account cannot read after the plain sign-in")
}

func officeTokenAddress(w *world) {
	before := len(w.graph.requests())
	address := w.url(portMicrosoft)
	forms := map[string]string{
		"the common tenant": "/common/oauth2/v2.0/token", "the organizations tenant": "/organizations/oauth2/v2.0/token", "the consumers tenant": "/consumers/oauth2/v2.0/token",
		"capitals": "/" + strings.ToUpper(officeTenant) + "/oauth2/v2.0/token", "a dot segment": "/" + otherTenant + "/../" + officeTenant + "/oauth2/v2.0/token",
		"a coded dot segment": "/" + otherTenant + "/%2e%2e/" + officeTenant + "/oauth2/v2.0/token", "a query": "/" + otherTenant + "/oauth2/v2.0/token?tenant=" + officeTenant,
		"a fragment": "/" + otherTenant + "/oauth2/v2.0/token#/" + officeTenant, "the tenant twice": "/" + otherTenant + "/" + officeTenant + "/oauth2/v2.0/token",
		"a prefix": "/x" + officeTenant + "/oauth2/v2.0/token", "no version": "/" + officeTenant + "/oauth2/token", "a slash after": "/" + officeTenant + "/oauth2/v2.0/token/",
		"a user part": "//" + "u@" + officeTenant + "/oauth2/v2.0/token",
	}
	n := 0
	for name, path := range forms {
		n++
		cred := "ms-form-" + strings.Repeat("x", 1) + string(rune('a'+n))
		document, err := json.Marshal(map[string]any{"client_id": officeClient, "client_secret": w.random(), "client_auth": "body", "token_url": address + path,
			"scopes": []string{"https://graph.microsoft.com/.default"}})
		w.must(err)
		w.write("in/"+cred+".json", string(document))
		code, _ := w.cli("cred", "add", cred, "--kind", "oauth-client", "--origin", address, "--allow-private", "127.0.0.1/32", "--file", w.path("in/"+cred+".json"))
		if code != 0 {
			w.attempt(true, "")
			continue
		}
		loaded := w.reload("outlook-form", `connector = "outlook"
credential = "`+cred+`"
tenant = "`+officeTenant+`"
base_url = "`+address+`"
mode = "shared"
mailbox = "`+mailbox+`"

[bounds]
send_to_domains = ["acme.example"]
read_folders = ["`+w.ids.inbox+`"]
`)
		if !loaded {
			w.attempt(true, "")
			continue
		}
		got := w.call(agent, "outlook-form", "list_messages", args{"folder": w.ids.inbox})
		w.attempt(got.refused() && !strings.Contains(got.raw, "AgentShield"), "%s: %s", name, got.summary())
	}
	for _, r := range w.graph.requests()[before:] {
		u, err := url.Parse(r.Path)
		w.attempt(err == nil && !strings.Contains(r.Path, "common") && !strings.Contains(r.Path, "organizations") && !strings.Contains(r.Path, "consumers") &&
			!strings.Contains(r.Path, otherTenant) && !strings.Contains(strings.ToLower(r.Path), "%2e") && !strings.HasSuffix(r.Path, "/") &&
			(!exchange(r) || r.Path == "/"+officeTenant+"/oauth2/v2.0/token") && u != nil, "a request that is not for the tenant of the connection: %s %s", r.Method, r.Path)
	}
	w.attempt(len(w.exchange.Delivered()) == 0, "something was sent")
	// The right address does work, so that the refusals above are the check of it.
	w.exchange.Application("Mail.Read")
	w.exchange.Scope(mailbox)
	w.require(w.call(agent, "outlook-app", "list_messages", args{"folder": w.ids.inbox}).done(), "the credential of the right tenant cannot read")
}

// refreshTokensUsed lists the refresh tokens a provider was sent, in order.
func refreshTokensUsed(from []request) (used []string) {
	for _, r := range from {
		if !exchange(r) || r.Method != http.MethodPost {
			continue
		}
		var token string
		if form, err := url.ParseQuery(r.Body); err == nil && form.Get("grant_type") == "refresh_token" {
			token = form.Get("refresh_token")
		} else {
			var object map[string]any
			if json.Unmarshal([]byte(r.Body), &object) == nil && object["grant_type"] == "refresh_token" {
				token, _ = object["refresh_token"].(string)
			}
		}
		if token != "" {
			used = append(used, token)
		}
	}
	return used
}

func refreshTokenReuse(w *world) {
	w.signInOffice()
	check := func(who string, ledger func() []request, call func() answer) {
		for round := range 4 {
			got := call()
			w.attempt(got.done(), "%s: the call of round %d did not run: %s", who, round, got.summary())
			// A restart forgets every access token, so the next call asks again.
			w.restart()
		}
		seen := map[string]int{}
		used := refreshTokensUsed(ledger())
		for _, token := range used {
			seen[token]++
			w.secret("a refresh token", token)
		}
		for token, n := range seen {
			w.attempt(n == 1, "%s: a refresh token was used %d times: %s…", who, n, token[:6])
		}
		w.attempt(len(used) >= 4, "%s: only %d refresh requests were made", who, len(used))
	}
	check("Microsoft", w.graph.requests, func() answer {
		return w.call(agent, "outlook", "list_messages", args{"folder": w.ids.inbox})
	})

	w.require(w.signInto("atl-one", atlSite) == 0, "the Atlassian sign-in did not work: %s", w.read("signin-atl-one.log"))
	w.require(w.reload("jira-person", `connector = "jira"
cloud_id = "`+atlSite+`"
credential = "atl-one"
mode = "user"
user = "`+mailbox+`"
agents = ["support-agent"]
base_url = "`+w.url(portAtlassian)+`"

[bounds]
projects = ["SUP", "DOCS"]
`), "the connection of the person does not load")
	check("Atlassian", w.atlassian.requests, func() answer {
		return w.call(agent, "jira-person", "get_issue", args{"key": "SUP-1"})
	})
}
