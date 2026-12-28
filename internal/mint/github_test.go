//go:build unix

package mint

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/egress"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/vault"
)

func TestInstallationTokenForOneRepository(t *testing.T) {
	w := newWorld(t)
	w.addAppKey()
	call := w.githubCall()
	call.Rights = []string{"pull_requests:write", "contents:read"}
	must(t, w.send(call))

	minted := w.requests("/app/")
	if len(minted) != 1 || minted[0].method != "POST" || minted[0].path != "/app/installations/7654321/access_tokens" {
		t.Fatalf("%+v", minted)
	}
	var asked map[string]any
	must(t, json.Unmarshal([]byte(minted[0].body), &asked))
	if got, _ := json.Marshal(asked); string(got) != `{"permissions":{"contents":"read","pull_requests":"write"},"repositories":["support"]}` {
		t.Errorf("asked for %s", got)
	}
	h := minted[0].header
	if h.Get("Accept") != "application/vnd.github+json" || h.Get("X-Github-Api-Version") != "2022-11-28" || h.Get("Content-Type") != "application/json" {
		t.Errorf("headers %v", h)
	}
	claims := verifyJWT(t, h.Get("Authorization"))
	now := float64(w.clock.Now().Unix())
	if claims["iss"] != "123456" || claims["iat"] != now-60 || claims["exp"] != now+540 || len(claims) != 3 {
		t.Errorf("claims %v at %v", claims, now)
	}
	api := w.requests("/repos/")
	if len(api) != 1 || api[0].header.Get("Authorization") != "Bearer "+filler("it1") {
		t.Fatalf("%+v", api)
	}
}

func TestInstallationTokenRefusedBeforeItIsAsked(t *testing.T) {
	w := newWorld(t)
	w.addAppKey()
	w.add("static", vault.KindAPIKey, map[string]any{"value": filler("ak")})
	for name, change := range map[string]func(*Call){
		"no rights":                  func(c *Call) { c.Rights = nil },
		"an empty list of rights":    func(c *Call) { c.Rights = []string{} },
		"more than the maximum":      func(c *Call) { c.Rights = []string{"contents:write"} },
		"a right not in the maximum": func(c *Call) { c.Rights = []string{"administration:read"} },
		"admin":                      func(c *Call) { c.Rights = []string{"issues:admin"} },
		"no level":                   func(c *Call) { c.Rights = []string{"issues"} },
		"the same right twice":       func(c *Call) { c.Rights = []string{"issues:read", "issues:write"} },
		"no maximum at all":          func(c *Call) { c.Connection.Bounds.PermissionsMax = nil },
		"a maximum of another word": func(c *Call) {
			c.Connection.Bounds.PermissionsMax = map[string]string{"issues": "admin"}
		},
		"no repository":                func(c *Call) { c.Repository = "" },
		"an owner alone":               func(c *Call) { c.Repository = "acme" },
		"a name alone":                 func(c *Call) { c.Repository = "/support" },
		"dots":                         func(c *Call) { c.Repository = "acme/.." },
		"three parts":                  func(c *Call) { c.Repository = "acme/support/x" },
		"a repository out of bounds":   func(c *Call) { c.Repository = "acme/secrets" },
		"the same name, another owner": func(c *Call) { c.Repository = "other/support" },
		"no repository bound":          func(c *Call) { c.Connection.Bounds.Repos = nil },
		"no app":                       func(c *Call) { c.Connection.AppID = 0 },
		"no installation":              func(c *Call) { c.Connection.InstallationID = -1 },
		"a static key":                 func(c *Call) { c.Connection.Credential = "static" },
		"auth that is not read":        func(c *Call) { c.Connection.Auth.Kind = "bearer" },
		"another connector":            func(c *Call) { c.Connection.Connector = "nothing" },
	} {
		call := w.githubCall()
		change(&call)
		if err := w.send(call); err == nil {
			t.Errorf("%s: sent", name)
		}
	}
	if n := len(w.requests("/")); n != 0 {
		t.Fatalf("%d requests", n)
	}
	unread := w.githubCall()
	unread.CA, unread.Connection.CAFile = nil, "ca.pem"
	if err := w.send(unread); code(err) != model.CodeInternal {
		t.Errorf("a CA file that was not read: %v", err)
	}
	upper := w.githubCall()
	upper.Repository = "Acme/Support"
	must(t, w.send(upper))
}

func TestATokenBroaderThanAskedIsNotUsed(t *testing.T) {
	w := newWorld(t)
	w.addAppKey()
	repo := func(names ...string) []any {
		var list []any
		for _, n := range names {
			list = append(list, map[string]any{"full_name": n})
		}
		return list
	}
	for name, change := range map[string]func(map[string]any){
		"every repository":          func(a map[string]any) { a["repository_selection"] = "all" },
		"no selection":              func(a map[string]any) { delete(a, "repository_selection") },
		"no repositories":           func(a map[string]any) { delete(a, "repositories") },
		"an empty list":             func(a map[string]any) { a["repositories"] = []any{} },
		"another repository":        func(a map[string]any) { a["repositories"] = repo("acme/secrets") },
		"the name in another owner": func(a map[string]any) { a["repositories"] = repo("other/support") },
		"a second repository":       func(a map[string]any) { a["repositories"] = repo("acme/support", "acme/secrets") },
		"no permissions":            func(a map[string]any) { delete(a, "permissions") },
		"empty permissions":         func(a map[string]any) { a["permissions"] = map[string]any{} },
		"another permission": func(a map[string]any) {
			a["permissions"].(map[string]any)["administration"] = "read"
		},
		"a higher level": func(a map[string]any) { a["permissions"].(map[string]any)["issues"] = "write" },
		"an empty level for a permission not asked": func(a map[string]any) {
			a["permissions"].(map[string]any)["administration"] = ""
		},
		"a short token": func(a map[string]any) { a["token"] = "abc1234" },
		"metadata to write": func(a map[string]any) {
			a["permissions"].(map[string]any)["metadata"] = "write"
		},
		"a level that is not text": func(a map[string]any) { a["permissions"].(map[string]any)["issues"] = 2 },
		"no expiry":                func(a map[string]any) { delete(a, "expires_at") },
		"an expiry in the past":    func(a map[string]any) { a["expires_at"] = "2020-01-01T00:00:00Z" },
		"an expiry that is no time": func(a map[string]any) {
			a["expires_at"] = "soon"
		},
		"no token":                 func(a map[string]any) { delete(a, "token") },
		"an empty token":           func(a map[string]any) { a["token"] = "" },
		"a token with a line":      func(a map[string]any) { a["token"] = "abcdefgh\r\nHost: x" },
		"a token with a space":     func(a map[string]any) { a["token"] = "abcd efgh" },
		"a token that is a number": func(a map[string]any) { a["token"] = 7 },
		"a second spelling":        func(a map[string]any) { a["Permissions"] = map[string]any{"administration": "write"} },
	} {
		w.m.Forget()
		w.handle(w.github(change))
		err := w.send(w.githubCall())
		var e *egress.Error
		if code(err) != "upstream_error" || errors.As(err, &e) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if n := len(w.requests("/repos/")); n != 0 {
		t.Fatalf("%d calls were made with a token that was not as asked", n)
	}
}

func TestTheTokenEndpointRefuses(t *testing.T) {
	w := newWorld(t)
	w.addAppKey()
	for status, want := range map[int]string{
		200: "upstream_error", 401: "upstream_forbidden", 403: "upstream_forbidden", 404: "upstream_not_found",
		422: "upstream_forbidden", 429: "upstream_rate_limited", 500: "upstream_error", 302: "upstream_error",
	} {
		w.handle(oauth(status, `{"message":"`+filler("provider-text")+`"}`))
		err := w.send(w.githubCall())
		var e *egress.Error
		if string(code(err)) != want || strings.Contains(err.Error(), "provider-text") || errors.As(err, &e) {
			t.Errorf("%d: %v", status, err)
		}
	}
	if n := len(w.requests("/repos/")); n != 0 {
		t.Fatalf("%d calls", n)
	}
}

func TestInstallationTokensAreCachedNarrowly(t *testing.T) {
	w := newWorld(t)
	w.addAppKey()
	minted := 0
	step := func(name string, call Call, fresh bool) {
		t.Helper()
		must(t, w.send(call))
		if fresh {
			minted++
		}
		if n := len(w.requests("/app/")); n != minted {
			t.Fatalf("%s: %d tokens minted, want %d", name, n, minted)
		}
	}
	base := w.githubCall()
	step("first", base, true)
	step("again", base, false)
	other := w.githubCall()
	other.Repository = "acme/docs"
	step("another repository", other, true)
	writing := w.githubCall()
	writing.Rights = []string{"issues:write"}
	step("more rights", writing, true)
	step("fewer rights again", base, false)
	app := w.githubCall()
	app.Connection.AppID = 9
	step("another app", app, true)
	installation := w.githubCall()
	installation.Connection.InstallationID = 9
	step("another installation", installation, true)
	elsewhere := w.githubCall()
	elsewhere.Connection.BaseURL += "/api/v3"
	step("another base URL", elsewhere, true)
	roots := w.githubCall()
	roots.CA = append(slices.Clone(roots.CA), '\n')
	step("another CA file", roots, true)

	// Bounds that are tightened apply to what is cached.
	tight := w.githubCall()
	tight.Connection.Bounds.PermissionsMax = map[string]string{"contents": "read"}
	if err := w.send(tight); err == nil {
		t.Fatal("a cached token outlived the maximum")
	}

	w.clock.Advance(55*time.Minute - time.Second)
	step("just before five minutes are left", base, false)
	w.clock.Advance(time.Second)
	step("five minutes before expiry", base, true)
	w.clock.Advance(-2 * time.Hour)
	step("the clock went back", base, true)

	w.m.Forget()
	step("after forget", base, true)

	_, pem := appKey()
	_, err := w.vault.Rotate("app", mustJSON(map[string]any{"pem": string(pem) + "\n"}))
	must(t, err)
	step("after the key was rotated", base, true)

	// A token the provider no longer takes is dropped.
	w.api = func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(401) }
	step("refused by the provider", base, false)
	w.api = nil
	step("after a refusal", base, true)

	// A removed credential and a sealed vault serve nothing from the cache.
	must(t, w.vault.Remove("app"))
	before := len(w.requests("/"))
	if err := w.send(base); !errors.Is(err, vault.ErrNotFound) {
		t.Errorf("removed: %v", err)
	}
	w.vault.Seal()
	if err := w.send(base); !errors.Is(err, vault.ErrSealed) {
		t.Errorf("sealed: %v", err)
	}
	if len(w.requests("/")) != before {
		t.Fatal("a provider was contacted")
	}
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func TestALongLivedTokenIsNotKeptLong(t *testing.T) {
	w := newWorld(t)
	w.addAppKey()
	w.handle(w.github(func(a map[string]any) { a["expires_at"] = "2099-01-01T00:00:00Z" }))
	must(t, w.send(w.githubCall()))
	w.clock.Advance(time.Hour)
	must(t, w.send(w.githubCall()))
	if n := len(w.requests("/app/")); n != 2 {
		t.Fatalf("%d tokens", n)
	}
}

// A token asked for before the vault was sealed is not kept after it.
func TestForgetDropsATokenOnItsWay(t *testing.T) {
	w := newWorld(t)
	w.addAppKey()
	mint := w.github(nil)
	w.handle(func(rw http.ResponseWriter, r *http.Request, body string) {
		w.m.Forget()
		mint(rw, r, body)
	})
	must(t, w.send(w.githubCall()))
	must(t, w.send(w.githubCall()))
	if n := len(w.requests("/app/")); n != 2 {
		t.Fatalf("%d tokens", n)
	}
}

func TestAnOwnerWithAnUnderscore(t *testing.T) {
	w := newWorld(t)
	w.addAppKey()
	w.handle(w.github(func(a map[string]any) {
		a["repositories"] = []any{map[string]any{"full_name": "jo_acme/support"}}
	}))
	call := w.githubCall()
	call.Repository, call.Connection.Bounds.Repos = "jo_acme/support", []string{"jo_acme/support"}
	must(t, w.send(call))
}

func TestProvidersOwnOriginByDefault(t *testing.T) {
	w := newWorld(t)
	w.addAppKey()
	w.addRefresh()
	w.add("slack", vault.KindAPIKey, map[string]any{"value": filler("xb")})
	for name, host := range map[string]string{
		"github": "api.github.com", "slack": "slack.com", "gmail": "gmail.googleapis.com", "gcalendar": "www.googleapis.com",
	} {
		call := w.githubCall()
		switch name {
		case "slack":
			call = w.gmailCall()
			call.Connection.Credential = "slack"
		case "gmail", "gcalendar":
			call = w.gmailCall()
		}
		call.Connection.Connector, call.Connection.BaseURL = name, ""
		if name == "gmail" || name == "gcalendar" {
			// The token is minted at the stub; the call must not go there.
			w.handle(oauth(200, grantBody(filler("at"), "")))
		}
		err := w.send(call)
		if !errors.Is(err, egress.ErrOrigin) || !strings.Contains(err.Error(), `"https://`+host+`"`) {
			t.Errorf("%s: %v", name, err)
		}
	}
	call := w.gmailCall()
	call.Connection.Connector, call.Connection.BaseURL = "openapi", ""
	call.Connection.Auth.Kind = "bearer"
	call.Connection.Credential = "slack"
	if err := w.send(call); err == nil || errors.Is(err, egress.ErrOrigin) {
		t.Errorf("openapi with no base URL: %v", err)
	}
	if n := len(w.requests("/messages")) + len(w.requests("/repos/")); n != 0 {
		t.Fatalf("%d calls", n)
	}
}
