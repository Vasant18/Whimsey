package signin

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	auth  = "https://accounts.example/o/oauth2/v2/auth"
	token = "https://oauth2.example/token"
)

func clientFile(change func(map[string]any)) []byte {
	app := map[string]any{
		"client_id": "1-abc.apps.example", "client_secret": "cs-" + strings.Repeat("q9", 8),
		"auth_uri": auth, "token_uri": token, "project_id": "p", "redirect_uris": []string{"http://localhost"},
	}
	if change != nil {
		change(app)
	}
	b, _ := json.Marshal(map[string]any{"installed": app})
	return b
}

func app(t *testing.T) App {
	t.Helper()
	a, err := ReadApp(clientFile(nil))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func asked(t *testing.T) []string {
	t.Helper()
	all, err := Scopes([]string{"gmail.readonly", "gmail.send"})
	if err != nil {
		t.Fatal(err)
	}
	return all
}

func TestOnlyADesktopClientIsRead(t *testing.T) {
	a := app(t)
	if a.ClientID != "1-abc.apps.example" || a.TokenURL != token || a.RevokeURL != "https://oauth2.example/revoke" || a.AuthURL != auth {
		t.Fatal(a.ClientID, a.TokenURL, a.RevokeURL)
	}
	for name, data := range map[string][]byte{
		"a web client":     []byte(`{"web":{"client_id":"x","client_secret":"y","auth_uri":"` + auth + `","token_uri":"` + token + `"}}`),
		"not JSON":         []byte("x"),
		"nothing":          []byte("{}"),
		"no secret":        clientFile(func(a map[string]any) { delete(a, "client_secret") }),
		"a clear auth URL": clientFile(func(a map[string]any) { a["auth_uri"] = "http://accounts.example/auth" }),
		"a query":          clientFile(func(a map[string]any) { a["auth_uri"] = auth + "?x=1" }),
		"a user":           clientFile(func(a map[string]any) { a["auth_uri"] = "https://u@accounts.example/auth" }),
		"a control":        clientFile(func(a map[string]any) { a["auth_uri"] = auth + "\x1b[2J" }),
		"an odd token URL": clientFile(func(a map[string]any) { a["token_uri"] = "https://oauth2.example/exchange" }),
	} {
		if _, err := ReadApp(data); err == nil {
			t.Errorf("%s: read", name)
		}
	}
}

func TestOnlyTheScopesOfTheToolsAreAsked(t *testing.T) {
	for _, bad := range [][]string{nil, {}, {"mail.google.com"}, {"https://mail.google.com/"}, {"gmail.readonly", "gmail.readonly"}, {"drive"}} {
		if _, err := Scopes(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func start(t *testing.T, listen bool) (*Flow, url.Values) {
	t.Helper()
	f, err := Start(app(t), asked(t), "support@acme.example", 0, listen)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.Close)
	u, err := url.Parse(f.URL())
	if err != nil {
		t.Fatal(err)
	}
	return f, u.Query()
}

func TestTheAddressAsksWithPKCEAndState(t *testing.T) {
	f, q := start(t, true)
	challenge := sha256.Sum256(f.Verifier())
	want := map[string]string{
		"client_id": "1-abc.apps.example", "response_type": "code", "code_challenge_method": "S256",
		"code_challenge": base64.RawURLEncoding.EncodeToString(challenge[:]), "access_type": "offline", "prompt": "consent",
		"login_hint": "support@acme.example", "redirect_uri": f.RedirectURI(),
		"scope": "openid email https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/gmail.send",
	}
	for k, v := range want {
		if q.Get(k) != v {
			t.Errorf("%s is %q", k, q.Get(k))
		}
	}
	if len(q) != len(want)+1 || len(q.Get("state")) < 43 || len(f.Verifier()) < 43 || q.Get("state") == string(f.Verifier()) {
		t.Error(q)
	}
	if !strings.HasPrefix(f.RedirectURI(), "http://127.0.0.1:") || !strings.HasSuffix(f.RedirectURI(), "/callback") {
		t.Error(f.RedirectURI())
	}
	_, other := start(t, true)
	if other.Get("state") == q.Get("state") || other.Get("code_challenge") == q.Get("code_challenge") {
		t.Error("two sign-ins share a value")
	}
}

func get(t *testing.T, method, address, host string) (int, http.Header, string) {
	t.Helper()
	r, err := http.NewRequest(method, address, nil)
	if err != nil {
		t.Fatal(err)
	}
	if host != "" {
		r.Host = host
	}
	response, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 5 * time.Second}).Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	return response.StatusCode, response.Header, string(body)
}

// Only the redirect of this sign-in ends it: anything else a page or program on
// the machine sends is refused and waited past.
func TestSignInTakesOnlyItsOwnRedirect(t *testing.T) {
	f, q := start(t, true)
	state := url.QueryEscape(q.Get("state"))
	base := f.RedirectURI()
	got := make(chan string, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		code, err := f.Wait(ctx)
		got <- string(code) + "|" + errorText(err)
	}()
	host := strings.TrimSuffix(strings.TrimPrefix(base, "http://"), "/callback")
	port := host[strings.LastIndex(host, ":"):]
	for name, c := range map[string]struct{ method, url, host string }{
		"no state":         {"GET", base + "?code=evil", ""},
		"another state":    {"GET", base + "?code=evil&state=x" + state, ""},
		"an empty state":   {"GET", base + "?code=evil&state=", ""},
		"two states":       {"GET", base + "?code=evil&state=" + state + "&state=x", ""},
		"a post":           {"POST", base + "?code=evil&state=" + state, ""},
		"another path":     {"GET", strings.TrimSuffix(base, "/callback") + "/other?code=evil&state=" + state, ""},
		"another host":     {"GET", base + "?code=evil&state=" + state, "evil.example" + port},
		"a name for it":    {"GET", base + "?code=evil&state=" + state, "localhost" + port},
		"an error unasked": {"GET", base + "?error=access_denied&state=nope", ""},
	} {
		status, _, body := get(t, c.method, c.url, c.host)
		if status == 200 || strings.Contains(body, "evil") {
			t.Errorf("%s: %d %q", name, status, body)
		}
	}
	select {
	case v := <-got:
		t.Fatal("ended by a stranger:", v)
	case <-time.After(100 * time.Millisecond):
	}
	status, header, body := get(t, "GET", base+"?state="+state+"&code=4%2F0AbC&scope=x&iss=y", "")
	if status != 200 || header.Get("Cache-Control") != "no-store" || header.Get("Referrer-Policy") != "no-referrer" ||
		strings.Contains(body, "0AbC") {
		t.Error(status, header, body)
	}
	if v := <-got; v != "4/0AbC|" {
		t.Error(v)
	}
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestAPastedAddressIsHeldToTheSameRules(t *testing.T) {
	f, q := start(t, false)
	state := url.QueryEscape(q.Get("state"))
	base := f.RedirectURI()
	for _, bad := range []string{
		"", "4/0AbC", base, base + "?code=x", base + "?code=x&state=wrong", "https://evil.example/callback?code=x&state=" + state,
		"http://127.0.0.1:2/callback?code=x&state=" + state, strings.Replace(base, "/callback", "/x", 1) + "?code=x&state=" + state,
		base + "?state=" + state, base + "?code=a&code=b&state=" + state, base + "?code=a+b&state=" + state,
		base + "?code=" + strings.Repeat("a", 3000) + "&state=" + state,
		base + "?code=x&state=" + state + "#more" + strings.Repeat("x", 10000),
	} {
		g, p := start(t, false)
		bad := strings.ReplaceAll(bad, state, url.QueryEscape(p.Get("state")))
		bad = strings.ReplaceAll(bad, base, g.RedirectURI())
		if code, err := g.Pasted(bad); err == nil {
			t.Errorf("%.80q gave %q", bad, code)
		}
	}
	code, err := f.Pasted("  " + base + "?state=" + state + "&code=4%2F0AbC&scope=x\n")
	if err != nil || string(code) != "4/0AbC" {
		t.Fatal(string(code), err)
	}
	if _, err := f.Pasted(base + "?state=" + state + "&code=again"); err == nil {
		t.Error("a second answer was taken")
	}
}

func TestAnAnswerWithAnErrorGivesNoCode(t *testing.T) {
	f, q := start(t, false)
	code, err := f.Pasted(f.RedirectURI() + "?state=" + url.QueryEscape(q.Get("state")) + "&error=access_denied&code=4%2F0AbC")
	if err == nil || code != nil {
		t.Error(string(code), err)
	}
}

func TestADeclinedSignInEnds(t *testing.T) {
	for _, reason := range []string{"access_denied", "something\x1b[2Jelse"} {
		f, q := start(t, false)
		_, err := f.Pasted(f.RedirectURI() + "?state=" + url.QueryEscape(q.Get("state")) + "&error=" + url.QueryEscape(reason))
		if err == nil || strings.ContainsRune(err.Error(), 0x1b) || strings.Contains(err.Error(), "something") {
			t.Error(err)
		}
	}
}

func TestWaitingStops(t *testing.T) {
	f, _ := start(t, true)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := f.Wait(ctx); err == nil {
		t.Error("waited past its time")
	}
	f.Close()
	if _, err := (&http.Client{Timeout: time.Second}).Get(f.RedirectURI()); err == nil {
		t.Error("still listening")
	}
}

func TestAPortAlreadyInUseIsAnError(t *testing.T) {
	f, _ := start(t, true)
	u, _ := url.Parse(f.RedirectURI())
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Start(app(t), asked(t), "a@acme.example", port, true); err == nil {
		t.Error("listened twice")
	}
}

// A provider that documents no PKCE is sent none, and the others are sent it.
func TestAProviderWithNoPKCEIsSentNone(t *testing.T) {
	with, err := Start(app(t), asked(t), "support@acme.example", 0, false)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(with.URL())
	if u.Query().Get("code_challenge") == "" || u.Query().Get("code_challenge_method") != "S256" || len(with.Verifier()) == 0 {
		t.Errorf("a provider that takes PKCE got none: %s", with.URL())
	}

	a := app(t)
	a.NoPKCE = true
	without, err := Start(a, asked(t), "support@acme.example", 0, false)
	if err != nil {
		t.Fatal(err)
	}
	u, _ = url.Parse(without.URL())
	for key := range u.Query() {
		if strings.HasPrefix(key, "code_") {
			t.Errorf("%s was sent to a provider that documents no PKCE", key)
		}
	}
	if len(without.Verifier()) != 0 || u.Query().Get("state") == "" || u.Query().Get("redirect_uri") != without.RedirectURI() {
		t.Errorf("verifier %q: %s", without.Verifier(), without.URL())
	}
	// The state still protects the redirect, with or without PKCE.
	if _, err := without.Pasted(without.RedirectURI() + "?code=abc&state=other"); err == nil {
		t.Error("a redirect with another state was taken")
	}
	if code, err := without.Pasted(without.RedirectURI() + "?code=abc&state=" + u.Query().Get("state")); err != nil || string(code) != "abc" {
		t.Errorf("%q %v", code, err)
	}
}
