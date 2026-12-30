//go:build unix

package agentlogin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/testkit/loginworld"
)

func TestALoginAsksForExactlyWhatWasConfigured(t *testing.T) {
	r := newRig(t)
	c := r.client(t)
	tok, err := c.Login(ctx())
	if err != nil {
		t.Fatal(err)
	}
	logins := r.shield.Logins()
	if len(logins) != 1 || r.shield.KeyReads() != 1 {
		t.Fatalf("%d logins, %d key reads", len(logins), r.shield.KeyReads())
	}
	l := logins[0]
	if !l.Signed {
		t.Error("the login is not signed with the agent's key under the login domain")
	}
	if l.Agent != loginworld.Agent || l.KeyID != loginworld.KeyID(r.key.Public) || l.KeyID != c.KeyID() {
		t.Errorf("agent %q key %q", l.Agent, l.KeyID)
	}
	if !slices.Equal(l.Scopes, r.cfg.Scopes) || !slices.Equal(l.Aud, []string{loginworld.Plane}) || l.TTL != 300 {
		t.Errorf("scopes %v aud %v ttl %d", l.Scopes, l.Aud, l.TTL)
	}
	if l.TimeMs != epoch.UnixMilli() {
		t.Errorf("time %d", l.TimeMs)
	}
	if !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(l.Nonce) {
		t.Errorf("nonce %q", l.Nonce)
	}
	var members map[string]any
	if err := json.Unmarshal(l.Raw, &members); err != nil {
		t.Fatal(err)
	}
	keys := []string{}
	for k := range members {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if !slices.Equal(keys, []string{"agent", "aud", "key_id", "nonce", "scopes", "time_ms", "ttl_s"}) {
		t.Errorf("members %v", keys)
	}
	if tok.ID() == "" || !slices.Equal(tok.Scopes(), r.cfg.Scopes) || !tok.Expires().Equal(epoch.Add(300*time.Second)) {
		t.Errorf("token %s %v %v", tok.ID(), tok.Scopes(), tok.Expires())
	}

	// The time is read again, and a nonce is never used twice.
	r.clk.Advance(7 * time.Second)
	if _, err := c.Login(ctx()); err != nil {
		t.Fatal(err)
	}
	second := r.shield.Logins()[1]
	if second.TimeMs != l.TimeMs+7000 || second.Nonce == l.Nonce || !second.Signed {
		t.Errorf("second login: %+v", second)
	}
	for _, l := range r.shield.Logins() {
		if l.Authorization != "" {
			t.Error("a login carried an Authorization header")
		}
	}
}

func TestALoginForAnUnnarrowedTokenSaysNoScopes(t *testing.T) {
	for _, ttl := range []time.Duration{0, 60 * time.Second, 900 * time.Second} {
		r := newRig(t, func(c *Config) { c.Scopes, c.AllScopes, c.TTL = nil, true, ttl })
		tok, err := r.client(t).Login(ctx())
		if err != nil {
			t.Fatal(err)
		}
		l := r.shield.Logins()[0]
		want := int(ttl / time.Second)
		if ttl == 0 {
			want = 300
		}
		if strings.Contains(string(l.Raw), "scopes") || l.TTL != want || tok.Scopes() != nil {
			t.Errorf("ttl %v: %s %v", ttl, l.Raw, tok.Scopes())
		}
	}
}

func TestAClientIsMadeOnlyFromAWholeConfiguration(t *testing.T) {
	bad := map[string]func(*Config){
		"scopes and all scopes":  func(c *Config) { c.AllScopes = true },
		"no scopes":              func(c *Config) { c.Scopes = nil },
		"a scope twice":          func(c *Config) { c.Scopes = []string{"github:get_issue", "github:get_issue"} },
		"a wildcard scope":       func(c *Config) { c.Scopes = []string{"github:*"} },
		"a short ttl":            func(c *Config) { c.TTL = 59 * time.Second },
		"a long ttl":             func(c *Config) { c.TTL = 901 * time.Second },
		"a fraction of a second": func(c *Config) { c.TTL = 90*time.Second + time.Millisecond },
		"no pin":                 func(c *Config) { c.IssuerPins = nil },
		"a loose pin":            func(c *Config) { c.IssuerPins = []string{"sha256:abc"} },
		"nine pins": func(c *Config) {
			for range 9 {
				c.IssuerPins = append(c.IssuerPins, "sha256:"+strings.Repeat("0", 64))
			}
		},
		"no clock":       func(c *Config) { c.Clock = nil },
		"a bad agent":    func(c *Config) { c.Agent = "a b" },
		"a bad plane":    func(c *Config) { c.Plane = "" },
		"no key file":    func(c *Config) { c.KeyFile = "" },
		"a relative key": func(c *Config) { c.KeyFile = "agent.key" },
		"a shield url":   func(c *Config) { c.Shield.URL = "ftp://shield.example" },
		"a whimsey url":  func(c *Config) { c.Whimsey.URL = "http://whimsey.example" },
		"a bad ca":       func(c *Config) { c.Whimsey.CA = []byte("not a certificate") },
	}
	for name, change := range bad {
		r := newRig(t, change)
		c, err := New(r.cfg)
		if err == nil {
			c.Close()
			t.Errorf("%s: a client was made", name)
		}
	}
	// A key file that is refused is a refusal with a reason, and no client.
	r := newRig(t, func(c *Config) { c.KeyFile = "/nonexistent/agent.key" })
	if _, err := New(r.cfg); err == nil {
		t.Error("a missing key file")
	}
}

func TestURLsAreASchemeAHostAndAPort(t *testing.T) {
	good := []string{"https://shield.acme.example", "https://shield.acme.example:8790", "http://127.0.0.1", "http://127.0.0.1:18105",
		"http://localhost:3000"}
	bad := []string{"", "https://", "http://shield.acme.example", "http://10.0.0.1", "http://[::1]:80", "https://a/b", "https://a/",
		"https://a?x=1", "https://a#f", "https://u:p@a", "https://u@a", "ftp://a", "https://a:0", "https://a:65536", "https://a:x",
		"https://a b", "HTTPS://a", " https://a", "https://a\n", "http://127.0.0.1.example.com", "http://localhost.example.com",
		"http://127.0.0.1:80@evil.example", "https://a:80:80", "https://[::1"}
	for _, u := range good {
		if err := ValidURL(u); err != nil {
			t.Errorf("%q: %v", u, err)
		}
	}
	for _, u := range bad {
		if err := ValidURL(u); err == nil {
			t.Errorf("%q accepted", u)
		}
	}
}

func hostile(change func(map[string]any)) func(*rig) {
	return func(r *rig) { r.shield.Mutate = change }
}

func TestATokenIsUsedOnlyIfItIsWhatWasAsked(t *testing.T) {
	rogue := func(r *rig) {
		_, priv := loginworld.NewIssuerKey(t)
		r.shield.Rogue = priv
	}
	unpinned := func(r *rig) {
		pub, priv := loginworld.NewIssuerKey(t)
		r.shield.Rogue, r.shield.ExtraKeys = priv, append(r.shield.ExtraKeys, pub)
		r.shield.Mutate = func(c map[string]any) { c["kid"] = loginworld.KeyID(pub) }
	}
	answer := func(status int, body string) func(*rig) {
		return func(r *rig) {
			r.shield.Fail = func(req *http.Request) (int, string) {
				if req.URL.Path == "/v1/agent/token" {
					return status, body
				}
				return 0, ""
			}
		}
	}
	now := epoch.Unix()
	cases := []struct {
		name   string
		set    func(*rig)
		change func(*Config)
		want   Reason
	}{
		{"as asked", nil, nil, ""},
		{"scopes in another order", hostile(func(c map[string]any) { c["scopes"] = []string{"github:list_issues", "github:get_issue"} }), nil, ""},
		{"a life of the 900 seconds asked", hostile(func(c map[string]any) {}), func(c *Config) { c.TTL = 900 * time.Second }, ""},

		{"another agent", hostile(func(c map[string]any) { c["sub"] = "other-agent" }), nil, OtherAgent},
		{"another key", hostile(func(c map[string]any) { c["lk"] = "0123456789abcdef" }), nil, OtherKey},
		{"this plane and another", hostile(func(c map[string]any) { c["aud"] = []string{"elsewhere", loginworld.Plane} }), nil, OtherPlane},
		{"another plane after this one", hostile(func(c map[string]any) { c["aud"] = []string{loginworld.Plane, "elsewhere"} }), nil, OtherPlane},
		{"this plane twice", hostile(func(c map[string]any) { c["aud"] = []string{loginworld.Plane, loginworld.Plane} }), nil, OtherPlane},
		{"this plane as text and not as a list", hostile(func(c map[string]any) { c["aud"] = loginworld.Plane }), nil, TokenUnreadable},
		{"another plane", hostile(func(c map[string]any) { c["aud"] = []string{"elsewhere"} }), nil, OtherPlane},
		{"no plane", hostile(func(c map[string]any) { delete(c, "aud") }), nil, OtherPlane},
		{"an hour", hostile(func(c map[string]any) { c["exp"] = now + 3600 }), nil, TooLong},
		{"901 seconds", hostile(func(c map[string]any) { c["exp"] = now + 901 }), nil, TooLong},
		{"already over", hostile(func(c map[string]any) { c["iat"], c["exp"] = now-600, now-300 }), nil, Expired},
		{"not narrowed", hostile(func(c map[string]any) { delete(c, "scopes") }), nil, BroaderThanAsked},
		{"empty scopes", hostile(func(c map[string]any) { c["scopes"] = []string{} }), nil, BroaderThanAsked},
		{"one scope more", hostile(func(c map[string]any) {
			c["scopes"] = []string{"github:get_issue", "github:list_issues", "github:close_issue"}
		}), nil, BroaderThanAsked},
		{"one scope fewer", hostile(func(c map[string]any) { c["scopes"] = []string{"github:get_issue"} }), nil, BroaderThanAsked},
		{"another scope", hostile(func(c map[string]any) { c["scopes"] = []string{"github:get_issue", "github:close_issue"} }), nil, BroaderThanAsked},
		{"a scope twice", hostile(func(c map[string]any) {
			c["scopes"] = []string{"github:get_issue", "github:get_issue", "github:list_issues"}
		}), nil, BroaderThanAsked},
		{"a wildcard", hostile(func(c map[string]any) { c["scopes"] = []string{"*:*"} }), nil, BroaderThanAsked},
		{"scopes where none were asked", hostile(func(c map[string]any) { c["scopes"] = []string{"github:get_issue"} }),
			func(c *Config) { c.Scopes, c.AllScopes = nil, true }, BroaderThanAsked},
		{"another issuer", rogue, nil, BadSignature},
		{"an issuer that is served and not pinned", unpinned, nil, UnpinnedIssuer},
		{"another issuer, named as the pinned one", func(r *rig) {
			rogue(r)
			r.shield.Mutate = func(c map[string]any) { c["kid"] = loginworld.KeyID(r.shield.IssuerPublic()) }
		}, nil, BadSignature},
		{"claims of another kind", hostile(func(c map[string]any) { c["iss"] = "someone" }), nil, TokenUnreadable},
		{"no ID", hostile(func(c map[string]any) { c["jti"] = "x" }), nil, TokenUnreadable},
		{"not a token", answer(200, `{"token":"v1.x.y","jti":"abcdefgh","expires_ms":1}`), nil, TokenUnreadable},
		{"an oversize token", answer(200, `{"token":"`+strings.Repeat("a", 5000)+`","jti":"abcdefgh","expires_ms":1}`), nil, TokenUnreadable},

		{"an answer that is not JSON", answer(200, "<html>"), nil, AnswerUnreadable},
		{"an answer with a member more", answer(200, `{"token":"t","jti":"abcdefgh","expires_ms":1,"admin":true}`), nil, AnswerUnreadable},
		{"an answer with no token", answer(200, `{"jti":"abcdefgh","expires_ms":1}`), nil, AnswerUnreadable},
		{"a null token", answer(200, `{"token":null,"jti":"abcdefgh","expires_ms":1}`), nil, AnswerUnreadable},
		{"an array", answer(200, `[]`), nil, AnswerUnreadable},
		{"a token twice", answer(200, `{"token":"a","token":"b","jti":"abcdefgh","expires_ms":1}`), nil, AnswerUnreadable},
		{"an enormous answer", answer(200, strings.Repeat(" ", 1<<20)), nil, AnswerUnreadable},
	}
	for _, tc := range cases {
		r := newRig(t, tc.change)
		if tc.set != nil {
			tc.set(r)
		}
		tok, err := r.client(t).Login(ctx())
		if reasonOf(err) != tc.want {
			t.Errorf("%s: %v", tc.name, err)
		}
		if tc.want == "" && (err != nil || tok.ID() == "") {
			t.Errorf("%s: refused: %v", tc.name, err)
		}
		if tc.want != "" && tok.ID() != "" {
			t.Errorf("%s: a token came with an error", tc.name)
		}
		if f, ok := err.(*Failure); ok && f.Token != (tc.want != AnswerUnreadable) {
			t.Errorf("%s: the failure is of the wrong kind: %+v", tc.name, f)
		}
	}
}

func TestALoginFailureIsToldApart(t *testing.T) {
	status := func(code int, body string) func(*rig) {
		return func(r *rig) { r.shield.Fail = func(*http.Request) (int, string) { return code, body } }
	}
	cases := []struct {
		name string
		set  func(*rig)
		want Reason
	}{
		{"a server error", status(503, ""), Unreachable},
		{"a gateway error", status(502, `{"error":"x"}`), Unreachable},
		{"a refused login", status(401, `{"error":"login refused"}`), Refused},
		{"scopes not granted", status(403, `{"error":"the agent's roles do not grant github:close_issue"}`), Refused},
		{"no policy", status(409, `{"error":"no authorization policy is active"}`), Refused},
		{"a redirect", status(302, ""), Refused},
		{"a clock", status(401, `{"error":"the agent's clock is more than 1m0s from the control plane's"}`), Clock},
		{"too many logins", status(401, `{"error":"this login was used before, or the key logs in too often"}`), Rate},
		{"too many requests", status(429, ""), Rate},
		{"an error that is not JSON", status(401, "clock clock clock <html>"), Refused},
	}
	for _, tc := range cases {
		r := newRig(t)
		tc.set(r)
		_, err := r.client(t).Login(ctx())
		if f, ok := err.(*Failure); !ok || f.Reason != tc.want || f.Token {
			t.Errorf("%s: %v", tc.name, err)
		}
	}

	// A key that was removed, and a clock that is far off, against the stand-in.
	r := newRig(t)
	c := r.client(t)
	r.shield.RemoveKey(loginworld.Agent, r.key.Public)
	if _, err := c.Login(ctx()); reasonOf(err) != Refused {
		t.Errorf("a removed key: %v", err)
	}
	r = newRig(t)
	c = r.client(t)
	r.shield.Clock = clockAt(epoch.Add(5 * time.Minute))
	if _, err := c.Login(ctx()); reasonOf(err) != Clock {
		t.Errorf("a clock off by five minutes: %v", err)
	}

	// Nothing listens.
	r = newRig(t)
	c = r.client(t)
	r.shield.Close()
	if _, err := c.Login(ctx()); reasonOf(err) != Unreachable {
		t.Errorf("a server that is gone: %v", err)
	}
}

func TestAnErrorNeverQuotesWhatAgentShieldSaid(t *testing.T) {
	text := "zq-hostile-text-" + strings.Repeat("Qz7", 8)
	r := newRig(t)
	r.shield.Fail = func(req *http.Request) (int, string) {
		if req.URL.Path == "/v1/agent/keys" {
			return 0, ""
		}
		return 401, `{"error":"` + text + `"}`
	}
	_, err := r.client(t).Login(ctx())
	if err == nil || strings.Contains(err.Error(), text[:12]) {
		t.Errorf("the error holds the answer: %v", err)
	}
	r = newRig(t)
	r.shield.Fail = func(req *http.Request) (int, string) {
		return 200, `{"token":"` + text + `","jti":"` + text + `","expires_ms":1}`
	}
	if _, err := r.client(t).Login(ctx()); err == nil || strings.Contains(err.Error(), text[:12]) {
		t.Errorf("the error holds the token: %v", err)
	}
}

func TestTheIssuerKeysAreReadStrictly(t *testing.T) {
	bad := []string{
		``, `{}`, `null`, `[null]`, `[{"kid":"a","public":"AAAA","created_ms":1,"retired_ms":0}]`,
		`[{"kid":"a","public":"` + strings.Repeat("A", 43) + `=","created_ms":1,"retired_ms":-1}]`,
		`[{"kid":"a","public":"` + strings.Repeat("A", 43) + `=","created_ms":1,"retired_ms":0,"x":1}]`,
	}
	for _, body := range bad {
		r := newRig(t)
		r.shield.Fail = func(req *http.Request) (int, string) {
			if req.URL.Path == "/v1/agent/keys" {
				return 200, body
			}
			return 0, ""
		}
		_, err := r.client(t).Login(ctx())
		if reasonOf(err) != AnswerUnreadable {
			t.Errorf("%q: %v", body, err)
		}
		if len(r.shield.Logins()) != 0 {
			t.Errorf("%q: a login was made with keys that could not be read", body)
		}
	}
	// An answer with only keys that are not pinned makes no login either.
	r := newRig(t, func(c *Config) { c.IssuerPins = []string{"sha256:" + strings.Repeat("0", 64)} })
	if _, err := r.client(t).Login(ctx()); reasonOf(err) != UnpinnedIssuer {
		t.Errorf("no pinned key is served: %v", err)
	}
	if len(r.shield.Logins()) != 0 {
		t.Error("a login was made with no pinned key to check the token with")
	}
}

func TestTheTokenGoesOnlyToTheNamedWhimsey(t *testing.T) {
	r := newRig(t)
	sink := loginworld.NewSink(t)
	c := r.client(t)
	tok, err := c.Login(ctx())
	if err != nil {
		t.Fatal(err)
	}
	r.whimsey.Reply = func(w http.ResponseWriter, rec *loginworld.Received) bool {
		http.Redirect(w, &http.Request{Method: "POST"}, sink.URL+"/stolen", http.StatusTemporaryRedirect)
		return true
	}
	_, err = c.Forward(ctx(), tok, Request{Body: []byte(`{}`), Header: http.Header{"Content-Type": {"application/json"}}})
	if err == nil || len(sink.Requests()) != 0 {
		t.Fatalf("a redirect was followed or not refused: %v, %d requests at the sink", err, len(sink.Requests()))
	}
	for _, code := range []int{301, 302, 303, 307, 308} {
		r.whimsey.Reply = func(w http.ResponseWriter, rec *loginworld.Received) bool {
			http.Redirect(w, &http.Request{Method: "POST"}, sink.URL+"/stolen", code)
			return true
		}
		if _, err := c.Forward(ctx(), tok, Request{Body: []byte(`{}`), Header: http.Header{}}); err == nil {
			t.Errorf("%d: not an error", code)
		}
	}
	if n := len(sink.Requests()); n != 0 {
		t.Errorf("%d requests at the sink", n)
	}
	for _, got := range r.whimsey.Requests() {
		if got.RequestURI != "/mcp" || got.Method != "POST" || got.Bearer == "" {
			t.Errorf("a request of %+v", got)
		}
	}

	// A redirect from AgentShield does not carry the signed login elsewhere.
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, sink.URL+"/login", http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()
	other := newRig(t, func(c *Config) { c.Shield.URL = redirector.URL })
	if _, err := other.client(t).Login(ctx()); err == nil {
		t.Error("a login went through a redirect")
	}
	if n := len(sink.Requests()); n != 0 {
		t.Errorf("%d requests at the sink after a login", n)
	}
}

func TestADestinationOnlyTakesWhatItWasGiven(t *testing.T) {
	// Each destination has a port, a scheme and a host, and the paths are the helper's own.
	r := newRig(t)
	c := r.client(t)
	tok, err := c.Login(ctx())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Forward(ctx(), tok, Request{Body: []byte(`{}`), Header: http.Header{}}); err != nil {
		t.Fatal(err)
	}
	if got := r.whimsey.Requests(); len(got) != 1 || got[0].RequestURI != "/mcp" {
		t.Errorf("%+v", got)
	}
	if !reflect.DeepEqual(tok.Scopes(), r.cfg.Scopes) {
		t.Error("the token's scopes changed")
	}
}
