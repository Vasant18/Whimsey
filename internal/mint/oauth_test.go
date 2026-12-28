//go:build unix

package mint

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/egress"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/vault"
)

// A new refresh token is on disk, and recorded, before the access token that
// came with it is used.
func TestRefreshTokenStoredBeforeUse(t *testing.T) {
	w := newWorld(t)
	w.addRefresh()
	w.handle(func(rw http.ResponseWriter, _ *http.Request, _ string) {
		w.record("token")
		io.WriteString(rw, grantBody(filler("at"), filler("rt-new")))
	})
	w.api = func(http.ResponseWriter, *http.Request) {
		if w.storedRefresh() != filler("rt-new") {
			w.record("used before it was stored")
		}
		w.record("used")
	}
	must(t, w.send(w.gmailCall()))
	want := []string{"start google 1", "token", "done google 1 2", "used"}
	if got := w.history(); !slices.Equal(got, want) {
		t.Fatalf("%q", got)
	}
	asked := form(t, w.requests("/token")[0].body)
	if asked.Get("grant_type") != "refresh_token" || asked.Get("refresh_token") != filler("rt-old") ||
		asked.Get("client_id") != "client-1" || asked.Get("client_secret") != filler("cs") || len(asked) != 4 {
		t.Errorf("asked %v", asked)
	}
	if h := w.requests("/token")[0].header; h.Get("Content-Type") != "application/x-www-form-urlencoded" || h.Get("Authorization") != "" {
		t.Errorf("headers %v", h)
	}
	if h := w.requests("/messages")[0].header.Get("Authorization"); h != "Bearer "+filler("at") {
		t.Errorf("sent %q", h)
	}
	// The rotated token is what the next exchange offers.
	w.clock.Advance(time.Hour)
	must(t, w.send(w.gmailCall()))
	if got := form(t, w.requests("/token")[1].body).Get("refresh_token"); got != filler("rt-new") {
		t.Errorf("offered %q", got)
	}
}

type brokenDisk struct{ *vault.Vault }

func (brokenDisk) Replace(string, int64, []byte) (vault.Info, error) {
	return vault.Info{}, errors.New("disk full")
}

func TestATokenThatCannotBeStoredIsNotUsed(t *testing.T) {
	w := newWorld(t)
	w.addRefresh()
	w.m = New(brokenDisk{w.vault}, egress.New(egress.Options{}), w.clock, w)
	w.handle(oauth(200, grantBody(filler("at"), filler("rt-new"))))
	for range 2 {
		if err := w.send(w.gmailCall()); code(err) != model.CodeNeedsReconnect {
			t.Fatal(err)
		}
	}
	if len(w.requests("/messages")) != 0 || len(w.requests("/token")) != 1 {
		t.Fatalf("%d calls, %d exchanges", len(w.requests("/messages")), len(w.requests("/token")))
	}
	if got := w.history(); !slices.Equal(got, []string{"start google 1"}) {
		t.Fatalf("%q", got)
	}
}

type countingVault struct {
	*vault.Vault
	replaced int
}

func (v *countingVault) Replace(name string, from int64, token []byte) (vault.Info, error) {
	v.replaced++
	return v.Vault.Replace(name, from, token)
}

func TestANewTokenThatIsNoTextIsNotStored(t *testing.T) {
	for _, value := range []string{`null`, `1`, `""`, `{}`} {
		w := newWorld(t)
		w.addRefresh()
		counting := &countingVault{Vault: w.vault}
		w.m = New(counting, egress.New(egress.Options{}), w.clock, w)
		w.handle(oauth(200, `{"access_token":"abcdefgh","token_type":"bearer","refresh_token":`+value+`}`))
		if err := w.send(w.gmailCall()); code(err) != model.CodeNeedsReconnect || counting.replaced != 0 {
			t.Errorf("%s: %v, %d writes", value, err, counting.replaced)
		}
	}
}

// An operator who connects the account again during an exchange wins.
func TestACredentialRotatedDuringTheExchange(t *testing.T) {
	w := newWorld(t)
	w.addRefresh()
	again := mustJSON(w.refreshDocument(filler("rt-again")))
	w.handle(func(rw http.ResponseWriter, _ *http.Request, _ string) {
		if _, err := w.vault.Rotate("google", again); err != nil {
			t.Error(err)
		}
		io.WriteString(rw, grantBody(filler("at"), filler("rt-new")))
	})
	if err := w.send(w.gmailCall()); code(err) != model.CodeUpstreamError {
		t.Fatal(err)
	}
	if w.storedRefresh() != filler("rt-again") || len(w.requests("/messages")) != 0 {
		t.Fatal("the operator's token was replaced, or the old grant was used")
	}
	w.handle(oauth(200, grantBody(filler("at"), "")))
	must(t, w.send(w.gmailCall()))
	if got := form(t, w.requests("/token")[1].body).Get("refresh_token"); got != filler("rt-again") {
		t.Fatalf("offered %q", got)
	}
}

// The token that came with an unusable answer is still stored.
func TestARotatedTokenIsKeptWhateverElseIsWrong(t *testing.T) {
	w := newWorld(t)
	w.addRefresh()
	w.handle(oauth(200, `{"refresh_token":"`+filler("rt-new")+`","access_token":7}`))
	if err := w.send(w.gmailCall()); code(err) != model.CodeUpstreamError {
		t.Fatal(err)
	}
	if w.storedRefresh() != filler("rt-new") || len(w.requests("/messages")) != 0 {
		t.Fatal("the new token was thrown away")
	}
	w.handle(oauth(200, grantBody(filler("at"), "")))
	must(t, w.send(w.gmailCall()))
}

func TestALostAnswerNeedsReconnect(t *testing.T) {
	long := strings.Repeat("a", 9000)
	for name, answer := range map[string]func(http.ResponseWriter, *http.Request, string){
		"a server error":        oauth(500, ""),
		"a bad gateway":         oauth(502, ""),
		"a redirect":            oauth(307, ""),
		"not JSON":              oauth(200, "<html>"),
		"a list":                oauth(200, `["a"]`),
		"the key twice":         oauth(200, `{"access_token":"abcdefgh","token_type":"bearer","refresh_token":"a1","refresh_token":"a2"}`),
		"another spelling":      oauth(200, `{"access_token":"abcdefgh","token_type":"bearer","Refresh_Token":"a1"}`),
		"an empty new token":    oauth(200, `{"access_token":"abcdefgh","token_type":"bearer","refresh_token":""}`),
		"a null new token":      oauth(200, `{"access_token":"abcdefgh","token_type":"bearer","refresh_token":null}`),
		"a number":              oauth(200, `{"access_token":"abcdefgh","token_type":"bearer","refresh_token":1}`),
		"a new token too long":  oauth(200, `{"access_token":"abcdefgh","token_type":"bearer","refresh_token":"`+long+`"}`),
		"a line in the new one": oauth(200, `{"access_token":"abcdefgh","token_type":"bearer","refresh_token":"a\nb"}`),
		"cut short": func(rw http.ResponseWriter, _ *http.Request, _ string) {
			rw.Header().Set("Content-Length", "500")
			io.WriteString(rw, `{"access_`)
		},
		"too large": oauth(200, `{"x":"`+strings.Repeat("a", 1<<19)+`"}`),
		"revoked":   oauth(400, `{"error":"invalid_grant","error_description":"gone"}`),
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.addRefresh()
			w.handle(answer)
			if err := w.send(w.gmailCall()); code(err) != model.CodeNeedsReconnect {
				t.Fatal(err)
			}
			w.handle(oauth(200, grantBody(filler("at"), "")))
			if err := w.send(w.gmailCall()); code(err) != model.CodeNeedsReconnect {
				t.Fatal("tried again:", err)
			}
			if len(w.requests("/token")) != 1 || len(w.requests("/messages")) != 0 {
				t.Fatalf("%d exchanges", len(w.requests("/token")))
			}
			if got := w.history(); !slices.Equal(got, []string{"start google 1"}) {
				t.Fatalf("%q", got)
			}
			if w.storedRefresh() != filler("rt-old") {
				t.Fatal("the stored token changed")
			}
			// Connecting again is what clears it.
			_, err := w.vault.Rotate("google", mustJSON(w.refreshDocument(filler("rt-again"))))
			must(t, err)
			must(t, w.send(w.gmailCall()))
		})
	}
}

func TestAnAnswerThatChangesNothingCanBeTriedAgain(t *testing.T) {
	for name, c := range map[string]struct {
		status int
		body   string
		want   model.Code
	}{
		"rate limited":    {429, "", model.CodeUpstreamRateLimited},
		"unavailable":     {503, "", model.CodeUpstreamError},
		"a wrong client":  {401, `{"error":"invalid_client"}`, model.CodeUpstreamForbidden},
		"a bad request":   {400, `{"error":"invalid_request"}`, model.CodeUpstreamForbidden},
		"no body":         {400, ``, model.CodeUpstreamForbidden},
		"forbidden":       {403, ``, model.CodeUpstreamForbidden},
		"no such address": {404, ``, model.CodeUpstreamForbidden},
	} {
		w := newWorld(t)
		w.addRefresh()
		w.handle(oauth(c.status, c.body))
		if err := w.send(w.gmailCall()); code(err) != c.want {
			t.Errorf("%s: %v", name, err)
		}
		if got := w.history(); !slices.Equal(got, []string{"start google 1", "done google 1 1"}) {
			t.Errorf("%s: %q", name, got)
		}
		w.handle(oauth(200, grantBody(filler("at"), "")))
		if err := w.send(w.gmailCall()); err != nil {
			t.Errorf("%s, then: %v", name, err)
		}
	}
}

func TestAnUnsentRequestLosesNothing(t *testing.T) {
	w := newWorld(t)
	w.addRefresh()
	call := w.gmailCall()
	call.CA = []byte("not a certificate")
	if err := w.send(call); err == nil || code(err) == model.CodeNeedsReconnect {
		t.Fatal(err)
	}
	w.handle(oauth(200, grantBody(filler("at"), "")))
	must(t, w.send(w.gmailCall()))
}

// An agent that goes away must not cost the operator the connection.
func TestACallerThatGivesUpDoesNotLoseTheToken(t *testing.T) {
	w := newWorld(t)
	w.addRefresh()
	ctx, cancel := context.WithCancel(context.Background())
	w.handle(func(rw http.ResponseWriter, _ *http.Request, _ string) {
		cancel()
		time.Sleep(50 * time.Millisecond)
		io.WriteString(rw, grantBody(filler("at"), filler("rt-new")))
	})
	if _, err := w.m.Send(ctx, w.gmailCall()); err == nil {
		t.Fatal("sent for a caller that left")
	}
	if w.storedRefresh() != filler("rt-new") {
		t.Fatal("the new token was lost")
	}
	must(t, w.send(w.gmailCall()))
	if len(w.requests("/token")) != 1 {
		t.Fatal("exchanged twice")
	}
}

func TestNothingIsAskedWithoutARecord(t *testing.T) {
	w := newWorld(t)
	w.addRefresh()
	w.handle(oauth(200, grantBody(filler("at"), filler("rt-new"))))
	w.failing = "start"
	if err := w.send(w.gmailCall()); code(err) != model.CodeChainUnavailable {
		t.Fatal(err)
	}
	if len(w.requests("/")) != 0 {
		t.Fatal("asked without a record")
	}
	w.failing = "done"
	if err := w.send(w.gmailCall()); code(err) != model.CodeChainUnavailable {
		t.Fatal(err)
	}
	if len(w.requests("/messages")) != 0 || w.storedRefresh() != filler("rt-new") {
		t.Fatal("used without a record, or the token was lost")
	}
}

func TestOneExchangeAtATime(t *testing.T) {
	w := newWorld(t)
	w.addRefresh()
	w.handle(func(rw http.ResponseWriter, _ *http.Request, _ string) {
		time.Sleep(100 * time.Millisecond)
		io.WriteString(rw, grantBody(filler("at"), filler("rt-new")))
	})
	var wait sync.WaitGroup
	for range 6 {
		wait.Go(func() {
			if err := w.send(w.gmailCall()); err != nil {
				t.Error(err)
			}
		})
	}
	wait.Wait()
	if n := len(w.requests("/token")); n != 1 {
		t.Fatalf("%d exchanges with a token that may be used once", n)
	}
}

func TestAccessTokens(t *testing.T) {
	w := newWorld(t)
	w.addRefresh()
	exchanges := 0
	use := func(answer string, want bool) {
		t.Helper()
		w.m.Forget()
		w.handle(oauth(200, answer))
		for range 2 {
			err := w.send(w.gmailCall())
			if (err == nil) != want {
				t.Fatalf("%s: %v", answer, err)
			}
			if err != nil && code(err) != model.CodeUpstreamError {
				t.Fatalf("%s: %v", answer, err)
			}
		}
		exchanges = len(w.requests("/token"))
	}
	for _, c := range []struct {
		answer     string
		exchanged  int // for two calls
		works      bool
		statusNote string
	}{
		{`{"access_token":"abcdefgh","token_type":"Bearer","expires_in":3600}`, 1, true, ""},
		{`{"access_token":"abcdefgh","token_type":"bearer","expires_in":301}`, 1, true, ""},
		{`{"access_token":"abcdefgh","token_type":"bearer","expires_in":300}`, 2, true, "no longer than the margin"},
		{`{"access_token":"abcdefgh","token_type":"bearer"}`, 2, true, "no lifetime"},
		{`{"access_token":"abcdefgh","token_type":"mac","expires_in":3600}`, 2, false, ""},
		{`{"access_token":"abcdefgh","expires_in":3600}`, 2, false, ""},
		{`{"access_token":"","token_type":"bearer"}`, 2, false, ""},
		{`{"token_type":"bearer"}`, 2, false, ""},
		{`{"access_token":"abcd efgh","token_type":"bearer"}`, 2, false, ""},
		{`{"access_token":"abcd\r\nefgh","token_type":"bearer"}`, 2, false, ""},
		{`{"access_token":"abcdefgh","token_type":"bearer","expires_in":"3600"}`, 2, false, ""},
		{`{"access_token":"abcdefgh","token_type":"bearer","expires_in":-1}`, 2, false, ""},
		{`{"access_token":"abcdefgh","token_type":"bearer","expires_in":3.5}`, 2, false, ""},
		{`{"access_token":"abcdefgh","token_type":"bearer","expires_in":null}`, 2, false, ""},
	} {
		before := exchanges
		use(c.answer, c.works)
		if exchanges-before != c.exchanged {
			t.Errorf("%s %s: %d exchanges", c.answer, c.statusNote, exchanges-before)
		}
	}
	// An endless lifetime is not believed.
	w.m.Forget()
	w.handle(oauth(200, `{"access_token":"abcdefgh","token_type":"bearer","expires_in":99999999999}`))
	before := len(w.requests("/token"))
	must(t, w.send(w.gmailCall()))
	w.clock.Advance(time.Hour)
	must(t, w.send(w.gmailCall()))
	if len(w.requests("/token")) != before+2 {
		t.Error("kept past an hour")
	}
}

func TestClientCredentials(t *testing.T) {
	w := newWorld(t)
	secret := filler("cs") + " :+/%"
	w.add("billing", vault.KindOAuthClient, map[string]any{
		"client_id": "id:1", "client_secret": secret, "token_url": w.stub.URL + "/token", "scopes": []string{"read", "write"},
	})
	w.handle(oauth(200, grantBody(filler("cc"), filler("ignored"))))
	call := w.gmailCall()
	call.Connection = connection(w, "openapi", "billing")
	call.Connection.Auth.Kind = "client-credentials"
	must(t, w.send(call))
	must(t, w.send(call))
	got := w.requests("/token")
	if len(got) != 1 {
		t.Fatalf("%d exchanges", len(got))
	}
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte(url.QueryEscape("id:1")+":"+url.QueryEscape(secret)))
	asked := form(t, got[0].body)
	if got[0].header.Get("Authorization") != want || asked.Get("grant_type") != "client_credentials" || asked.Get("scope") != "read write" || len(asked) != 2 {
		t.Errorf("%q %v", got[0].header.Get("Authorization"), asked)
	}
	for _, r := range w.requests("/messages") {
		if r.header.Get("Authorization") != "Bearer "+filler("cc") {
			t.Errorf("%q", r.header.Get("Authorization"))
		}
	}
	if len(w.history()) != 0 {
		t.Error("a refresh was recorded where nothing is refreshed")
	}
	for status, want := range map[int]model.Code{401: model.CodeUpstreamForbidden, 429: model.CodeUpstreamRateLimited, 500: model.CodeUpstreamError} {
		w.m.Forget()
		w.handle(oauth(status, ""))
		if err := w.send(call); code(err) != want {
			t.Errorf("%d: %v", status, err)
		}
	}
	w.m.Forget()
	w.handle(oauth(200, `{"access_token":"abcdefgh","ACCESS_TOKEN":"x","token_type":"bearer"}`))
	if err := w.send(call); code(err) != model.CodeUpstreamError {
		t.Errorf("two spellings: %v", err)
	}
	w.handle(oauth(200, grantBody(filler("cc"), "")))
	must(t, w.send(call))
}

func TestStaticKeys(t *testing.T) {
	w := newWorld(t)
	w.add("key", vault.KindAPIKey, map[string]any{"value": filler("ak")})
	call := w.gmailCall()
	call.Connection = connection(w, "slack", "key")
	must(t, w.send(call))
	call.Connection = connection(w, "openapi", "key")
	call.Connection.Auth = connector.Auth{Kind: "header", Name: "X-Api-Key"}
	must(t, w.send(call))
	got := w.requests("/messages")
	if got[0].header.Get("Authorization") != "Bearer "+filler("ak") || got[1].header.Get("X-Api-Key") != filler("ak") {
		t.Errorf("%v %v", got[0].header, got[1].header)
	}
	for name, c := range map[string]connector.Connection{
		"no auth":            connection(w, "openapi", "key"),
		"slack with auth":    {Name: "conn", Connector: "slack", Credential: "key", BaseURL: w.stub.URL, Auth: connector.Auth{Kind: "header", Name: "X-A"}},
		"client credentials": {Name: "conn", Connector: "openapi", Credential: "key", BaseURL: w.stub.URL, Auth: connector.Auth{Kind: "client-credentials"}},
		"gmail with a key":   connection(w, "gmail", "key"),
		"no credential":      connection(w, "slack", ""),
		"the signing key":    connection(w, "slack", "checkpoint-key"),
	} {
		call.Connection = c
		if err := w.send(call); err == nil {
			t.Errorf("%s: sent", name)
		}
	}
	if len(w.requests("/")) != 2 {
		t.Fatalf("%d requests", len(w.requests("/")))
	}
}

func TestAMinterNeedsItsParts(t *testing.T) {
	w := newWorld(t)
	w.addRefresh()
	for _, m := range []*Minter{
		New(nil, egress.New(egress.Options{}), w.clock, w),
		New(w.vault, nil, w.clock, w),
		New(w.vault, egress.New(egress.Options{}), nil, w),
		New(w.vault, egress.New(egress.Options{}), w.clock, nil),
	} {
		if _, err := m.Send(context.Background(), w.gmailCall()); err == nil {
			t.Error("sent")
		}
	}
}

func TestNoSecretInErrorsOrPrintedState(t *testing.T) {
	w := newWorld(t)
	w.addRefresh()
	w.addAppKey()
	must(t, w.send(w.githubCall()))
	w.handle(oauth(200, grantBody(filler("at"), filler("rt-new"))))
	must(t, w.send(w.gmailCall()))
	var out strings.Builder
	fmt.Fprintf(&out, "%v %+v %#v %s", w.m, w.m, w.m, w.m)
	slog.New(slog.NewTextHandler(&out, nil)).Info("x", "m", w.m)
	for name, answer := range map[string]string{
		"an error that echoes": `{"error":"` + filler("rt-new") + `"}`,
		"a key that echoes":    `{"` + filler("cs") + `":1,"` + filler("cs") + `":2}`,
		"bad JSON":             filler("cs"),
	} {
		for _, status := range []int{200, 400, 500} {
			w.m.Forget()
			_, err := w.vault.Rotate("google", mustJSON(w.refreshDocument(filler(fmt.Sprintf("rt%d%s", status, name[:2])))))
			must(t, err)
			w.handle(oauth(status, answer))
			err = w.send(w.gmailCall())
			if err == nil {
				t.Fatal("no error")
			}
			fmt.Fprintf(&out, "%v %+v %#v", err, err, err)
		}
	}
	if strings.Contains(out.String(), "q9q9") {
		t.Fatal(out.String())
	}
}
