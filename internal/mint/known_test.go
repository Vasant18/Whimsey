//go:build unix

package mint

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/vault"
)

// random is a value that shares no piece with another.
func random(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:20])
}

func (w *world) knows(value string) string {
	w.t.Helper()
	hits, err := w.vault.Known().Find("an answer with " + value + " in it")
	must(w.t, err)
	if len(hits) == 0 {
		return ""
	}
	return hits[0].Label
}

// sealAndUnseal empties the scanner of all but what the vault holds, as when the
// vault seals itself and nothing tells the minter.
func (w *world) sealAndUnseal() {
	w.t.Helper()
	w.vault.Known().Close()
	w.vault.Known().Open()
}

func TestTheScannerKnowsEveryInstallationToken(t *testing.T) {
	w := newWorld(t)
	w.addAppKey()
	token := random("installation")
	var jwt string
	w.handle(func(rw http.ResponseWriter, r *http.Request, body string) {
		jwt, _ = strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		var asked map[string]any
		must(t, json.Unmarshal([]byte(body), &asked))
		rw.WriteHeader(201)
		json.NewEncoder(rw).Encode(narrowed(asked, token, w.clock.Now().Add(3600e9)))
	})
	must(t, w.send(w.githubCall()))
	for name, value := range map[string]string{"installation token": token, "signature of the app's JWT": jwt[strings.LastIndex(jwt, "."):]} {
		if got := w.knows(value); got != "app" {
			t.Errorf("the %s is known as %q", name, got)
		}
	}
	w.sealAndUnseal()
	must(t, w.send(w.githubCall()))
	if len(w.requests("/app/")) != 1 || w.knows(token) != "app" {
		t.Error("a cached token was sent that the scanner does not know")
	}
}

func TestTheScannerKnowsEveryAccessToken(t *testing.T) {
	w := newWorld(t)
	w.add("google", vault.KindOAuthRefresh, w.refreshDocument(random("old refresh")))
	w.handle(oauth(200, grantBody(random("access"), random("new refresh"))))
	must(t, w.send(w.gmailCall()))
	for _, v := range []string{random("access"), random("new refresh"), random("old refresh")} {
		if w.knows(v) != "google" {
			t.Error("a token of the exchange is not known")
		}
	}
	w.sealAndUnseal()
	must(t, w.send(w.gmailCall()))
	if w.knows(random("access")) != "google" {
		t.Error("a cached token was sent that the scanner does not know")
	}
}

// A new refresh token that could not be stored is still a live one.
func TestATokenThatCouldNotBeStoredIsStillKnown(t *testing.T) {
	w := newWorld(t)
	w.add("google", vault.KindOAuthRefresh, w.refreshDocument(random("old refresh")))
	w.m = New(brokenDisk{w.vault}, w.m.net, w.clock, w)
	w.handle(oauth(200, grantBody(random("access"), random("unstored"))))
	if w.send(w.gmailCall()) == nil {
		t.Fatal("the call went through")
	}
	if w.knows(random("unstored")) != "google" || w.knows(random("access")) != "google" {
		t.Error("a token of the answer is not known")
	}
}

func TestTheScannerKnowsClientCredentialTokens(t *testing.T) {
	w := newWorld(t)
	w.add("api", vault.KindOAuthClient, map[string]any{
		"client_id": "client-1", "client_secret": random("secret"), "token_url": w.stub.URL + "/token",
	})
	w.handle(oauth(200, grantBody(random("access"), "")))
	c := connection(w, "openapi", "api")
	c.Auth.Kind = "client-credentials"
	call := w.gmailCall()
	call.Connection = c
	must(t, w.send(call))
	if w.knows(random("access")) != "api" {
		t.Error("the access token is not known")
	}
}
