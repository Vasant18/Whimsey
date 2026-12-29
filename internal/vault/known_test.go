//go:build unix

package vault

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/scan"
)

// random is a value that shares no piece with another.
func random(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:20])
}

func (e *env) knows(value string) string {
	e.t.Helper()
	hits, err := e.Known().Find("an answer with " + value + " in it")
	must(e.t, err)
	if len(hits) == 0 {
		return ""
	}
	return hits[0].Label
}

func TestTheScannerKnowsWhatTheVaultHolds(t *testing.T) {
	e := newEnv(t, SourceKeyFile)
	e.add("first", random("first"))
	_, err := e.Add("app", KindAppKey, testOrigins, nil, doc(t, map[string]any{"pem": rsaPEM()}))
	must(t, err)
	refresh := map[string]any{
		"client_id": random("public id"), "client_secret": random("client secret"), "refresh_token": random("refresh"),
		"token_url": "https://api.example/token", "scopes": []string{"mail.read"},
	}
	info, err := e.Add("google", KindOAuthRefresh, testOrigins, nil, doc(t, refresh))
	must(t, err)

	lines := strings.Split(rsaPEM(), "\n")
	check := func(when string) {
		t.Helper()
		for label, values := range map[string][]string{
			"first": {random("first")}, "app": {lines[len(lines)/2]},
			"google": {random("client secret"), random("refresh")},
		} {
			for _, v := range values {
				if got := e.knows(v); got != label {
					t.Errorf("%s: the secret of %s is known as %q", when, label, got)
				}
			}
		}
		if e.knows(random("public id")) != "" {
			t.Errorf("%s: a client ID is no secret", when)
		}
	}
	check("added")

	_, err = e.Rotate("first", apiDoc(random("second")))
	must(t, err)
	must(t, e.Confirm("first"))
	_, err = e.Replace("google", info.Version, []byte(random("next refresh")))
	must(t, err)
	check("rotated")
	// What was replaced may still work at the provider, so it stays known.
	for _, v := range []string{random("second"), random("next refresh")} {
		if e.knows(v) == "" {
			t.Error("a new version is not known")
		}
	}
	must(t, e.Remove("first"))
	if e.knows(random("first")) == "" {
		t.Error("a removed credential was forgotten")
	}

	e.Seal()
	if _, err := e.Known().Find("text"); !errors.Is(err, scan.ErrClosed) {
		t.Errorf("sealed: %v", err)
	}
	must(t, e.restart())
	for _, v := range []string{random("client secret"), random("next refresh")} {
		if e.knows(v) == "" {
			t.Error("unsealing did not load a secret")
		}
	}
}

// A key that only signs checkpoints is a secret too.
func TestTheSigningKeyIsKnown(t *testing.T) {
	e := newEnv(t, SourceKeyFile)
	_, d, err := e.decrypt(signingKeyName, 0)
	must(t, err)
	if e.knows(string(d.seed)) != signingKeyName {
		t.Error("the seed is not known")
	}
}

func TestAFailedUnsealLeavesTheScannerClosed(t *testing.T) {
	e := newEnv(t, SourcePassphrase)
	e.add("first", random("first"))
	e.open()
	if err := e.UnsealPassphrase(Hide([]byte(random("wrong")))); !errors.Is(err, ErrWrongKey) {
		t.Fatal(err)
	}
	if _, err := e.Known().Find("text"); !errors.Is(err, scan.ErrClosed) {
		t.Errorf("%v", err)
	}
}

// A secret the scanner cannot know is refused before it is written: stored, it
// would leave a vault that cannot be opened and searched.
func TestASecretTooShortToWatchIsNotStored(t *testing.T) {
	e := newEnv(t, SourceKeyFile)
	for name, document := range map[string]map[string]any{
		"client secret": {"client_id": "id", "client_secret": "abc", "token_url": "https://api.example/token"},
		"two letters":   {"client_id": "id", "client_secret": "a      b", "token_url": "https://api.example/token"},
	} {
		if _, err := e.Add("short", KindOAuthClient, testOrigins, nil, doc(t, document)); err == nil {
			t.Errorf("%s: stored", name)
		}
	}
	if _, err := e.Add("spaced", KindAPIKey, testOrigins, nil, apiDoc("a      b")); err == nil {
		t.Error("an api key of two letters was stored")
	}
	refresh := map[string]any{
		"client_id": "id", "client_secret": random("secret"), "refresh_token": random("refresh"),
		"token_url": "https://api.example/token", "scopes": []string{},
	}
	info, err := e.Add("google", KindOAuthRefresh, testOrigins, nil, doc(t, refresh))
	must(t, err)
	if _, err := e.Replace("google", info.Version, []byte("ab")); err == nil {
		t.Error("a new refresh token of two letters was stored")
	}
	must(t, e.restart())
}
