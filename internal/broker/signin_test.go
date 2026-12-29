//go:build unix

package broker

import (
	"context"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/mint"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/vault"
)

// What a sign-in cannot do is refused before its code is spent.
func TestASignInIsRefusedBeforeItsCodeIsSpent(t *testing.T) {
	w := start(t)
	asked := w.sent()
	private := []string{"127.0.0.1/32"}
	origins := []string{w.things.URL}
	// Whole, so that only the broker's own refusal keeps it from the network.
	whole := mint.SignIn{
		ClientID: "c", ClientSecret: []byte("cs-secret-filler"), TokenURL: w.things.URL + "/token",
		RevokeURL: w.things.URL + "/revoke", Code: []byte("code"), Verifier: []byte(strings.Repeat("v", 43)),
		RedirectURI: "http://127.0.0.1:1/callback", Scopes: []string{"a"}, Account: "a@acme.example", CA: w.things.ca(),
	}
	for name, c := range map[string]struct {
		credential string
		origins    []string
		renew      bool
		want       model.Code
	}{
		"a name in use":           {"tool-key", origins, false, model.CodeBadRequest},
		"a name of Whimsey's own": {"checkpoint-key", origins, false, model.CodeBadRequest},
		"no origin":               {"mail", nil, false, model.CodeBadRequest},
		"a bad origin":            {"mail", []string{"ftp://x"}, false, model.CodeBadRequest},
		"renewing nothing":        {"mail", nil, true, model.CodeNotFound},
		"renewing an api-key":     {"tool-key", nil, true, model.CodeBadRequest},
		"moving a renewal":        {"tool-key", origins, true, model.CodeBadRequest},
	} {
		_, err := w.b.CredentialSignIn(context.Background(), c.credential, c.origins, private, c.renew, whole)
		if code(err) != c.want {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A renewal that names other destinations for the right kind is refused too.
	_, err := w.b.CredentialAdd("mail", vault.KindOAuthRefresh, origins, private, document(t, map[string]any{
		"client_id": "c", "client_secret": "cs-secret-filler", "refresh_token": "rt-secret-filler",
		"token_url": w.things.URL + "/token", "scopes": []string{"a"},
	}))
	must(t, err)
	_, err = w.b.CredentialSignIn(context.Background(), "mail", []string{"https://other.example"}, nil, true, whole)
	wantCode(t, err, model.CodeBadRequest)
	if w.sent() != asked {
		t.Error("a provider was asked")
	}
	w.b.Seal()
	_, err = w.b.CredentialSignIn(context.Background(), "later", origins, private, false, whole)
	wantCode(t, err, model.CodeSealed)
}
