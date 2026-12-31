//go:build unix

package broker

import (
	"context"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/chain"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/vault"
)

// A provider with no endpoint to revoke at loses the entry here and is reported
// as not reached, so the command exits 1 and says the token may still work.
func TestARefreshTokenWithNoRevokeEndpointIsErasedAndSaidToLive(t *testing.T) {
	w := start(t)
	mailbox(w, false)
	sent := w.sent()
	got, err := w.b.Revoke(context.Background(), "mail")
	must(t, err)
	if len(got) != 1 || got[0].Reached || !strings.Contains(got[0].Answer, "may still work") {
		t.Fatalf("%+v", got)
	}
	if w.sent() != sent {
		t.Error("the provider was asked, though it has no endpoint")
	}
	_, err = w.call("mail", "peek", map[string]any{"text": "x"})
	wantCode(t, err, model.CodeDenied)
	records := w.records(chain.KindCredRevoke)
	if len(records) == 0 || !strings.Contains(records[len(records)-1], "may still work") {
		t.Errorf("the record does not say so: %v", records)
	}
	// A key that has no endpoint is reported as before.
	got, err = w.b.Revoke(context.Background(), "github")
	must(t, err)
	if len(got) != 1 || !got[0].Reached {
		t.Errorf("%+v", got)
	}
}

// AWS has no call that ends an access key from here, so it is never reported as
// revoked.
func TestAnAccessKeyIsErasedAndSaidToStay(t *testing.T) {
	w := start(t)
	document := []byte(`{"access_key_id":"AKIA` + strings.Repeat("Q7", 8) + `","secret_access_key":"` + strings.Repeat("s9/+", 10) + `"}`)
	_, err := w.b.CredentialAdd("aws", vault.KindAWSAccessKey, []string{"https://sts.eu-west-1.amazonaws.com"}, nil, document)
	must(t, err)
	got, err := w.b.Revoke(context.Background(), "")
	must(t, err)
	found := false
	for _, r := range got {
		if r.Name != "aws" {
			continue
		}
		found = true
		if r.Reached || !strings.Contains(r.Answer, "AWS still holds the access key") {
			t.Errorf("%+v", r)
		}
	}
	if !found {
		t.Fatalf("%+v", got)
	}
}
