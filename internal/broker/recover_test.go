//go:build unix

package broker

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/chain"
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/vault"
)

var (
	clientSecret = "cs-" + strings.Repeat("Vb3n", 8)
	refreshToken = "rt-" + strings.Repeat("Lp9x", 8)
)

// mailbox adds a connection whose token comes from a refresh token.
func mailbox(w *world, revokeURL bool) {
	t := w.t
	t.Helper()
	fields := map[string]any{"client_id": "client", "client_secret": clientSecret, "refresh_token": refreshToken,
		"token_url": w.things.URL + "/token", "scopes": []string{"mail"}}
	if revokeURL {
		fields["revoke_url"] = w.things.URL + "/revoke"
	}
	_, err := w.b.CredentialAdd("mail", vault.KindOAuthRefresh, []string{w.things.URL}, []string{"127.0.0.1/32"}, document(t, fields))
	must(t, err)
	w.links = append(w.links, Link{Connection: connector.Connection{
		Name: "mail", Version: "aaaaaaaaaaaaaaaa", Connector: "gmail", Credential: "mail", Mode: connector.ModeShared, BaseURL: w.things.URL,
	}, CA: w.things.ca()})
	must(t, w.b.SetConnections(w.links))
}

func tokens(w *world, access func(rw http.ResponseWriter, r *http.Request)) {
	w.things.answer(func(rw http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/token" {
			return false
		}
		access(rw, r)
		return true
	})
}

func TestARefreshWithNoDoneNeedsReconnect(t *testing.T) {
	w := start(t)
	mailbox(w, false)
	peek := func() error {
		_, err := w.call("mail", "peek", map[string]any{"text": "x"})
		return err
	}
	// The process dies while the provider holds the token.
	type died struct{}
	w.b.crash = func(string) {}
	tokens(w, func(rw http.ResponseWriter, r *http.Request) {
		conn, _, err := rw.(http.Hijacker).Hijack()
		must(t, err)
		conn.Close()
	})
	wantCode(t, peek(), model.CodeNeedsReconnect)
	if len(w.records(chain.KindCredRefreshStart)) != 1 || len(w.records(chain.KindCredRefreshDone)) != 0 {
		t.Fatal("not journalled")
	}
	// At once it shows, and nothing more is asked of anyone.
	sentNow, askedNow := w.sent(), w.plane.asked()
	wantCode(t, peek(), model.CodeNeedsReconnect)
	if w.sent() != sentNow || w.plane.asked() != askedNow {
		t.Fatal("asked again about a connection that is lost")
	}
	if !strings.Contains(string(document(t, map[string]any{"c": w.b.Report().Connections})), `"needs_reconnect":true`) {
		t.Fatal("status does not say so")
	}
	// A new process has no memory of it but the chain's.
	w.restart()
	before, asked := w.sent(), w.plane.asked()
	wantCode(t, peek(), model.CodeNeedsReconnect)
	if w.sent() != before || w.plane.asked() != asked {
		t.Fatal("the spent token was offered again, or a person asked")
	}
	for _, c := range w.b.Report().Connections {
		if c.NeedsReconnect != (c.Name == "mail") {
			t.Errorf("%+v", c)
		}
	}
	// Connecting it again serves it.
	w.things.answer(nil)
	_, err := w.b.CredentialRotate("mail", document(t, map[string]any{"client_id": "client", "client_secret": clientSecret,
		"refresh_token": refreshToken + "2", "token_url": w.things.URL + "/token", "scopes": []string{"mail"}}))
	must(t, err)
	tokens(w, func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "application/json")
		io.WriteString(rw, `{"access_token":"`+"at-"+strings.Repeat("Zc5v", 8)+`","token_type":"Bearer","expires_in":3600}`)
	})
	must(t, peek())
	w.restart()
	must(t, peek())
}

func TestRevokeTellsTheProviderAndErases(t *testing.T) {
	w := start(t)
	mailbox(w, true)
	var revoked []string
	w.things.answer(func(rw http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/revoke" {
			return false
		}
		body, _ := io.ReadAll(r.Body)
		revoked = append(revoked, string(body))
		return true
	})
	got, err := w.b.Revoke(context.Background(), "mail")
	must(t, err)
	if len(got) != 1 || !got[0].Reached || len(revoked) != 1 || revoked[0] != "token="+refreshToken {
		t.Fatalf("%+v, %d calls", got, len(revoked))
	}
	_, err = w.call("mail", "peek", map[string]any{"text": "x"})
	wantCode(t, err, model.CodeDenied)

	// A provider that answers and refuses has not revoked anything.
	w.links = w.links[:2]
	must(t, w.b.SetConnections(w.links))
	mailbox(w, true)
	w.things.answer(func(rw http.ResponseWriter, r *http.Request) bool {
		rw.WriteHeader(500)
		return true
	})
	got, err = w.b.Revoke(context.Background(), "mail")
	must(t, err)
	if len(got) != 1 || got[0].Reached {
		t.Fatalf("%+v", got)
	}

	// A provider that cannot be reached still loses the entry.
	w.links = w.links[:2]
	must(t, w.b.SetConnections(w.links))
	mailbox(w, true)
	w.things.Close()
	got, err = w.b.Revoke(context.Background(), "")
	must(t, err)
	reached := map[string]bool{}
	for _, r := range got {
		reached[r.Name] = r.Reached
	}
	if len(got) != 3 || reached["mail"] || !reached["app"] {
		t.Fatalf("%+v", got)
	}
	holds, err := w.b.vault.Held()
	must(t, err)
	if len(holds) != 0 || len(w.records(chain.KindCredRevoke)) != 5 {
		t.Errorf("held %v", holds)
	}
}

func TestCredentialChangesAreRecordedAndCompared(t *testing.T) {
	w := start(t)
	next := document(t, map[string]any{"value": "next-" + strings.Repeat("Gh2k", 8)})
	info, err := w.b.CredentialRotate("tool-key", next)
	must(t, err)
	if info.Version != 2 {
		t.Fatal(info.Version)
	}
	_, err = w.b.CredentialConfirm("tool-key")
	must(t, err)
	wantCode(t, w.b.CredentialRemove("tool-key"), model.CodeBadRequest) // in use
	must(t, w.b.SetConnections(w.links[:1]))
	must(t, w.b.CredentialRemove("tool-key"))
	for _, kind := range []chain.Kind{chain.KindCredAdd, chain.KindCredRotate, chain.KindCredConfirm, chain.KindCredRevoke,
		chain.KindConnectorDisable, chain.KindVaultUnseal} {
		if len(w.records(kind)) == 0 {
			t.Errorf("no %s", kind)
		}
	}
	w.restart()
	if warnings := w.b.Report().Warnings; len(warnings) != 0 {
		t.Fatalf("%v", warnings)
	}
	// An entry deleted whole shows only against the chain.
	w.b.Close()
	files, err := filepath.Glob(filepath.Join(w.data, "vault", "entries.*", "*.json"))
	must(t, err)
	for _, f := range files {
		data, err := os.ReadFile(f)
		must(t, err)
		if strings.Contains(string(data), `"name":"app"`) {
			must(t, os.Remove(f))
		}
	}
	w.links = w.links[:1]
	w.open()
	if warnings := strings.Join(w.b.Report().Warnings, "\n"); !strings.Contains(warnings, "credential app") {
		t.Errorf("warnings: %q", warnings)
	}
}

// Records written while no server ran are named when the vault opens.
func TestUnsealWarnsAboutUnprovenRecords(t *testing.T) {
	w := start(t)
	w.b.Seal()
	// Sealed, the chain writes unsigned: these stand for a forger's.
	_, err := w.b.chain.Append(chain.KindCallRefused, map[string]any{"call_id": "call_x", "code": "denied"})
	must(t, err)
	w.b.closed.Store(true)
	w.b.lock.Close()
	w.clock.Advance(time.Hour)
	w.open()
	if warnings := strings.Join(w.b.Report().Warnings, "\n"); !strings.Contains(warnings, "unproven") {
		t.Errorf("warnings: %q", warnings)
	}
}

func TestSharesUnsealAndInitRefusesAUsedDirectory(t *testing.T) {
	w := start(t)
	var shares []string
	must(t, w.b.Rekey(vault.KeyOptions{Source: vault.SourceShamir, Shares: 3, Threshold: 2}, func(s []string) error {
		shares = s
		return nil
	}))
	w.b.Close()
	b, err := New(w.options)
	must(t, err)
	defer b.Close()
	have, need, err := b.UnsealShare(vault.Hide([]byte(shares[2])))
	if have != 1 || need != 2 || err != nil || !b.Report().Sealed {
		t.Fatal(have, need, err)
	}
	_, _, err = b.UnsealShare(vault.Hide([]byte(shares[0])))
	must(t, err)
	if b.Report().Sealed {
		t.Fatal("sealed with two shares of two")
	}
	if _, err := Init(w.options, vault.KeyOptions{Source: vault.SourceKeyFile, KeyFile: w.keyFile + "-x"}, nil); err == nil {
		t.Error("made a vault over another")
	}
}

func TestARefusedInitCanBeTriedAgain(t *testing.T) {
	w := start(t)
	o := w.options
	o.DataDir = w.data + "-new"
	bad := vault.KeyOptions{Source: vault.SourcePassphrase, Passphrase: vault.Hide([]byte("short"))}
	if _, err := Init(o, bad, nil); err == nil {
		t.Fatal("a short passphrase was taken")
	}
	_, err := Init(o, vault.KeyOptions{Source: vault.SourceKeyFile, KeyFile: w.keyFile + "-new"}, nil)
	must(t, err)
}

func TestTheLastUseOfACredentialIsKept(t *testing.T) {
	w := start(t)
	used := func() map[string]int64 {
		t.Helper()
		got, err := LastUsed(w.data)
		must(t, err)
		return got
	}
	if len(used()) != 0 {
		t.Fatal(used())
	}
	peek := func() {
		t.Helper()
		_, err := w.call("things", "peek", map[string]any{"text": "x"})
		must(t, err)
	}
	peek()
	first := w.clock.Now().UnixMilli()
	if got := used(); got["tool-key"] != first || len(got) != 1 {
		t.Fatal(got)
	}
	w.clock.Advance(30 * time.Second)
	peek()
	if used()["tool-key"] != first {
		t.Error("written again within a minute")
	}
	w.clock.Advance(time.Hour)
	w.restart()
	peek()
	if used()["tool-key"] != w.clock.Now().UnixMilli() {
		t.Error("not updated")
	}
}
