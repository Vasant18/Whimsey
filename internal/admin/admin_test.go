//go:build unix

package admin

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/Vasant18/whimsey/internal/broker"
	"github.com/Vasant18/whimsey/internal/chain"
	"github.com/Vasant18/whimsey/internal/testkit/recovery"
	"github.com/Vasant18/whimsey/internal/vault"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/testkit"
	"github.com/Vasant18/whimsey/internal/token"
)

type env struct {
	t      *testing.T
	w      *testkit.World
	dir    string
	c      *Client
	reload error
}

func setup(t *testing.T, change ...func(*broker.Options)) *env {
	t.Helper()
	// A socket's path is short, which a test's own directory is not.
	dir, err := os.MkdirTemp("/tmp", "wadm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	e := &env{t: t, w: testkit.New(t, change...), dir: dir}
	l, err := Listen(dir)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: NewHandler(Options{Broker: e.w.Broker, KeyFile: e.w.KeyFile,
		Reload: func() error { return e.reload }, ControlPlane: func() model.Code { return "" },
		Verify: e.w.Verifier.Verify})}
	go server.Serve(l)
	t.Cleanup(func() { server.Close() })
	e.c = NewClient(dir)
	return e
}

func (e *env) do(method, path string, query url.Values, body string, out any) error {
	e.t.Helper()
	return e.c.Do(method, path, query, []byte(body), out)
}

func (e *env) claims(agent string) token.Claims {
	e.t.Helper()
	c, err := e.w.Verifier.Verify(e.w.Issuer.Token(e.t, agent))
	if err != nil {
		e.t.Fatal(err)
	}
	return c
}

func code(err error) model.Code {
	var m *model.Error
	if errors.As(err, &m) {
		return m.Code
	}
	return ""
}

func TestTheSocketIsPrivate(t *testing.T) {
	e := setup(t)
	info, err := os.Lstat(SocketPath(e.dir))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Type() != fs.ModeSocket || info.Mode().Perm() != 0o600 {
		t.Fatal(info.Mode())
	}
	var status Status
	if err := e.do("GET", "/admin/status", nil, "", &status); err != nil || status.Sealed || status.Source != "keyfile" {
		t.Fatal(status, err)
	}
	// Another user is let in no further than the accept.
	dir, err := os.MkdirTemp("/tmp", "wadm")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	others, err := listen(dir, func(uint32) bool { return false })
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: NewHandler(Options{Broker: e.w.Broker})}
	go server.Serve(others)
	defer server.Close()
	if err := NewClient(dir).Post("/admin/seal", nil, nil, nil); err == nil {
		t.Fatal("another user was served")
	}
	if err := e.do("GET", "/admin/status", nil, "", &status); err != nil || status.Sealed {
		t.Fatal("the refused request had an effect", status.Sealed, err)
	}
}

func TestOnlyTheOwnerAndRootAreAllowed(t *testing.T) {
	me := uint32(os.Geteuid())
	if !allowed(me) || !allowed(0) || allowed(me+1) && me+1 != 0 {
		t.Fatal("wrong users")
	}
}

func TestAStaleSocketIsReplacedAndNothingElse(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "wadm")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	first, err := Listen(dir)
	if err != nil {
		t.Fatal(err)
	}
	// As a process that died leaves it.
	first.(peers).SetUnlinkOnClose(false)
	first.Close()
	second, err := Listen(dir)
	if err != nil {
		t.Fatal(err)
	}
	second.Close()
	os.Remove(SocketPath(dir))
	if err := os.WriteFile(SocketPath(dir), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(dir); err == nil {
		t.Error("a file was taken for a socket and replaced")
	}
	if _, err := Listen(filepath.Join(dir, strings.Repeat("x", 100))); err == nil || !strings.Contains(err.Error(), "longer") {
		t.Errorf("%v", err)
	}
	if err := NewClient(dir).Do("GET", "/admin/status", nil, nil, nil); !errors.Is(err, ErrUnreachable) {
		t.Errorf("%v", err)
	}
}

func TestTheAdminCommandsAndWhatTheyNeverReturn(t *testing.T) {
	e := setup(t)
	secret := "ak-" + strings.Repeat("Tn4q", 8)
	var seen []string
	see := func(method, path string, query url.Values, body string) error {
		t.Helper()
		var out json.RawMessage
		err := e.do(method, path, query, body, &out)
		seen = append(seen, string(out))
		if err != nil {
			seen = append(seen, err.Error())
		}
		return err
	}
	ok := func(method, path string, query url.Values, body string) {
		t.Helper()
		if err := see(method, path, query, body); err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
	}
	add := url.Values{"name": {"extra"}, "kind": {"api-key"}, "origin": {"https://api.example.com"}}
	ok("POST", "/admin/credentials", add, `{"value":"`+secret+`"}`)
	if code(see("POST", "/admin/credentials", add, `{"value":"`+secret+`"}`)) != model.CodeBadRequest {
		t.Error("the same name twice")
	}
	if see("POST", "/admin/credentials", url.Values{"name": {"bad"}, "kind": {"api-key"}, "origin": {"https://a.example"}},
		`{"value":"`+secret+`","extra":1}`) == nil {
		t.Error("a bad document was taken")
	}
	ok("POST", "/admin/credentials/extra/rotate", nil, `{"value":"`+secret+`2"}`)
	ok("POST", "/admin/credentials/extra/confirm", nil, "")
	ok("DELETE", "/admin/credentials/extra", nil, "")
	if code(see("DELETE", "/admin/credentials/app", nil, "")) != model.CodeBadRequest {
		t.Error("removed a credential in use")
	}
	if code(see("DELETE", "/admin/credentials/checkpoint-key", nil, "")) == "" {
		t.Error("removed Whimsey's own key")
	}

	held, err := e.w.Broker.Call(context.Background(), e.claims(testkit.Agent), []byte(testkit.Comment("acme/docs", "Held.")))
	if err != nil {
		t.Fatal(err)
	}
	ok("GET", "/admin/calls", nil, "")
	if !strings.Contains(seen[len(seen)-1], held.CallID) || strings.Contains(seen[len(seen)-1], "Held.") {
		t.Error("the held call is listed wrongly: ", seen[len(seen)-1])
	}
	for _, path := range []string{"/admin/calls/" + held.CallID + "/approve", "/admin/calls/" + held.CallID + "/resume", "/admin/approve"} {
		if code(see("POST", path, nil, "")) != model.CodeNotFound {
			t.Errorf("%s is served", path)
		}
	}
	if code(see("POST", "/admin/calls/"+held.CallID+"/resolve", url.Values{"outcome": {"sent"}}, "")) != model.CodeNotFound {
		t.Error("a held call was resolved")
	}
	if e.w.Writes() != 0 {
		t.Fatal("sent")
	}
	ok("GET", "/admin/taint", nil, "")
	if code(see("DELETE", "/admin/taint/nobody", nil, "")) != model.CodeNotFound {
		t.Error("cleared nobody")
	}
	ok("POST", "/admin/log/rotate-key", nil, "")
	ok("POST", "/admin/reload", nil, "")
	e.reload = errors.New("connection x: unknown key")
	if err := see("POST", "/admin/reload", nil, ""); err == nil || !strings.Contains(err.Error(), "unknown key") {
		t.Error(err)
	}
	for _, q := range []url.Values{nil, {"connection": {""}}, {"connection": {"github"}, "all": {"true"}}} {
		if code(see("POST", "/admin/revoke", q, "")) != model.CodeBadRequest {
			t.Errorf("revoke %v was taken", q)
		}
	}
	ok("POST", "/admin/seal", nil, "")
	if code(see("POST", "/admin/credentials", add, `{"value":"`+secret+`"}`)) != model.CodeSealed {
		t.Error("added while sealed")
	}
	ok("POST", "/admin/unseal", nil, "")
	ok("GET", "/admin/status", nil, "")

	var shares []string
	if err := e.c.Rekey(url.Values{"source": {"shamir"}, "shares": {"3"}, "threshold": {"2"}}, nil, func(s []string) { shares = s }); err != nil {
		t.Fatal(err)
	}
	if len(shares) != 3 {
		t.Fatal(len(shares))
	}
	ok("POST", "/admin/seal", nil, "")
	var u Unsealed
	if err := e.do("POST", "/admin/unseal", nil, shares[0], &u); err != nil || !u.Sealed || u.Have != 1 || u.Need != 2 {
		t.Fatal(u, err)
	}
	if code(see("POST", "/admin/unseal", nil, shares[0])) != model.CodeDenied {
		t.Error("one share counted twice")
	}
	if err := e.do("POST", "/admin/unseal", nil, shares[2], &u); err != nil || u.Sealed {
		t.Fatal(u, err)
	}
	if err := e.c.Rekey(url.Values{"source": {"passphrase"}}, []byte("short"), func([]string) {}); err == nil {
		t.Error("a short passphrase")
	}
	if err := e.c.Rekey(url.Values{"source": {"keyfile"}, "key_file": {"relative"}}, nil, func([]string) {}); code(err) != model.CodeBadRequest {
		t.Error(err)
	}
	ok("POST", "/admin/revoke", url.Values{"all": {"true"}}, "")
	forbidden := []string{secret, "PRIVATE KEY", "Held."}
	forbidden = append(forbidden, strings.Split(string(testkit.AppPEM()), "\n")[1])
	for _, s := range seen {
		if slices.ContainsFunc(forbidden, func(f string) bool { return strings.Contains(s, f) }) {
			t.Errorf("an answer holds a secret or content: %.100s", s)
		}
	}
}

func TestAnOutcomeIsSaidInFull(t *testing.T) {
	e := setup(t)
	for _, outcome := range []string{"", "yes", "Sent"} {
		err := e.do("POST", "/admin/calls/"+model.NewCallID()+"/resolve", url.Values{"outcome": {outcome}}, "", nil)
		if code(err) != model.CodeBadRequest {
			t.Errorf("%q: %v", outcome, err)
		}
	}
}

func TestAnExportOverTheSocket(t *testing.T) {
	key := recovery.New(t)
	to, err := vault.ParseRecipient(key.Public, key.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	e := setup(t, func(o *broker.Options) { o.Recipient = to })
	token := e.w.Issuer.Token(t, "ops-agent")
	for _, bad := range []string{"", "v1.x.y", testkit.NewIssuer(t).Token(t, "ops-agent")} {
		if _, err := e.c.Export(bad, ""); code(err) != model.CodeUnauthenticated {
			t.Fatal(err)
		}
	}
	held, err := e.c.Export(token, "")
	if err != nil || !held.Pending || held.File != nil || held.CallID == "" {
		t.Fatal(held, err)
	}
	e.w.Plane.Approve(held.Approval)
	got, err := e.c.Export(token, held.CallID)
	if err != nil || got.Pending || len(got.File) == 0 || got.Entries != 1 || got.Recipient != key.Fingerprint {
		t.Fatal(got.CallID, got.Pending, err)
	}
	from, err := chain.ParsePublicKey(got.Signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vault.OpenExport(got.File, from, key.Private, vault.Hide(key.Passphrase)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.c.Export(token, held.CallID); code(err) != model.CodeAlreadyRun {
		t.Fatal(err)
	}
	// Nothing else in the request is taken, and a server with no way to check a
	// token exports nothing.
	if err := e.do("POST", "/admin/vault/export", nil, `{"token":"`+token+`","approve":true}`, nil); code(err) != model.CodeBadRequest {
		t.Fatal(err)
	}
}
