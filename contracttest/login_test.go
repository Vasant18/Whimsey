//go:build unix

package contracttest

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/veil/controlplane/agents"

	"github.com/Vasant18/whimsey/internal/agentlogin"
	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/login"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/token"
)

// keyFile writes an agent key as `veilctl agent keygen` does.
func (p *plane) keyFile(name string) string {
	p.t.Helper()
	file := filepath.Join(p.t.TempDir(), name+".key")
	line := base64.StdEncoding.EncodeToString(p.keys[name].Seed()) + "\n"
	if err := os.WriteFile(file, []byte(line), 0o600); err != nil {
		p.t.Fatal(err)
	}
	return file
}

func (p *plane) pin() string {
	p.t.Helper()
	served, err := p.client.Keys(context.Background())
	if err != nil || len(served) != 1 {
		p.t.Fatalf("keys: %d %v", len(served), err)
	}
	return token.Fingerprint(served[0].Public)
}

func (p *plane) loginClient(name string, scopes []string) *agentlogin.Client {
	p.t.Helper()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.server.Certificate().Raw})
	c, err := agentlogin.New(agentlogin.Config{
		Agent: name, KeyFile: p.keyFile(name), Scopes: scopes, Plane: "whimsey", IssuerPins: []string{p.pin()}, Clock: clock.System{},
		Shield: agentlogin.Destination{URL: p.server.URL, CA: ca}, Whimsey: agentlogin.Destination{URL: "https://127.0.0.1:1"},
	})
	if err != nil {
		p.t.Fatal(err)
	}
	p.t.Cleanup(c.Close)
	return c
}

// whimseyStandIn is a Whimsey that asks the real control plane about every
// token and call, as the broker does.
func (p *plane) whimseyStandIn(calls map[string][]byte) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		refuse := func(status int) {
			w.WriteHeader(status)
			w.Write([]byte(`{"jsonrpc":"2.0","id":1,"error":{"code":1000,"message":"refused"}}`))
		}
		bearer, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		claims, err := p.tokens.Verify(bearer)
		if err != nil {
			refuse(http.StatusUnauthorized)
			return
		}
		d, err := p.client.Authorize(context.Background(), claims, calls[r.Header.Get("Mcp-Name")])
		var e *model.Error
		switch {
		case errors.As(err, &e) && e.Code == model.CodeDenied && d.Step == "bad-token":
			refuse(http.StatusUnauthorized)
		case err != nil:
			refuse(http.StatusForbidden)
		default:
			w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
		}
	}))
	p.t.Cleanup(srv.Close)
	return srv
}

// An agent key that is removed at AgentShield ends the tokens made with it at
// once, and the helper cannot log in again. A token holds exactly the scopes
// the helper asked for.
func TestRemovingTheKeyEndsTheTokens(t *testing.T) {
	p := start(t)
	p.addAgent("desktop-client", "tester")
	p.addAgent("no-roles")
	ctx := context.Background()
	scopes := []string{"gmail-support:search_messages"}

	// The helper's own login.
	c := p.loginClient("desktop-client", scopes)
	tok, err := c.Login(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(tok.Scopes(), scopes) || !tok.Expires().After(time.Now()) || tok.Expires().Sub(tok.Issued()) != agentlogin.DefaultTTL {
		t.Errorf("%v %v %v", tok.Scopes(), tok.Issued(), tok.Expires())
	}

	// A scope the agent's roles do not grant is refused by AgentShield, and the helper says so.
	var failure *agentlogin.Failure
	if _, err := p.loginClient("no-roles", scopes).Login(ctx); !errors.As(err, &failure) || failure.Reason != agentlogin.Refused {
		t.Errorf("a scope that is not granted: %v", err)
	}

	// The whole helper, in front of a Whimsey that asks the real control plane.
	search := tool("gmail-support", "search_messages", model.RiskRead).tree(t)
	write := tool("gmail-support", "label_message", model.RiskWrite).tree(t)
	whimsey := p.whimseyStandIn(map[string][]byte{"search_messages": search, "label_message": write})
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	secretFile := filepath.Join(dir, "pairing")
	secret, err := login.Pair(secretFile)
	if err != nil {
		t.Fatal(err)
	}
	h, err := login.New(login.Options{Clock: clock.System{}, Config: login.Config{
		Agent: "desktop-client", KeyFile: p.keyFile("desktop-client"), StateDir: filepath.Join(dir, "state"),
		ShieldURL: p.server.URL, ShieldCAFile: caFile, IssuerKeys: []string{p.pin()}, WhimseyURL: whimsey.URL, Plane: "whimsey",
		Scopes: scopes, Listen: "127.0.0.1:0", ClientSecretFile: secretFile,
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	ln, err := h.Listen()
	if err != nil {
		t.Fatal(err)
	}
	serving, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- h.Serve(serving, ln) }()
	defer func() {
		stop()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()

	post := func(name string) int {
		t.Helper()
		body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + name + `"}}`
		req, _ := http.NewRequest("POST", "http://"+ln.Addr().String()+"/mcp", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+secret)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Mcp-Method", "tools/call")
		req.Header.Set("Mcp-Name", name)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		if !json.Valid(out) {
			t.Errorf("%s: %q", name, out)
		}
		return resp.StatusCode
	}
	if got := post("search_messages"); got != 200 {
		t.Errorf("a call in the scope: %d", got)
	}
	if got := post("label_message"); got != 403 {
		t.Errorf("a call outside the scopes asked for: %d", got)
	}

	// The key is removed. The token the helper holds has not expired.
	if time.Until(tok.Expires()) < time.Minute {
		t.Fatal("the token is too short for this test")
	}
	pub := p.keys["desktop-client"].Public().(ed25519.PublicKey)
	p.asAdmin("DELETE", "/v1/agents/desktop-client/keys/"+agents.KeyID(pub), "", 204, nil)
	// The helper logs in again after the 401, and AgentShield refuses the removed key.
	if got := post("search_messages"); got != http.StatusBadGateway {
		t.Errorf("a call after the key was removed: %d", got)
	}
	if _, err := c.Login(ctx); !errors.As(err, &failure) || failure.Reason != agentlogin.Refused {
		t.Errorf("a login with the removed key: %v", err)
	}
}
