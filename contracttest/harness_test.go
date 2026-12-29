// Package contracttest runs Whimsey's AgentShield client against a real
// control plane, so the two cannot drift unseen. Run it with `make contract`.
package contracttest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/Vasant18/veil/controlplane/agents"
	"github.com/Vasant18/veil/controlplane/seal"
	"github.com/Vasant18/veil/controlplane/server"
	"github.com/Vasant18/veil/controlplane/store"
	veiltoken "github.com/Vasant18/veil/controlplane/token"

	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/shield"
	"github.com/Vasant18/whimsey/internal/token"
)

// testerRole may do anything, so that only the rules and the floor decide.
const testerRole = `
[[role]]
name  = "tester"
allow = ["*:*"]
`

type plane struct {
	t       testing.TB
	server  *httptest.Server
	issuer  *veiltoken.Issuer
	admin   string
	carol   string
	dan     string
	whimsey string
	laptop  string
	client  *shield.Client
	tokens  *token.Verifier
	keys    map[string]ed25519.PrivateKey
}

func secret(prefix string) string { return prefix + "-" + model.NewHexID() }

// start runs a control plane with the shipped policy on a port of its own.
func start(t testing.TB) *plane {
	t.Helper()
	p := startBare(t)
	policy, err := os.ReadFile(filepath.Join("..", "policy", "whimsey.toml"))
	if err != nil {
		t.Fatal(err)
	}
	p.asAdmin("POST", "/v1/authz/policies?activate=1", string(policy)+testerRole, 201, nil)
	return p
}

func startBare(t testing.TB) *plane {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "cp.db"))
	if err != nil {
		t.Fatal(err)
	}
	p := &plane{t: t, admin: secret("admin"), carol: secret("carol"), dan: secret("dan"), whimsey: secret("plane"), laptop: secret("laptop"),
		keys: map[string]ed25519.PrivateKey{}}
	srv, err := server.New(st, p.admin, map[string]string{"whimsey": p.whimsey, "laptop": p.laptop})
	if err != nil {
		t.Fatal(err)
	}
	if p.issuer, err = veiltoken.NewIssuer(time.Now()); err != nil {
		t.Fatal(err)
	}
	srv.SetIssuer(p.issuer)
	sealer, err := seal.Load(filepath.Join(dir, "seal.key"))
	if err != nil {
		t.Fatal(err)
	}
	srv.SetSealer(sealer)
	if err := srv.SetApprovers(map[string]string{"carol": p.carol, "dan": p.dan}); err != nil {
		t.Fatal(err)
	}
	p.server = httptest.NewUnstartedServer(srv.Handler())
	p.server.Config.ErrorLog = log.New(io.Discard, "", 0)
	p.server.StartTLS()
	t.Cleanup(func() { p.server.Close(); st.Close() })

	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.server.Certificate().Raw})
	if p.client, err = shield.New(shield.Config{URL: p.server.URL, PlaneToken: p.whimsey, CA: ca}); err != nil {
		t.Fatal(err)
	}
	// The operator reads the fingerprint from AgentShield and pins it.
	served, err := p.client.Keys(context.Background())
	if err != nil || len(served) != 1 {
		t.Fatalf("keys: %d %v", len(served), err)
	}
	if p.tokens, err = token.NewVerifier("whimsey", []string{token.Fingerprint(served[0].Public)}, clock.System{}); err != nil {
		t.Fatal(err)
	}
	if unpinned := p.tokens.SetKeys(served); len(unpinned) != 0 {
		t.Fatalf("unpinned: %v", unpinned)
	}
	return p
}

// request makes one call to the control plane and checks its status.
func (p *plane) request(bearer, method, path, body string, want int, into any) {
	p.t.Helper()
	status, out := p.try(bearer, method, path, body)
	if status != want {
		p.t.Fatalf("%s %s: %d %s", method, path, status, out)
	}
	if into != nil {
		if err := json.Unmarshal(out, into); err != nil {
			p.t.Fatal(err)
		}
	}
}

func (p *plane) try(bearer, method, path, body string) (int, []byte) {
	p.t.Helper()
	req, err := http.NewRequest(method, p.server.URL+path, bytes.NewReader([]byte(body)))
	if err != nil {
		p.t.Fatal(err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := p.server.Client().Do(req)
	if err != nil {
		p.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		p.t.Fatal(err)
	}
	return resp.StatusCode, out
}

func (p *plane) asAdmin(method, path, body string, want int, into any) {
	p.t.Helper()
	p.request(p.admin, method, path, body, want, into)
}

func jsonText(t testing.TB, v any) string {
	t.Helper()
	out, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func (p *plane) addAgent(name string, roles ...string) {
	p.t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		p.t.Fatal(err)
	}
	p.keys[name] = priv
	p.asAdmin("POST", "/v1/agents", jsonText(p.t, map[string]any{"name": name, "owner": "alice", "roles": roles,
		"keys": []string{agents.EncodePublic(pub)}}), 201, nil)
}

// login is what an agent does with its own key.
func (p *plane) login(name string, aud, scopes []string) string {
	p.t.Helper()
	priv := p.keys[name]
	nonce, err := veiltoken.NewNonce()
	if err != nil {
		p.t.Fatal(err)
	}
	body, err := veiltoken.SignLogin(priv, veiltoken.LoginRequest{Agent: name, KeyID: agents.KeyID(priv.Public().(ed25519.PublicKey)),
		TimeMs: time.Now().UnixMilli(), Nonce: nonce, Aud: aud, Scopes: scopes})
	if err != nil {
		p.t.Fatal(err)
	}
	var out struct {
		Token string `json:"token"`
	}
	p.request("", "POST", "/v1/agent/token", string(body), 200, &out)
	return out.Token
}

func (p *plane) claims(name string) token.Claims {
	p.t.Helper()
	c, err := p.tokens.Verify(p.login(name, []string{"whimsey"}, nil))
	if err != nil {
		p.t.Fatal(err)
	}
	return c
}

type call struct {
	connection, tool, version string
	risk                      model.Risk
	floor                     model.Floor
	tainted, internal         bool
	toolVersion               int
	fields                    map[string]any
}

func mail() call {
	return call{connection: "gmail-support", tool: "send_message", version: "9c1f04d2a7b35e60", risk: model.RiskWrite,
		floor: model.FloorAsk, toolVersion: 1, fields: map[string]any{"to": []any{"pat@customer.example"}, "body": "Hello Pat"}}
}

func (c call) tree(t testing.TB) []byte {
	t.Helper()
	out, err := model.CallTree(
		model.Context{Connection: c.connection, ConnectionVersion: c.version, Floor: c.floor, Tainted: c.tainted},
		model.Effect{Tool: c.tool, ToolVersion: c.toolVersion, Risk: c.risk, External: !c.internal, Fields: c.fields})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (p *plane) authorize(agent token.Claims, tree []byte) (shield.Decision, model.Code) {
	p.t.Helper()
	d, err := p.client.Authorize(context.Background(), agent, tree)
	if err == nil {
		return d, ""
	}
	e, ok := err.(*model.Error)
	if !ok || d.Action != shield.Refuse {
		p.t.Fatalf("%+v %v", d, err)
	}
	return d, e.Code
}

// held authorizes a call that must wait for a person.
func (p *plane) held(agent token.Claims, tree []byte) shield.Decision {
	p.t.Helper()
	d, code := p.authorize(agent, tree)
	if d.Action != shield.Hold || code != "" || d.Approval == "" || d.ExpiresMs <= time.Now().UnixMilli() {
		p.t.Fatalf("not held: %+v %s", d, code)
	}
	return d
}

type approval struct {
	ArgsSHA256 string          `json:"args_sha256"`
	Args       json.RawMessage `json:"args"`
	TextSHA256 string          `json:"text_sha256"`
	Pages      int             `json:"pages"`
}

func (p *plane) approval(id string) approval {
	p.t.Helper()
	var a approval
	p.request(p.carol, "GET", "/v1/approvals/"+id, "", 200, &a)
	return a
}

func (p *plane) vote(id, kind, body string) int {
	p.t.Helper()
	status, _ := p.try(p.carol, "POST", "/v1/approvals/"+id+"/"+kind, body)
	return status
}

func (p *plane) approve(id string) {
	p.t.Helper()
	if status := p.vote(id, "approve", ""); status != 200 {
		p.t.Fatalf("approve: %d", status)
	}
}

type decision struct {
	Agent           string `json:"agent"`
	ArgsSHA256      string `json:"args_sha256"`
	Decision        string `json:"decision"`
	Step            string `json:"step"`
	RequireApproval bool   `json:"require_approval"`
}

// lastDecision reads the newest decision in AgentShield's log.
func (p *plane) lastDecision() decision {
	p.t.Helper()
	var list struct {
		Records []struct {
			Kind string `json:"kind"`
			Body string `json:"body"`
		} `json:"records"`
	}
	for from := 1; ; from += 100 {
		var page = list
		p.asAdmin("GET", "/v1/decisions?limit=100&from="+strconv.Itoa(from), "", 200, &page)
		if len(page.Records) == 0 {
			break
		}
		list.Records = append(list.Records, page.Records...)
	}
	for i := len(list.Records) - 1; i >= 0; i-- {
		if list.Records[i].Kind == "decision" {
			var d decision
			if err := json.Unmarshal([]byte(list.Records[i].Body), &d); err != nil {
				p.t.Fatal(err)
			}
			return d
		}
	}
	p.t.Fatal("no decision was logged")
	return decision{}
}
