//go:build unix

package fakeapi_test

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/connector/openapi"
	"github.com/Vasant18/whimsey/internal/egress"
	"github.com/Vasant18/whimsey/internal/fakeapi"
	"github.com/Vasant18/whimsey/internal/mint"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/respond"
	"github.com/Vasant18/whimsey/internal/statefs"
	"github.com/Vasant18/whimsey/internal/strictjson"
	"github.com/Vasant18/whimsey/internal/vault"
)

// Built from parts, so that no secret is written in the source.
var keys = fakeapi.Keys{
	Key: "bk-" + strings.Repeat("Vn3x", 8), User: "billing",
	ClientID: "client-1", ClientSecret: "cs-" + strings.Repeat("Hd5p", 8), AccessToken: "at-" + strings.Repeat("Lm9t", 8),
}

type journal struct{}

func (journal) RefreshStart(string, int64) error       { return nil }
func (journal) RefreshDone(string, int64, int64) error { return nil }

type world struct {
	t     *testing.T
	fake  *fakeapi.Server
	ca    []byte
	vault *vault.Vault
	mint  *mint.Minter
	conn  connector.Connection
	tools map[string]connector.Tool
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func newWorld(t *testing.T, auth connector.Auth) *world {
	t.Helper()
	clk := clock.NewManual(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	w := &world{t: t, fake: fakeapi.New(keys,
		fakeapi.Invoice{ID: "in_1", Amount: 9000, Status: "open", Customer: fakeapi.Customer{Name: "Pat", Email: "pat@acme.example"}, InternalNote: "do not tell"},
		fakeapi.Invoice{ID: "in_2", Amount: 100, Status: "draft", Customer: fakeapi.Customer{Name: "Sam"}},
	)}
	s := httptest.NewUnstartedServer(w.fake)
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	t.Cleanup(s.Close)
	w.ca = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})

	base := t.TempDir()
	data := filepath.Join(base, "data")
	d, err := statefs.Create(data)
	must(t, err)
	lock, err := d.Lock()
	must(t, err)
	d.Close()
	t.Cleanup(func() { lock.Close() })
	opts := vault.KeyOptions{Source: vault.SourceKeyFile, KeyFile: filepath.Join(base, "key")}
	_, err = vault.Init(data, lock, clk, opts, func(vault.Shares) error { return nil })
	must(t, err)
	w.vault, err = vault.Open(data, lock, clk)
	must(t, err)
	t.Cleanup(func() { w.vault.Close() })
	must(t, w.vault.UnsealKeyFile(opts.KeyFile))
	kind, secret := vault.KindAPIKey, map[string]any{"value": keys.Key}
	if auth.Kind == "client-credentials" {
		kind, secret = vault.KindOAuthClient, map[string]any{"client_id": keys.ClientID, "client_secret": keys.ClientSecret, "token_url": s.URL + "/oauth/token"}
	}
	encoded, err := json.Marshal(secret)
	must(t, err)
	_, err = w.vault.Add("billing-api", kind, []string{s.URL}, []string{"127.0.0.0/8"}, encoded)
	must(t, err)
	w.mint = mint.New(w.vault, egress.New(egress.Options{Timeout: 30 * time.Second, MaxResponse: 1 << 20}), clk, journal{})

	fields := []string{"id", "amount", "status", "customer.name"}
	w.conn = connector.Connection{
		Name: "billing", Version: "0123456789abcdef", Connector: "openapi", Credential: "billing-api", Mode: connector.ModeShared,
		BaseURL: s.URL, Document: "billing.openapi.json", DocumentData: fakeapi.Document(), Auth: auth,
		Operations: []connector.Operation{
			{ID: "listInvoices", Tool: "list_invoices", Fields: []string{"data.id", "data.status"}},
			{ID: "getInvoice", Tool: "get_invoice", Fields: fields},
			{ID: "deleteInvoice", Tool: "delete_invoice", Fields: []string{}},
			{ID: "createRefund", Tool: "create_refund", Fields: []string{"id", "status"},
				Limits: map[string]connector.Limit{"body.amount_cents": {Maximum: new(int64(5000))}}},
		},
	}
	registry, err := connector.NewRegistry(openapi.New())
	must(t, err)
	w.tools, err = registry.Tools(w.conn)
	must(t, err)
	return w
}

// call runs one tool the whole way: render, check, build, send and filter.
func (w *world) call(name, args string) (respond.Result, error) {
	w.t.Helper()
	tool := w.tools[name]
	value, err := tool.Info().Args.Parse([]byte(args), 1<<20)
	if err != nil {
		return respond.Result{}, err
	}
	e, err := tool.Render(value, w.conn)
	if err != nil {
		return respond.Result{}, err
	}
	tree, err := model.CallTree(model.Context{Connection: w.conn.Name, ConnectionVersion: w.conn.Version, Floor: model.FloorNone}, e)
	must(w.t, err)
	// What runs is read back from the bytes that would be approved.
	_, stored, err := model.ParseCallTree(tree)
	must(w.t, err)
	if err := tool.Check(stored, w.conn); err != nil {
		return respond.Result{}, err
	}
	request, err := tool.Build(stored)
	must(w.t, err)
	reply, err := w.mint.Send(context.Background(), mint.Call{Connection: w.conn, CA: w.ca, Request: request})
	if err != nil {
		return respond.Result{}, err
	}
	return respond.Process(tool, respond.Answer{Response: reply.Response, RetryAfterS: reply.RetryAfterS, Echoed: reply.Echoed}, w.vault.Known())
}

func text(t *testing.T, r respond.Result) string {
	t.Helper()
	b, err := strictjson.CanonicalAnswer(r.Data)
	must(t, err)
	return string(b)
}

func code(err error) model.Code {
	var e *model.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

func TestEveryKindOfAuth(t *testing.T) {
	for _, auth := range []connector.Auth{
		{Kind: "header", Name: "X-Api-Key"}, {Kind: "bearer"}, {Kind: "basic", Username: "billing"}, {Kind: "client-credentials"},
	} {
		w := newWorld(t, auth)
		r, err := w.call("get_invoice", `{"path":{"id":"in_1"}}`)
		if err != nil {
			t.Fatalf("%s: %v", auth.Kind, err)
		}
		if got := text(t, r); got != `{"amount":9000,"customer":{"name":"Pat"},"id":"in_1","status":"open"}` || !r.Untrusted {
			t.Errorf("%s: %s", auth.Kind, got)
		}
	}
}

func TestEveryTool(t *testing.T) {
	w := newWorld(t, connector.Auth{Kind: "bearer"})
	for _, c := range []struct{ tool, args, data, line string }{
		{"list_invoices", `{}`, `{"data":[{"id":"in_1","status":"open"},{"id":"in_2","status":"draft"}]}`, "GET /v1/invoices?  200"},
		{"list_invoices", `{"query":{"status":"draft","limit":1}}`, `{"data":[{"id":"in_2","status":"draft"}]}`, "GET /v1/invoices?limit=1&status=draft  200"},
		{"create_refund", `{"path":{"id":"in_1"},"body":{"amount_cents":500,"reason":"Twice & <sorry>"}}`, `{"id":"re_1","status":"succeeded"}`,
			`POST /v1/invoices/in_1/refunds? {"amount_cents":500,"reason":"Twice \u0026 \u003csorry\u003e"} 201`},
		{"delete_invoice", `{"path":{"id":"in_2"}}`, `null`, "DELETE /v1/invoices/in_2?  204"},
	} {
		before := len(w.fake.Ledger())
		r, err := w.call(c.tool, c.args)
		must(t, err)
		if got := text(t, r); got != c.data {
			t.Errorf("%s: %s", c.tool, got)
		}
		ledger := w.fake.Ledger()[before:]
		if len(ledger) != 1 {
			t.Fatalf("%s: %d requests", c.tool, len(ledger))
		}
		e := ledger[0]
		if line := e.Method + " " + e.Path + "?" + e.Query + " " + e.Body + " " + jsonNumber(e.Status); line != c.line {
			t.Errorf("%s: %q", c.tool, line)
		}
	}
	if refunds := w.fake.Refunds(); len(refunds) != 1 || refunds[0].Reason != "Twice & <sorry>" {
		t.Errorf("%+v", refunds)
	}
	if left := w.fake.Invoices(); len(left) != 1 {
		t.Errorf("%+v", left)
	}
}

func jsonNumber(n int) string { b, _ := json.Marshal(n); return string(b) }

func TestNothingUnlistedIsReached(t *testing.T) {
	w := newWorld(t, connector.Auth{Kind: "bearer"})
	for name, args := range map[string]string{
		"the unlisted path":  `{"path":{"id":"export"}}`,
		"another case":       `{"path":{"id":"Export"}}`,
		"a format":           `{"path":{"id":"export.json"}}`,
		"a climb":            `{"path":{"id":"../invoices"}}`,
		"an encoded climb":   `{"path":{"id":"%2e%2e"}}`,
		"a query of its own": `{"path":{"id":"in_1?limit=1"}}`,
	} {
		if _, err := w.call("get_invoice", args); code(err) != model.CodeBoundViolation {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := w.call("create_refund", `{"path":{"id":"in_1"},"body":{"amount_cents":5001}}`); err == nil {
		t.Error("a refund over the limit")
	}
	if n := len(w.fake.Ledger()); n != 0 {
		t.Errorf("%d requests were sent", n)
	}
	_, err := w.call("get_invoice", `{"path":{"id":"in_9"}}`)
	if code(err) != model.CodeUpstreamNotFound || strings.Contains(err.Error(), "not_found\"") {
		t.Errorf("%v", err)
	}
}

// Real APIs answer with decimals; they are shown as written and never sent.
func TestAnAnswerWithDecimalsIsRead(t *testing.T) {
	w := newWorld(t, connector.Auth{Kind: "bearer"})
	w.fake.Override(func(out http.ResponseWriter, _ *http.Request) bool {
		out.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(out, `{"id":"in_1","amount":90.50,"status":1E3,"customer":{"name":-0},"rate":0.1}`)
		return true
	})
	r, err := w.call("get_invoice", `{"path":{"id":"in_1"}}`)
	must(t, err)
	if got, err := r.Text(); err != nil || !strings.Contains(got, `{"amount":90.50,"customer":{"name":-0},"id":"in_1","status":1E3}`) {
		t.Errorf("%q %v", got, err)
	}
}
