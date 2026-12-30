//go:build unix

package fakeatlassian_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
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
	"github.com/Vasant18/whimsey/internal/connector/confluence"
	"github.com/Vasant18/whimsey/internal/connector/jira"
	"github.com/Vasant18/whimsey/internal/egress"
	"github.com/Vasant18/whimsey/internal/fakeatlassian"
	"github.com/Vasant18/whimsey/internal/mint"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/respond"
	"github.com/Vasant18/whimsey/internal/statefs"
	"github.com/Vasant18/whimsey/internal/strictjson"
	"github.com/Vasant18/whimsey/internal/vault"
)

const (
	site  = "0e1f2a3b-4c5d-4e6f-8a9b-0c1d2e3f4a5b"
	other = "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"
	robot = "svc@sa.atlassian.example"
	dana  = "dana@acme.example"
)

// Built from parts, so that no secret is written in the source.
var (
	clientSecret = "cs" + strings.Repeat("Hk3", 8)
	serviceKey   = "sv" + strings.Repeat("Qp5", 8)
	apiToken     = "ak" + strings.Repeat("Mq7", 8)
)

var everyScope = []string{
	"read:jira-work", "write:jira-work", "read:page:confluence", "write:page:confluence", "write:comment:confluence",
	"read:space:confluence", "search:confluence",
}

type journal struct{}

func (journal) RefreshStart(string, int64) error       { return nil }
func (journal) RefreshDone(string, int64, int64) error { return nil }

type world struct {
	t     *testing.T
	fake  *fakeatlassian.Server
	url   string
	ca    []byte
	clock *clock.Manual
	vault *vault.Vault
	mint  *mint.Minter
	jira  connector.Connection
	conf  connector.Connection
	tools map[string]connector.Tool
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func doc(text string) map[string]any {
	return map[string]any{"type": "doc", "version": 1, "content": []any{
		map[string]any{"type": "paragraph", "content": []any{map[string]any{"type": "text", "text": text}}},
	}}
}

// seed is the site: projects, spaces, issues and pages, and what each account
// can see of them.
func seed(f *fakeatlassian.Server, clk clock.Clock, callback string) {
	f.AddSite(site)
	f.AddSite(other)
	for _, p := range []fakeatlassian.Project{{Key: "SUP", Name: "Support"}, {Key: "DOCS", Name: "Docs"}, {Key: "OPS", Name: "Ops"},
		{Key: "SECRET", Name: "Secret"}, {Key: "HR", Name: "People"}, {Key: "HELP", Name: "Help desk", Service: true}} {
		f.AddProject(site, p)
	}
	for _, s := range []fakeatlassian.Space{{ID: "1001", Key: "ENG", Name: "Engineering"}, {ID: "1002", Key: "HELP", Name: "Help"},
		{ID: "1003", Key: "HR", Name: "People"}, {ID: "1004", Key: "PRIV", Name: "Private"}} {
		f.AddSpace(site, s)
	}
	f.AddIssue(site, "SUP", fakeatlassian.Issue{Type: "Bug", Summary: "Login fails", Description: doc("It times out after 30 seconds."),
		Comments: []fakeatlassian.Comment{{ID: "1", Author: "Ann", Body: doc("Reproduced.")}, {ID: "2", Author: "Bob", Body: doc("Fix is in review.")}}})
	f.AddIssue(site, "SUP", fakeatlassian.Issue{Type: "Task", Summary: "Update the login page", Updated: clk.Now().Add(-48 * time.Hour)})
	f.AddIssue(site, "DOCS", fakeatlassian.Issue{Type: "Task", Summary: "Document the login flow"})
	f.AddIssue(site, "SECRET", fakeatlassian.Issue{Type: "Task", Summary: "Login of the board"})
	f.AddIssue(site, "HR", fakeatlassian.Issue{Type: "Task", Summary: "Login to payroll"})
	f.AddIssue(site, "HELP", fakeatlassian.Issue{Type: "Task", Summary: "Customer cannot login"})
	f.AddPage(site, fakeatlassian.Page{ID: "900001", SpaceID: "1001", Title: "Architecture", Body: doc("The login service talks to the vault.")})
	f.AddPage(site, fakeatlassian.Page{ID: "900002", SpaceID: "1001", Title: "Runbook", Body: doc("Restart the login service.")})
	f.AddPage(site, fakeatlassian.Page{ID: "900003", SpaceID: "1002", Title: "FAQ", Body: doc("How to log in.")})
	f.AddPage(site, fakeatlassian.Page{ID: "900004", SpaceID: "1004", Title: "Private plans", Body: doc("The login redesign.")})
	f.AddPage(site, fakeatlassian.Page{ID: "900005", SpaceID: "1003", Title: "Salaries", Body: doc("The login of payroll.")})
	f.AddPage(site, fakeatlassian.Page{ID: "900006", SpaceID: "1001", Title: "Old notes", Status: "trashed", Body: doc("login")})

	reach := fakeatlassian.Reach{Projects: []string{"SUP", "DOCS", "OPS", "SECRET", "HELP"}, Spaces: []string{"ENG", "HELP", "PRIV"}}
	f.AddAccount(fakeatlassian.Account{ID: "acc-robot", Email: robot, Name: "Agent robot", Sites: map[string]fakeatlassian.Reach{site: reach}})
	f.AddAccount(fakeatlassian.Account{ID: "acc-dana", Email: dana, Name: "Dana", Sites: map[string]fakeatlassian.Reach{site: reach, other: reach}})
	f.AddService(fakeatlassian.Service{ClientID: "svc-1", ClientSecret: serviceKey, Email: robot, Scopes: everyScope})
	f.AddAPIKey(dana, apiToken, everyScope...)
}

func newWorld(t *testing.T) *world {
	t.Helper()
	clk := clock.NewManual(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	app := fakeatlassian.App{ClientID: "app-1", ClientSecret: clientSecret, Callback: "http://127.0.0.1:1/callback"}
	w := &world{t: t, fake: fakeatlassian.New(app, clk), clock: clk}
	seed(w.fake, clk, app.Callback)

	s := httptest.NewUnstartedServer(w.fake)
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	t.Cleanup(s.Close)
	w.url, w.ca = s.URL, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})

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
	w.mint = mint.New(w.vault, egress.New(egress.Options{Timeout: 30 * time.Second, MaxResponse: 1 << 20}), clk, journal{})

	w.add("svc", vault.KindOAuthClient, map[string]any{
		"client_id": "svc-1", "client_secret": serviceKey, "token_url": w.url + "/oauth/token", "client_auth": "body",
	})
	w.jira = connector.Connection{
		Name: "jira", Version: "0123456789abcdef", Connector: "jira", Credential: "svc", Mode: connector.ModeShared,
		BaseURL: w.url, CloudID: site, Agent: "triage-bot",
		Bounds: connector.Bounds{Projects: []string{"SUP", "DOCS", "OPS"}, InternalProjects: []string{"DOCS"}, IssueTypes: []string{"Task", "Bug"}},
	}
	w.conf = connector.Connection{
		Name: "confluence", Version: "0123456789abcdef", Connector: "confluence", Credential: "svc", Mode: connector.ModeShared,
		BaseURL: w.url, CloudID: site, Agent: "triage-bot",
		Bounds: connector.Bounds{Spaces: map[string]string{"ENG": "1001", "HELP": "1002", "HR": "1003"}, InternalSpaces: []string{"ENG"}},
	}
	w.rebuild()
	return w
}

func (w *world) add(name string, kind vault.Kind, document map[string]any) {
	w.t.Helper()
	b, err := json.Marshal(document)
	must(w.t, err)
	_, err = w.vault.Add(name, kind, []string{w.url}, []string{"127.0.0.0/8"}, b)
	must(w.t, err)
}

// rebuild makes the tools of both connections again, after one changed.
func (w *world) rebuild() {
	w.t.Helper()
	registry, err := connector.NewRegistry(jira.New(), confluence.New())
	must(w.t, err)
	w.tools = map[string]connector.Tool{}
	for _, c := range []connector.Connection{w.jira, w.conf} {
		all, err := registry.Tools(c)
		must(w.t, err)
		for name, tool := range all {
			w.tools[name] = tool
		}
	}
}

func (w *world) connection(name string) connector.Connection {
	if w.tools[name].Info().Name != name {
		w.t.Fatalf("no tool %s", name)
	}
	if strings.HasSuffix(name, "_issue") || strings.HasSuffix(name, "_issues") {
		return w.jira
	}
	return w.conf
}

// call runs one tool the whole way, as the broker does: render, check, build,
// the guard of a write, the write and filter.
func (w *world) call(name, args string) (respond.Result, error) {
	w.t.Helper()
	tool, conn := w.tools[name], w.connection(name)
	value, err := tool.Info().Args.Parse([]byte(args), 1<<20)
	if err != nil {
		return respond.Result{}, err
	}
	e, err := tool.Render(value, conn)
	if err != nil {
		return respond.Result{}, err
	}
	tree, err := model.CallTree(model.Context{Connection: conn.Name, ConnectionVersion: conn.Version, Floor: model.FloorNone}, e)
	must(w.t, err)
	_, stored, err := model.ParseCallTree(tree)
	must(w.t, err)
	if err := tool.Check(stored, conn); err != nil {
		return respond.Result{}, err
	}
	request, err := tool.Build(stored)
	must(w.t, err)
	if g, ok := tool.(connector.Guarded); ok {
		read, err := g.Guard(stored, conn)
		must(w.t, err)
		must(w.t, connector.CheckGuard(read))
		reply, err := w.mint.Send(context.Background(), mint.Call{Connection: conn, CA: w.ca, Request: read, Rights: tool.Info().Rights})
		if err != nil {
			return respond.Result{}, err
		}
		if err := g.Admit(reply.Response, stored, conn); err != nil {
			return respond.Result{}, err
		}
	}
	reply, err := w.mint.Send(context.Background(), mint.Call{Connection: conn, CA: w.ca, Request: request, Rights: tool.Info().Rights})
	if err != nil {
		return respond.Result{}, err
	}
	return respond.Process(tool, respond.Answer{Response: reply.Response, RetryAfterS: reply.RetryAfterS, Echoed: reply.Echoed, Effect: stored}, w.vault.Known())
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

func quoted(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

var _ = http.StatusOK

// httpClient trusts the fake's certificate.
func (w *world) httpClient() *http.Client {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(w.ca)
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
}
