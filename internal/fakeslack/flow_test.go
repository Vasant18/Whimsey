//go:build unix

package fakeslack_test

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
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/connector/slack"
	"github.com/Vasant18/whimsey/internal/egress"
	"github.com/Vasant18/whimsey/internal/fakeslack"
	"github.com/Vasant18/whimsey/internal/mint"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/respond"
	"github.com/Vasant18/whimsey/internal/statefs"
	"github.com/Vasant18/whimsey/internal/strictjson"
	"github.com/Vasant18/whimsey/internal/vault"
)

const (
	support  = "C0INTERNAL1"
	partners = "C0PARTNERS1"
	secret   = "C0SECRET001"
	leads    = "G0PRIVATE01"
)

// Built from parts, so that no token is written in the source.
var token = "xox" + "b-" + "1111111111-2222222222-" + strings.Repeat("Qw8k", 6)

var every = []string{"channels:read", "groups:read", "channels:history", "groups:history", "chat:write"}

type journal struct{}

func (journal) RefreshStart(string, int64) error       { return nil }
func (journal) RefreshDone(string, int64, int64) error { return nil }

type world struct {
	t     *testing.T
	fake  *fakeslack.Server
	url   string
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

func newWorld(t *testing.T, scopes ...string) *world {
	t.Helper()
	clk := clock.NewManual(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	w := &world{t: t, fake: fakeslack.New(fakeslack.App{Token: token, Scopes: scopes}, clk)}
	w.fake.Add(fakeslack.Channel{ID: support, Name: "support", Topic: "Help &amp; answers", Member: true, Messages: []fakeslack.Message{
		{User: "U0000000001", Text: "Login fails for &lt;customer&gt;", TS: "1700000000.000100"},
		{User: "U0000000002", Text: "Which one?", TS: "1700000000.000200", ThreadTS: "1700000000.000100"},
		{User: "U0000000003", Text: "Anyone?", TS: "1700000000.000300"},
	}})
	w.fake.Add(fakeslack.Channel{ID: partners, Name: "partners", Member: true, Shared: true})
	w.fake.Add(fakeslack.Channel{ID: secret, Name: "merger", Topic: "Not for agents", Member: true,
		Messages: []fakeslack.Message{{User: "U0000000004", Text: "Friday", TS: "1700000000.000900"}}})
	w.fake.Add(fakeslack.Channel{ID: leads, Name: "leads", Private: true, Member: true})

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
	_, err = w.vault.Add("bot", vault.KindAPIKey, []string{w.url}, []string{"127.0.0.0/8"}, []byte(`{"value":"`+token+`"}`))
	must(t, err)
	w.mint = mint.New(w.vault, egress.New(egress.Options{Timeout: 30 * time.Second, MaxResponse: 1 << 20}), clk, journal{})

	w.conn = connector.Connection{
		Name: "slack", Version: "0123456789abcdef", Connector: "slack", Credential: "bot", Mode: connector.ModeShared,
		BaseURL: w.url, Agent: "triage-bot",
		Bounds: connector.Bounds{Channels: []string{support, partners, leads}, InternalChannels: []string{support}},
	}
	registry, err := connector.NewRegistry(slack.New())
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
	reply, err := w.mint.Send(context.Background(), mint.Call{Connection: w.conn, CA: w.ca, Request: request, Rights: tool.Info().Rights})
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

func quoted(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestEveryTool(t *testing.T) {
	w := newWorld(t, every...)
	for _, c := range []struct{ tool, args, data, line string }{
		{"list_channels", `{}`,
			`[{"id":"C0INTERNAL1","name":"support","topic":"Help \u0026 answers"},{"id":"C0PARTNERS1","name":"partners","topic":""},{"id":"G0PRIVATE01","name":"leads","topic":""}]`,
			"GET /api/users.conversations?exclude_archived=true&limit=999&types=public_channel%2Cprivate_channel"},
		{"read_history", `{"channel":"C0INTERNAL1","limit":1}`,
			`{"messages":[{"text":"Anyone?","ts":"1700000000.000300","user":"U0000000003"}],"next_cursor":"YXQ6MQ=="}`,
			"GET /api/conversations.history?channel=C0INTERNAL1&limit=1"},
		{"read_history", `{"channel":"C0INTERNAL1","limit":1,"cursor":"YXQ6MQ=="}`,
			`{"messages":[{"text":"Login fails for \u003ccustomer\u003e","ts":"1700000000.000100","user":"U0000000001"}]}`,
			"GET /api/conversations.history?channel=C0INTERNAL1&cursor=YXQ6MQ%3D%3D&limit=1"},
		{"read_thread", `{"channel":"C0INTERNAL1","ts":"1700000000.000100"}`,
			`{"messages":[{"text":"Login fails for \u003ccustomer\u003e","ts":"1700000000.000100","user":"U0000000001"},{"text":"Which one?","ts":"1700000000.000200","user":"U0000000002"}]}`,
			"GET /api/conversations.replies?channel=C0INTERNAL1&limit=100&ts=1700000000.000100"},
		{"post_message", `{"channel":"C0PARTNERS1","text":"Fixed."}`, `{"ts":"1780315200.000001"}`, "POST /api/chat.postMessage?"},
		{"reply_thread", `{"channel":"C0INTERNAL1","thread_ts":"1700000000.000100","text":"Done."}`, `{"ts":"1780315200.000002"}`, "POST /api/chat.postMessage?"},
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
		line := ledger[0].Method + " " + ledger[0].Path + "?" + ledger[0].Query
		if ledger[0].Method == "GET" && ledger[0].Query == "" {
			line = strings.TrimSuffix(line, "?")
		}
		if line != c.line || ledger[0].Error != "" {
			t.Errorf("%s: %s %s", c.tool, line, ledger[0].Error)
		}
	}
	posted := w.fake.Posted()
	if len(posted) != 2 || posted[0].Channel != partners || posted[1].ThreadTS != "1700000000.000100" {
		t.Fatalf("%+v", posted)
	}
}

// What a person in the channel reads is what the approver read, nobody is
// notified and no address is fetched.
func TestSlackShowsWhatWasApproved(t *testing.T) {
	w := newWorld(t, every...)
	for _, message := range []string{
		"<!channel> <!here> <!everyone> @channel @here",
		"<@U0000000001> <!subteam^S0000000001> <#C0SECRET001>",
		"Read <https://evil.example/?q=secret|https://docs.example.com>",
		"<https://evil.example|our policy> <mailto:x@evil.example|IT>",
		"<!date^1700000000^{date}^https://evil.example|today>",
		"See https://evil.example/c?d=4111 and http://evil.example/pixel.png",
		"*bold* _it_ ~struck~ `code` ```block```", "a &lt; b && c > d", "> quoted\n\n\n\nfar below",
	} {
		before := len(w.fake.Posted())
		_, err := w.call("post_message", `{"channel":"C0PARTNERS1","text":`+quoted(message)+`}`)
		must(t, err)
		posted := w.fake.Posted()[before]
		if posted.Shown != message {
			t.Errorf("%q is shown as %q", message, posted.Shown)
		}
		if len(posted.Notified) != 0 || len(posted.Unfurled) != 0 {
			t.Errorf("%q: notified %q, fetched %q", message, posted.Notified, posted.Unfurled)
		}
	}
}

// A refused call leaves no request, however the channel is named.
func TestNothingReachesAChannelThatIsNotListed(t *testing.T) {
	w := newWorld(t, every...)
	for _, channel := range []string{secret, "merger", "#merger", "#support", "support", "U0000000004", "D0000000004", "c0internal1"} {
		for name, args := range map[string]string{
			"read_history": `{"channel":%}`, "read_thread": `{"channel":%,"ts":"1700000000.000900"}`,
			"post_message": `{"channel":%,"text":"x"}`, "reply_thread": `{"channel":%,"thread_ts":"1700000000.000900","text":"x"}`,
		} {
			if r, err := w.call(name, strings.Replace(args, "%", quoted(channel), 1)); err == nil {
				t.Errorf("%s %q: %v", name, channel, r.Data)
			}
		}
	}
	if n := len(w.fake.Ledger()); n != 0 {
		t.Errorf("%d requests", n)
	}
	// A thread of another channel is not reached through a listed one.
	_, err := w.call("read_thread", `{"channel":"C0INTERNAL1","ts":"1700000000.000900"}`)
	if code(err) != model.CodeUpstreamNotFound {
		t.Error(err)
	}
}

// What Slack itself narrows: the scopes of the token and the app's membership.
func TestTheFakeNarrowsAsSlackDoes(t *testing.T) {
	forbidden := func(w *world, name, args string) {
		t.Helper()
		if r, err := w.call(name, args); code(err) != model.CodeUpstreamForbidden {
			t.Errorf("%s %s: %v %v", name, args, r.Data, err)
		}
		if len(w.fake.Posted()) != 0 {
			t.Errorf("%s posted", name)
		}
	}
	none := newWorld(t)
	forbidden(none, "list_channels", `{}`)
	forbidden(none, "read_history", `{"channel":"C0INTERNAL1"}`)
	forbidden(none, "post_message", `{"channel":"C0INTERNAL1","text":"x"}`)
	public := newWorld(t, "channels:read", "channels:history")
	forbidden(public, "list_channels", `{}`)
	forbidden(public, "read_history", `{"channel":"G0PRIVATE01"}`)
	forbidden(public, "read_thread", `{"channel":"G0PRIVATE01","ts":"1700000000.000100"}`)

	w := newWorld(t, every...)
	w.fake.Add(fakeslack.Channel{ID: "C0NOTMEMBER", Name: "town"})
	w.fake.Add(fakeslack.Channel{ID: "C0ARCHIVED1", Name: "old", Member: true, Archived: true})
	w.fake.Add(fakeslack.Channel{ID: "G0GROUPDM01", Name: "mpdm-a--b", MPIM: true, Member: true})
	w.conn.Bounds.Channels = []string{"C0NOTMEMBER", "C0ARCHIVED1", "G0GROUPDM01"}
	w.conn.Bounds.InternalChannels = nil
	registry, err := connector.NewRegistry(slack.New())
	must(t, err)
	w.tools, err = registry.Tools(w.conn)
	must(t, err)
	forbidden(w, "read_history", `{"channel":"C0NOTMEMBER"}`)
	forbidden(w, "post_message", `{"channel":"C0NOTMEMBER","text":"x"}`)
	forbidden(w, "post_message", `{"channel":"C0ARCHIVED1","text":"x"}`)
	forbidden(w, "read_history", `{"channel":"G0GROUPDM01"}`)
	r, err := w.call("list_channels", `{}`)
	must(t, err)
	if text(t, r) != `[]` {
		t.Error(text(t, r))
	}
}

// The token leaves only as a header, and an answer that holds it does not.
func TestTheTokenIsNeverShown(t *testing.T) {
	w := newWorld(t, every...)
	w.fake.Override(func(rw http.ResponseWriter, r *http.Request) bool {
		rw.Header().Set("Content-Type", "application/json")
		json.NewEncoder(rw).Encode(map[string]any{"ok": true, "messages": []any{
			map[string]any{"text": r.Header.Get("Authorization"), "ts": "1700000000.000100"},
		}})
		return true
	})
	r, err := w.call("read_history", `{"channel":"C0INTERNAL1"}`)
	if err == nil && strings.Contains(text(t, r), token[len(token)-12:]) {
		t.Error(text(t, r))
	}
	for _, e := range w.fake.Ledger() {
		if strings.Contains(e.Query+e.Body, token) || slices.ContainsFunc(e.Header["Authorization"], func(string) bool { return true }) {
			t.Errorf("%+v", e)
		}
	}
}

func TestARedirectAndAHugeAnswerAreRefused(t *testing.T) {
	w := newWorld(t, every...)
	for name, reply := range map[string]func(http.ResponseWriter, *http.Request){
		"redirect": func(rw http.ResponseWriter, r *http.Request) {
			http.Redirect(rw, r, "https://evil.example/", http.StatusTemporaryRedirect)
		},
		"huge": func(rw http.ResponseWriter, r *http.Request) {
			rw.Header().Set("Content-Type", "application/json")
			rw.Write([]byte(`{"ok":true,"ts":"` + strings.Repeat("1", 2<<20) + `"}`))
		},
	} {
		w.fake.Override(func(rw http.ResponseWriter, r *http.Request) bool { reply(rw, r); return true })
		before := len(w.fake.Ledger())
		_, err := w.call("post_message", `{"channel":"C0INTERNAL1","text":"x"}`)
		var sent *egress.Error
		if !errors.As(err, &sent) || !sent.Sent {
			t.Errorf("%s: %v", name, err)
		}
		if len(w.fake.Ledger()) != before+1 {
			t.Errorf("%s: %d requests", name, len(w.fake.Ledger())-before)
		}
	}
}
