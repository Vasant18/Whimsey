package outlook

import (
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/respond"
	"github.com/Vasant18/whimsey/internal/scan"
	"github.com/Vasant18/whimsey/internal/strictjson"
)

const (
	me      = "support@acme.example"
	tenant  = "00000000-0000-4000-8000-000000000001"
	inbox   = "AAAA-example-folder-id-inbox"
	handled = "AAAA-example-folder-id-done"
	other   = "AAAA-example-folder-id-secret"
	msgID   = "AAMkAGI2example_message-id="
)

// conn is a connection of one person.
func conn() connector.Connection {
	return connector.Connection{
		Name: "ms-support", Version: "0123456789abcdef", Connector: "outlook", Credential: "ms",
		Mode: connector.ModeUser, User: me, Agents: []string{"support-agent"}, Tenant: tenant,
		Bounds: connector.Bounds{
			InternalDomains: []string{"acme.example"}, SendToDomains: []string{"acme.example", "customer.example"},
			SendToAddresses: []string{"ceo@partner.example"}, MaxRecipients: new(4),
			ReadFolders: []string{inbox, handled},
		},
	}
}

// application is a connection of an application on one mailbox.
func application() connector.Connection {
	c := conn()
	c.Mode, c.User, c.Agents, c.Mailbox = connector.ModeShared, "", nil, me
	return c
}

func footed() connector.Connection {
	c := conn()
	c.Bounds.Footer, c.Agent = true, "support-agent"
	return c
}

var names = []string{"list_messages", "get_message", "create_draft", "send_message"}

// sample is arguments every tool accepts.
var sample = map[string]string{
	"list_messages": `{"folder":"` + inbox + `","from":"Pat@Customer.EXAMPLE","received_after":"2027-01-04T10:00:00+05:30","received_before":"2027-01-06T00:00:00Z","limit":7}`,
	"get_message":   `{"id":"` + msgID + `"}`,
	"create_draft":  `{"to":["pat@customer.example"],"subject":"Your refund","body":"Hello Pat,\nit is on its way."}`,
	"send_message":  `{"to":["Pat@Customer.EXAMPLE"],"cc":["lee@acme.example"],"bcc":["ceo@partner.example"],"subject":"Your refund","body":"Hello Pat,\nit is on its way."}`,
}

func tools(t testing.TB, c connector.Connection) map[string]connector.Tool {
	t.Helper()
	registry, err := connector.NewRegistry(New())
	if err != nil {
		t.Fatal(err)
	}
	all, err := registry.Tools(c)
	if err != nil {
		t.Fatal(err)
	}
	return all
}

func render(t testing.TB, name, args string, c connector.Connection) (model.Effect, error) {
	t.Helper()
	tool := tools(t, c)[name]
	if tool == nil {
		t.Fatalf("no tool %s", name)
	}
	value, err := tool.Info().Args.Parse([]byte(args), 1<<20)
	if err != nil {
		return model.Effect{}, err
	}
	return tool.Render(value, c)
}

func rendered(t testing.TB, name, args string, c connector.Connection) model.Effect {
	t.Helper()
	e, err := render(t, name, args, c)
	if err != nil {
		t.Fatalf("%s %s: %v", name, args, err)
	}
	return e
}

func built(t testing.TB, e model.Effect, c connector.Connection) model.Request {
	t.Helper()
	r, err := tools(t, c)[e.Tool].Build(e)
	if err != nil {
		t.Fatalf("%s: %v", e.Tool, err)
	}
	if err := r.Check(); err != nil {
		t.Fatalf("%s: %v", e.Tool, err)
	}
	return r
}

// wire writes a request out as text.
func wire(r model.Request) string {
	var b strings.Builder
	b.WriteString(r.Method + " ")
	for _, s := range r.Path {
		b.WriteString("/")
		if s.Literal() {
			b.WriteString(s.Text())
		} else {
			b.WriteString("{" + url.PathEscape(s.Text()) + "}")
		}
	}
	var keys []string
	for k := range r.Query {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for i, k := range keys {
		b.WriteString(map[bool]string{true: "?", false: "&"}[i == 0] + k + "=" + strings.Join(r.Query[k], ","))
	}
	b.WriteString("\n")
	var header []string
	for k, v := range r.Header {
		header = append(header, k+": "+v)
	}
	slices.Sort(header)
	b.WriteString(strings.Join(header, "\n") + "\n")
	b.WriteString("read only: " + map[bool]string{true: "true", false: "false"}[r.ReadOnly] + "\n\n")
	if len(r.Body) > 0 {
		var pretty any
		if err := json.Unmarshal(r.Body, &pretty); err == nil {
			indented, _ := json.MarshalIndent(pretty, "", "  ")
			b.Write(indented)
		} else {
			b.Write(r.Body)
		}
		b.WriteString("\n")
	}
	return b.String()
}

func code(err error) model.Code {
	var e *model.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// with is the arguments with one of them replaced, or removed if v is nil.
func with(args, key string, v any) string {
	var m map[string]any
	if err := json.Unmarshal([]byte(args), &m); err != nil {
		panic(err)
	}
	if v == nil {
		delete(m, key)
	} else {
		m[key] = v
	}
	b, _ := json.Marshal(m)
	return string(b)
}

func opened() *scan.Set {
	s := scan.New()
	s.Open()
	return s
}

func answer(t testing.TB, c connector.Connection, tool string, status int, body string) (respond.Result, error) {
	t.Helper()
	return respond.Process(tools(t, c)[tool], respond.Answer{
		Response: model.Response{Status: status, ContentType: "application/json; charset=utf-8", Body: []byte(body)},
	}, opened())
}

func data(t testing.TB, r respond.Result) string {
	t.Helper()
	b, err := strictjson.CanonicalAnswer(r.Data)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func notes(r respond.Result) string { return strings.Join(r.Notes, "; ") }
