package jira

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
)

const site = "0e1f2a3b-4c5d-4e6f-8a9b-0c1d2e3f4a5b"

func conn() connector.Connection {
	return connector.Connection{
		Name: "jira", Version: "0123456789abcdef", Connector: "jira", Credential: "atlassian-svc", Mode: connector.ModeShared,
		CloudID: site,
		Bounds: connector.Bounds{
			Projects: []string{"SUP", "DOCS", "OPS"}, InternalProjects: []string{"DOCS"},
			IssueTypes: []string{"Task", "Bug"},
		},
	}
}

func footed() connector.Connection {
	c := conn()
	c.Bounds.Footer, c.Agent = true, "triage-bot"
	return c
}

var names = []string{"search_issues", "get_issue", "create_issue", "comment_issue"}

// sample is arguments every tool accepts.
var sample = map[string]string{
	"search_issues": `{"project":"SUP","words":["login","timeout"],"issue_type":"Bug","updated_after_days":7,"limit":5,"page_cursor":"Cg9hYmM_-="}`,
	"get_issue":     `{"key":"SUP-12","max_comments":3}`,
	"create_issue":  `{"project":"DOCS","issue_type":"Task","summary":"Fix the login page","description":"Steps:\nOpen the page.\n\nIt fails @everyone [x](https://example.com/y) {panel}"}`,
	"comment_issue": `{"key":"SUP-12","body":"Looking into it.\n\nWill report back."}`,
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
	tool := tools(t, conn())[name]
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

func built(t testing.TB, e model.Effect) model.Request {
	t.Helper()
	r, err := tools(t, conn())[e.Tool].Build(e)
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
	if q := r.Query.Encode(); q != "" {
		b.WriteString("?" + q)
	}
	b.WriteString("\n")
	var header []string
	for k, v := range r.Header {
		header = append(header, k+": "+v)
	}
	slices.Sort(header)
	b.WriteString(strings.Join(header, "\n") + "\n")
	fmt.Fprintf(&b, "read only: %v\n\n", r.ReadOnly)
	b.Write(bytes.TrimSpace(r.Body))
	return b.String() + "\n"
}

func code(err error) model.Code {
	var e *model.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// with is the arguments with one key set; a nil value removes it.
func with(args, key string, value any) string {
	var m map[string]any
	if err := json.Unmarshal([]byte(args), &m); err != nil {
		panic(err)
	}
	if value == nil {
		delete(m, key)
	} else {
		m[key] = value
	}
	b, _ := json.Marshal(m)
	return string(b)
}

// reply is a 200 answer with a JSON body.
func reply(status int, body string) model.Response {
	return model.Response{Status: status, ContentType: "application/json;charset=UTF-8", Body: []byte(body)}
}
