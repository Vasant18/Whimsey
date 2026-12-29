package github

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
)

func conn() connector.Connection {
	return connector.Connection{
		Name: "github", Version: "0123456789abcdef", Connector: "github", Credential: "app", Mode: connector.ModeShared,
		AppID: 123456, InstallationID: 7654321,
		Bounds: connector.Bounds{
			Repos:          []string{"acme/support", "acme/docs"},
			PermissionsMax: map[string]string{"issues": "write", "contents": "read", "pull_requests": "write"},
			InternalRepos:  []string{"acme/support"},
		},
	}
}

func footed() connector.Connection {
	c := conn()
	c.Bounds.Footer, c.Agent = true, "triage-bot"
	return c
}

var names = []string{"get_file", "list_issues", "get_issue", "create_issue", "comment_issue", "get_pull_request", "create_pull_request"}

// sample is arguments every tool accepts.
var sample = map[string]string{
	"get_file":            `{"repo":"acme/support","path":"docs/read me.md","ref":"main"}`,
	"list_issues":         `{"repo":"acme/support","state":"all","page":2}`,
	"get_issue":           `{"repo":"acme/support","number":7}`,
	"create_issue":        `{"repo":"acme/docs","title":"Login fails","body":"Steps:\n1. open the page"}`,
	"comment_issue":       `{"repo":"acme/docs","number":7,"body":"Looking into it."}`,
	"get_pull_request":    `{"repo":"acme/support","number":9}`,
	"create_pull_request": `{"repo":"acme/docs","title":"Fix login","body":"See #7","head":"fix/login","base":"main"}`,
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
