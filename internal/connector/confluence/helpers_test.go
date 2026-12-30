package confluence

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
		Name: "confluence", Version: "0123456789abcdef", Connector: "confluence", Credential: "atlassian-svc", Mode: connector.ModeShared,
		CloudID: site,
		Bounds: connector.Bounds{
			Spaces:         map[string]string{"ENG": "1000001", "HELP": "1000002", "HR": "1000003"},
			InternalSpaces: []string{"ENG"},
		},
	}
}

func footed() connector.Connection {
	c := conn()
	c.Bounds.Footer, c.Agent = true, "triage-bot"
	return c
}

var names = []string{"list_pages", "search_pages", "get_page", "create_page", "comment_page"}

// sample is arguments every tool accepts.
var sample = map[string]string{
	"list_pages":   `{"space":"ENG","limit":5,"page_cursor":"eyJpZCI6Ij0ifQ"}`,
	"search_pages": `{"space":"HELP","words":["login","timeout"],"limit":5,"start":10}`,
	"get_page":     `{"id":"12345"}`,
	"create_page":  `{"space":"HELP","parent_id":"777","title":"Release notes","body":"Steps:\nOpen the page.\n\nIt fails @everyone [x](https://example.com/y) {panel}"}`,
	"comment_page": `{"page_id":"12345","body":"Looking into it.\n\nWill report back."}`,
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
