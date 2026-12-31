package awss3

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

func conn() connector.Connection {
	return connector.Connection{
		Name: "reports", Version: "0123456789abcdef", Connector: "awss3", Credential: "aws-support", Mode: connector.ModeShared,
		Region: "eu-west-1", RoleARN: "arn:aws:iam::123456789012:role/whimsey-support",
		Bounds: connector.Bounds{
			S3Read:  []string{"acme-reports/daily/", "acme-reports/weekly/", "acme-logs/"},
			S3Write: []string{"acme-agent-drop/inbox/"},
		},
	}
}

var names = []string{"list_objects", "get_object", "put_object"}

// sample is arguments every tool accepts.
var sample = map[string]string{
	"list_objects": `{"bucket":"acme-reports","prefix":"daily/2026-"}`,
	"get_object":   `{"bucket":"acme-reports","key":"daily/2026-06-01/sales=eu_1.csv"}`,
	"put_object":   `{"bucket":"acme-agent-drop","key":"inbox/note.txt","text":"Two lines:\n<b>not markup</b> & done."}`,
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

func rendered(t testing.TB, name, args string) model.Effect {
	t.Helper()
	e, err := render(t, name, args, conn())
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

func reply(status int, contentType, body string) model.Response {
	return model.Response{Status: status, ContentType: contentType, Body: []byte(body)}
}
