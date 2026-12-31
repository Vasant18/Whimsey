package cloudflare

import (
	"bytes"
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
)

var (
	comID = strings.Repeat("0123456789abcdef", 2)
	orgID = strings.Repeat("fedcba9876543210", 2)
)

func conn() connector.Connection {
	return connector.Connection{
		Name: "dns", Version: "0123456789abcdef", Connector: "cloudflare", Credential: "cloudflare-dns-read", Mode: connector.ModeShared,
		Bounds: connector.Bounds{Zones: []string{"example.com=" + comID, "example.org=" + orgID}},
	}
}

var names = []string{"list_records", "purge_urls", "purge_everything"}

// sample is arguments every tool accepts.
var sample = map[string]string{
	"list_records":     `{"zone":"example.com","name":"www","type":"A"}`,
	"purge_urls":       `{"zone":"example.com","host":"www","paths":["css/site.css","blog/"]}`,
	"purge_everything": `{"zone":"example.com"}`,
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
	b.WriteString("read only: ")
	if r.ReadOnly {
		b.WriteString("true")
	} else {
		b.WriteString("false")
	}
	b.WriteString("\n\n")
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

const jsonAnswer = "application/json; charset=UTF-8"

func reply(status int, body string) model.Response {
	return model.Response{Status: status, ContentType: jsonAnswer, Body: []byte(body)}
}

// processed is what an agent would get for an answer to a call.
func processed(t testing.TB, e model.Effect, r model.Response) (respond.Result, error) {
	t.Helper()
	known := scan.New()
	known.Open()
	return respond.Process(tools(t, conn())[e.Tool], respond.Answer{Response: r, Effect: e}, known)
}

// envelope is an answer of Cloudflare's shape around a result.
func envelope(success bool, result string) string {
	if success {
		return `{"success":true,"errors":[],"messages":[],"result":` + result + `}`
	}
	return `{"success":false,"errors":[{"code":10000,"message":"provider words"}],"messages":[],"result":` + result + `}`
}
