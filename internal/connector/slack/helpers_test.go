package slack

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

const (
	inside  = "C0INTERNAL1"
	outside = "C0PARTNERS1"
	private = "G0PRIVATE01"
)

func conn() connector.Connection {
	return connector.Connection{
		Name: "slack", Version: "0123456789abcdef", Connector: "slack", Credential: "bot", Mode: connector.ModeShared,
		Bounds: connector.Bounds{Channels: []string{inside, outside, private}, InternalChannels: []string{inside}},
	}
}

func footed() connector.Connection {
	c := conn()
	c.Bounds.Footer, c.Agent = true, "triage-bot"
	return c
}

var names = []string{"list_channels", "read_history", "read_thread", "post_message", "reply_thread"}

// sample is arguments every tool accepts.
var sample = map[string]string{
	"list_channels": `{}`,
	"read_history":  `{"channel":"C0INTERNAL1","limit":5,"cursor":"bmV4dF90czox"}`,
	"read_thread":   `{"channel":"C0PARTNERS1","ts":"1700000000.000100","cursor":"bmV4dF90czox"}`,
	"post_message":  `{"channel":"C0PARTNERS1","text":"Fix is out <!channel> & <https://example.com/?a=1|docs>"}`,
	"reply_thread":  `{"channel":"C0INTERNAL1","thread_ts":"1700000000.000100","text":"Looking into it."}`,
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

// withChannel is the arguments with another channel.
func withChannel(args, channel string) string {
	var m map[string]any
	if err := json.Unmarshal([]byte(args), &m); err != nil {
		panic(err)
	}
	m["channel"] = channel
	b, _ := json.Marshal(m)
	return string(b)
}
