package gmail

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/mail"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
)

const (
	me       = "support@acme.example"
	support  = "Label_100"
	handled  = "Label_200"
	message1 = "18c2f0a1b2c3d4e5"
)

func conn() connector.Connection {
	return connector.Connection{
		Name: "gmail-support", Version: "0123456789abcdef", Connector: "gmail", Credential: "google",
		Mode: connector.ModeUser, User: me, Agents: []string{"support-agent"},
		Bounds: connector.Bounds{
			InternalDomains: []string{"acme.example"}, SendToDomains: []string{"acme.example", "customer.example"},
			SendToAddresses: []string{"ceo@partner.example"}, MaxRecipients: new(4),
			Labels: []string{support, handled, "INBOX", "UNREAD"}, SearchFromLabels: []string{support},
		},
	}
}

func footed() connector.Connection {
	c := conn()
	c.Bounds.Footer, c.Agent = true, "support-agent"
	return c
}

var names = []string{"search_messages", "get_message", "create_draft", "send_message", "modify_labels"}

// sample is arguments every tool accepts.
var sample = map[string]string{
	"search_messages": `{"label":"Label_100","words":["refund","order-7"],"from":"pat@customer.example","newer_than_days":7,"page_cursor":"0917"}`,
	"get_message":     `{"id":"18c2f0a1b2c3d4e5"}`,
	"create_draft":    `{"to":["pat@customer.example"],"subject":"Your refund","body":"Hello Pat,\nit is on its way."}`,
	"send_message":    `{"to":["Pat@Customer.EXAMPLE"],"cc":["lee@acme.example"],"bcc":["ceo@partner.example"],"subject":"Your refund","body":"Hello Pat,\nit is on its way."}`,
	"modify_labels":   `{"id":"18c2f0a1b2c3d4e5","add":["Label_200"],"remove":["UNREAD","Label_100"]}`,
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

// message is a request's MIME message, or nil if it carries none.
func message(t testing.TB, r model.Request) []byte {
	t.Helper()
	var body struct {
		Raw     string `json:"raw"`
		Message struct {
			Raw string `json:"raw"`
		} `json:"message"`
	}
	if len(r.Body) == 0 {
		return nil
	}
	if err := json.Unmarshal(r.Body, &body); err != nil {
		t.Fatal(err)
	}
	if body.Raw == "" {
		body.Raw = body.Message.Raw
	}
	if body.Raw == "" {
		return nil
	}
	out, err := base64.URLEncoding.DecodeString(body.Raw)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// mailed is what a mail program reads of a message.
type mailed struct {
	header        mail.Header
	from, subject string
	to, cc, bcc   []string
	body          string
}

func parsed(t testing.TB, raw []byte) mailed {
	t.Helper()
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("%v in %q", err, raw)
	}
	list := func(name string) []string {
		if m.Header.Get(name) == "" {
			return nil
		}
		parsed, err := m.Header.AddressList(name)
		if err != nil {
			t.Fatalf("%s: %v in %q", name, err, raw)
		}
		var out []string
		for _, a := range parsed {
			if a.Name != "" {
				t.Fatalf("%s: a display name %q", name, a.Name)
			}
			out = append(out, a.Address)
		}
		return out
	}
	subject, err := new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject"))
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := io.ReadAll(m.Body)
	if err != nil {
		t.Fatal(err)
	}
	body, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(string(encoded), "\r\n", ""))
	if err != nil {
		t.Fatal(err)
	}
	return mailed{
		header: m.Header, from: m.Header.Get("From"), subject: subject,
		to: list("To"), cc: list("Cc"), bcc: list("Bcc"), body: string(body),
	}
}

// wire writes a request out as text, the message it carries decoded.
func wire(t testing.TB, r model.Request) string {
	t.Helper()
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
	b.WriteString("read only: " + map[bool]string{true: "true", false: "false"}[r.ReadOnly] + "\n\n")
	b.Write(r.Body)
	b.WriteString("\n")
	if raw := message(t, r); raw != nil {
		b.WriteString("\nmessage:\n" + strings.ReplaceAll(string(raw), "\r\n", "\\r\\n\n"))
		b.WriteString("\ntext:\n" + strings.ReplaceAll(parsed(t, raw).body, "\r\n", "\\r\\n\n") + "\n")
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
