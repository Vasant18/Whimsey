package gcalendar

import (
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
)

const (
	me   = "support@acme.example"
	team = "c_team@group.calendar.google.com"
)

func conn() connector.Connection {
	return connector.Connection{
		Name: "calendar", Version: "0123456789abcdef", Connector: "gcalendar", Credential: "google",
		Mode: connector.ModeUser, User: me, Agents: []string{"support-agent"},
		Bounds: connector.Bounds{
			InternalDomains: []string{"acme.example"}, SendToDomains: []string{"acme.example", "customer.example"},
			MaxRecipients: new(3), Calendars: []string{"primary", team, me},
		},
	}
}

func footed() connector.Connection {
	c := conn()
	c.Bounds.Footer, c.Agent = true, "support-agent"
	return c
}

var names = []string{"list_events", "get_event", "create_event"}

var sample = map[string]string{
	"list_events": `{"calendar":"primary","from":"2027-01-04T00:00:00+05:30","to":"2027-01-11T00:00:00+05:30","page_cursor":"abc"}`,
	"get_event":   `{"calendar":"c_team@group.calendar.google.com","id":"ev1_20270104T093000Z"}`,
	"create_event": `{"calendar":"primary","title":"Refund call","start":"2027-01-04T10:00:00+05:30","end":"2027-01-04T10:30:00+05:30",` +
		`"description":"Agenda:\nrefund for order 7","location":"Room 2","attendees":["Pat@CUSTOMER.example","lee@acme.example"],"notify":true}`,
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
	b.WriteString("read only: " + map[bool]string{true: "true", false: "false"}[r.ReadOnly] + "\n\n")
	b.Write(r.Body)
	return b.String() + "\n"
}

// inserted is all that events.insert may be given.
type inserted struct {
	Summary     string            `json:"summary"`
	Description string            `json:"description"`
	Location    string            `json:"location"`
	Start       map[string]string `json:"start"`
	End         map[string]string `json:"end"`
	Attendees   []struct {
		Email string `json:"email"`
	} `json:"attendees"`
	GuestsCanInviteOthers *bool `json:"guestsCanInviteOthers"`
	GuestsCanModify       *bool `json:"guestsCanModify"`
	AnyoneCanAddSelf      *bool `json:"anyoneCanAddSelf"`
}

func body(t testing.TB, r model.Request) inserted {
	t.Helper()
	d := json.NewDecoder(strings.NewReader(string(r.Body)))
	d.DisallowUnknownFields()
	var out inserted
	if err := d.Decode(&out); err != nil {
		t.Fatalf("%v in %s", err, r.Body)
	}
	return out
}

func code(err error) model.Code {
	var e *model.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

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
