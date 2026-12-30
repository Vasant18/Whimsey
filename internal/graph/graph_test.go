package graph

import (
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/schema"
)

const (
	user   = "support@acme.example"
	tenant = "00000000-0000-4000-8000-000000000001"
	folder = "AAAA-example-folder-id-inbox"
)

func person() connector.Connection {
	return connector.Connection{
		Name: "ms", Version: "0123456789abcdef", Connector: "probe", Credential: "ms", Mode: connector.ModeUser, User: user, Tenant: tenant,
		Bounds: connector.Bounds{SendToDomains: []string{"acme.example"}, ReadFolders: []string{folder}},
	}
}

func application() connector.Connection {
	c := person()
	c.Mode, c.User, c.Mailbox = connector.ModeShared, "", user
	return c
}

// probe is a connector of one read that puts what it is given in the path and
// the query.
func probe() connector.Connector {
	read := &Kind{
		Name: "read", Right: "Mail.Read", Risk: model.RiskRead,
		Description: "read",
		Args:        map[string]*schema.Schema{"id": Text("an id", 512)},
		Required:    []string{"id"}, Effect: []string{"id"}, Result: []string{"id"},
		Render: func(args schema.Value, _ Call, f map[string]any) (bool, error) {
			id, _ := args.Get("id").Text()
			if !ValidID(id) {
				return false, Bound("id", "not an id")
			}
			f["id"] = id
			return false, nil
		},
		Valid: func(key string, v any) bool { s, _ := v.(string); return key == "id" && ValidID(s) },
		Request: func(f Fields) (model.Request, error) {
			return Get(f.Text("mailbox"), url.Values{"q": {f.Text("id")}}, nil, model.Lit("things"), model.Arg(f.Text("id"))), nil
		},
		Filter: func(model.Response, Settings) (connector.Result, bool) { return connector.Result{}, false },
	}
	return New("probe", 1, []string{"send_to_domains", "read_folders"}, func(*Settings) error { return nil }, []*Kind{read})
}

func probeTool(t *testing.T, c connector.Connection) connector.Tool {
	t.Helper()
	tools, err := probe().Tools(c)
	if err != nil || len(tools) != 1 {
		t.Fatal(err)
	}
	return tools[0]
}

func render(t *testing.T, c connector.Connection, id string) (model.Effect, error) {
	t.Helper()
	tl := probeTool(t, c)
	value, err := tl.Info().Args.Parse([]byte(`{"id":"`+id+`"}`), 1<<10)
	if err != nil {
		return model.Effect{}, err
	}
	return tl.Render(value, c)
}

// The path of every request names the mailbox of the connection and nothing
// else, and the request holds only what the effect shows.
func TestRequestHasNothingUnseen(t *testing.T) {
	for name, c := range map[string]connector.Connection{"person": person(), "application": application()} {
		e, err := render(t, c, "abc-123")
		if err != nil {
			t.Fatal(err)
		}
		r, err := probeTool(t, c).Build(e)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"v1.0", "me", "things", "abc-123"}
		if name == "application" {
			want = []string{"v1.0", "users", user, "things", "abc-123"}
		}
		var got []string
		for _, s := range r.Path {
			got = append(got, s.Text())
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: the path is %v", name, got)
		}
		for _, other := range []string{"kim@acme.example", "users/x", "", "ME", "a b", "x@evil.example/y"} {
			if other == user && name == "application" {
				continue
			}
			changed := e
			changed.Fields = map[string]any{"id": "abc-123", "mailbox": other}
			if r, err := probeTool(t, c).Build(changed); err == nil && (other != "kim@acme.example" || !slices.ContainsFunc(r.Path, func(s model.Segment) bool { return !s.Literal() && s.Text() == other })) {
				t.Errorf("%s: %q built", name, other)
			}
			if probeTool(t, c).Check(changed, c) == nil {
				t.Errorf("%s: an effect for %q passed the check", name, other)
			}
		}
		for _, fields := range []map[string]any{
			{"id": "abc"}, {"mailbox": e.Fields["mailbox"]}, {"id": "abc", "mailbox": e.Fields["mailbox"], "x": "y"}, {"id": 7, "mailbox": e.Fields["mailbox"]},
		} {
			bad := e
			bad.Fields = fields
			if _, err := probeTool(t, c).Build(bad); err == nil {
				t.Errorf("%s: built from %v", name, fields)
			}
		}
	}
}

func TestAConnectionIsReadByTheRulesEveryOneFollows(t *testing.T) {
	change := func(from func() connector.Connection, f func(*connector.Connection)) connector.Connection {
		c := from()
		f(&c)
		return c
	}
	for name, c := range map[string]connector.Connection{
		"both":              change(person, func(c *connector.Connection) { c.Mailbox = user }),
		"neither":           change(person, func(c *connector.Connection) { c.User = "" }),
		"app with a user":   change(application, func(c *connector.Connection) { c.User = user }),
		"person with a box": change(person, func(c *connector.Connection) { c.User, c.Mailbox = "", user }),
		"no tenant":         change(person, func(c *connector.Connection) { c.Tenant = "" }),
		"another connector": change(person, func(c *connector.Connection) { c.Connector = "x" }),
		"a document":        change(person, func(c *connector.Connection) { c.Document = "x" }),
		"an app":            change(person, func(c *connector.Connection) { c.AppID = 1 }),
		"a bound not meant": change(person, func(c *connector.Connection) { c.Bounds.Labels = []string{"x"} }),
		"a name":            change(person, func(c *connector.Connection) { c.Bounds.ReadFolders = []string{"inbox"} }),
		"twice":             change(person, func(c *connector.Connection) { c.Bounds.ReadFolders = []string{folder, folder} }),
		"no recipient":      change(person, func(c *connector.Connection) { c.Bounds.SendToDomains = nil }),
		"a long subject":    change(person, func(c *connector.Connection) { c.Bounds.MaxSubject = 256 }),
		"a long body":       change(person, func(c *connector.Connection) { c.Bounds.MaxBody = MostBody + 1 }),
		"not an address":    change(person, func(c *connector.Connection) { c.User = "support" }),
	} {
		if _, err := probe().Tools(c); err == nil {
			t.Errorf("%s: read", name)
		}
	}
	if _, err := probe().Tools(person()); err != nil {
		t.Error(err)
	}
	if _, err := probe().Tools(application()); err != nil {
		t.Error(err)
	}
}

func TestWhatIsAnID(t *testing.T) {
	for _, s := range []string{"a", "AAMk_x-y=", strings.Repeat("a", 512)} {
		if !ValidID(s) {
			t.Errorf("%q", s)
		}
	}
	for _, s := range []string{"", "a/b", "a b", "a.b", "a%2f", "a?b", "a\x00", "a\n", "é", strings.Repeat("a", 513), "a'b", "a;b", ".."} {
		if ValidID(s) {
			t.Errorf("%q", s)
		}
	}
	for _, s := range []string{"inbox", "Inbox", "DRAFTS", "calendar", "primary", "short-id", "AAAA-example-fold", strings.Repeat("a", 15)} {
		if s != "AAAA-example-fold" && ValidContainer(s) {
			t.Errorf("%q is a container", s)
		}
	}
	for _, name := range wellKnown {
		if ValidContainer(name) || ValidContainer(strings.ToUpper(name)) {
			t.Errorf("the name %q is a container", name)
		}
	}
	if !ValidContainer("AAAA-example-fold") || !ValidContainer(folder) {
		t.Error("a long ID is refused")
	}
}

func TestMoments(t *testing.T) {
	at, ok := Moment("2027-01-04T10:00:00+05:30")
	if !ok || Stamp(at) != "2027-01-04T04:30:00Z" || !Stamped("2027-01-04T04:30:00Z") || Stamped("2027-01-04T10:00:00+05:30") {
		t.Error(at, ok)
	}
	for _, bad := range []string{"", "2027-01-04", "2027-01-04T10:00:00", "2027-01-04T10:00:00.5Z", "2027-01-04t10:00:00z", "1969-12-31T23:59:59Z",
		"2201-01-01T00:00:00Z", "2027-02-30T00:00:00Z", "2027-01-04T10:00:00+15:00", "2027-01-04T10:00:00Z\n", " 2027-01-04T10:00:00Z"} {
		if _, ok := Moment(bad); ok {
			t.Errorf("%q", bad)
		}
	}
}

func FuzzMoment(f *testing.F) {
	for _, s := range []string{"2027-01-04T10:00:00+05:30", "2027-01-04T10:00:00Z", "x", "2027-01-04T10:00:00.0Z", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		at, ok := Moment(s)
		if !ok {
			return
		}
		if again, ok := Moment(Stamp(at)); !ok || !again.Equal(at) || at.Location() != time.UTC {
			t.Fatalf("%q is read as %v and written as %q", s, at, Stamp(at))
		}
		if !Stamped(Stamp(at)) {
			t.Fatalf("%q", Stamp(at))
		}
	})
}

func FuzzContainer(f *testing.F) {
	for _, s := range []string{folder, "inbox", "a/b", "", "AAAA-example-folder-id-%2e%2e"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if ValidContainer(s) && (strings.ContainsAny(s, "/?#%. \x00\r\n\\") || len(s) < 16) {
			t.Fatalf("%q", s)
		}
	})
}
