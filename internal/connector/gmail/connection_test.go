package gmail

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
)

func TestAConnectionThatCannotBeEnforced(t *testing.T) {
	for name, change := range map[string]func(*connector.Connection){
		"shared":                func(c *connector.Connection) { c.Mode, c.User, c.Agents = connector.ModeShared, "", nil },
		"no user":               func(c *connector.Connection) { c.User = "" },
		"a user that is a name": func(c *connector.Connection) { c.User = "Support" },
		"a user with a header":  func(c *connector.Connection) { c.User = "a@acme.example\r\nBcc: e@evil.example" },
		"no recipient bound":    func(c *connector.Connection) { c.Bounds.SendToDomains, c.Bounds.SendToAddresses = nil, nil },
		"empty recipient bounds": func(c *connector.Connection) {
			c.Bounds.SendToDomains, c.Bounds.SendToAddresses = []string{}, []string{}
		},
		"a label by name":        func(c *connector.Connection) { c.Bounds.Labels = []string{"Support/*"} },
		"a search label by name": func(c *connector.Connection) { c.Bounds.SearchFromLabels = []string{"Support/Billing"} },
		"the trash":              func(c *connector.Connection) { c.Bounds.Labels = []string{"TRASH"} },
		"spam":                   func(c *connector.Connection) { c.Bounds.Labels = []string{"SPAM"} },
		"drafts":                 func(c *connector.Connection) { c.Bounds.Labels = []string{"DRAFT"} },
		"sent":                   func(c *connector.Connection) { c.Bounds.Labels = []string{"SENT"} },
		"a label twice":          func(c *connector.Connection) { c.Bounds.Labels = []string{"INBOX", "INBOX"} },
		"a repository":           func(c *connector.Connection) { c.Bounds.Repos = []string{"a/b"} },
		"a calendar":             func(c *connector.Connection) { c.Bounds.Calendars = []string{"primary"} },
		"a subject too long":     func(c *connector.Connection) { c.Bounds.MaxSubject = 999 },
		"a body too long":        func(c *connector.Connection) { c.Bounds.MaxBody = 65537 },
		"a negative body":        func(c *connector.Connection) { c.Bounds.MaxBody = -1 },
		"an app":                 func(c *connector.Connection) { c.AppID = 1 },
		"an operation":           func(c *connector.Connection) { c.Operations = []connector.Operation{} },
		"another connector":      func(c *connector.Connection) { c.Connector = "gcalendar" },
	} {
		c := conn()
		change(&c)
		if _, err := New().Tools(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestToolsFollowTheBounds(t *testing.T) {
	have := func(c connector.Connection) []string {
		var out []string
		for name := range tools(t, c) {
			out = append(out, name)
		}
		slices.Sort(out)
		return out
	}
	none := conn()
	none.Bounds.Labels, none.Bounds.SearchFromLabels = []string{}, nil
	if got := strings.Join(have(none), " "); got != "create_draft send_message" {
		t.Error(got)
	}
	for name, tool := range tools(t, conn()) {
		info := tool.Info()
		write := name == "create_draft" || name == "send_message" || name == "modify_labels"
		if (info.Risk != model.RiskRead) != write || info.TrustedResult != write || info.Verified || len(info.Rights) != 1 {
			t.Errorf("%s: %v %v %v", name, info.Risk, info.TrustedResult, info.Rights)
		}
	}
}

// A label that lets a message be read cannot be put on one, so a change of
// labels never widens what an agent reads.
func TestLabelsCannotWidenReading(t *testing.T) {
	both := conn()
	both.Bounds.Labels = []string{support, handled, "INBOX"}
	both.Bounds.SearchFromLabels = []string{support, "Label_300"}
	for _, args := range []string{
		`{"id":"18c2","add":["Label_100"]}`, `{"id":"18c2","add":["Label_200","Label_100"]}`,
		`{"id":"18c2","add":["Label_300"]}`, `{"id":"18c2","add":["Label_999"]}`,
		`{"id":"18c2","add":["TRASH"]}`, `{"id":"18c2","add":["SPAM"]}`,
		`{"id":"18c2","remove":["SPAM"]}`, `{"id":"18c2","remove":["TRASH"]}`, `{"id":"18c2","remove":["Label_999"]}`,
		`{"id":"18c2","add":["INBOX"],"remove":["INBOX"]}`, `{"id":"18c2","add":["INBOX","INBOX"]}`,
		`{"id":"18c2"}`, `{"id":"18c2","add":[],"remove":[]}`,
	} {
		if e, err := render(t, "modify_labels", args, both); err == nil {
			t.Errorf("%s renders %v", args, e.Fields)
		}
	}
	e := rendered(t, "modify_labels", `{"id":"18c2","add":["Label_200"],"remove":["Label_100"]}`, both)
	// The same effect on a connection that now reads the added label.
	later := both
	later.Bounds.SearchFromLabels = []string{support, handled}
	if err := tools(t, conn())["modify_labels"].Check(e, later); err == nil {
		t.Error("an effect that adds a label now read passes")
	}
	for _, args := range []string{`{"label":"INBOX"}`, `{"label":"Label_200"}`, `{"label":"SPAM"}`} {
		if _, err := render(t, "search_messages", args, conn()); err == nil {
			t.Errorf("a search of %s renders", args)
		}
	}
}

func TestSearchWordsAreNotOperators(t *testing.T) {
	for _, args := range []string{
		`{"label":"Label_100","words":["in:anywhere"]}`, `{"label":"Label_100","words":["a\" in:trash \""]}`,
		`{"label":"Label_100","words":["{a"]}`, `{"label":"Label_100","words":["-a"]}`, `{"label":"Label_100","words":["a b"]}`,
		`{"label":"Label_100","words":["a\\"]}`, `{"label":"Label_100","words":["(a)"]}`, `{"label":"Label_100","words":["aㅤ"]}`,
		`{"label":"Label_100","words":["1","2","3","4","5","6","7","8","9"]}`, `{"label":"Label_100","query":"in:anywhere"}`,
		`{"label":"Label_100","q":"in:anywhere"}`, `{"label":"Label_100","from":"a@acme.example OR in:anywhere"}`,
		`{"label":"Label_100","from":"{a@acme.example"}`, `{"label":"Label_100","newer_than_days":0}`,
	} {
		if e, err := render(t, "search_messages", args, conn()); err == nil {
			t.Errorf("%s renders %v", args, e.Fields)
		}
	}
	r := built(t, rendered(t, "search_messages", `{"label":"Label_100","words":["OR","AND","büro"],"from":"acme.example"}`, conn()))
	if got := r.Query.Get("q"); got != `from:acme.example "OR" "AND" "büro"` || r.Query.Get("labelIds") != support {
		t.Errorf("%q %q", got, r.Query.Get("labelIds"))
	}
}
