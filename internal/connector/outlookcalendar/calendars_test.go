package outlookcalendar

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/graph"
	"github.com/Vasant18/whimsey/internal/model"
)

// literals are every fixed segment a request of this connector may hold.
var literals = []string{"v1.0", "me", "users", "calendars", "calendarView", "events"}

func clone(e model.Effect) model.Effect {
	e.Fields = map[string]any{}
	return e
}

func TestOnlyListedCalendars(t *testing.T) {
	hostile := []string{
		other, strings.ToUpper(mine), mine + " ", " " + mine, mine[:len(mine)-1], "calendar", "Calendar", "primary", "", "*",
		mine + "/..", "../" + mine, "users/x/calendars/y", me, "a%2fb",
	}
	for name, c := range map[string]connector.Connection{"delegated": conn(), "application": application()} {
		for _, tool := range names {
			good := rendered(t, tool, sample[tool], c)
			r := built(t, good, c)
			for i, s := range r.Path {
				switch {
				case s.Literal() && !slices.Contains(literals, s.Text()):
					t.Errorf("%s %s: the segment %q", name, tool, s.Text())
				case !s.Literal() && i == 2 && c.Mailbox != me:
					t.Errorf("%s %s: %q is named where a user is", name, tool, s.Text())
				}
			}
			path := wire(r)
			if (name == "delegated") != strings.Contains(path, "/v1.0/me/") || (name == "application") != strings.Contains(path, "/v1.0/users/{support@acme.example}/") {
				t.Errorf("%s %s: %s", name, tool, path)
			}
			for _, bad := range hostile {
				if _, err := render(t, tool, with(sample[tool], "calendar", bad), c); code(err) != model.CodeBoundViolation {
					t.Errorf("%s %s: calendar %q: %v", name, tool, bad, err)
				}
				// A calendar of another's, set in an effect after approval, is not built.
				changed := clone(good)
				for k, v := range good.Fields {
					changed.Fields[k] = v
				}
				changed.Fields["calendar"] = bad
				if tools(t, c)[tool].Check(changed, c) == nil {
					t.Errorf("%s %s: an effect for %q passed the check", name, tool, bad)
				}
				// Build takes an ID of the right form; the list is what Check holds it to.
				if r, err := tools(t, c)[tool].Build(changed); err == nil && !graph.ValidContainer(bad) {
					t.Errorf("%s %s: %q built %s", name, tool, bad, wire(r))
				}
			}
		}
	}
	// The second calendar of the list is as good as the first, and a list is
	// held to the calendars of the connection when it runs.
	rendered(t, "list_events", with(sample["list_events"], "calendar", team), conn())
	only := conn()
	only.Bounds.Calendars = []string{team}
	for _, tool := range names {
		e := rendered(t, tool, with(sample[tool], "calendar", team), conn())
		if err := tools(t, only)[tool].Check(e, only); err != nil {
			t.Errorf("%s: %v", tool, err)
		}
		e = rendered(t, tool, sample[tool], conn())
		if tools(t, only)[tool].Check(e, only) == nil {
			t.Errorf("%s: a calendar the connection no longer lists passed", tool)
		}
	}
	// No argument names a user, a tenant or a path.
	for _, tool := range names {
		for _, key := range []string{"user", "mailbox", "userId", "tenant", "url", "path", "host", "calendarId"} {
			if _, err := render(t, tool, with(sample[tool], key, me), conn()); err == nil {
				t.Errorf("%s takes %s", tool, key)
			}
		}
	}
}

func TestAnEventOfAnotherCalendarIsNotShown(t *testing.T) {
	event := func(calendar string) string {
		return `{"id":"` + evID + `","subject":"the merger","bodyPreview":"secret","body":{"contentType":"text","content":"secret"},` +
			`"start":{"dateTime":"2027-01-04T04:30:00.0000000","timeZone":"UTC"},"calendar":` + calendar + `}`
	}
	_, gone := answer(t, conn(), "get_event", 404, `{}`)
	for _, calendar := range []string{`{"id":"` + other + `"}`, `{"id":"` + strings.ToUpper(mine) + `"}`, `{"id":""}`, `{}`, `null`, `7`, `{"id":["` + mine + `"]}`} {
		r, err := answer(t, conn(), "get_event", 200, event(calendar))
		if code(err) != model.CodeUpstreamNotFound || r.Data != nil || strings.Contains(err.Error(), "merger") {
			t.Errorf("%s: %v %s", calendar, err, data(t, r))
		}
		if gone == nil || err.Error() != gone.Error() {
			t.Errorf("%q and %q", err, gone)
		}
	}
	r, err := answer(t, conn(), "get_event", 200, event(`{"id":"`+team+`"}`))
	if err != nil || !r.Untrusted || !strings.Contains(data(t, r), `"description":"secret"`) {
		t.Fatal(err, data(t, r))
	}
	if _, err := answer(t, conn(), "get_event", 200, `{"subject":"the merger","calendar":{"id":"`+mine+`"}}`); code(err) != model.CodeUpstreamNotFound {
		t.Errorf("an event with no ID: %v", err)
	}
}

func TestACalendarThatCannotBeEnforcedDoesNotStart(t *testing.T) {
	many := make([]string, 21)
	for i := range many {
		many[i] = "AAAA-example-calendar-id-" + strings.Repeat("x", i+1)
	}
	for name, change := range map[string]func(*connector.Connection){
		"no calendar":        func(c *connector.Connection) { c.Bounds.Calendars = nil },
		"an empty list":      func(c *connector.Connection) { c.Bounds.Calendars = []string{} },
		"a name":             func(c *connector.Connection) { c.Bounds.Calendars = []string{"Calendar"} },
		"a well-known name":  func(c *connector.Connection) { c.Bounds.Calendars = []string{"calendar"} },
		"a short name":       func(c *connector.Connection) { c.Bounds.Calendars = []string{"Support"} },
		"a path":             func(c *connector.Connection) { c.Bounds.Calendars = []string{mine + "/x"} },
		"twice":              func(c *connector.Connection) { c.Bounds.Calendars = []string{mine, mine} },
		"too many":           func(c *connector.Connection) { c.Bounds.Calendars = many },
		"read_folders":       func(c *connector.Connection) { c.Bounds.ReadFolders = []string{"AAAA-example-folder-id-inbox"} },
		"a title too long":   func(c *connector.Connection) { c.Bounds.MaxTitle = 256 },
		"a body too long":    func(c *connector.Connection) { c.Bounds.MaxBody = 65537 },
		"no recipient bound": func(c *connector.Connection) { c.Bounds.SendToDomains = nil },
		"no tenant":          func(c *connector.Connection) { c.Tenant = "" },
		"both user and box":  func(c *connector.Connection) { c.Mailbox = me },
		"neither":            func(c *connector.Connection) { c.User = "" },
		"another connector":  func(c *connector.Connection) { c.Connector = "outlook" },
	} {
		c := conn()
		change(&c)
		if _, err := New().Tools(c); err == nil {
			t.Errorf("%s: the connection started", name)
		}
	}
	for name, tool := range tools(t, conn()) {
		info := tool.Info()
		write := name == "create_event"
		if (info.Risk != model.RiskRead) != write || info.TrustedResult != write || info.Verified ||
			!slices.Equal(info.Rights, []string{map[bool]string{true: "Calendars.ReadWrite", false: "Calendars.Read"}[write]}) {
			t.Errorf("%s: %v %v %v", name, info.Risk, info.TrustedResult, info.Rights)
		}
	}
}
