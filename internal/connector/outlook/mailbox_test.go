package outlook

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
)

// literals are every fixed segment a request of this connector may hold.
var literals = []string{"v1.0", "me", "users", "mailFolders", "messages", "sendMail"}

func TestOnlyTheConnectionsMailboxIsNamed(t *testing.T) {
	hostile := []string{
		"../" + inbox, "users/evil@evil.example", "me/../users/x", "%2e%2e", "a%2fb", "a/b", "a\\b", ".", "..", "x@evil.example",
		"a b", "a;b", "a?b", "a#b", "a\x00b", "a\nb", "",
	}
	for name, c := range map[string]connector.Connection{"delegated": conn(), "application": application()} {
		for _, tool := range []string{"get_message", "list_messages"} {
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
			key := map[string]string{"get_message": "id", "list_messages": "folder"}[tool]
			for _, bad := range hostile {
				if _, err := render(t, tool, with(sample[tool], key, bad), c); err == nil {
					t.Errorf("%s %s %q was rendered", name, tool, bad)
				}
				changed := good
				changed.Fields = map[string]any{}
				for k, v := range good.Fields {
					changed.Fields[k] = v
				}
				changed.Fields[key] = bad
				if r, err := tools(t, c)[tool].Build(changed); err == nil {
					t.Errorf("%s %s: %q built %s", name, tool, bad, wire(r))
				}
			}
			// The mailbox of the effect is the connection's, now and when it runs.
			for _, other := range []string{"evil@evil.example", "users/x", "", "ME", me} {
				if (name == "application" && other == me) || (name == "delegated" && other == "me") {
					continue
				}
				changed := good
				changed.Fields = map[string]any{}
				for k, v := range good.Fields {
					changed.Fields[k] = v
				}
				changed.Fields["mailbox"] = other
				if err := tools(t, c)[tool].Check(changed, c); err == nil {
					t.Errorf("%s %s: an effect for %q passed the connection's check", name, tool, other)
				}
				if r, err := tools(t, c)[tool].Build(changed); err == nil && other != "evil@evil.example" && other != me {
					t.Errorf("%s %s: %q built %s", name, tool, other, wire(r))
				}
			}
		}
	}
	// No argument names a user: the schema refuses a key that is not its own.
	for _, tool := range []string{"get_message", "list_messages", "send_message", "create_draft"} {
		for _, key := range []string{"user", "mailbox", "userId", "upn", "url", "path", "host", "tenant"} {
			if _, err := render(t, tool, with(sample[tool], key, me), conn()); err == nil {
				t.Errorf("%s takes %s", tool, key)
			}
		}
	}
}

func TestAMailboxIsNamedExactlyOnce(t *testing.T) {
	change := func(from func() connector.Connection, f func(*connector.Connection)) connector.Connection {
		c := from()
		f(&c)
		return c
	}
	bad := map[string]connector.Connection{
		"both user and mailbox":            change(conn, func(c *connector.Connection) { c.Mailbox = me }),
		"both, as an application":          change(application, func(c *connector.Connection) { c.User = me }),
		"neither, for a person":            change(conn, func(c *connector.Connection) { c.User = "" }),
		"neither, as an application":       change(application, func(c *connector.Connection) { c.Mailbox = "" }),
		"a mailbox for a person":           change(conn, func(c *connector.Connection) { c.User, c.Mailbox = "", me }),
		"a user for an application":        change(application, func(c *connector.Connection) { c.Mailbox, c.User = "", me }),
		"a mailbox that is not an address": change(application, func(c *connector.Connection) { c.Mailbox = "Support <support@acme.example>" }),
		"a mailbox with a path":            change(application, func(c *connector.Connection) { c.Mailbox = "support@acme.example/../x" }),
		"a user that is not an address":    change(conn, func(c *connector.Connection) { c.User = "support" }),
		"no tenant":                        change(conn, func(c *connector.Connection) { c.Tenant = "" }),
		"a tenant that is not an ID":       change(conn, func(c *connector.Connection) { c.Tenant = "common" }),
		"a site":                           change(conn, func(c *connector.Connection) { c.CloudID = tenant }),
		"an installation":                  change(conn, func(c *connector.Connection) { c.InstallationID = 1 }),
		"the calendar of the other one":    change(conn, func(c *connector.Connection) { c.Bounds.Calendars = []string{"AAAA-example-calendar-id"} }),
		"a bound this does not enforce":    change(conn, func(c *connector.Connection) { c.Bounds.Channels = []string{"C0123456789"} }),
		"no recipient bound":               change(conn, func(c *connector.Connection) { c.Bounds.SendToDomains, c.Bounds.SendToAddresses = nil, nil }),
	}
	registry, err := connector.NewRegistry(New())
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range bad {
		if _, err := registry.Tools(c); err == nil {
			t.Errorf("%s: the connection started", name)
		}
	}
	for name, c := range map[string]connector.Connection{"a person": conn(), "an application": application()} {
		if _, err := registry.Tools(c); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The connection of an application needs no agents list, and one that
	// names agents is served only to them.
	if c := application(); !c.Allows("any-agent") {
		t.Error("an application connection with no agents serves none")
	}
}
