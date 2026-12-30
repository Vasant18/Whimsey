package confluence

import (
	"fmt"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
)

// A connection that the connector cannot hold to its bounds does not start.
func TestAConnectionThatCannotBeEnforcedDoesNotStart(t *testing.T) {
	registry, err := connector.NewRegistry(New())
	must(t, err)
	many := func(n int) map[string]string {
		m := map[string]string{}
		for i := range n {
			m[fmt.Sprintf("S%d", i)] = fmt.Sprint(1000 + i)
		}
		return m
	}
	for name, change := range map[string]func(*connector.Connection){
		"no site":                       func(c *connector.Connection) { c.CloudID = "" },
		"no spaces":                     func(c *connector.Connection) { c.Bounds.Spaces, c.Bounds.InternalSpaces = nil, nil },
		"an empty map":                  func(c *connector.Connection) { c.Bounds.Spaces, c.Bounds.InternalSpaces = map[string]string{}, nil },
		"a key with a quote":            func(c *connector.Connection) { c.Bounds.Spaces = map[string]string{`E"`: "1"} },
		"a key with a space":            func(c *connector.Connection) { c.Bounds.Spaces = map[string]string{"E G": "1"} },
		"a key that starts with a dot":  func(c *connector.Connection) { c.Bounds.Spaces = map[string]string{".x": "1"} },
		"an ID with letters":            func(c *connector.Connection) { c.Bounds.Spaces = map[string]string{"ENG": "10a"} },
		"an ID that starts with 0":      func(c *connector.Connection) { c.Bounds.Spaces = map[string]string{"ENG": "0123"} },
		"an ID that is empty":           func(c *connector.Connection) { c.Bounds.Spaces = map[string]string{"ENG": ""} },
		"an ID of 20 digits":            func(c *connector.Connection) { c.Bounds.Spaces = map[string]string{"ENG": "12345678901234567890"} },
		"one ID for two keys":           func(c *connector.Connection) { c.Bounds.Spaces = map[string]string{"ENG": "1", "HR": "1"} },
		"two keys that differ in case":  func(c *connector.Connection) { c.Bounds.Spaces = map[string]string{"ENG": "1", "eng": "2"} },
		"twenty-one spaces":             func(c *connector.Connection) { c.Bounds.Spaces, c.Bounds.InternalSpaces = many(21), nil },
		"an internal one not listed":    func(c *connector.Connection) { c.Bounds.InternalSpaces = []string{"FIN"} },
		"an internal one twice":         func(c *connector.Connection) { c.Bounds.InternalSpaces = []string{"ENG", "ENG"} },
		"a title over 200":              func(c *connector.Connection) { c.Bounds.MaxTitle = 201 },
		"a negative title":              func(c *connector.Connection) { c.Bounds.MaxTitle = -1 },
		"a body over 16,000":            func(c *connector.Connection) { c.Bounds.MaxBody = 16001 },
		"a bound it does not enforce":   func(c *connector.Connection) { c.Bounds.Projects = []string{"SUP"} },
		"a summary":                     func(c *connector.Connection) { c.Bounds.MaxSummary = 10 },
		"a tenant":                      func(c *connector.Connection) { c.Tenant = "11111111-2222-4333-8444-555555555555" },
		"a mailbox":                     func(c *connector.Connection) { c.Mailbox = "a@b.example" },
		"an installation":               func(c *connector.Connection) { c.InstallationID = 1 },
		"another connector":             func(c *connector.Connection) { c.Connector = "jira" },
		"a bearer auth":                 func(c *connector.Connection) { c.Auth = connector.Auth{Kind: "bearer"} },
		"a user that is not an address": func(c *connector.Connection) { c.Auth = connector.Auth{Kind: "basic", Username: "a b"} },
	} {
		c := conn()
		change(&c)
		if _, err := registry.Tools(c); err == nil {
			t.Errorf("%s: the connection started", name)
		}
	}
	for name, change := range map[string]func(*connector.Connection){
		"a user and a token": func(c *connector.Connection) { c.Auth = connector.Auth{Kind: "basic", Username: "svc@acme.example"} },
		"a person": func(c *connector.Connection) {
			c.Mode, c.User, c.Agents = connector.ModeUser, "pat@acme.example", []string{"triage-bot"}
		},
		"twenty spaces": func(c *connector.Connection) { c.Bounds.Spaces, c.Bounds.InternalSpaces = many(20), nil },
		"a personal space": func(c *connector.Connection) {
			c.Bounds.Spaces, c.Bounds.InternalSpaces = map[string]string{"~5b10ac8d": "42"}, nil
		},
		"the longest limits": func(c *connector.Connection) { c.Bounds.MaxTitle, c.Bounds.MaxBody = 200, 16000 },
	} {
		c := conn()
		change(&c)
		if _, err := registry.Tools(c); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
