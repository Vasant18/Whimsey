package jira

import (
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
)

// A connection that the connector cannot hold to its bounds does not start.
func TestAConnectionThatCannotBeEnforcedDoesNotStart(t *testing.T) {
	registry, err := connector.NewRegistry(New())
	if err != nil {
		t.Fatal(err)
	}
	many := func(format string, n int) []string {
		var l []string
		for i := range n {
			l = append(l, strings.Replace(format, "#", string(rune('A'+i/26))+string(rune('A'+i%26)), 1))
		}
		return l
	}
	for name, change := range map[string]func(*connector.Connection){
		"no site":                                func(c *connector.Connection) { c.CloudID = "" },
		"no projects":                            func(c *connector.Connection) { c.Bounds.Projects, c.Bounds.InternalProjects = nil, nil },
		"an empty list":                          func(c *connector.Connection) { c.Bounds.Projects, c.Bounds.InternalProjects = []string{}, nil },
		"a key in lower case":                    func(c *connector.Connection) { c.Bounds.Projects = []string{"sup"} },
		"a key with a quote":                     func(c *connector.Connection) { c.Bounds.Projects = []string{`SUP"`} },
		"a key of one letter":                    func(c *connector.Connection) { c.Bounds.Projects = []string{"S"} },
		"a key that is too long":                 func(c *connector.Connection) { c.Bounds.Projects = []string{"ABCDEFGHIJK"} },
		"a key twice":                            func(c *connector.Connection) { c.Bounds.Projects = []string{"SUP", "SUP"} },
		"fifty-one projects":                     func(c *connector.Connection) { c.Bounds.Projects, c.Bounds.InternalProjects = many("P#", 51), nil },
		"an internal one not listed":             func(c *connector.Connection) { c.Bounds.InternalProjects = []string{"HR"} },
		"an issue type with a quote":             func(c *connector.Connection) { c.Bounds.IssueTypes = []string{`Bug" OR project = "X`} },
		"an issue type with only a quote in it":  func(c *connector.Connection) { c.Bounds.IssueTypes = []string{`Ba"g`} },
		"an issue type with a backslash":         func(c *connector.Connection) { c.Bounds.IssueTypes = []string{`Bug\`} },
		"an issue type that starts with a space": func(c *connector.Connection) { c.Bounds.IssueTypes = []string{" Bug"} },
		"an empty issue type":                    func(c *connector.Connection) { c.Bounds.IssueTypes = []string{""} },
		"an issue type twice":                    func(c *connector.Connection) { c.Bounds.IssueTypes = []string{"Bug", "Bug"} },
		"twenty-one issue types":                 func(c *connector.Connection) { c.Bounds.IssueTypes = many("T#", 21) },
		"a summary over 255":                     func(c *connector.Connection) { c.Bounds.MaxSummary = 256 },
		"a negative summary":                     func(c *connector.Connection) { c.Bounds.MaxSummary = -1 },
		"a body over 16,000":                     func(c *connector.Connection) { c.Bounds.MaxBody = 16001 },
		"a bound it does not enforce":            func(c *connector.Connection) { c.Bounds.Channels = []string{"C0123456789"} },
		"a space":                                func(c *connector.Connection) { c.Bounds.Spaces = map[string]string{"ENG": "1"} },
		"a title":                                func(c *connector.Connection) { c.Bounds.MaxTitle = 10 },
		"a tenant":                               func(c *connector.Connection) { c.Tenant = "11111111-2222-4333-8444-555555555555" },
		"a mailbox":                              func(c *connector.Connection) { c.Mailbox = "a@b.example" },
		"an app":                                 func(c *connector.Connection) { c.AppID = 1 },
		"another connector":                      func(c *connector.Connection) { c.Connector = "confluence" },
		"a document":                             func(c *connector.Connection) { c.Document = "x.json" },
		"a bearer auth":                          func(c *connector.Connection) { c.Auth = connector.Auth{Kind: "bearer"} },
		"a basic auth without a user":            func(c *connector.Connection) { c.Auth = connector.Auth{Kind: "basic"} },
		"a basic auth with a name": func(c *connector.Connection) {
			c.Auth = connector.Auth{Kind: "basic", Name: "X", Username: "a@b.example"}
		},
		"a user that is not an address": func(c *connector.Connection) { c.Auth = connector.Auth{Kind: "basic", Username: "a b"} },
		"an address in capitals":        func(c *connector.Connection) { c.Auth = connector.Auth{Kind: "basic", Username: "A@B.example"} },
	} {
		c := conn()
		change(&c)
		if _, err := registry.Tools(c); err == nil {
			t.Errorf("%s: the connection started", name)
		}
	}

	for name, change := range map[string]func(*connector.Connection){
		"a user and a token": func(c *connector.Connection) {
			c.Auth = connector.Auth{Kind: "basic", Username: "svc@acme.example"}
		},
		"a person": func(c *connector.Connection) {
			c.Mode, c.User, c.Agents = connector.ModeUser, "pat@acme.example", []string{"triage-bot"}
		},
		"fifty projects": func(c *connector.Connection) { c.Bounds.Projects, c.Bounds.InternalProjects = many("P#", 50), nil },
		"the longest": func(c *connector.Connection) {
			c.Bounds.MaxSummary, c.Bounds.MaxBody = 255, 16000
		},
	} {
		c := conn()
		change(&c)
		if _, err := registry.Tools(c); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}

	// With no issue type there is no create_issue, and the others stay.
	c := conn()
	c.Bounds.IssueTypes = nil
	all, err := registry.Tools(c)
	if err != nil || len(all) != 3 || all["create_issue"] != nil {
		t.Errorf("%d tools, %v", len(all), err)
	}
}
