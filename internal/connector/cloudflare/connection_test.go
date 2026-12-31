package cloudflare

import (
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
)

func TestConnectionsThatCannotBeEnforced(t *testing.T) {
	registry, err := connector.NewRegistry(New())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.Tools(conn()); err != nil {
		t.Fatal(err)
	}
	zones := func(z ...string) func(*connector.Connection) {
		return func(c *connector.Connection) { c.Bounds.Zones = z }
	}
	for name, change := range map[string]func(*connector.Connection){
		"no zones":           zones(),
		"an empty list":      zones([]string{}...),
		"no ID":              zones("example.com"),
		"an empty ID":        zones("example.com="),
		"a short ID":         zones("example.com=" + comID[1:]),
		"a long ID":          zones("example.com=" + comID + "0"),
		"an upper case ID":   zones("example.com=" + strings.ToUpper(comID)),
		"an ID of others":    zones("example.com=" + strings.Repeat("g", 32)),
		"a path as an ID":    zones("example.com=../../accounts/aaaaaaaaaaaaaaaa"),
		"two equals":         zones("example.com=" + comID + "=x"),
		"no name":            zones("=" + comID),
		"one label":          zones("localhost=" + comID),
		"an upper case name": zones("Example.com=" + comID),
		"a trailing dot":     zones("example.com.=" + comID),
		"an empty label":     zones("example..com=" + comID),
		"a space":            zones("example.com =" + comID),
		"a slash":            zones("evil.test/example.com=" + comID),
		"a hyphen first":     zones("-a.com=" + comID),
		"a long label":       zones(strings.Repeat("a", 64) + ".com=" + comID),
		"a long name":        zones(strings.Repeat(strings.Repeat("a", 63)+".", 4) + "com=" + comID),
		"a name twice":       zones("example.com="+comID, "example.com="+orgID),
		"an ID twice":        zones("example.com="+comID, "example.org="+comID),
		"another bound":      func(c *connector.Connection) { c.Bounds.Repos = []string{"a/b"} },
		"a footer":           func(c *connector.Connection) { c.Bounds.Footer = true },
		"an app":             func(c *connector.Connection) { c.AppID = 1 },
		"a document":         func(c *connector.Connection) { c.Document = "x" },
		"operations":         func(c *connector.Connection) { c.Operations = []connector.Operation{} },
		"a tenant":           func(c *connector.Connection) { c.Tenant = "00000000-0000-4000-8000-0000000000ab" },
		"auth":               func(c *connector.Connection) { c.Auth = connector.Auth{Kind: "basic"} },
		"a region":           func(c *connector.Connection) { c.Region = "eu-west-1" },
		"a role":             func(c *connector.Connection) { c.RoleARN = "arn:aws:iam::123456789012:role/x" },
		"another connector":  func(c *connector.Connection) { c.Connector = "slack" },
		"no credential":      func(c *connector.Connection) { c.Credential = "" },
	} {
		c := conn()
		change(&c)
		if _, err := New().Tools(c); err == nil {
			t.Errorf("%s is accepted", name)
		}
	}
}
