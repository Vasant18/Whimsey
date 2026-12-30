package gcalendar

import (
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
)

// A key that names a Microsoft directory, a mailbox or an Atlassian site means
// nothing here, and a connection that sets one is not started.
func TestAKeyForASiteIsRefused(t *testing.T) {
	registry, err := connector.NewRegistry(New())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.Tools(conn()); err != nil {
		t.Fatal(err)
	}
	const id = "00000000-0000-4000-8000-0000000000ab"
	for name, change := range map[string]func(*connector.Connection){
		"tenant":   func(c *connector.Connection) { c.Tenant = id },
		"mailbox":  func(c *connector.Connection) { c.Mailbox = "support@acme.example" },
		"cloud_id": func(c *connector.Connection) { c.CloudID = id },
	} {
		c := conn()
		change(&c)
		if _, err := registry.Tools(c); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
