package config

import (
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
)

// site is a connector that takes the keys of the release-0.2 connectors, as a
// stand-in for them.
type site struct{ as string }

func (s site) Name() string { return s.as }
func (site) Version() int   { return 1 }
func (site) Tools(connector.Connection) ([]connector.Tool, error) {
	return []connector.Tool{purge{}}, nil
}

const jira = `schema = "whimsey.connection/1"
connector = "jira"
credential = "atlassian-svc"
mode = "shared"
cloud_id = "00000000-0000-4000-8000-0000000000ab"

[bounds]
projects = ["SUP", "DOCS"]
internal_projects = ["DOCS"]
issue_types = ["Task", "Bug"]
max_summary = 200
max_body = 16000
footer = true
`

const confluence = `schema = "whimsey.connection/1"
connector = "confluence"
credential = "atlassian-svc"
mode = "shared"
cloud_id = "00000000-0000-4000-8000-0000000000ab"

[bounds]
internal_spaces = ["ENG"]
max_title = 200

[bounds.spaces]
ENG = "1000001"
HELP = "1000002"
`

const outlook = `schema = "whimsey.connection/1"
connector = "outlook"
credential = "ms-support-app"
mode = "shared"
mailbox = "support@acme.example"
tenant = "00000000-0000-4000-8000-0000000000cd"

[bounds]
send_to_domains = ["acme.example"]
read_folders = ["AAAA-example-folder-id-inbox"]
`

// The keys the 0.2 connection schema adds are read into the fields they name.
func TestTheKeysOfRelease02AreRead(t *testing.T) {
	r, err := connector.NewRegistry(site{"jira"}, site{"confluence"}, site{"outlook"}, site{"outlookcalendar"})
	if err != nil {
		t.Fatal(err)
	}
	parse := func(name, content string) connector.Connection {
		t.Helper()
		link, err := ParseConnection(name, []byte(content), t.TempDir(), r)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return link.Connection
	}
	j := parse("jira", jira)
	if j.CloudID != "00000000-0000-4000-8000-0000000000ab" || strings.Join(j.Bounds.Projects, ",") != "SUP,DOCS" ||
		strings.Join(j.Bounds.InternalProjects, ",") != "DOCS" || strings.Join(j.Bounds.IssueTypes, ",") != "Task,Bug" || j.Bounds.MaxSummary != 200 {
		t.Errorf("jira: %+v", j)
	}
	c := parse("confluence", confluence)
	if c.Bounds.Spaces["ENG"] != "1000001" || c.Bounds.Spaces["HELP"] != "1000002" || len(c.Bounds.Spaces) != 2 || c.Bounds.InternalSpaces[0] != "ENG" {
		t.Errorf("confluence: %+v", c.Bounds)
	}
	o := parse("outlook", outlook)
	if o.Mailbox != "support@acme.example" || o.Tenant != "00000000-0000-4000-8000-0000000000cd" || o.Bounds.ReadFolders[0] != "AAAA-example-folder-id-inbox" {
		t.Errorf("outlook: %+v", o)
	}
	if o.Version == "" || o.Version == j.Version {
		t.Error("the version does not name the file's content")
	}
	// A key written in the wrong case is not read by luck.
	for name, content := range map[string]string{
		"tenant in capitals": strings.Replace(outlook, "00000000-0000-4000-8000-0000000000cd", "00000000-0000-4000-8000-0000000000CD", 1),
		"cloud ID too short": strings.Replace(jira, "-0000000000ab", "-ab", 1),
		"a key in case":      strings.Replace(jira, "cloud_id", "Cloud_ID", 1),
		"an unknown bound":   strings.Replace(jira, "projects =", "project =", 1),
	} {
		if _, err := ParseConnection("jira", []byte(content), t.TempDir(), r); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// A connector that is not in the release is named in the refusal.
	r1, err := connector.NewRegistry(cut{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseConnection("jira", []byte(jira), t.TempDir(), r1); err == nil || !strings.Contains(err.Error(), "no connector") {
		t.Errorf("%v", err)
	}
}
