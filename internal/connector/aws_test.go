package connector

import (
	"encoding/json"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const role = "arn:aws:iam::123456789012:role/whimsey-support"

func awsConn() Connection {
	c := conn()
	c.Connector, c.Region, c.RoleARN = "awss3", "eu-west-1", role
	c.Bounds = Bounds{S3Read: []string{"acme-reports/daily/", "acme-logs/"}, S3Write: []string{"acme-agent-drop/inbox/a=1/"},
		LogGroups: []string{"/ecs/support", "a.b_c-d#e"}}
	return c
}

func TestAWSKeysAreChecked(t *testing.T) {
	if err := awsConn().Check(); err != nil {
		t.Fatal(err)
	}
	logs := awsConn()
	logs.Connector = "awslogs"
	logs.RoleARN = "arn:aws:iam::123456789012:role/team/a+b=c,d.e@f_g-h"
	if err := logs.Check(); err != nil {
		t.Fatal(err)
	}
	const marker = "Zebra" + "Marker"
	for name, change := range map[string]func(*Connection){
		"no region":               func(c *Connection) { c.Region = "" },
		"no role":                 func(c *Connection) { c.RoleARN = "" },
		"a GovCloud region":       func(c *Connection) { c.Region = "us-gov-west-1" },
		"a China region":          func(c *Connection) { c.Region = "cn-north-1" },
		"a region that is a host": func(c *Connection) { c.Region = "eu-west-1.evil.example" },
		"a region with a path":    func(c *Connection) { c.Region = "eu-west-1/" + marker },
		"a region and a line":     func(c *Connection) { c.Region = "eu-west-1\n" },
		"a region in capitals":    func(c *Connection) { c.Region = "EU-WEST-1" },
		"a China role":            func(c *Connection) { c.RoleARN = "arn:aws-cn:iam::123456789012:role/x" },
		"a user, not a role":      func(c *Connection) { c.RoleARN = "arn:aws:iam::123456789012:user/x" },
		"a short account":         func(c *Connection) { c.RoleARN = "arn:aws:iam::12345:role/x" },
		"any role":                func(c *Connection) { c.RoleARN = "arn:aws:iam::123456789012:role/*" },
		"a role with a variable":  func(c *Connection) { c.RoleARN = "arn:aws:iam::123456789012:role/${aws:username}" },
		"no role name":            func(c *Connection) { c.RoleARN = "arn:aws:iam::123456789012:role/" },
		"a long role name":        func(c *Connection) { c.RoleARN = "arn:aws:iam::123456789012:role/" + strings.Repeat("r", 129) },
		"a role and a line":       func(c *Connection) { c.RoleARN = role + "\n" + marker },
	} {
		c := awsConn()
		change(&c)
		err := c.Check()
		if err == nil {
			t.Errorf("%s accepted", name)
		} else if strings.Contains(err.Error(), marker) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// No other connector takes the two keys.
	for name, change := range map[string]func(*Connection){
		"region":   func(c *Connection) { c.Region = "eu-west-1" },
		"role_arn": func(c *Connection) { c.RoleARN = role },
	} {
		c := conn()
		change(&c)
		if err := c.Check(); err == nil {
			t.Errorf("%s accepted for %s", name, c.Connector)
		}
	}
}

// A wildcard or a variable in a bound would widen the session policy that is
// written from it.
func TestAWSBoundsHoldNoWildcard(t *testing.T) {
	long := "acme-x/" + strings.Repeat(strings.Repeat("a", 100)+"/", 11)
	objects := []string{"", "*", "acme-reports", "acme-reports/daily", "*/", "acme-*/", "acme-reports/*/", "acme-reports/da?ly/",
		"acme-reports/${aws:username}/", "acme-reports/$x/", "acme.reports/", "Acme/", "ab/", "-acme/", "acme-/",
		strings.Repeat("b", 64) + "/", "acme-reports//", "acme-reports//daily/", "/acme-reports/", "acme-reports/../", "acme-reports/./",
		"acme-reports/daily/../", "acme-reports/a b/", "acme-reports/a%2F/", "acme-reports/é/", "acme-reports/\n", "acme-reports/daily/\n",
		"acme-reports/" + strings.Repeat("a/", 20), long,
		"arn:aws:s3:::acme-reports/"}
	groups := []string{"", "*", "/ecs/*", "/ecs/sup?ort", "/ecs/$x", "${aws:PrincipalTag/x}", "a:b", "a b", "a\n", "é", strings.Repeat("g", 513),
		"arn:aws:logs:eu-west-1:123456789012:log-group:x:*"}
	refused := func(name string, b Bounds) {
		c := awsConn()
		c.Bounds = b
		if err := c.Check(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for _, entry := range objects {
		refused("s3_read "+entry, Bounds{S3Read: []string{"acme-reports/", entry}})
		refused("s3_write "+entry, Bounds{S3Write: []string{entry}})
	}
	for _, entry := range groups {
		refused("log_groups "+entry, Bounds{LogGroups: []string{"/ecs/ok", entry}})
	}
	// The longest that fit.
	c := awsConn()
	c.Bounds = Bounds{S3Read: []string{strings.Repeat("b", 63) + "/" + strings.Repeat("a/", 19), "abc/" + strings.Repeat("a", 1022) + "/", "abc/.../.x/..y/"},
		LogGroups: []string{strings.Repeat("g", 512)}}
	if err := c.Check(); err != nil {
		t.Error(err)
	}
}

func TestTheSchemaHoldsTheAWSPatterns(t *testing.T) {
	data, err := os.ReadFile("../../docs/architecture/formats/connection.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	type value struct {
		Pattern string `json:"pattern"`
		Not     struct {
			Pattern string `json:"pattern"`
		} `json:"not"`
		Items *struct {
			Pattern string `json:"pattern"`
		} `json:"items"`
	}
	var schema struct {
		Properties map[string]value `json:"properties"`
		Defs       struct {
			Bounds struct {
				Properties map[string]json.RawMessage `json:"properties"`
			} `json:"bounds"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatal(err)
	}
	if got := schema.Properties["region"]; got.Pattern != awsRegion.String() || got.Not.Pattern != "^cn-" {
		t.Errorf("region: %+v", got)
	}
	if got := schema.Properties["role_arn"].Pattern; got != awsRole.String() {
		t.Errorf("role_arn: %s", got)
	}
	for name, want := range map[string]string{"s3_read": s3Entry.String(), "s3_write": s3Entry.String(), "log_groups": logGroup.String()} {
		var got value
		if err := json.Unmarshal(schema.Defs.Bounds.Properties[name], &got); err != nil || got.Items == nil || got.Items.Pattern != want {
			t.Errorf("%s: the schema does not say %s: %v", name, want, err)
		}
	}
}

// lendingAWS is a checked connection of the connector with one grant.
func lendingAWS(connector string, g Grant) Connection {
	c := awsConn()
	c.Connector = connector
	if connector == "awss3" {
		c.Bounds.LogGroups = nil
	} else {
		c.Bounds.S3Read, c.Bounds.S3Write = nil, nil
	}
	g.Name, g.Agents = "g", []string{"fix-bot"}
	if g.MaxMinutes == 0 {
		g.MaxMinutes = 15
	}
	c.Agents = []string{"fix-bot"}
	c.Lease = &Lease{Grants: []Grant{g}}
	return c
}

func TestAnAWSGrantStaysWithinItsBounds(t *testing.T) {
	for name, c := range map[string]Connection{
		"the whole bounds":           lendingAWS("awss3", Grant{S3Read: []string{"acme-reports/daily/", "acme-logs/"}, S3Write: []string{"acme-agent-drop/inbox/a=1/"}}),
		"under a prefix":             lendingAWS("awss3", Grant{S3Read: []string{"acme-reports/daily/2026/"}, MaxMinutes: 60}),
		"under a whole bucket":       lendingAWS("awss3", Grant{S3Read: []string{"acme-logs/web/"}}),
		"write alone":                lendingAWS("awss3", Grant{S3Write: []string{"acme-agent-drop/inbox/a=1/b/"}}),
		"one of the groups of logs":  lendingAWS("awslogs", Grant{LogGroups: []string{"/ecs/support"}}),
		"both of the groups of logs": lendingAWS("awslogs", Grant{LogGroups: []string{"a.b_c-d#e", "/ecs/support"}}),
	} {
		if err := c.Check(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if p, err := c.LeasePolicy(c.Lease.Grants[0]); err != nil || p == "" {
			t.Errorf("%s: no policy: %v", name, err)
		}
	}
	read := func(entries ...string) Connection { return lendingAWS("awss3", Grant{S3Read: entries}) }
	write := func(entries ...string) Connection { return lendingAWS("awss3", Grant{S3Write: entries}) }
	logs := func(groups ...string) Connection { return lendingAWS("awslogs", Grant{LogGroups: groups}) }
	both := Grant{S3Read: []string{"acme-logs/"}}
	with := func(connector string, change func(*Grant)) Connection {
		g := both
		if connector == "awslogs" {
			g = Grant{LogGroups: []string{"/ecs/support"}}
		}
		change(&g)
		return lendingAWS(connector, g)
	}
	for name, c := range map[string]Connection{
		"another bucket":                read("acme-payroll/"),
		"a bucket that begins the same": read("acme-logs-private/"),
		"above the prefix":              read("acme-reports/"),
		"beside the prefix":             read("acme-reports/daily-private/"),
		"one of two outside":            read("acme-logs/", "acme-payroll/"),
		"a wildcard":                    read("acme-reports/daily/*/"),
		"a variable":                    read("acme-reports/daily/${aws:username}/"),
		"a climb":                       read("acme-reports/daily/../secret/"),
		"no slash":                      read("acme-reports/daily"),
		"an entry twice":                read("acme-logs/", "acme-logs/"),
		"nothing":                       read(),
		"read lent as write":            write("acme-reports/daily/"),
		"write lent as read":            read("acme-agent-drop/inbox/a=1/"),
		"another group":                 logs("/ecs/payroll"),
		"a group that begins the same":  logs("/ecs/support-private"),
		"a wildcard group":              logs("/ecs/*"),
		"a group twice":                 logs("/ecs/support", "/ecs/support"),
		"no group":                      logs(),
		"log groups on s3":              with("awss3", func(g *Grant) { g.LogGroups = []string{"/ecs/support"} }),
		"an empty list of another kind": with("awss3", func(g *Grant) { g.LogGroups = []string{} }),
		"s3 on logs":                    with("awslogs", func(g *Grant) { g.S3Read = []string{"acme-logs/"} }),
		"s3 written on logs":            with("awslogs", func(g *Grant) { g.S3Write = []string{"acme-logs/"} }),
		"repositories":                  with("awss3", func(g *Grant) { g.Repositories = []string{"acme/support"} }),
		"permissions":                   with("awslogs", func(g *Grant) { g.Permissions = map[string]string{"contents": "read"} }),
		"14 minutes":                    with("awss3", func(g *Grant) { g.MaxMinutes = 14 }),
		"61 minutes":                    with("awslogs", func(g *Grant) { g.MaxMinutes = 61 }),
	} {
		if err := c.Check(); err == nil {
			t.Errorf("%s: taken", name)
		}
		// The policy is not written for it either, whatever was loaded.
		if g := c.Lease.Grants[0]; g.MaxMinutes == 15 && g.Repositories == nil && g.Permissions == nil && !strings.HasSuffix(name, "twice") {
			if p, err := c.LeasePolicy(g); err == nil {
				t.Errorf("%s: a policy %s", name, p)
			}
		}
	}
	// Keys of an AWS grant are not for a GitHub connection.
	for name, g := range map[string]Grant{
		"s3_read": {S3Read: []string{"acme-logs/"}}, "s3_write": {S3Write: []string{}}, "log_groups": {LogGroups: []string{"x"}},
	} {
		c := conn()
		c.Connector = "github"
		g.Name, g.Agents, g.MaxMinutes = "g", []string{"fix-bot"}, 15
		c.Agents, c.Lease = []string{"fix-bot"}, &Lease{Grants: []Grant{{Name: "g", Agents: []string{"fix-bot"}, MaxMinutes: 15}}}
		if err := c.Check(); err != nil {
			t.Fatal(err)
		}
		c.Lease = &Lease{Grants: []Grant{g}}
		if err := c.Check(); err == nil {
			t.Errorf("%s on github: taken", name)
		}
	}
	// An empty list of the other service's is still a key of it.
	for name, g := range map[string]Grant{"s3_read": {S3Read: []string{}}, "s3_write": {S3Write: []string{}}} {
		g.LogGroups = []string{"/ecs/support"}
		if err := lendingAWS("awslogs", g).Check(); err == nil {
			t.Errorf("an empty %s on awslogs: taken", name)
		}
	}
}

func TestALeasePolicyHoldsOnlyTheGrant(t *testing.T) {
	c := lendingAWS("awss3", Grant{S3Read: []string{"acme-reports/daily/new/"}, S3Write: []string{"acme-agent-drop/inbox/a=1/x/"}})
	got, err := c.LeasePolicy(c.Lease.Grants[0])
	want := `{"Version":"2012-10-17","Statement":[` +
		`{"Effect":"Allow","Action":"s3:ListBucket","Resource":["arn:aws:s3:::acme-reports"],"Condition":{"StringLike":{"s3:prefix":["daily/new/*"]}}},` +
		`{"Effect":"Allow","Action":"s3:GetObject","Resource":["arn:aws:s3:::acme-reports/daily/new/*"]},` +
		`{"Effect":"Allow","Action":"s3:PutObject","Resource":["arn:aws:s3:::acme-agent-drop/inbox/a=1/x/*"]}]}`
	if err != nil || got != want {
		t.Errorf("%v\n%s", err, got)
	}
	if a := c.LeaseActions(c.Lease.Grants[0]); !slices.Equal(a, []string{"s3:ListBucket", "s3:GetObject", "s3:PutObject"}) {
		t.Error(a)
	}
	c = lendingAWS("awslogs", Grant{LogGroups: []string{"/ecs/support"}})
	got, err = c.LeasePolicy(c.Lease.Grants[0])
	want = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"logs:FilterLogEvents",` +
		`"Resource":["arn:aws:logs:eu-west-1:123456789012:log-group:/ecs/support:*"]}]}`
	if err != nil || got != want {
		t.Errorf("%v\n%s", err, got)
	}
	if a := c.LeaseActions(c.Lease.Grants[0]); !slices.Equal(a, []string{"logs:FilterLogEvents"}) {
		t.Error(a)
	}
	c = conn()
	c.Bounds.S3Read = []string{"acme-logs/"}
	if p, err := c.LeasePolicy(Grant{S3Read: []string{"acme-logs/"}}); err == nil {
		t.Error("a policy for a connection that is not AWS's: ", p)
	}
}

func TestAGrantThatMakesTooLongAPolicyIsRefused(t *testing.T) {
	var many []string
	for i := range 40 {
		many = append(many, "acme-logs/prefix-number-"+strconv.Itoa(i)+strings.Repeat("x", 20)+"/")
	}
	c := lendingAWS("awss3", Grant{S3Read: many})
	if err := c.Check(); err == nil || !strings.Contains(err.Error(), "session policy") {
		t.Fatal(err)
	}
}
