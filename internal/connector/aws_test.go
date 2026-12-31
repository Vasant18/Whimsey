package connector

import (
	"encoding/json"
	"os"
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
