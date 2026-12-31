package connector

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func policyOf(t *testing.T, c Connection, tool string) string {
	t.Helper()
	p, err := c.SessionPolicy(tool)
	if err != nil {
		t.Fatalf("%s: %v", tool, err)
	}
	return p
}

func TestASessionPolicyNamesOneToolsActionsAndTheListedResources(t *testing.T) {
	c := awsConn()
	c.Bounds = Bounds{
		S3Read:  []string{"acme-reports/daily/", "acme-reports/weekly/", "acme-logs/app/", "acme-logs/"},
		S3Write: []string{"acme-agent-drop/inbox/"},
	}
	for tool, want := range map[string]string{
		"list_objects": `{"Version":"2012-10-17","Statement":[` +
			`{"Effect":"Allow","Action":"s3:ListBucket","Resource":["arn:aws:s3:::acme-reports"],"Condition":{"StringLike":{"s3:prefix":["daily/*","weekly/*"]}}},` +
			`{"Effect":"Allow","Action":"s3:ListBucket","Resource":["arn:aws:s3:::acme-logs"]}]}`,
		"get_object": `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":[` +
			`"arn:aws:s3:::acme-reports/daily/*","arn:aws:s3:::acme-reports/weekly/*","arn:aws:s3:::acme-logs/app/*","arn:aws:s3:::acme-logs/*"]}]}`,
		"put_object": `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:PutObject","Resource":["arn:aws:s3:::acme-agent-drop/inbox/*"]}]}`,
	} {
		if got := policyOf(t, c, tool); got != want {
			t.Errorf("%s:\n%s\nwant\n%s", tool, got, want)
		}
	}
	logs := awsConn()
	logs.Connector, logs.Region = "awslogs", "us-east-2"
	logs.Bounds = Bounds{LogGroups: []string{"/ecs/support", "a.b_c-d#e"}}
	want := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"logs:FilterLogEvents","Resource":[` +
		`"arn:aws:logs:us-east-2:123456789012:log-group:/ecs/support:*","arn:aws:logs:us-east-2:123456789012:log-group:a.b_c-d#e:*"]}]}`
	if got := policyOf(t, logs, "filter_events"); got != want {
		t.Errorf("%s\nwant\n%s", got, want)
	}
}

func TestThereIsNoPolicyWithoutABoundOfItsKind(t *testing.T) {
	read, write, logs := awsConn(), awsConn(), awsConn()
	read.Bounds = Bounds{S3Read: []string{"acme-reports/"}}
	write.Bounds = Bounds{S3Write: []string{"acme-agent-drop/"}}
	logs.Connector, logs.Bounds = "awslogs", Bounds{}
	broken := awsConn()
	broken.Region = "cn-north-1"
	other := awsConn()
	other.Connector = "slack"
	for name, c := range map[string]struct {
		c    Connection
		tool string
	}{
		"no write bound":  {read, "put_object"},
		"no read bound":   {write, "get_object"},
		"no read to list": {write, "list_objects"},
		"no log group":    {logs, "filter_events"},
		"a logs tool":     {read, "filter_events"},
		"an s3 tool":      {logs, "get_object"},
		"no such tool":    {read, "delete_object"},
		"no tool":         {read, ""},
		"a broken region": {broken, "get_object"},
		"not AWS":         {other, "get_object"},
	} {
		if p, err := c.c.SessionPolicy(c.tool); err == nil {
			t.Errorf("%s: %s", name, p)
		}
	}
}

// A policy is at most 2048 characters, and a connection that would need more
// is refused as a whole.
func TestAPolicyOverTheLimitIsRefused(t *testing.T) {
	group := func(i, length int) string { return fmt.Sprintf("g%03d-", i) + strings.Repeat("x", length-5) }
	logs := awsConn()
	logs.Connector = "awslogs"
	groups := []string{group(0, 512), group(1, 512), group(2, 512), group(3, 100)}
	logs.Bounds = Bounds{LogGroups: groups}
	groups[3] = group(3, 100+maxPolicy-len(policyOf(t, logs, "filter_events")))
	if err := logs.Check(); err != nil {
		t.Fatalf("a policy of the limit: %v", err)
	}
	if n := len(policyOf(t, logs, "filter_events")); n != maxPolicy {
		t.Fatalf("the policy is %d characters", n)
	}
	logs.Bounds.LogGroups[3] += "y"
	if err := logs.Check(); err == nil {
		t.Error("a policy over the limit was accepted")
	}
	if _, err := logs.SessionPolicy("filter_events"); err == nil {
		t.Error("a policy over the limit was written")
	}

	many := func(n int) []string {
		var out []string
		for i := range n {
			out = append(out, fmt.Sprintf("acme-reports/p%03d/", i))
		}
		return out
	}
	for name, change := range map[string]func(*Connection){
		"reads":  func(c *Connection) { c.Bounds = Bounds{S3Read: many(80)} },
		"writes": func(c *Connection) { c.Bounds = Bounds{S3Write: many(80)} },
	} {
		c := awsConn()
		change(&c)
		if err := c.Check(); err == nil {
			t.Errorf("%s: a policy over the limit was accepted", name)
		}
	}
}

func FuzzSessionPolicy(f *testing.F) {
	f.Add("acme-reports/daily/", "acme-drop/", "/ecs/support")
	f.Add("acme-reports/*/", "acme-drop/?/", "${aws:username}")
	f.Add("acme-reports/", "a.b/", `"]},{"Effect":"Allow`)
	f.Fuzz(func(t *testing.T, read, write, group string) {
		for _, connector := range []string{"awss3", "awslogs"} {
			c := awsConn()
			c.Connector = connector
			c.Bounds = Bounds{S3Read: []string{read}, S3Write: []string{write}, LogGroups: []string{group}}
			if c.Check() != nil {
				continue
			}
			tools := []string{"list_objects", "get_object", "put_object"}
			if connector == "awslogs" {
				tools = []string{"filter_events"}
			}
			for _, tool := range tools {
				p, err := c.SessionPolicy(tool)
				if err != nil || len(p) > maxPolicy {
					t.Fatalf("%s: %d %v", tool, len(p), err)
				}
				var read struct {
					Version   string
					Statement []struct {
						Effect, Action string
						Resource       []string
						Condition      map[string]map[string][]string
					}
				}
				if err := json.Unmarshal([]byte(p), &read); err != nil || read.Version != "2012-10-17" || len(read.Statement) == 0 {
					t.Fatalf("%s: %v", p, err)
				}
				for _, s := range read.Statement {
					if s.Effect != "Allow" || !slices.Contains([]string{"s3:ListBucket", "s3:GetObject", "s3:PutObject", "logs:FilterLogEvents"}, s.Action) {
						t.Fatalf("%s", p)
					}
					// The only wildcard of a resource is the one at its end.
					for _, r := range s.Resource {
						if strings.ContainsAny(strings.TrimSuffix(r, "*"), "*?$") || !strings.HasPrefix(r, "arn:aws:") {
							t.Fatalf("the resource %q", r)
						}
					}
					for _, values := range s.Condition["StringLike"] {
						for _, v := range values {
							if strings.ContainsAny(strings.TrimSuffix(v, "*"), "*?$") || v == "*" {
								t.Fatalf("the condition %q", v)
							}
						}
					}
				}
			}
		}
	})
}
