package config

import (
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
)

const s3 = `schema = "whimsey.connection/1"
connector = "awss3"
credential = "aws-support"
mode = "shared"
region = "eu-west-1"
role_arn = "arn:aws:iam::123456789012:role/whimsey-support"

[bounds]
s3_read = ["acme-reports/daily/"]
s3_write = ["acme-agent-drop/inbox/"]
`

const logs = `schema = "whimsey.connection/1"
connector = "awslogs"
credential = "aws-support"
mode = "shared"
region = "eu-west-1"
role_arn = "arn:aws:iam::123456789012:role/whimsey-support"

[bounds]
log_groups = ["/ecs/support", "/ecs/billing"]
`

// The keys and bounds of the AWS connectors are read, and a bound that could
// widen a session policy stops the load.
func TestTheAWSKeysAreReadAtLoad(t *testing.T) {
	r, err := connector.NewRegistry(site{"awss3"}, site{"awslogs"}, site{"slack"})
	if err != nil {
		t.Fatal(err)
	}
	parse := func(content string) (connector.Connection, error) {
		link, err := ParseConnection("aws", []byte(content), t.TempDir(), r)
		return link.Connection, err
	}
	a, err := parse(s3)
	if err != nil {
		t.Fatal(err)
	}
	if a.Region != "eu-west-1" || a.RoleARN != "arn:aws:iam::123456789012:role/whimsey-support" ||
		a.Bounds.S3Read[0] != "acme-reports/daily/" || a.Bounds.S3Write[0] != "acme-agent-drop/inbox/" {
		t.Errorf("%+v", a)
	}
	l, err := parse(logs)
	if err != nil || strings.Join(l.Bounds.LogGroups, ",") != "/ecs/support,/ecs/billing" {
		t.Errorf("%+v %v", l, err)
	}
	for name, content := range map[string]string{
		"a wildcard prefix":     strings.Replace(s3, "daily/", "*/", 1),
		"a variable":            strings.Replace(s3, "inbox/", "${aws:username}/", 1),
		"a wildcard group":      strings.Replace(logs, "/ecs/billing", "/ecs/*", 1),
		"a key in another case": strings.Replace(s3, "role_arn", "Role_ARN", 1),
		"a region of a number":  strings.Replace(s3, `"eu-west-1"`, "1", 1),
		"a bound of one string": strings.Replace(s3, `["acme-reports/daily/"]`, `"acme-reports/daily/"`, 1),
		"the keys on another":   strings.Replace(s3, `"awss3"`, `"slack"`, 1),
	} {
		if _, err := parse(content); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
