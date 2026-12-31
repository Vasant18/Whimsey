package connector

import (
	"fmt"
	"regexp"
	"strings"
)

var (
	awsRegion = regexp.MustCompile(`^[a-z]{2}-[a-z]+-[0-9]$`)
	awsRole   = regexp.MustCompile(`^arn:aws:iam::[0-9]{12}:role/[\w+=,.@/-]{1,128}$`)
	// A bucket with no dot, then at most 19 segments that are not "." or "..".
	s3Entry = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]/(?:(?:[A-Za-z0-9_=-][A-Za-z0-9._=-]*|\.[A-Za-z0-9_=-][A-Za-z0-9._=-]*|\.\.[A-Za-z0-9._=-]+)/){0,19}$`)
	// The characters AWS allows in a log group's name.
	logGroup = regexp.MustCompile(`^[A-Za-z0-9._/#-]{1,512}$`)
)

// A key is at most this long, so a prefix leaves at least one byte of it.
const maxS3Prefix = 1023

// checkAWS holds the keys and bounds of the AWS connectors to a form with no
// wildcard or variable, because a session policy is written from them.
func (c Connection) checkAWS() error {
	aws := c.Connector == "awss3" || c.Connector == "awslogs"
	switch {
	case !aws && (c.Region != "" || c.RoleARN != ""):
		return fmt.Errorf("region and role_arn are only for awss3 and awslogs")
	case aws && (!awsRegion.MatchString(c.Region) || strings.HasPrefix(c.Region, "cn-")):
		return fmt.Errorf("region is a commercial AWS region, such as eu-west-1")
	case aws && !awsRole.MatchString(c.RoleARN):
		return fmt.Errorf("role_arn is the ARN of a role, such as arn:aws:iam::123456789012:role/name")
	}
	for _, list := range []struct {
		name    string
		entries []string
	}{{"s3_read", c.Bounds.S3Read}, {"s3_write", c.Bounds.S3Write}} {
		for i, e := range list.entries {
			_, prefix, _ := strings.Cut(e, "/")
			if !s3Entry.MatchString(e) || len(prefix) > maxS3Prefix {
				return fmt.Errorf("%s entry %d: it is \"bucket/\" or \"bucket/prefix/\", with no wildcard and no dot in the bucket", list.name, i+1)
			}
		}
	}
	for i, g := range c.Bounds.LogGroups {
		if !logGroup.MatchString(g) {
			return fmt.Errorf("log_groups entry %d: it is one log group's name, with no wildcard", i+1)
		}
	}
	return nil
}
