package connector

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/Vasant18/whimsey/internal/awsxml"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/strictjson"
)

var (
	awsRegion = regexp.MustCompile(`^[a-z]{2}-[a-z]+-[0-9]$`)
	awsRole   = regexp.MustCompile(`^arn:aws:iam::[0-9]{12}:role/[\w+=,.@/-]{1,128}$`)
	// A bucket with no dot, then at most 19 segments that are not "." or "..".
	s3Entry = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]/(?:(?:[A-Za-z0-9_=-][A-Za-z0-9._=-]*|\.[A-Za-z0-9_=-][A-Za-z0-9._=-]*|\.\.[A-Za-z0-9._=-]+)/){0,19}$`)
	// The characters AWS allows in a log group's name.
	logGroup = regexp.MustCompile(`^[A-Za-z0-9._/#-]{1,512}$`)
)

const (
	// A key is at most this long, so a prefix leaves at least one byte of it.
	maxS3Prefix = 1023
	// The most characters AWS takes as a session policy.
	maxPolicy = 2048
	// LeastAWSMinutes is the shortest session AWS makes.
	LeastAWSMinutes = 15
)

// IsAWS reports a connection of one of the AWS connectors.
func (c Connection) IsAWS() bool { return c.Connector == "awss3" || c.Connector == "awslogs" }

// awsTools are the tools a session is made for, with what each may do.
var awsTools = map[string]struct{ connector, action string }{
	"list_objects":  {"awss3", "s3:ListBucket"},
	"get_object":    {"awss3", "s3:GetObject"},
	"put_object":    {"awss3", "s3:PutObject"},
	"filter_events": {"awslogs", "logs:FilterLogEvents"},
}

func validS3Entry(e string) bool {
	_, prefix, _ := strings.Cut(e, "/")
	return s3Entry.MatchString(e) && len(prefix) <= maxS3Prefix
}

// checkAWS holds the keys and bounds of the AWS connectors to a form with no
// wildcard or variable, because a session policy is written from them.
func (c Connection) checkAWS() error {
	aws := c.IsAWS()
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
			if !validS3Entry(e) {
				return fmt.Errorf("%s entry %d: it is \"bucket/\" or \"bucket/prefix/\", with no wildcard and no dot in the bucket", list.name, i+1)
			}
		}
	}
	for i, g := range c.Bounds.LogGroups {
		if !logGroup.MatchString(g) {
			return fmt.Errorf("log_groups entry %d: it is one log group's name, with no wildcard", i+1)
		}
	}
	for name, t := range awsTools {
		if t.connector != c.Connector {
			continue
		}
		if p := c.policy(name); len(p) > maxPolicy {
			return fmt.Errorf("the bounds make a session policy of %d characters, over the %d AWS takes; list less, or use two connections", len(p), maxPolicy)
		}
	}
	return nil
}

// SessionPolicy is the policy a session for one tool is asked for with. It is
// written from the bounds and the tool, and from nothing a call holds.
func (c Connection) SessionPolicy(tool string) (string, error) {
	if t, ok := awsTools[tool]; !ok || t.connector != c.Connector {
		return "", errors.New("no session is made for this tool")
	}
	if err := c.checkAWS(); err != nil {
		return "", err
	}
	p := c.policy(tool)
	if p == "" {
		return "", errors.New("the connection lists nothing for this tool")
	}
	return p, nil
}

type statement struct {
	Effect, Action string
	Resource       []string
	Condition      map[string]map[string][]string `json:",omitempty"`
}

// checkAWSGrant holds what every AWS grant must say.
func (c Connection) checkAWSGrant(g Grant) error {
	switch {
	case g.Repositories != nil || g.Permissions != nil:
		return errors.New("repositories and permissions are for a github grant")
	case g.MaxMinutes < LeastAWSMinutes:
		return fmt.Errorf("max_minutes is from %d to %d: AWS makes no shorter session", LeastAWSMinutes, MostMinutes)
	}
	return c.checkResources(g)
}

// checkResources holds what a grant lends within the bounds of the connection.
func (c Connection) checkResources(g Grant) error {
	switch {
	case c.Connector == "awss3" && g.LogGroups != nil:
		return errors.New("log_groups are for an awslogs grant")
	case c.Connector == "awss3" && len(g.S3Read)+len(g.S3Write) == 0:
		return errors.New("s3_read or s3_write lists what is lent")
	case c.Connector == "awslogs" && (g.S3Read != nil || g.S3Write != nil):
		return errors.New("s3_read and s3_write are for an awss3 grant")
	case c.Connector == "awslogs" && len(g.LogGroups) == 0:
		return errors.New("log_groups lists what is lent")
	case !c.IsAWS():
		return errors.New("only an AWS connection lends a session")
	}
	for _, list := range []struct {
		name            string
		entries, bounds []string
	}{{"s3_read", g.S3Read, c.Bounds.S3Read}, {"s3_write", g.S3Write, c.Bounds.S3Write}} {
		for i, e := range list.entries {
			// An entry and a bound end in "/", so a longer one is within.
			within := slices.ContainsFunc(list.bounds, func(b string) bool { return strings.HasPrefix(e, b) })
			if !validS3Entry(e) || !within || slices.Contains(list.entries[:i], e) {
				return fmt.Errorf("%s entry %d: it is listed once, within the connection's %s", list.name, i+1, list.name)
			}
		}
	}
	for i, e := range g.LogGroups {
		if !slices.Contains(c.Bounds.LogGroups, e) || slices.Contains(g.LogGroups[:i], e) {
			return fmt.Errorf("log_groups entry %d: it is listed once, and one of the connection's log_groups", i+1)
		}
	}
	if n := len(document(c.leaseStatements(g))); n > maxPolicy {
		return fmt.Errorf("the session policy would be %d characters, over the %d AWS takes; lend less in one grant", n, maxPolicy)
	}
	return nil
}

// leaseStatements are the statements of every tool of the connector, over what
// the grant lists alone.
func (c Connection) leaseStatements(g Grant) []statement {
	c.Bounds = Bounds{S3Read: g.S3Read, S3Write: g.S3Write, LogGroups: g.LogGroups}
	var out []statement
	for _, tool := range []string{"list_objects", "get_object", "put_object", "filter_events"} {
		if awsTools[tool].connector == c.Connector {
			out = append(out, c.statements(tool)...)
		}
	}
	return out
}

// LeasePolicy is the session policy a session lent for a grant is asked for
// with. A grant that reaches past the bounds gets none.
func (c Connection) LeasePolicy(g Grant) (string, error) {
	if err := c.checkAWS(); err != nil {
		return "", err
	}
	if err := c.checkResources(g); err != nil {
		return "", err
	}
	return document(c.leaseStatements(g)), nil
}

// LeaseActions are the actions that policy allows.
func (c Connection) LeaseActions(g Grant) []string {
	var out []string
	for _, s := range c.leaseStatements(g) {
		if !slices.Contains(out, s.Action) {
			out = append(out, s.Action)
		}
	}
	return out
}

// policy writes the policy of a tool from bounds that are already checked, or
// nothing if there is no bound of its kind.
func (c Connection) policy(tool string) string { return document(c.statements(tool)) }

func (c Connection) statements(tool string) []statement {
	action := awsTools[tool].action
	allow := func(resources []string) statement {
		return statement{Effect: "Allow", Action: action, Resource: resources}
	}
	var statements []statement
	switch tool {
	case "list_objects":
		var buckets []string
		prefixes := map[string][]string{}
		for _, e := range c.Bounds.S3Read {
			bucket, prefix, _ := strings.Cut(e, "/")
			if _, seen := prefixes[bucket]; !seen {
				buckets = append(buckets, bucket)
			}
			prefixes[bucket] = append(prefixes[bucket], prefix)
		}
		// One statement for a bucket, so that a prefix of one opens nothing in another.
		for _, bucket := range buckets {
			s := allow([]string{"arn:aws:s3:::" + bucket})
			if !slices.Contains(prefixes[bucket], "") {
				var like []string
				for _, p := range prefixes[bucket] {
					like = append(like, p+"*")
				}
				s.Condition = map[string]map[string][]string{"StringLike": {"s3:prefix": like}}
			}
			statements = append(statements, s)
		}
	case "get_object", "put_object":
		entries := c.Bounds.S3Read
		if tool == "put_object" {
			entries = c.Bounds.S3Write
		}
		var resources []string
		for _, e := range entries {
			resources = append(resources, "arn:aws:s3:::"+e+"*")
		}
		if resources != nil {
			statements = []statement{allow(resources)}
		}
	case "filter_events":
		var resources []string
		if parts := strings.Split(c.RoleARN, ":"); len(parts) == 6 {
			for _, g := range c.Bounds.LogGroups {
				resources = append(resources, "arn:aws:logs:"+c.Region+":"+parts[4]+":log-group:"+g+":*")
			}
		}
		if resources != nil {
			statements = []statement{allow(resources)}
		}
	}
	return statements
}

func document(statements []statement) string {
	if statements == nil {
		return ""
	}
	out, err := json.Marshal(struct {
		Version   string
		Statement []statement
	}{"2012-10-17", statements})
	if err != nil {
		return ""
	}
	return string(out)
}

// The words of AWS that are passed on. One marked true is about the signature,
// the key or the clock, not about what was asked for.
var awsErrors = map[string]bool{
	"SignatureDoesNotMatch": true, "InvalidSignatureException": true, "IncompleteSignature": true,
	"RequestTimeTooSkewed": true, "RequestExpired": true, "InvalidAccessKeyId": true, "InvalidClientTokenId": true,
	"UnrecognizedClientException": true, "ExpiredToken": true, "ExpiredTokenException": true, "InvalidToken": true,
	"AuthorizationHeaderMalformed": true,

	"AccessDenied": false, "AccessDeniedException": false, "MalformedPolicyDocument": false, "PackedPolicyTooLarge": false,
	"RegionDisabled": false, "NoSuchBucket": false, "NoSuchKey": false, "PreconditionFailed": false,
	"ConditionalRequestConflict": false, "InvalidObjectState": false, "ResourceNotFoundException": false,
	"InvalidParameterException": false, "ThrottlingException": false, "SlowDown": false, "ServiceUnavailableException": false,
}

// AWSError reads the code of an AWS error answer and returns it only if it is
// one of the listed ones; no other word of the answer is returned. signing
// reports one about the signature, the key or the clock.
func AWSError(r model.Response) (code string, signing bool) {
	var found string
	if body := strings.TrimSpace(string(r.Body)); strings.HasPrefix(body, "<") {
		root, err := awsxml.Parse(r.Body)
		if err != nil {
			return "", false
		}
		if root.Name() == "ErrorResponse" {
			if root, err = root.Child("Error"); err != nil {
				return "", false
			}
		}
		if root.Name() != "Error" {
			return "", false
		}
		text, err := root.Text("Code")
		if err != nil {
			return "", false
		}
		found = string(text)
	} else {
		v, err := strictjson.DecodeAnswer(r.Body, len(r.Body))
		if err != nil {
			return "", false
		}
		o, _ := v.(map[string]any)
		found, _ = o["__type"].(string)
		if _, after, cut := strings.Cut(found, "#"); cut {
			found = after
		}
	}
	signing, listed := awsErrors[found]
	if !listed {
		return "", false
	}
	return found, signing
}

// ExplainAWS is why AWS failed a call, as a listed word. A refusal of the
// signature, the key or the clock is a fault upstream, whatever its status.
func ExplainAWS(r model.Response) (model.Code, string) {
	word, signing := AWSError(r)
	if signing {
		return model.CodeUpstreamError, word
	}
	return "", word
}
