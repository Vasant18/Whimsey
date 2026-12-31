package fakeaws

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
)

// policy is a session policy in the one form the connectors write. Anything
// else is refused, so that nothing is allowed by being misread.
type policy struct {
	Version   string
	Statement []struct {
		Effect, Action string
		Resource       []string
		Condition      map[string]map[string][]string
	}
}

func parsePolicy(text string) (*policy, error) {
	var p policy
	d := json.NewDecoder(strings.NewReader(text))
	d.DisallowUnknownFields()
	bad := errors.New("fakeaws: not a policy that is read")
	if d.Decode(&p) != nil || d.More() || p.Version != "2012-10-17" || len(p.Statement) == 0 {
		return nil, bad
	}
	for _, s := range p.Statement {
		if s.Effect != "Allow" || s.Action == "" || len(s.Resource) == 0 {
			return nil, bad
		}
		for operator, keys := range s.Condition {
			for key := range keys {
				if operator != "StringLike" || key != "s3:prefix" {
					return nil, bad
				}
			}
		}
	}
	return &p, nil
}

// allows reports whether the policy lets an action on a resource through. keys
// are the condition keys of the request.
func (p *policy) allows(action, resource string, keys map[string]string) bool {
	for _, s := range p.Statement {
		if !like(s.Action, action) || !slices.ContainsFunc(s.Resource, func(r string) bool { return like(r, resource) }) {
			continue
		}
		met := true
		for key, patterns := range s.Condition["StringLike"] {
			value, present := keys[key]
			met = met && present && slices.ContainsFunc(patterns, func(x string) bool { return like(x, value) })
		}
		if met {
			return true
		}
	}
	return false
}

// like matches as IAM does: "*" is any run of characters and "?" any one.
func like(pattern, s string) bool {
	star, from := -1, 0
	i, j := 0, 0
	for j < len(s) {
		switch {
		case i < len(pattern) && pattern[i] == '*':
			star, from = i, j
			i++
		case i < len(pattern) && (pattern[i] == '?' || pattern[i] == s[j]):
			i, j = i+1, j+1
		case star >= 0:
			from++
			i, j = star+1, from
		default:
			return false
		}
	}
	for i < len(pattern) && pattern[i] == '*' {
		i++
	}
	return i == len(pattern)
}
