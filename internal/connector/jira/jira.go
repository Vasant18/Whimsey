// Package jira is the connector for Jira Cloud, reached through the Atlassian
// gateway. A scope covers a whole site, so the project list, the form of a
// search, the absence of every edit, delete and transition, and the plainness
// of what is written are all kept here.
package jira

import (
	"errors"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/schema"
)

const (
	connectorName = "jira"
	version       = 1

	defaultSummary = 200
	mostSummary    = 255
	mostBody       = 16000
	defaultLimit   = 20
	mostLimit      = 50
	mostWords      = 8
	mostDays       = 365
	mostProjects   = 50
	mostTypes      = 20
	maxCursor      = 512
	defaultShown   = 10
	mostShown      = 50
)

var (
	projectKey = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,9}$`)
	issueKey   = regexp.MustCompile(`^([A-Z][A-Z0-9_]{1,9})-[1-9][0-9]{0,9}$`)
	word       = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)
	cursorOf   = regexp.MustCompile(`^[A-Za-z0-9_=-]{1,512}$`)
	// No quote, backslash or other character that a quoted JQL string treats
	// as anything but itself.
	typeName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9 _-]{0,58}[A-Za-z0-9])?$`)
)

// New returns the connector.
func New() connector.Connector { return jira{} }

type jira struct{}

func (jira) Name() string { return connectorName }
func (jira) Version() int { return version }

// Tools returns the tools of a connection: a connection with no issue types
// has no create_issue.
func (jira) Tools(c connector.Connection) ([]connector.Tool, error) {
	s, err := read(c)
	if err != nil {
		return nil, err
	}
	var tools []connector.Tool
	for _, k := range kinds {
		if k.name == "create_issue" && len(s.types) == 0 {
			continue
		}
		t, err := k.tool(s)
		if err != nil {
			return nil, err
		}
		tools = append(tools, t)
	}
	return tools, nil
}

// settings is what a connection says, once it is known to be enforceable.
type settings struct {
	cloud              string
	projects, internal []string
	types              []string
	summary, body      int
	footer             bool
}

func read(c connector.Connection) (settings, error) {
	b := c.Bounds
	s := settings{
		cloud: c.CloudID, projects: slices.Clone(b.Projects), internal: slices.Clone(b.InternalProjects),
		types: slices.Clone(b.IssueTypes), summary: b.MaxSummary, body: b.MaxBody, footer: b.Footer,
	}
	fail := func(what string) (settings, error) { return settings{}, errors.New(what) }
	if err := b.Only("projects", "internal_projects", "issue_types", "max_summary", "max_body", "footer"); err != nil {
		return settings{}, err
	}
	switch {
	case c.Connector != connectorName:
		return fail("the connection is for another connector")
	case c.AppID != 0 || c.InstallationID != 0 || c.Document != "" || c.Operations != nil || c.Tenant != "" || c.Mailbox != "":
		return fail("a jira connection takes no app, installation, document, operation, tenant or mailbox")
	case c.Auth != (connector.Auth{}) && !(c.Auth.Kind == "basic" && c.Auth.Name == "" && validUser(c.Auth.Username)):
		return fail("auth is only basic with the account's address as username, for a scoped API token")
	case c.CloudID == "":
		return fail("cloud_id names no site")
	case len(s.projects) == 0 || len(s.projects) > mostProjects:
		return fail(fmt.Sprintf("projects lists from 1 to %d project keys", mostProjects))
	case len(s.types) > mostTypes:
		return fail(fmt.Sprintf("issue_types lists at most %d names", mostTypes))
	case s.summary < 0 || s.summary > mostSummary:
		return fail(fmt.Sprintf("max_summary is from 1 to %d", mostSummary))
	case s.body < 0 || s.body > mostBody:
		return fail(fmt.Sprintf("max_body is from 1 to %d", mostBody))
	}
	for i, p := range s.projects {
		if !projectKey.MatchString(p) {
			return fail(fmt.Sprintf("projects: %q is not a project key", p))
		}
		if slices.Contains(s.projects[:i], p) {
			return fail(fmt.Sprintf("projects lists %q twice", p))
		}
	}
	for _, p := range s.internal {
		if !slices.Contains(s.projects, p) {
			return fail(fmt.Sprintf("internal_projects: %q is not in projects", p))
		}
	}
	for i, name := range s.types {
		if !typeName.MatchString(name) {
			return fail(fmt.Sprintf("issue_types: %q is not a name of letters, digits, spaces, hyphens and underscores", name))
		}
		if slices.Contains(s.types[:i], name) {
			return fail(fmt.Sprintf("issue_types lists %q twice", name))
		}
	}
	if s.summary == 0 {
		s.summary = defaultSummary
	}
	if s.body == 0 {
		s.body = mostBody
	}
	return s, nil
}

func validUser(u string) bool {
	got, err := connector.Address(u)
	return err == nil && got == u
}

type tool struct {
	kind *kind
	args *schema.Compiled
	// The connection the tool was made for, which a request and an answer are
	// held to.
	on settings
}

// Info returns a copy, so no caller can change what the next one is told.
func (t tool) Info() connector.Info {
	k := t.kind
	return connector.Info{
		Name: k.name, Version: version, Risk: k.risk, Description: k.description, Args: t.args,
		Rights: slices.Clone(k.rights), EffectKeys: slices.Clone(k.effect), ContentKeys: slices.Clone(k.content),
		ResultFields: slices.Clone(k.result), ContentTypes: []string{"application/json"},
		// A write answers with an identifier and nothing else.
		TrustedResult: k.risk != model.RiskRead,
	}
}

// Render checks the arguments against the connection's bounds and returns the
// effect, with every default written in and the text as Jira will store it.
func (t tool) Render(args schema.Value, c connector.Connection) (model.Effect, error) {
	s, err := read(c)
	if err != nil {
		return model.Effect{}, bound("", "the connection cannot be enforced")
	}
	fields := map[string]any{}
	external, err := t.kind.render(args, call{s, c.Agent}, fields)
	if err != nil {
		return model.Effect{}, err
	}
	e := model.Effect{Tool: t.kind.name, ToolVersion: version, Risk: t.kind.risk, External: external, Fields: fields}
	if err := connector.CheckEffect(t.Info(), e); err != nil {
		return model.Effect{}, &model.Error{Code: model.CodeInternal, Message: "the effect cannot be shown"}
	}
	return e, nil
}

// Check takes the effect apart into arguments, renders them again on the
// connection as it is now, and accepts only the same effect.
func (t tool) Check(e model.Effect, c connector.Connection) error {
	stale := bound("", "the effect is not one this connection allows")
	args := t.kind.unrender(maps.Clone(e.Fields), c)
	value, err := t.args.Validate(args)
	if err != nil {
		return stale
	}
	again, err := t.Render(value, c)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(e, again) {
		return stale
	}
	return nil
}

// Build makes the request from the effect alone, and only from one that holds
// exactly the fields of the tool.
func (t tool) Build(e model.Effect) (model.Request, error) {
	f, ok := t.fieldsOf(e)
	if !ok {
		return model.Request{}, errors.New("jira: the effect is not one of this tool")
	}
	r, err := t.kind.build(f, t.on)
	if err != nil {
		return model.Request{}, errors.New("jira: the effect is not one of this tool")
	}
	if err := r.Check(); err != nil {
		return model.Request{}, errors.New("jira: the effect is not one of this tool")
	}
	return r, nil
}

// fieldsOf holds an effect to the tool: its name, version and risk, and exactly
// the fields it declares, each of the form that may be sent and, where it names
// a project, listed.
func (t tool) fieldsOf(e model.Effect) (fields, bool) {
	if e.Tool != t.kind.name || e.ToolVersion != version || e.Risk != t.kind.risk || len(e.Fields) != len(t.kind.effect) {
		return nil, false
	}
	f := fields{}
	for _, key := range t.kind.effect {
		v, ok := e.Fields[key]
		if !ok || !t.on.valid(key, v) {
			return nil, false
		}
		f[key] = v
	}
	return f, true
}

// guarded is the tool that comments on an issue that is already there.
type guarded struct{ tool }

// Guard is the read of the issue's project, built from its key.
func (g guarded) Guard(e model.Effect, _ connector.Connection) (model.Request, error) {
	f, ok := g.fieldsOf(e)
	if !ok {
		return model.Request{}, errors.New("jira: the effect is not one of this tool")
	}
	return g.on.request("GET", []model.Segment{model.Lit("issue"), model.Arg(f.text("key"))}, map[string][]string{"fields": {"project"}}, nil), nil
}

// Admit lets the comment go on only if the issue still lives under its key, in
// a project the connection lists, and a comment there is not shown to a
// customer where the connection says it is internal.
func (g guarded) Admit(r model.Response, e model.Effect, _ connector.Connection) error {
	unusable := &model.Error{Code: model.CodeUpstreamError, Message: "the answer to the guard cannot be used"}
	no := bound("key", "the issue is not where the connection's bounds say")
	answer, ok := connector.Object(r)
	if !ok {
		return unusable
	}
	key, _ := answer["key"].(string)
	fields, _ := answer["fields"].(map[string]any)
	project, _ := fields["project"].(map[string]any)
	pkey, _ := project["key"].(string)
	want, _ := e.Fields["key"].(string)
	if key == "" || pkey == "" {
		return unusable
	}
	kind, _ := project["projectTypeKey"].(string)
	kind = strings.ToLower(strings.TrimSpace(kind))
	switch {
	case key != want || pkey != projectOf(want) || !slices.Contains(g.on.projects, pkey):
		return no
	// A kind that is missing or not known could be the one that matters, written another way.
	case !slices.Contains(projectKinds, kind):
		return bound("key", "the kind of the project is not one that is known")
	case kind == "service_desk" && slices.Contains(g.on.internal, pkey):
		return bound("key", "the project serves customers, so a comment there is not internal")
	}
	return nil
}

// projectKinds are the kinds of project that Jira documents.
var projectKinds = []string{"software", "business", "service_desk"}

func projectOf(key string) string {
	m := issueKey.FindStringSubmatch(key)
	if m == nil {
		return ""
	}
	return m[1]
}

// request makes a request on the site of the connection.
func (s settings) request(method string, path []model.Segment, query map[string][]string, body []byte) model.Request {
	r := model.Request{
		Method: method, ReadOnly: method == "GET", Body: body, Query: query,
		Path:   append([]model.Segment{model.Lit("ex"), model.Lit("jira"), model.Arg(s.cloud), model.Lit("rest"), model.Lit("api"), model.Lit("3")}, path...),
		Header: map[string]string{"Accept": "application/json"},
	}
	if body != nil {
		r.Header["Content-Type"] = "application/json"
	}
	return r
}

// valid reports whether a field of an effect has the form that may be sent.
func (s settings) valid(key string, v any) bool {
	switch key {
	case "projects":
		l, ok := v.([]any)
		if !ok || len(l) == 0 || len(l) > mostProjects {
			return false
		}
		for i, x := range l {
			p, ok := x.(string)
			if !ok || !slices.Contains(s.projects, p) || slices.Contains(textsOf(l[:i]), p) {
				return false
			}
		}
		return true
	case "words":
		l, ok := v.([]any)
		if !ok || len(l) > mostWords {
			return false
		}
		for _, x := range l {
			if w, ok := x.(string); !ok || !word.MatchString(w) {
				return false
			}
		}
		return true
	case "issue_type":
		name, ok := v.(string)
		return ok && (name == "" || typeName.MatchString(name) && slices.Contains(s.types, name))
	case "updated_after_days":
		n, ok := v.(int64)
		return ok && n >= 0 && n <= mostDays
	case "limit":
		n, ok := v.(int64)
		return ok && n >= 1 && n <= mostLimit
	case "max_comments":
		n, ok := v.(int64)
		return ok && n >= 0 && n <= mostShown
	case "page_cursor":
		c, ok := v.(string)
		return ok && (c == "" || cursorOf.MatchString(c))
	case "key":
		k, ok := v.(string)
		return ok && issueKey.MatchString(k) && slices.Contains(s.projects, projectOf(k))
	case "project":
		p, ok := v.(string)
		return ok && slices.Contains(s.projects, p)
	case "summary":
		text, ok := v.(string)
		return ok && connector.CheckLine(text) == nil && text == strings.TrimSpace(text) && lengthIn(text, 1, mostSummary)
	case "description", "body":
		text, ok := v.(string)
		return ok && connector.CheckText(text) == nil && strings.TrimSpace(text) != ""
	}
	return false
}

func lengthIn(s string, least, most int) bool {
	n := utf8.RuneCountInString(s)
	return n >= least && n <= most
}

func textsOf(l []any) []string {
	var out []string
	for _, x := range l {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func bound(field, message string) error {
	return &model.Error{Code: model.CodeBoundViolation, Field: field, Message: message}
}
