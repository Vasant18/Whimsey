// Package github is the GitHub connector: the tools of a GitHub App installation,
// held to the repositories and limits of a connection. There is no tool that
// deletes, merges, force-pushes or changes a setting.
package github

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/schema"
)

const (
	connectorName = "github"
	version       = 1
	apiVersion    = "2022-11-28"

	defaultTitle = 256
	defaultBody  = 16000
	maxTitle     = 1024
	// GitHub takes no longer body, so none is sent with the footer on it.
	maxBody = 65536
)

var (
	repository = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,38}/[A-Za-z0-9._-]{1,100}$`)
	// The most a connection may name for each permission the tools use.
	levels = map[string][]string{"issues": {"read", "write"}, "contents": {"read"}, "pull_requests": {"read", "write"}}
)

// New returns the connector.
func New() connector.Connector { return github{} }

type github struct{}

func (github) Name() string { return connectorName }
func (github) Version() int { return version }

// Tools returns the tools that permissions_max leaves room for.
func (github) Tools(c connector.Connection) ([]connector.Tool, error) {
	s, err := read(c)
	if err != nil {
		return nil, err
	}
	var tools []connector.Tool
	for _, k := range kinds {
		if !s.allows(k.rights) {
			continue
		}
		t, err := k.tool()
		if err != nil {
			return nil, err
		}
		tools = append(tools, t)
	}
	if len(tools) == 0 {
		return nil, errors.New("permissions_max allows no tool")
	}
	return tools, nil
}

// settings is what a connection says, once it is known to be enforceable.
type settings struct {
	repos, internal []string
	most            map[string]string
	title, body     int
	footer          bool
}

func read(c connector.Connection) (settings, error) {
	b := c.Bounds
	s := settings{repos: b.Repos, internal: b.InternalRepos, most: b.PermissionsMax, title: b.MaxTitle, body: b.MaxBody, footer: b.Footer}
	fail := func(what string) (settings, error) { return settings{}, errors.New(what) }
	if err := b.Only("repos", "internal_repos", "permissions_max", "max_title", "max_body", "footer"); err != nil {
		return settings{}, err
	}
	switch {
	case c.Connector != connectorName:
		return fail("the connection is for another connector")
	case c.AppID <= 0 || c.InstallationID <= 0:
		return fail("a github connection needs app_id and installation_id")
	case c.Auth != (connector.Auth{}) || c.Document != "" || c.Operations != nil || c.NamesASite():
		return fail("a github connection takes no auth, document, operation, tenant, mailbox or cloud_id")
	case len(s.repos) == 0:
		return fail("repos lists no repository")
	case s.title < 0 || s.title > maxTitle:
		return fail(fmt.Sprintf("max_title is from 1 to %d", maxTitle))
	case s.body < 0 || s.body > maxBody:
		return fail(fmt.Sprintf("max_body is from 1 to %d", maxBody))
	}
	owner, _, _ := strings.Cut(s.repos[0], "/")
	for i, repo := range s.repos {
		if !wellFormed(repo) {
			return fail(fmt.Sprintf("repos: %q is not an owner and a name", repo))
		}
		if _, twice := find(s.repos[:i], repo); twice {
			return fail(fmt.Sprintf("repos lists %q twice", repo))
		}
		// A token is asked for by name alone, within the installation's account.
		if other, _, _ := strings.Cut(repo, "/"); !strings.EqualFold(owner, other) {
			return fail("repos has two owners, and an installation belongs to one")
		}
	}
	for _, repo := range s.internal {
		if _, ok := find(s.repos, repo); !ok {
			return fail(fmt.Sprintf("internal_repos: %q is not in repos", repo))
		}
	}
	for name, level := range s.most {
		// No tool writes contents; only a lease hands that out.
		lent := name == "contents" && level == "write" && c.Lease != nil
		if !lent && !slices.Contains(levels[name], level) {
			return fail(fmt.Sprintf("permissions_max: %q cannot be %q", name, level))
		}
	}
	if err := checkGrants(c.Lease, s); err != nil {
		return settings{}, err
	}
	if s.title == 0 {
		s.title = defaultTitle
	}
	if s.body == 0 {
		s.body = defaultBody
	}
	return s, nil
}

func wellFormed(repo string) bool {
	if !repository.MatchString(repo) {
		return false
	}
	_, name, _ := strings.Cut(repo, "/")
	return name != "." && name != ".." && !strings.HasSuffix(strings.ToLower(name), ".git")
}

// find returns the list's own spelling of a repository.
func find(list []string, repo string) (string, bool) {
	i := slices.IndexFunc(list, func(r string) bool { return strings.EqualFold(r, repo) })
	if i < 0 {
		return "", false
	}
	return list[i], true
}

func (s settings) allows(rights []string) bool {
	for _, right := range rights {
		name, level, _ := strings.Cut(right, ":")
		if most := s.most[name]; most != "write" && (most != "read" || level != "read") {
			return false
		}
	}
	return len(rights) > 0
}

type tool struct {
	kind *kind
	args *schema.Compiled
}

// Info returns a copy, so no caller can change what the next one is told.
func (t tool) Info() connector.Info {
	k := t.kind
	return connector.Info{
		Name: k.name, Version: version, Risk: k.risk, Description: k.description, Args: t.args,
		Rights: slices.Clone(k.rights), EffectKeys: k.keys(), ContentKeys: k.content(),
		ResultFields: slices.Clone(k.result), ContentTypes: []string{"application/json"},
		// A write answers with a number and nothing else.
		TrustedResult: k.risk != model.RiskRead,
	}
}

// Render checks the arguments against the connection's bounds and returns the
// effect, in the connection's spelling and with every default written in.
func (t tool) Render(args schema.Value, c connector.Connection) (model.Effect, error) {
	s, err := read(c)
	if err != nil {
		return model.Effect{}, bound("", "the connection cannot be enforced")
	}
	if !s.allows(t.kind.rights) {
		return model.Effect{}, bound("", "the tool needs more than permissions_max allows")
	}
	asked, _ := args.Get("repo").Text()
	repo, ok := find(s.repos, asked)
	if !ok || !wellFormed(repo) {
		return model.Effect{}, bound("repo", "the repository is not allowed for this connection")
	}
	fields := map[string]any{"repo": repo}
	if err := t.kind.render(args, call{s, c.Agent}, fields); err != nil {
		return model.Effect{}, err
	}
	_, internal := find(s.internal, repo)
	e := model.Effect{Tool: t.kind.name, ToolVersion: version, Risk: t.kind.risk, External: t.kind.risk != model.RiskRead && !internal, Fields: fields}
	if err := connector.CheckEffect(t.Info(), e); err != nil {
		return model.Effect{}, &model.Error{Code: model.CodeInternal, Message: "the effect cannot be shown"}
	}
	return e, nil
}

// Check takes the effect apart into arguments, renders them again on the
// connection as it is now, and accepts only the same effect.
func (t tool) Check(e model.Effect, c connector.Connection) error {
	stale := bound("", "the effect is not one this connection allows")
	args := maps.Clone(e.Fields)
	// A body without this footer renders into another one, and is refused below.
	if body, ok := args["body"].(string); ok && c.Bounds.Footer {
		args["body"] = strip(body, c.Agent)
	}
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
	no := func() (model.Request, error) {
		return model.Request{}, errors.New("github: the effect is not one of this tool")
	}
	keys := t.kind.keys()
	if e.Tool != t.kind.name || e.ToolVersion != version || e.Risk != t.kind.risk || len(e.Fields) != len(keys) {
		return no()
	}
	f := fields{}
	for _, key := range keys {
		switch v := e.Fields[key].(type) {
		case string:
			if t.kind.numeric(key) {
				return no()
			}
			f[key] = v
		case int64:
			if !t.kind.numeric(key) || v < 1 {
				return no()
			}
			f[key] = v
		default:
			return no()
		}
	}
	repo := f.text("repo")
	if !wellFormed(repo) || !utf8.ValidString(repo) {
		return no()
	}
	owner, name, _ := strings.Cut(repo, "/")
	r := model.Request{
		Method: "GET", ReadOnly: true,
		Path:   []model.Segment{model.Lit("repos"), model.Arg(owner), model.Arg(name)},
		Header: map[string]string{"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": apiVersion},
	}
	body := t.kind.request(f, &r)
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return no()
		}
		r.Method, r.ReadOnly, r.Body = "POST", false, data
		r.Header["Content-Type"] = "application/json"
	}
	if err := r.Check(); err != nil {
		return no()
	}
	return r, nil
}

func bound(field, message string) error {
	return &model.Error{Code: model.CodeBoundViolation, Field: field, Message: message}
}

// checkGrants holds every grant within the connection. A grant names both its
// bounds: GitHub gives everything the installation has for one that is left out.
func checkGrants(l *connector.Lease, s settings) error {
	if l == nil {
		return nil
	}
	for i, g := range l.Grants {
		fail := func(what string) error { return fmt.Errorf("lease grant %d: %s", i+1, what) }
		if len(g.Repositories) == 0 {
			return fail("repositories lists no repository")
		}
		if len(g.Permissions) == 0 {
			return fail("permissions names no permission")
		}
		for n, repo := range g.Repositories {
			if _, ok := find(s.repos, repo); !ok {
				return fail(fmt.Sprintf("repositories: %q is not in repos", repo))
			}
			if _, twice := find(g.Repositories[:n], repo); twice {
				return fail(fmt.Sprintf("repositories lists %q twice", repo))
			}
		}
		for _, name := range slices.Sorted(maps.Keys(g.Permissions)) {
			level, most := g.Permissions[name], s.most[name]
			if level != "read" && level != "write" {
				return fail(fmt.Sprintf("permissions: %q is read or write", name))
			}
			if most != "write" && (most != "read" || level != "read") {
				return fail(fmt.Sprintf("permissions: %q is more than permissions_max allows", name))
			}
		}
	}
	return nil
}
