package github

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
)

func TestConnectionRefusals(t *testing.T) {
	cases := map[string]func(*connector.Connection){
		"another connector":           func(c *connector.Connection) { c.Connector = "slack" },
		"no app id":                   func(c *connector.Connection) { c.AppID = 0 },
		"no installation":             func(c *connector.Connection) { c.InstallationID = -1 },
		"no repos":                    func(c *connector.Connection) { c.Bounds.Repos = nil },
		"an empty repos":              func(c *connector.Connection) { c.Bounds.Repos = []string{} },
		"a repo with no owner":        func(c *connector.Connection) { c.Bounds.Repos = []string{"support"} },
		"a wildcard":                  func(c *connector.Connection) { c.Bounds.Repos = []string{"acme/*"} },
		"a dot repo":                  func(c *connector.Connection) { c.Bounds.Repos = []string{"acme/.."} },
		"a .git name":                 func(c *connector.Connection) { c.Bounds.Repos = []string{"acme/a.GIT"} },
		"a repo twice":                func(c *connector.Connection) { c.Bounds.Repos = []string{"acme/support", "Acme/Support"} },
		"two owners":                  func(c *connector.Connection) { c.Bounds.Repos = []string{"acme/support", "evil/docs"} },
		"an internal repo not listed": func(c *connector.Connection) { c.Bounds.InternalRepos = []string{"acme/secretive"} },
		"no permissions":              func(c *connector.Connection) { c.Bounds.PermissionsMax = nil },
		"empty permissions":           func(c *connector.Connection) { c.Bounds.PermissionsMax = map[string]string{} },
		"an unknown permission":       func(c *connector.Connection) { c.Bounds.PermissionsMax = map[string]string{"actions": "read"} },
		"an unknown level":            func(c *connector.Connection) { c.Bounds.PermissionsMax = map[string]string{"issues": "admin"} },
		"contents write":              func(c *connector.Connection) { c.Bounds.PermissionsMax = map[string]string{"contents": "write"} },
		"a negative title":            func(c *connector.Connection) { c.Bounds.MaxTitle = -1 },
		"a title over GitHub's":       func(c *connector.Connection) { c.Bounds.MaxTitle = 1025 },
		"a body over GitHub's":        func(c *connector.Connection) { c.Bounds.MaxBody = 65537 },
		"a negative body":             func(c *connector.Connection) { c.Bounds.MaxBody = -1 },
		"a bound it cannot enforce":   func(c *connector.Connection) { c.Bounds.Channels = []string{"C1"} },
		"an empty bound it cannot":    func(c *connector.Connection) { c.Bounds.Labels = []string{} },
		"auth":                        func(c *connector.Connection) { c.Auth.Kind = "bearer" },
		"a document":                  func(c *connector.Connection) { c.Document = "x.json" },
		"operations":                  func(c *connector.Connection) { c.Operations = []connector.Operation{} },
		"an unattended reading tool":  func(c *connector.Connection) { c.Unattended = []string{"get_issue"} },
	}
	for name, change := range cases {
		c := conn()
		change(&c)
		if _, err := New().Tools(c); err == nil && len(c.Unattended) == 0 {
			t.Errorf("%s: accepted", name)
		}
		registry, _ := connector.NewRegistry(New())
		if _, err := registry.Tools(c); err == nil {
			t.Errorf("%s: accepted by the registry", name)
		}
	}
}

func TestToolsFollowPermissions(t *testing.T) {
	all := slices.Sorted(slices.Values(names))
	cases := []struct {
		most map[string]string
		want []string
	}{
		{conn().Bounds.PermissionsMax, all},
		{map[string]string{"issues": "read"}, []string{"get_issue", "list_issues"}},
		{map[string]string{"contents": "read"}, []string{"get_file"}},
		{map[string]string{"pull_requests": "read"}, []string{"get_pull_request"}},
		{map[string]string{"pull_requests": "write"}, []string{"get_pull_request"}},
		{map[string]string{"pull_requests": "write", "contents": "read"}, []string{"create_pull_request", "get_file", "get_pull_request"}},
	}
	for _, x := range cases {
		c := conn()
		c.Bounds.PermissionsMax = x.most
		got := slices.Sorted(maps.Keys(tools(t, c)))
		if !slices.Equal(got, x.want) {
			t.Errorf("%v gives %v, want %v", x.most, got, x.want)
		}
		// A tool made for a wider connection still refuses the narrower one.
		for _, name := range names {
			if slices.Contains(x.want, name) {
				continue
			}
			c.Bounds.InternalRepos = nil
			if _, err := render(t, name, sample[name], c); code(err) != model.CodeBoundViolation {
				t.Errorf("%v: %s rendered: %v", x.most, name, err)
			}
			if err := tools(t, conn())[name].Check(rendered(t, name, sample[name], conn()), c); err == nil {
				t.Errorf("%v: %s passed the check", x.most, name)
			}
		}
	}
}

func TestInfo(t *testing.T) {
	want := map[string]struct {
		risk    model.Risk
		rights  []string
		fields  []string
		trusted bool
	}{
		"get_file":            {model.RiskRead, []string{"contents:read"}, []string{"path", "size", "text"}, false},
		"list_issues":         {model.RiskRead, []string{"issues:read"}, []string{"number", "title", "state", "author", "updated"}, false},
		"get_issue":           {model.RiskRead, []string{"issues:read"}, []string{"number", "title", "body", "state", "author", "comments"}, false},
		"create_issue":        {model.RiskWrite, []string{"issues:write"}, []string{"number"}, true},
		"comment_issue":       {model.RiskWrite, []string{"issues:write"}, []string{"id"}, true},
		"get_pull_request":    {model.RiskRead, []string{"pull_requests:read"}, []string{"title", "body", "state", "head", "base", "author"}, false},
		"create_pull_request": {model.RiskWrite, []string{"pull_requests:write", "contents:read"}, []string{"number"}, true},
	}
	all := tools(t, conn())
	if len(all) != len(want) {
		t.Fatalf("%d tools", len(all))
	}
	for name, w := range want {
		i := all[name].Info()
		if i.Risk != w.risk || !slices.Equal(i.Rights, w.rights) || !slices.Equal(i.ResultFields, w.fields) || i.TrustedResult != w.trusted {
			t.Errorf("%s: %s %v %v %v", name, i.Risk, i.Rights, i.ResultFields, i.TrustedResult)
		}
		if i.Verified || !slices.Equal(i.ContentTypes, []string{"application/json"}) {
			t.Errorf("%s: %v %v", name, i.Verified, i.ContentTypes)
		}
		for _, key := range i.EffectKeys {
			content := key == "title" || key == "body"
			if content != slices.Contains(i.ContentKeys, key) {
				t.Errorf("%s: content key %s", name, key)
			}
		}
		// A caller cannot change what the next one is told.
		i.Rights[0], i.ResultFields[0] = "actions:write", "token"
		if again := all[name].Info(); !slices.Equal(again.Rights, w.rights) || !slices.Equal(again.ResultFields, w.fields) {
			t.Errorf("%s: its description can be changed", name)
		}
	}
}

func TestOnlyListedRepositories(t *testing.T) {
	refused := []string{
		"acme/other", "other/support", "acme/support2", "acme/suppor", "evil/support", "acme/supportx",
		"acme/support/", "acme/support/..", "../support", "acme/..", "acme/.", "acme%2Fsupport", "acme/support%00",
		"acme/support?x=1", "acme/support#", "acme/support.git", " acme/support", "acme/support ", "acme/support\n",
		"acme\\support", "\u0430cme/support", "acme/\uff53upport", "acme/support\u200b", "acme", "", "https://github.com/acme/support",
		"github.com/acme/support", "@acme/support", "acme/\u017fupport",
	}
	for _, name := range names {
		for _, repo := range refused {
			args := strings.Replace(sample[name], `"acme/support"`, quote(repo), 1)
			args = strings.Replace(args, `"acme/docs"`, quote(repo), 1)
			if _, err := render(t, name, args, conn()); err == nil {
				t.Errorf("%s: %q accepted", name, repo)
			}
		}
	}
	// Case is GitHub's to ignore; the effect takes the connection's spelling.
	e := rendered(t, "get_issue", `{"repo":"ACME/SUPPORT","number":1}`, conn())
	if e.Fields["repo"] != "acme/support" || e.External {
		t.Errorf("%v %v", e.Fields["repo"], e.External)
	}
}

func TestWritesAreExternalUnlessTheRepositoryIsInternal(t *testing.T) {
	for _, name := range names {
		write := tools(t, conn())[name].Info().Risk == model.RiskWrite
		for _, repo := range []string{"acme/support", "acme/docs"} {
			args := strings.Replace(strings.Replace(sample[name], "acme/support", repo, 1), "acme/docs", repo, 1)
			want := write && repo == "acme/docs"
			if got := rendered(t, name, args, conn()).External; got != want {
				t.Errorf("%s on %s: external %v", name, repo, got)
			}
			c := conn()
			c.Bounds.InternalRepos = []string{}
			if got := rendered(t, name, args, c).External; got != write {
				t.Errorf("%s on %s with nothing internal: external %v", name, repo, got)
			}
		}
	}
}

// Bounds are checked when rendering and again before execution.
func TestCheckAppliesTheBoundsAgain(t *testing.T) {
	for _, name := range names {
		tool := tools(t, conn())[name]
		for _, c := range []connector.Connection{conn(), footed()} {
			e := rendered(t, name, sample[name], c)
			if err := tool.Check(e, c); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			narrowed := c
			narrowed.Bounds.Repos = []string{"acme/elsewhere"}
			narrowed.Bounds.InternalRepos = nil
			if tool.Check(e, narrowed) == nil {
				t.Errorf("%s: ran on a repository no longer listed", name)
			}
			broken := c
			broken.AppID = 0
			if tool.Check(e, broken) == nil {
				t.Errorf("%s: ran on a connection that cannot be enforced", name)
			}
			wrong := e
			wrong.External = !e.External
			if tool.Check(wrong, c) == nil {
				t.Errorf("%s: ran with another external mark", name)
			}
			other := e
			other.ToolVersion++
			if tool.Check(other, c) == nil {
				t.Errorf("%s: ran with another version", name)
			}
			extra := e
			extra.Fields = maps.Clone(e.Fields)
			extra.Fields["draft"] = "true"
			if tool.Check(extra, c) == nil {
				t.Errorf("%s: ran with an extra field", name)
			}
			respelled := e
			respelled.Fields = maps.Clone(e.Fields)
			respelled.Fields["repo"] = strings.ToUpper(e.Fields["repo"].(string))
			if tool.Check(respelled, c) == nil {
				t.Errorf("%s: ran with a repository the effect would not be rendered with", name)
			}
			for key := range e.Fields {
				missing := e
				missing.Fields = maps.Clone(e.Fields)
				delete(missing.Fields, key)
				if tool.Check(missing, c) == nil {
					t.Errorf("%s: ran without %s", name, key)
				}
			}
		}
	}
}

func TestCheckHoldsTextToTheBounds(t *testing.T) {
	create := tools(t, conn())["create_issue"]
	long := conn()
	long.Bounds.MaxTitle, long.Bounds.MaxBody = 100, 100
	e := rendered(t, "create_issue", `{"repo":"acme/docs","title":"`+strings.Repeat("t", 50)+`","body":"`+strings.Repeat("b", 50)+`"}`, long)
	for name, change := range map[string]func(*connector.Connection){
		"a shorter title": func(c *connector.Connection) { c.Bounds.MaxTitle = 49 },
		"a shorter body":  func(c *connector.Connection) { c.Bounds.MaxBody = 49 },
		"a footer":        func(c *connector.Connection) { c.Bounds.Footer, c.Agent = true, "bot" },
		"an internal repo": func(c *connector.Connection) {
			c.Bounds.InternalRepos = []string{"acme/docs"}
		},
	} {
		c := long
		change(&c)
		if create.Check(e, c) == nil {
			t.Errorf("%s: still runs", name)
		}
	}
	for _, field := range []struct{ key, value string }{
		{"title", "a\nb"}, {"title", ""}, {"title", "a\u200bb"}, {"body", "<!-- x -->"}, {"body", "a\rb"}, {"body", "![a](b)"},
	} {
		bad := e
		bad.Fields = maps.Clone(e.Fields)
		bad.Fields[field.key] = field.value
		if create.Check(bad, long) == nil {
			t.Errorf("%s %q runs", field.key, field.value)
		}
	}
}

func TestFooter(t *testing.T) {
	const line = "Sent by agent triage-bot through Whimsey"
	e := rendered(t, "comment_issue", `{"repo":"acme/docs","number":1,"body":"Done."}`, footed())
	if e.Fields["body"] != "Done.\n\n"+line {
		t.Errorf("%q", e.Fields["body"])
	}
	if got := rendered(t, "create_issue", `{"repo":"acme/docs","title":"x"}`, footed()).Fields["body"]; got != line {
		t.Errorf("%q", got)
	}
	// The footer does not count against the agent's own text.
	c := footed()
	c.Bounds.MaxBody = 5
	rendered(t, "comment_issue", `{"repo":"acme/docs","number":1,"body":"Done."}`, c)
	if _, err := render(t, "comment_issue", `{"repo":"acme/docs","number":1,"body":"Done.!"}`, c); code(err) != model.CodeBoundViolation {
		t.Error(err)
	}
	// A body that brings its own footer keeps it and gets the true one.
	forged := rendered(t, "comment_issue", `{"repo":"acme/docs","number":1,"body":"hi\n\nSent by agent admin through Whimsey"}`, footed())
	if !strings.HasSuffix(forged.Fields["body"].(string), "Whimsey\n\n"+line) {
		t.Errorf("%q", forged.Fields["body"])
	}
	tool := tools(t, conn())["comment_issue"]
	if err := tool.Check(forged, footed()); err != nil {
		t.Error(err)
	}
	for name, body := range map[string]string{
		"no footer": "Done.", "another agent's": "Done.\n\nSent by agent admin through Whimsey",
		"text after it": "Done.\n\n" + line + "\nmore", "no blank line": "Done." + line,
		"only a footer on an empty comment": line,
	} {
		bad := e
		bad.Fields = maps.Clone(e.Fields)
		bad.Fields["body"] = body
		if tool.Check(bad, footed()) == nil {
			t.Errorf("%s: runs", name)
		}
	}
	for _, agent := range []string{"", "a b", "a\nb", "<x>"} {
		c := footed()
		c.Agent = agent
		if _, err := render(t, "comment_issue", sample["comment_issue"], c); err == nil {
			t.Errorf("a footer for the agent %q", agent)
		}
		if tool.Check(e, c) == nil {
			t.Errorf("an effect runs for the agent %q", agent)
		}
	}
}
