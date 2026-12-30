package jira

import (
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
)

func issueAs(key, project, kind string) string {
	p := `{"key":"` + project + `"`
	if kind != "" {
		p += `,"projectTypeKey":` + kind
	}
	return `{"id":"10001","key":"` + key + `","fields":{"project":` + p + `}}}`
}

func guardOf(t *testing.T, c connector.Connection) (connector.Guarded, model.Effect) {
	t.Helper()
	g, ok := tools(t, c)["comment_issue"].(connector.Guarded)
	if !ok {
		t.Fatal("comment_issue has no guard")
	}
	return g, rendered(t, "comment_issue", `{"key":"SUP-12","body":"Hi."}`, c)
}

// A comment is sent only if the issue lives in a listed project now, under the
// key that was approved.
func TestAJiraWriteChecksWhereTheIssueLives(t *testing.T) {
	g, e := guardOf(t, conn())

	// The guard is a read built from the effect alone.
	r, err := g.Guard(e, conn())
	if err != nil {
		t.Fatal(err)
	}
	if err := connector.CheckGuard(r); err != nil {
		t.Error(err)
	}
	if r.Method != "GET" || r.Query.Get("fields") != "project" || len(r.Query) != 1 || r.Path[len(r.Path)-1].Text() != "SUP-12" {
		t.Errorf("the guard is %s", wire(r))
	}
	if bad := e; true {
		bad.Fields = map[string]any{"key": "SUP-12"}
		if _, err := g.Guard(bad, conn()); err == nil {
			t.Error("a guard was built from half an effect")
		}
	}

	for name, c := range map[string]struct {
		r    model.Response
		want model.Code // empty admits
	}{
		"in its project":                                               {reply(200, issueAs("SUP-12", "SUP", `"business"`)), ""},
		"in a software project":                                        {reply(200, issueAs("SUP-12", "SUP", `"software"`)), ""},
		"moved to an unlisted project":                                 {reply(200, issueAs("SECRET-4", "SECRET", "")), model.CodeBoundViolation},
		"moved to another listed project":                              {reply(200, issueAs("DOCS-9", "DOCS", "")), model.CodeBoundViolation},
		"under the old key, in a listed project that is not its key's": {reply(200, issueAs("SUP-12", "DOCS", "")), model.CodeBoundViolation},
		"another issue":                                                {reply(200, issueAs("SUP-13", "SUP", "")), model.CodeBoundViolation},
		"a project that is not a listed one under a listed key":        {reply(200, issueAs("SUP-12", "OTHER", "")), model.CodeBoundViolation},
		"a kind of project of the wrong kind":                          {reply(200, issueAs("SUP-12", "SUP", `{"a":1}`)), model.CodeBoundViolation},
		"a kind that is a number":                                      {reply(200, issueAs("SUP-12", "SUP", `7`)), model.CodeBoundViolation},
		"a key that is not text":                                       {reply(200, `{"key":12,"fields":{"project":{"key":"SUP"}}}`), model.CodeUpstreamError},
		"no key":                                                       {reply(200, `{"fields":{"project":{"key":"SUP"}}}`), model.CodeUpstreamError},
		"no project":                                                   {reply(200, `{"key":"SUP-12","fields":{}}`), model.CodeUpstreamError},
		"a project that is a text":                                     {reply(200, `{"key":"SUP-12","fields":{"project":"SUP"}}`), model.CodeUpstreamError},
		"not JSON":                                                     {reply(200, `<html>`), model.CodeUpstreamError},
		"a list":                                                       {reply(200, `[]`), model.CodeUpstreamError},
		"repeated keys":                                                {reply(200, `{"key":"SECRET-1","key":"SUP-12","fields":{"project":{"key":"SUP"}}}`), model.CodeUpstreamError},
		"not a success":                                                {reply(404, issueAs("SUP-12", "SUP", "")), model.CodeUpstreamError},
		"a long answer":                                                {reply(200, `{"key":"SUP-12","pad":"`+strings.Repeat("a", 1<<10)+`"}`), model.CodeUpstreamError},
	} {
		err := g.Admit(c.r, e, conn())
		if got := code(err); got != c.want {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}

	// An effect that names a project the connection does not list is not admitted,
	// whatever the answer says.
	elsewhere := clone(e, func(f map[string]any) { f["key"] = "SECRET-4" })
	if err := g.Admit(reply(200, issueAs("SECRET-4", "SECRET", "")), elsewhere, conn()); code(err) != model.CodeBoundViolation {
		t.Errorf("an issue of an unlisted project was admitted: %v", err)
	}
}

// A project that serves customers is not internal: a comment there would be
// read by them. Listed as external, it is admitted, and its write is held.
func TestACommentOnAServiceProjectIsNotInternal(t *testing.T) {
	desk := reply(200, issueAs("DOCS-3", "DOCS", `"service_desk"`))
	g, e := guardOf(t, conn())
	internal := rendered(t, "comment_issue", `{"key":"DOCS-3","body":"Hi."}`, conn())
	if internal.External {
		t.Fatal("DOCS is listed as internal")
	}
	if err := g.Admit(desk, internal, conn()); code(err) != model.CodeBoundViolation {
		t.Errorf("a comment on an internal project of the service kind: %v", err)
	}
	external := reply(200, issueAs("SUP-12", "SUP", `"service_desk"`))
	if err := g.Admit(external, e, conn()); err != nil || !e.External {
		t.Errorf("a comment on a service project that is listed as external: %v, external %v", err, e.External)
	}
}

// Only the write to an issue that is already there has a guard, and the
// registry holds it to a read.
func TestOnlyACommentIsGuarded(t *testing.T) {
	for name, tool := range tools(t, conn()) {
		_, guarded := tool.(connector.Guarded)
		if guarded != (name == "comment_issue") {
			t.Errorf("%s: guarded is %v", name, guarded)
		}
	}
}

// The kind of the project is read as written by a provider that is wrong in
// small ways: case, space, or a value that says nothing, and never as a reason
// to let a comment reach customers.
func TestTheKindOfAServiceProjectIsNotReadNarrowly(t *testing.T) {
	g, _ := guardOf(t, conn())
	internal := rendered(t, "comment_issue", `{"key":"DOCS-3","body":"Hi."}`, conn())
	for _, kind := range []string{`"SERVICE_DESK"`, `"Service_Desk"`, `"service_desk "`, `" service_desk"`, `""`, `"\tservice_desk"`} {
		if err := g.Admit(reply(200, issueAs("DOCS-3", "DOCS", kind)), internal, conn()); code(err) != model.CodeBoundViolation {
			t.Errorf("a comment on an internal project whose kind is %s: %v", kind, err)
		}
	}
	for _, kind := range []string{`"software"`, `"business"`} {
		if err := g.Admit(reply(200, issueAs("DOCS-3", "DOCS", kind)), internal, conn()); err != nil {
			t.Errorf("a comment on an internal project whose kind is %s: %v", kind, err)
		}
	}
}

// A kind that is missing, empty or not one that is known is not a reason to
// let a comment go on: it could be the kind that matters, written in a way this
// guard does not read. It is refused where the project is listed as internal
// and where it is not.
func TestAProjectOfAKindThatIsNotKnownIsRefused(t *testing.T) {
	g, _ := guardOf(t, conn())
	for project, key := range map[string]string{"DOCS": "DOCS-3", "SUP": "SUP-12"} {
		e := rendered(t, "comment_issue", `{"key":"`+key+`","body":"Hi."}`, conn())
		for name, kind := range map[string]string{
			"missing": "", "null": `null`, "empty": `""`, "spaces": `"  "`, "a zero-width space": `"service\u200b_desk"`,
			"one at the end": `"service_desk\u200b"`, "a letter that looks alike": `"s\u0435rvice_desk"`, "without the underscore": `"servicedesk"`,
			"with a dash": `"service-desk"`, "a kind of another product": `"product_discovery"`, "a kind that is longer": `"software_plus"`,
			"a number": `7`, "a list": `["software"]`, "a flag": `true`, "an object": `{"key":"software"}`, "a kind and a newline inside": `"soft\nware"`,
		} {
			if err := g.Admit(reply(200, issueAs(key, project, kind)), e, conn()); code(err) != model.CodeBoundViolation {
				t.Errorf("%s, a project of a kind that is %s: %v", project, name, err)
			}
		}
		for _, kind := range []string{`"software"`, `"business"`, `"service_desk"`, `"SOFTWARE"`, `" Business\t"`, `"Service_Desk "`} {
			err := g.Admit(reply(200, issueAs(key, project, kind)), e, conn())
			if internal := project == "DOCS" && strings.Contains(strings.ToLower(kind), "service"); internal != (err != nil) {
				t.Errorf("%s, a project of the kind %s: %v", project, kind, err)
			}
		}
	}
}
