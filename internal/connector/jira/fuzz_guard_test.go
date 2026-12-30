package jira

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
)

// The comment goes on only for the issue that was approved, in a listed project, and never into a project that
// serves customers where the connection says its comments are internal, whatever case or spaces the kind is written in,
// and never for a kind that is missing or not known.
func FuzzGuard(f *testing.F) {
	f.Add(`{"key":"DOCS-1","fields":{"project":{"key":"DOCS"}}}`, "DOCS-1")
	f.Add(`{"key":"SUP-1","fields":{"project":{"key":"SUP","projectTypeKey":"service\u200b_desk"}}}`, "SUP-1")
	f.Add(`{"key":"SUP-1","fields":{"project":{"key":"SUP","projectTypeKey":"software"}}}`, "SUP-1")
	f.Add(`{"key":"DOCS-1","fields":{"project":{"key":"DOCS","projectTypeKey":"service_desk"}}}`, "DOCS-1")
	f.Add(`{"key":"DOCS-1","fields":{"project":{"key":"DOCS","projectTypeKey":"SERVICE_DESK"}}}`, "DOCS-1")
	f.Add(`{"key":"DOCS-1","fields":{"project":{"key":"DOCS","projectTypeKey":" service_desk\n"}}}`, "DOCS-1")
	f.Add(`{"key":"DOCS-1","fields":{"project":{"key":"DOCS","projectTypeKey":null}}}`, "DOCS-1")
	f.Add(`{"key":"SECRET-1","fields":{"project":{"key":"DOCS"}}}`, "DOCS-1")
	f.Add(`{"key":"DOCS-1","key":"SUP-1","fields":{"project":{"key":"DOCS"}}}`, "DOCS-1")
	f.Fuzz(func(t *testing.T, answer, key string) {
		c := conn()
		tool := tools(t, c)["comment_issue"]
		quoted, _ := json.Marshal(key)
		value, err := tool.Info().Args.Parse([]byte(`{"key":`+string(quoted)+`,"body":"Hi."}`), 1<<16)
		if err != nil {
			return
		}
		e, err := tool.Render(value, c)
		if err != nil {
			return
		}
		g, ok := tool.(connector.Guarded)
		if !ok {
			t.Fatal("comment_issue has no guard")
		}
		if g.Admit(reply(200, answer), e, c) != nil {
			return
		}
		var read struct {
			Key    string
			Fields struct {
				Project struct{ Key, ProjectTypeKey any }
			}
		}
		if json.Unmarshal([]byte(answer), &read) != nil {
			t.Fatalf("%q was admitted and is not JSON", answer)
		}
		project, _ := read.Fields.Project.Key.(string)
		if read.Key != key || !strings.HasPrefix(key, project+"-") || (project != "SUP" && project != "DOCS" && project != "OPS") {
			t.Fatalf("an issue %q of %q was admitted for %q", read.Key, project, key)
		}
		kind, _ := read.Fields.Project.ProjectTypeKey.(string)
		kind = strings.ToLower(strings.TrimSpace(kind))
		if kind != "software" && kind != "business" && kind != "service_desk" || project == "DOCS" && kind == "service_desk" {
			t.Fatalf("a comment on a project of the kind %q, in %q, was admitted", kind, project)
		}
	})
}
