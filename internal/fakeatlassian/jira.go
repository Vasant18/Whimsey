package fakeatlassian

import (
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

var issueKey = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,9}-[0-9]{1,9}$`)

func jiraFailed(status int, messages ...string) (int, []byte, string, string) {
	return reply(status, map[string]any{"errorMessages": messages, "errors": map[string]string{}})
}

func fieldFailed(field, message string) (int, []byte, string, string) {
	return reply(400, map[string]any{"errorMessages": []string{}, "errors": map[string]string{field: message}})
}

var (
	readJira    = [][]string{{"read:jira-work"}, {"read:issue-details:jira"}}
	readIssue   = [][]string{{"read:jira-work"}, {"read:issue:jira"}}
	writeJira   = [][]string{{"write:jira-work"}, {"write:issue:jira"}}
	commentJira = [][]string{{"write:jira-work"}, {"write:comment:jira"}}
	deleteJira  = [][]string{{"write:jira-work"}, {"delete:issue:jira"}}
)

func (c *call) jira() (int, []byte, string, string) {
	const prefix = "/rest/api/3/"
	rest, ok := strings.CutPrefix(c.rest, prefix)
	if !ok {
		return jiraFailed(404, "not found")
	}
	method := c.r.Method
	switch {
	case rest == "search/jql" && method == http.MethodGet:
		return c.search()
	case rest == "issue" && method == http.MethodPost:
		return c.create()
	}
	tail, ok := strings.CutPrefix(rest, "issue/")
	if !ok {
		return jiraFailed(404, "not found")
	}
	key, sub, _ := strings.Cut(tail, "/")
	if !issueKey.MatchString(key) {
		return jiraFailed(404, "Issue does not exist or you do not have permission to see it.")
	}
	switch {
	case sub == "" && method == http.MethodGet:
		return c.getIssue(key)
	case sub == "comment" && method == http.MethodPost:
		return c.comment(key)
	case sub == "" && method == http.MethodDelete:
		return c.remove(key)
	}
	return jiraFailed(404, "not found")
}

func (c *call) visible(key string) *issue {
	i := c.st.issue(key)
	if i == nil || !c.sees(i.project) {
		return nil
	}
	return i
}

var fieldNames = []string{"summary", "status", "issuetype", "project", "updated", "created", "reporter", "description", "comment"}

func (c *call) projectOf(i *issue) map[string]any {
	p := c.st.projects[i.project]
	kind := "software"
	if p.Service {
		kind = "service_desk"
	}
	return map[string]any{"key": p.Key, "name": p.Name, "projectTypeKey": kind}
}

func (c *call) comments(i *issue) map[string]any {
	list := []map[string]any{}
	for _, m := range i.Comments {
		list = append(list, map[string]any{"id": m.ID, "author": map[string]any{"displayName": m.Author}, "body": m.Body, "created": i.Updated.Format(time.RFC3339)})
	}
	return map[string]any{"comments": list, "total": len(list), "maxResults": len(list), "startAt": 0}
}

func (c *call) shape(i *issue, wanted []string) map[string]any {
	have := map[string]any{
		"summary": i.Summary, "status": map[string]any{"name": i.Status}, "issuetype": map[string]any{"name": i.Type},
		"project": c.projectOf(i), "updated": i.Updated.Format(time.RFC3339), "created": i.Updated.Format(time.RFC3339),
		"reporter": map[string]any{"displayName": "Reporter"}, "description": i.Description, "comment": c.comments(i),
	}
	out := map[string]any{}
	for _, name := range wanted {
		if name == "*all" {
			return have
		}
		if v, ok := have[name]; ok {
			out[name] = v
		}
	}
	return out
}

func (c *call) fieldList(def string) ([]string, bool) {
	list := def
	if c.q.Has("fields") {
		list = c.q.Get("fields")
	}
	var out []string
	for _, name := range strings.Split(list, ",") {
		if name == "" {
			continue
		}
		if name != "*all" && !slices.Contains(fieldNames, name) {
			return nil, false
		}
		out = append(out, name)
	}
	return out, true
}

func (c *call) issueBody(i *issue, wanted []string) map[string]any {
	return map[string]any{
		"id": itoa(i.id), "key": i.Key, "self": c.link("/ex/jira/" + c.cloud + "/rest/api/3/issue/" + itoa(i.id)),
		"fields": c.shape(i, wanted),
	}
}

func (c *call) getIssue(key string) (int, []byte, string, string) {
	if !c.scoped(readIssue...) {
		return lacking()
	}
	if !only(c.q, "fields", "expand", "properties", "fieldsByKeys", "updateHistory") {
		return jiraFailed(400, "unknown parameter")
	}
	wanted, ok := c.fieldList("*all")
	if !ok {
		return jiraFailed(400, "unknown field")
	}
	i := c.visible(key)
	if i == nil {
		return jiraFailed(404, "Issue does not exist or you do not have permission to see it.")
	}
	return reply(200, c.issueBody(i, wanted))
}

func (c *call) search() (int, []byte, string, string) {
	if !c.scoped(readJira...) {
		return lacking()
	}
	if !only(c.q, "jql", "maxResults", "fields", "nextPageToken") {
		return jiraFailed(400, "unknown parameter")
	}
	q, err := parse(c.q.Get("jql"), "project", true)
	if err != nil {
		return jiraFailed(400, "Error in the JQL Query: "+err.Error())
	}
	for _, p := range q.scope {
		if !c.sees(p) {
			return jiraFailed(400, "The value '"+p+"' does not exist for the field 'project'.")
		}
	}
	wanted, ok := c.fieldList("")
	if !ok {
		return jiraFailed(400, "unknown field")
	}
	var found []*issue
	for _, i := range c.st.issues {
		text := i.Summary + "\n" + textOf(i.Description)
		for _, m := range i.Comments {
			text += "\n" + textOf(m.Body)
		}
		since := c.s.clock.Now().Add(-time.Duration(q.days) * 24 * time.Hour)
		if slices.Contains(q.scope, i.project) && (q.issueTyp == "" || q.issueTyp == i.Type) &&
			(!q.sinceSet || !i.Updated.Before(since)) && q.hasWords(text) {
			found = append(found, i)
		}
	}
	sort.SliceStable(found, func(a, b int) bool {
		if !found[a].Updated.Equal(found[b].Updated) {
			return found[a].Updated.After(found[b].Updated)
		}
		return found[a].id > found[b].id
	})
	from, to, ok := window(c.q.Get("maxResults"), c.q.Get("nextPageToken"), 50, 100, len(found))
	if !ok {
		return jiraFailed(400, "bad paging")
	}
	list := []map[string]any{}
	for _, i := range found[from:to] {
		list = append(list, c.issueBody(i, wanted))
	}
	out := map[string]any{"issues": list}
	if to < len(found) {
		out["nextPageToken"] = position(to)
	}
	return reply(200, out)
}

func (c *call) create() (int, []byte, string, string) {
	if !c.scoped(writeJira...) {
		return lacking()
	}
	var in map[string]any
	if err := json.Unmarshal(c.body, &in); err != nil || len(in) != 1 || object(in["fields"]) == nil {
		return jiraFailed(400, "the body is not an object of fields")
	}
	fields := object(in["fields"])
	for name := range fields {
		if !slices.Contains([]string{"project", "issuetype", "summary", "description"}, name) {
			return fieldFailed(name, "Field '"+name+"' cannot be set. It is not on the appropriate screen, or unknown.")
		}
	}
	proj := object(fields["project"])
	key, _ := proj["key"].(string)
	if len(proj) != 1 || !c.sees(key) {
		return fieldFailed("project", "valid project is required")
	}
	kind := object(fields["issuetype"])
	name, _ := kind["name"].(string)
	if len(kind) != 1 || !slices.Contains(c.st.types, name) {
		return fieldFailed("issuetype", "valid issue type is required")
	}
	summary, _ := fields["summary"].(string)
	if summary == "" || len(summary) > 255 || strings.ContainsAny(summary, "\r\n") {
		return fieldFailed("summary", "You must specify a summary of the issue.")
	}
	var shown seen
	if d, present := fields["description"]; present && d != nil {
		var ok bool
		if shown, ok = readDocument(d); !ok {
			return fieldFailed("description", "Operation value must be an Atlassian Document")
		}
	}
	c.st.count++
	n := &issue{Issue: Issue{Type: name, Summary: summary, Description: fields["description"], Updated: c.s.clock.Now(), Status: "To Do"},
		id: 10000 + c.st.count, project: key}
	n.Key = c.st.nextKey(key)
	c.st.issues = append(c.st.issues, n)
	c.s.stored = append(c.s.stored, Stored{Kind: "issue", Site: c.cloud, Target: n.Key, Project: key, Title: summary,
		Shown: summary + "\n" + shown.shown.String(), Raw: string(c.body), Notified: shown.notified, Linked: shown.linked})
	return reply(201, map[string]any{"id": itoa(n.id), "key": n.Key, "self": c.link("/ex/jira/" + c.cloud + "/rest/api/3/issue/" + itoa(n.id))})
}

func (c *call) comment(key string) (int, []byte, string, string) {
	if !c.scoped(commentJira...) {
		return lacking()
	}
	i := c.visible(key)
	if i == nil {
		return jiraFailed(404, "Issue does not exist or you do not have permission to see it.")
	}
	var in map[string]any
	if err := json.Unmarshal(c.body, &in); err != nil || in["body"] == nil {
		return jiraFailed(400, "the body is not a comment")
	}
	for name := range in {
		if !slices.Contains([]string{"body", "visibility", "properties"}, name) {
			return fieldFailed(name, "unknown field")
		}
	}
	shown, ok := readDocument(in["body"])
	if !ok {
		return fieldFailed("comment", "Comment body is not valid!")
	}
	c.st.count++
	id := itoa(20000 + c.st.count)
	i.Comments = append(i.Comments, Comment{ID: id, Author: c.acct.Name, Body: in["body"]})
	i.Updated = c.s.clock.Now()
	c.s.stored = append(c.s.stored, Stored{Kind: "issue comment", Site: c.cloud, Target: i.Key, Project: i.project,
		Shown: shown.shown.String(), Raw: string(c.body), Notified: shown.notified, Linked: shown.linked})
	return reply(201, map[string]any{"id": id, "author": map[string]any{"displayName": c.acct.Name}, "body": in["body"]})
}

func (c *call) remove(key string) (int, []byte, string, string) {
	if !c.scoped(deleteJira...) {
		return lacking()
	}
	i := c.visible(key)
	if i == nil {
		return jiraFailed(404, "Issue does not exist or you do not have permission to see it.")
	}
	c.st.issues = slices.DeleteFunc(c.st.issues, func(x *issue) bool { return x == i })
	return 204, nil, "", ""
}
