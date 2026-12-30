package jira

import (
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Vasant18/whimsey/internal/adf"
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/schema"
)

// call is what one rendering goes by: the connection's settings and the agent.
type call struct {
	settings
	agent string
}

// fields are the values of an effect, each already of its own type.
type fields map[string]any

func (f fields) text(key string) string  { s, _ := f[key].(string); return s }
func (f fields) number(key string) int64 { n, _ := f[key].(int64); return n }
func (f fields) list(key string) []string {
	l, _ := f[key].([]any)
	return textsOf(l)
}

// kind is one tool. effect names all that render leaves, and the request must
// use every one of them.
type kind struct {
	name, description string
	risk              model.Risk
	rights            []string
	args              map[string]*schema.Schema
	required          []string
	effect, content   []string
	result            []string

	render   func(args schema.Value, c call, f map[string]any) (external bool, err error)
	unrender func(f map[string]any, c connector.Connection) map[string]any
	build    func(f fields, s settings) (model.Request, error)
	filter   func(answer map[string]any, on settings, shown int) (connector.Result, error)
}

func (k *kind) tool(on settings) (connector.Tool, error) {
	properties := map[string]*schema.Schema{}
	for name, p := range k.args {
		properties[name] = p
	}
	args, err := schema.Compile(schema.Schema{Type: schema.Object, Properties: properties, Required: k.required})
	t := tool{k, args, on}
	switch k.name {
	case "comment_issue":
		return guarded{t}, err
	case "get_issue":
		return reading{t}, err
	}
	return t, err
}

func projectArg(description string) *schema.Schema {
	return &schema.Schema{Type: schema.String, Description: description, MaxLength: new(10), Pattern: `[A-Z][A-Z0-9_]{1,9}`}
}

func keyArg() *schema.Schema {
	return &schema.Schema{Type: schema.String, Description: "the key of an issue in a project the connection allows, such as SUP-12",
		MaxLength: new(21), Pattern: `[A-Z][A-Z0-9_]{1,9}-[1-9][0-9]{0,9}`}
}

func cursorArg() *schema.Schema {
	return &schema.Schema{Type: schema.String, Description: "next_cursor of an earlier result",
		MaxLength: new(maxCursor), Pattern: `[A-Za-z0-9_=-]{1,512}`}
}

func textArg(description string) *schema.Schema {
	return &schema.Schema{Type: schema.String, Description: description, MinLength: new(1), MaxLength: new(mostBody)}
}

var kinds = []*kind{
	{
		name: "search_issues", risk: model.RiskRead, rights: []string{"read:issue-details:jira"},
		description: "Search issues of the allowed projects. Words are plain words; there is no query language",
		args: map[string]*schema.Schema{
			"project": projectArg("one allowed project; every allowed project if not given"),
			"words": {Type: schema.Array, Description: "plain words, each of letters, digits and underscores, all of which the issue holds",
				MaxItems: new(mostWords), Items: &schema.Schema{Type: schema.String, MaxLength: new(64), Pattern: `[A-Za-z0-9_]{1,64}`}},
			"issue_type":         {Type: schema.String, Description: "an issue type the connection names", MaxLength: new(60)},
			"updated_after_days": {Type: schema.Integer, Description: "only issues updated in this many days", Minimum: new(int64(1)), Maximum: new(int64(mostDays))},
			"limit":              {Type: schema.Integer, Description: "20 if not given", Minimum: new(int64(1)), Maximum: new(int64(mostLimit))},
			"page_cursor":        cursorArg(),
		},
		effect: []string{"projects", "words", "issue_type", "updated_after_days", "limit", "page_cursor"},
		result: []string{"issues.key", "issues.summary", "issues.status", "issues.issue_type", "issues.project", "issues.updated", "next_cursor"},
		render: func(args schema.Value, c call, f map[string]any) (bool, error) {
			projects := c.projects
			if p, ok := args.Get("project").Text(); ok {
				if !slices.Contains(c.projects, p) {
					return false, bound("project", "the project is not allowed for this connection")
				}
				projects = []string{p}
			}
			f["projects"] = anyOf(projects)
			words := []any{}
			for _, w := range args.Get("words").Items() {
				text, _ := w.Text()
				words = append(words, text)
			}
			f["words"] = words
			it, given := args.Get("issue_type").Text()
			if given && !slices.Contains(c.types, it) {
				return false, bound("issue_type", "the issue type is not one this connection names")
			}
			f["issue_type"] = it
			f["updated_after_days"], _ = args.Get("updated_after_days").Int()
			limit := int64(defaultLimit)
			if n, ok := args.Get("limit").Int(); ok {
				limit = n
			}
			f["limit"] = limit
			f["page_cursor"], _ = args.Get("page_cursor").Text()
			return false, nil
		},
		unrender: func(f map[string]any, _ connector.Connection) map[string]any {
			args := map[string]any{}
			if l, _ := f["projects"].([]any); len(l) == 1 {
				args["project"] = l[0]
			}
			for _, key := range []string{"words", "issue_type", "updated_after_days", "limit", "page_cursor"} {
				if v, ok := f[key]; ok && !empty(v) {
					args[key] = v
				}
			}
			return args
		},
		build: func(f fields, s settings) (model.Request, error) {
			q := url.Values{
				"jql": {query(f)}, "maxResults": {itoa(f.number("limit"))},
				"fields": {"summary,status,issuetype,project,updated"},
			}
			if c := f.text("page_cursor"); c != "" {
				q.Set("nextPageToken", c)
			}
			return s.request("GET", []model.Segment{model.Lit("search"), model.Lit("jql")}, q, nil), nil
		},
		filter: searchAnswer,
	},
	{
		name: "get_issue", risk: model.RiskRead, rights: []string{"read:issue:jira", "read:comment:jira"},
		description: "Read an issue of an allowed project, with its latest comments and how many there are",
		args: map[string]*schema.Schema{
			"key":          keyArg(),
			"max_comments": {Type: schema.Integer, Description: "how many of the latest comments, 10 if not given", Minimum: new(int64(0)), Maximum: new(int64(mostShown))},
		},
		required: []string{"key"}, effect: []string{"key", "max_comments"},
		result: []string{"key", "summary", "description", "status", "issue_type", "project", "reporter", "created", "updated",
			"comments.author", "comments.created", "comments.body", "comment_count"},
		render: func(args schema.Value, c call, f map[string]any) (bool, error) {
			key, _ := args.Get("key").Text()
			if !slices.Contains(c.projects, projectOf(key)) {
				return false, bound("key", "the issue is not in a project this connection allows")
			}
			f["key"] = key
			shown := int64(defaultShown)
			if n, ok := args.Get("max_comments").Int(); ok {
				shown = n
			}
			f["max_comments"] = shown
			return false, nil
		},
		unrender: func(f map[string]any, _ connector.Connection) map[string]any { return only(f, "key", "max_comments") },
		build: func(f fields, s settings) (model.Request, error) {
			q := url.Values{"fields": {"summary,description,status,issuetype,project,reporter,created,updated,comment"}}
			return s.request("GET", []model.Segment{model.Lit("issue"), model.Arg(f.text("key"))}, q, nil), nil
		},
		filter: issueAnswer,
	},
	{
		name: "create_issue", risk: model.RiskWrite, rights: []string{"write:issue:jira", "read:issue:jira"},
		description: "Create an issue of plain text in an allowed project. Nothing is assigned and no one is mentioned",
		args: map[string]*schema.Schema{
			"project":     projectArg("an allowed project"),
			"issue_type":  {Type: schema.String, Description: "an issue type the connection names", MinLength: new(1), MaxLength: new(60)},
			"summary":     {Type: schema.String, Description: "one line", MinLength: new(1), MaxLength: new(mostSummary)},
			"description": textArg("plain text"),
		},
		required: []string{"project", "issue_type", "summary", "description"},
		effect:   []string{"project", "issue_type", "summary", "description"}, content: []string{"description"},
		result: []string{"key"},
		render: func(args schema.Value, c call, f map[string]any) (bool, error) {
			project, _ := args.Get("project").Text()
			if !slices.Contains(c.projects, project) {
				return false, bound("project", "the project is not allowed for this connection")
			}
			it, _ := args.Get("issue_type").Text()
			if !slices.Contains(c.types, it) {
				return false, bound("issue_type", "the issue type is not one this connection names")
			}
			summary, _ := args.Get("summary").Text()
			switch err := connector.CheckLine(summary); {
			case err != nil:
				return false, bound("summary", err.Error())
			case summary != strings.TrimSpace(summary) || summary == "":
				return false, bound("summary", "the summary is empty or has a space at either end")
			}
			if n := utf8.RuneCountInString(summary); n > c.summary {
				return false, bound("summary", "the summary has "+strconv.Itoa(n)+" characters, over the limit of "+strconv.Itoa(c.summary))
			}
			text, err := c.textOf(args.Get("description"), "description")
			if err != nil {
				return false, err
			}
			f["project"], f["issue_type"], f["summary"], f["description"] = project, it, summary, text
			return !slices.Contains(c.internal, project), nil
		},
		unrender: func(f map[string]any, c connector.Connection) map[string]any {
			return footerless(only(f, "project", "issue_type", "summary", "description"), "description", c)
		},
		build: func(f fields, s settings) (model.Request, error) {
			doc, err := documentOf(f.text("description"))
			if err != nil {
				return model.Request{}, err
			}
			body, err := json.Marshal(map[string]any{"fields": map[string]any{
				"project": map[string]any{"key": f.text("project")}, "issuetype": map[string]any{"name": f.text("issue_type")},
				"summary": f.text("summary"), "description": doc,
			}})
			return s.request("POST", []model.Segment{model.Lit("issue")}, nil, body), err
		},
		filter: createdAnswer,
	},
	{
		name: "comment_issue", risk: model.RiskWrite, rights: []string{"write:comment:jira", "read:issue:jira"},
		description: "Comment on an issue of an allowed project, in plain text. No one is mentioned and nothing is linked",
		args:        map[string]*schema.Schema{"key": keyArg(), "body": textArg("plain text")},
		required:    []string{"key", "body"}, effect: []string{"key", "body"}, content: []string{"body"},
		result: []string{"id"},
		render: func(args schema.Value, c call, f map[string]any) (bool, error) {
			key, _ := args.Get("key").Text()
			project := projectOf(key)
			if !slices.Contains(c.projects, project) {
				return false, bound("key", "the issue is not in a project this connection allows")
			}
			text, err := c.textOf(args.Get("body"), "body")
			if err != nil {
				return false, err
			}
			f["key"], f["body"] = key, text
			return !slices.Contains(c.internal, project), nil
		},
		unrender: func(f map[string]any, c connector.Connection) map[string]any {
			return footerless(only(f, "key", "body"), "body", c)
		},
		build: func(f fields, s settings) (model.Request, error) {
			doc, err := documentOf(f.text("body"))
			if err != nil {
				return model.Request{}, err
			}
			body, err := json.Marshal(map[string]any{"body": doc})
			return s.request("POST", []model.Segment{model.Lit("issue"), model.Arg(f.text("key")), model.Lit("comment")}, nil, body), err
		},
		filter: commentedAnswer,
	},
}

func anyOf(l []string) []any {
	out := make([]any, len(l))
	for i, s := range l {
		out[i] = s
	}
	return out
}

// empty is the value an argument has when it was not given.
func empty(v any) bool {
	switch t := v.(type) {
	case string:
		return t == ""
	case int64:
		return t == 0
	case []any:
		return len(t) == 0
	}
	return false
}

// only keeps the named keys of an effect as the arguments they came from.
func only(f map[string]any, keys ...string) map[string]any {
	out := map[string]any{}
	for _, k := range keys {
		if v, ok := f[k]; ok {
			out[k] = v
		}
	}
	return out
}

// footerless takes the footer off a text so that rendering puts it back. A text
// that did not have it renders into another one, and is refused.
func footerless(args map[string]any, key string, c connector.Connection) map[string]any {
	if text, ok := args[key].(string); ok && c.Bounds.Footer {
		args[key] = strings.TrimSuffix(text, connector.Footer(c.Agent))
	}
	return args
}

// textOf writes the text as it will be shown, footer included, so that the
// approver reads all of it.
func (c call) textOf(v schema.Value, field string) (string, error) {
	text, _ := v.Text()
	if err := connector.CheckText(text); err != nil {
		return "", bound(field, err.Error())
	}
	if strings.TrimSpace(text) == "" {
		return "", bound(field, "the text is empty")
	}
	if n := utf8.RuneCountInString(text); n > c.body {
		return "", bound(field, "the text has "+strconv.Itoa(n)+" characters, over the limit of "+strconv.Itoa(c.body))
	}
	if c.footer {
		if !model.ValidAgentName(c.agent) {
			return "", bound(field, "the footer needs the name of the agent")
		}
		text += connector.Footer(c.agent)
	}
	if _, err := documentOf(text); err != nil {
		return "", bound(field, err.Error())
	}
	return text, nil
}

func documentOf(text string) (map[string]any, error) { return adf.Document(text) }

// query is the search, built from the projects of the effect and plain words
// alone. Each part is a quoted string of characters that mean only themselves.
func query(f fields) string {
	var b strings.Builder
	b.WriteString("project in (")
	for i, p := range f.list("projects") {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`"` + p + `"`)
	}
	b.WriteByte(')')
	for _, w := range f.list("words") {
		b.WriteString(` AND text ~ "` + w + `"`)
	}
	if it := f.text("issue_type"); it != "" {
		b.WriteString(` AND issuetype = "` + it + `"`)
	}
	if d := f.number("updated_after_days"); d > 0 {
		b.WriteString(" AND updated >= -" + itoa(d) + "d")
	}
	b.WriteString(" ORDER BY updated DESC")
	return b.String()
}
