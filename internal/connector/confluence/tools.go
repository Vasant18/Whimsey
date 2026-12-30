package confluence

import (
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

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
	filter   func(answer map[string]any, on settings) (connector.Result, error)
}

func (k *kind) tool(on settings) (connector.Tool, error) {
	properties := map[string]*schema.Schema{}
	for name, p := range k.args {
		properties[name] = p
	}
	args, err := schema.Compile(schema.Schema{Type: schema.Object, Properties: properties, Required: k.required})
	t := tool{k, args, on}
	if k.name == "create_page" || k.name == "comment_page" {
		return guarded{t}, err
	}
	return t, err
}

func spaceArg(description string) *schema.Schema {
	return &schema.Schema{Type: schema.String, Description: description, MinLength: new(1), MaxLength: new(255), Pattern: `[A-Za-z0-9~][A-Za-z0-9_.-]{0,254}`}
}

func idArg(description string) *schema.Schema {
	return &schema.Schema{Type: schema.String, Description: description, MinLength: new(1), MaxLength: new(19), Pattern: `[0-9]{1,19}`}
}

func cursorArg() *schema.Schema {
	return &schema.Schema{Type: schema.String, Description: "next_cursor of an earlier result",
		MaxLength: new(maxCursor), Pattern: `[A-Za-z0-9_=-]{1,512}`}
}

func limitArg() *schema.Schema {
	return &schema.Schema{Type: schema.Integer, Description: "25 if not given", Minimum: new(int64(1)), Maximum: new(int64(mostLimit))}
}

func textArg(description string) *schema.Schema {
	return &schema.Schema{Type: schema.String, Description: description, MinLength: new(1), MaxLength: new(mostBody)}
}

var kinds = []*kind{
	{
		name: "list_pages", risk: model.RiskRead, rights: []string{"read:page:confluence"},
		description: "List the current pages of an allowed space",
		args:        map[string]*schema.Schema{"space": spaceArg("the key of an allowed space"), "limit": limitArg(), "page_cursor": cursorArg()},
		required:    []string{"space"}, effect: []string{"space", "space_id", "limit", "page_cursor"},
		result: []string{"pages.id", "pages.title", "pages.status", "pages.parent_id", "pages.version", "next_cursor"},
		render: func(args schema.Value, c call, f map[string]any) (bool, error) {
			space, _ := args.Get("space").Text()
			id, listed := c.spaces[space]
			if !listed {
				return false, bound("space", "the space is not allowed for this connection")
			}
			f["space"], f["space_id"] = space, id
			limit(args, f)
			f["page_cursor"], _ = args.Get("page_cursor").Text()
			return false, nil
		},
		unrender: func(f map[string]any, _ connector.Connection) map[string]any {
			return given(only(f, "space", "limit", "page_cursor"), "page_cursor")
		},
		build: func(f fields, s settings) (model.Request, error) {
			q := url.Values{"limit": {itoa(f.number("limit"))}, "status": {"current"}}
			if c := f.text("page_cursor"); c != "" {
				q.Set("cursor", c)
			}
			return s.request("GET", []model.Segment{model.Lit("api"), model.Lit("v2"), model.Lit("spaces"), model.Arg(f.text("space_id")), model.Lit("pages")}, q, nil), nil
		},
		filter: listAnswer,
	},
	{
		name: "search_pages", risk: model.RiskRead, rights: []string{"search:confluence"},
		description: "Search the pages of the allowed spaces. Words are plain words; there is no query language",
		args: map[string]*schema.Schema{
			"space": spaceArg("one allowed space; every allowed space if not given"),
			"words": {Type: schema.Array, Description: "plain words, each of letters, digits and underscores, all of which the page holds",
				MaxItems: new(mostWords), Items: &schema.Schema{Type: schema.String, MaxLength: new(64), Pattern: `[A-Za-z0-9_]{1,64}`}},
			"limit": limitArg(),
			"start": {Type: schema.Integer, Description: "the first result, from 0; 0 if not given", Minimum: new(int64(0)), Maximum: new(int64(mostStart))},
		},
		effect: []string{"spaces", "words", "limit", "start"},
		result: []string{"pages.id", "pages.title", "pages.space", "pages.excerpt"},
		render: func(args schema.Value, c call, f map[string]any) (bool, error) {
			keys := c.keys()
			if space, ok := args.Get("space").Text(); ok {
				if _, listed := c.spaces[space]; !listed {
					return false, bound("space", "the space is not allowed for this connection")
				}
				keys = []string{space}
			}
			l := make([]any, len(keys))
			for i, k := range keys {
				l[i] = k
			}
			f["spaces"] = l
			words := []any{}
			for _, w := range args.Get("words").Items() {
				text, _ := w.Text()
				words = append(words, text)
			}
			f["words"] = words
			limit(args, f)
			f["start"], _ = args.Get("start").Int()
			return false, nil
		},
		unrender: func(f map[string]any, _ connector.Connection) map[string]any {
			args := given(only(f, "words", "limit", "start"), "words", "start")
			if l, _ := f["spaces"].([]any); len(l) == 1 {
				args["space"] = l[0]
			}
			return args
		},
		build: func(f fields, s settings) (model.Request, error) {
			q := url.Values{"cql": {query(f)}, "limit": {itoa(f.number("limit"))}, "start": {itoa(f.number("start"))}, "expand": {"content.space"}}
			return s.request("GET", []model.Segment{model.Lit("rest"), model.Lit("api"), model.Lit("search")}, q, nil), nil
		},
		filter: searchAnswer,
	},
	{
		name: "get_page", risk: model.RiskRead, rights: []string{"read:page:confluence"},
		description: "Read a current page of an allowed space as text",
		args:        map[string]*schema.Schema{"id": idArg("the ID of a page")},
		required:    []string{"id"}, effect: []string{"id"},
		result: []string{"id", "title", "space", "text", "version", "created", "updated"},
		render: func(args schema.Value, _ call, f map[string]any) (bool, error) {
			f["id"], _ = args.Get("id").Text()
			return false, nil
		},
		unrender: func(f map[string]any, _ connector.Connection) map[string]any { return only(f, "id") },
		build: func(f fields, s settings) (model.Request, error) {
			q := url.Values{"body-format": {"atlas_doc_format"}}
			return s.request("GET", []model.Segment{model.Lit("api"), model.Lit("v2"), model.Lit("pages"), model.Arg(f.text("id"))}, q, nil), nil
		},
		filter: pageAnswer,
	},
	{
		name: "create_page", risk: model.RiskWrite, rights: []string{"write:page:confluence", "read:page:confluence", "read:space:confluence"},
		description: "Create a page of plain text in an allowed space, as published, under a page of that space if one is named. No one is mentioned and nothing is linked",
		args: map[string]*schema.Schema{
			"space": spaceArg("the key of an allowed space"), "parent_id": idArg("the ID of a page of that space; the space's top if not given"),
			"title": {Type: schema.String, Description: "one line", MinLength: new(1), MaxLength: new(mostTitle)},
			"body":  textArg("plain text"),
		},
		required: []string{"space", "title", "body"}, effect: []string{"space", "space_id", "parent_id", "title", "body"}, content: []string{"body"},
		result: []string{"id"},
		render: func(args schema.Value, c call, f map[string]any) (bool, error) {
			space, _ := args.Get("space").Text()
			id, listed := c.spaces[space]
			if !listed {
				return false, bound("space", "the space is not allowed for this connection")
			}
			title, _ := args.Get("title").Text()
			switch err := connector.CheckLine(title); {
			case err != nil:
				return false, bound("title", err.Error())
			case title != strings.TrimSpace(title) || title == "":
				return false, bound("title", "the title is empty or has a space at either end")
			}
			if n := utf8.RuneCountInString(title); n > c.title {
				return false, bound("title", "the title has "+strconv.Itoa(n)+" characters, over the limit of "+strconv.Itoa(c.title))
			}
			text, err := c.textOf(args.Get("body"))
			if err != nil {
				return false, err
			}
			f["space"], f["space_id"], f["title"], f["body"] = space, id, title, text
			f["parent_id"], _ = args.Get("parent_id").Text()
			return !slices.Contains(c.internal, space), nil
		},
		unrender: func(f map[string]any, c connector.Connection) map[string]any {
			return footerless(given(only(f, "space", "parent_id", "title", "body"), "parent_id"), c)
		},
		build: func(f fields, s settings) (model.Request, error) {
			doc, err := document(f.text("body"))
			if err != nil {
				return model.Request{}, err
			}
			page := map[string]any{
				"spaceId": f.text("space_id"), "status": "current", "title": f.text("title"),
				"body": map[string]any{"representation": "atlas_doc_format", "value": doc},
			}
			if p := f.text("parent_id"); p != "" {
				page["parentId"] = p
			}
			body, err := json.Marshal(page)
			return s.request("POST", []model.Segment{model.Lit("api"), model.Lit("v2"), model.Lit("pages")}, nil, body), err
		},
		filter: createdAnswer,
	},
	{
		name: "comment_page", risk: model.RiskWrite, rights: []string{"write:comment:confluence", "read:page:confluence"},
		description: "Add a footer comment of plain text to a page of an allowed space. No one is mentioned and nothing is linked",
		args:        map[string]*schema.Schema{"page_id": idArg("the ID of a page"), "body": textArg("plain text")},
		required:    []string{"page_id", "body"}, effect: []string{"page_id", "body"}, content: []string{"body"},
		result: []string{"id"},
		render: func(args schema.Value, c call, f map[string]any) (bool, error) {
			text, err := c.textOf(args.Get("body"))
			if err != nil {
				return false, err
			}
			f["page_id"], _ = args.Get("page_id").Text()
			f["body"] = text
			// The space of the page is not known until the guard has read it.
			return !c.allInternal(), nil
		},
		unrender: func(f map[string]any, c connector.Connection) map[string]any {
			return footerless(only(f, "page_id", "body"), c)
		},
		build: func(f fields, s settings) (model.Request, error) {
			doc, err := document(f.text("body"))
			if err != nil {
				return model.Request{}, err
			}
			body, err := json.Marshal(map[string]any{
				"pageId": f.text("page_id"), "body": map[string]any{"representation": "atlas_doc_format", "value": doc},
			})
			return s.request("POST", []model.Segment{model.Lit("api"), model.Lit("v2"), model.Lit("footer-comments")}, nil, body), err
		},
		filter: commentedAnswer,
	},
}

// limit writes the number of results, 25 if none was asked for.
func limit(args schema.Value, f map[string]any) {
	n := int64(defaultLimit)
	if v, ok := args.Get("limit").Int(); ok {
		n = v
	}
	f["limit"] = n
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

// given takes out the arguments that were not given, which an effect writes as
// the empty value.
func given(args map[string]any, optional ...string) map[string]any {
	for _, k := range optional {
		switch v := args[k].(type) {
		case string:
			if v == "" {
				delete(args, k)
			}
		case int64:
			if v == 0 {
				delete(args, k)
			}
		case []any:
			if len(v) == 0 {
				delete(args, k)
			}
		}
	}
	return args
}

// footerless takes the footer off a text so that rendering puts it back. A text
// that did not have it renders into another one, and is refused.
func footerless(args map[string]any, c connector.Connection) map[string]any {
	if text, ok := args["body"].(string); ok && c.Bounds.Footer {
		args["body"] = strings.TrimSuffix(text, connector.Footer(c.Agent))
	}
	return args
}

// textOf writes the text as it will be shown, footer included, so that the
// approver reads all of it.
func (c call) textOf(v schema.Value) (string, error) {
	text, _ := v.Text()
	if err := connector.CheckText(text); err != nil {
		return "", bound("body", err.Error())
	}
	if strings.TrimSpace(text) == "" {
		return "", bound("body", "the text is empty")
	}
	if n := utf8.RuneCountInString(text); n > c.body {
		return "", bound("body", "the text has "+strconv.Itoa(n)+" characters, over the limit of "+strconv.Itoa(c.body))
	}
	if c.footer {
		if !model.ValidAgentName(c.agent) {
			return "", bound("body", "the footer needs the name of the agent")
		}
		text += connector.Footer(c.agent)
	}
	if _, err := document(text); err != nil {
		return "", bound("body", err.Error())
	}
	return text, nil
}

// query is the search, built from the spaces of the effect and plain words
// alone. Each part is a quoted string of characters that mean only themselves.
func query(f fields) string {
	spaces := f.list("spaces")
	var b strings.Builder
	b.WriteString("type = page AND space ")
	if len(spaces) == 1 {
		b.WriteString(`= "` + spaces[0] + `"`)
	} else {
		b.WriteString("in (")
		for i, s := range spaces {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(`"` + s + `"`)
		}
		b.WriteByte(')')
	}
	for _, w := range f.list("words") {
		b.WriteString(` AND text ~ "` + w + `"`)
	}
	return b.String()
}
