package github

import (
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
	perPage   = 30
	maxPage   = 1000
	maxNumber = 1<<31 - 1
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

// kind is one tool. effect names what render writes beside the repository, and
// request must use every one of them.
type kind struct {
	name, description string
	risk              model.Risk
	rights            []string
	args              map[string]*schema.Schema
	required          []string
	effect            []string
	result            []string

	render func(args schema.Value, c call, f map[string]any) error
	// request finishes a GET of the repository and returns the body of a POST.
	request func(f fields, r *model.Request) map[string]string
	filter  func(answer any) (connector.Result, error)
}

func (k *kind) keys() []string { return append([]string{"repo"}, k.effect...) }

func (k *kind) numeric(key string) bool { return key == "number" || key == "page" }

func (k *kind) content() []string {
	return slices.DeleteFunc(k.keys(), func(key string) bool { return key != "title" && key != "body" })
}

func (k *kind) tool() (tool, error) {
	properties := map[string]*schema.Schema{"repo": {
		Type: schema.String, Description: "owner/name, one the connection allows",
		MaxLength: new(140), Pattern: `[A-Za-z0-9][A-Za-z0-9_-]{0,38}/[A-Za-z0-9._-]{1,100}`,
	}}
	for name, p := range k.args {
		properties[name] = p
	}
	args, err := schema.Compile(schema.Schema{Type: schema.Object, Properties: properties, Required: append([]string{"repo"}, k.required...)})
	return tool{k, args}, err
}

func text(description string, least, most int) *schema.Schema {
	return &schema.Schema{Type: schema.String, Description: description, MinLength: new(least), MaxLength: new(most)}
}

func number() *schema.Schema {
	return &schema.Schema{Type: schema.Integer, Description: "the number of the issue or pull request",
		Minimum: new(int64(1)), Maximum: new(int64(maxNumber))}
}

var kinds = []*kind{
	{
		name: "get_file", risk: model.RiskRead, rights: []string{"contents:read"},
		description: "Read one text file of a repository",
		args: map[string]*schema.Schema{
			"path": text("the file's path in the repository", 1, 1024),
			"ref":  text("a branch, tag or commit; the default branch if empty", 0, 255),
		},
		required: []string{"path"}, effect: []string{"path", "ref"}, result: []string{"path", "size", "text"},
		render: func(args schema.Value, _ call, f map[string]any) error {
			path, _ := args.Get("path").Text()
			for _, segment := range strings.Split(path, "/") {
				if model.Arg(segment).Check() != nil {
					return bound("path", "a path is names joined by /, none of them empty, . or .., and without \\, % or unseen characters")
				}
			}
			ref, _ := args.Get("ref").Text()
			if ref != "" && !branchName(ref) {
				return bound("ref", "this is not a branch, tag or commit name")
			}
			f["path"], f["ref"] = path, ref
			return nil
		},
		request: func(f fields, r *model.Request) map[string]string {
			r.Path = append(r.Path, model.Lit("contents"))
			for _, segment := range strings.Split(f.text("path"), "/") {
				r.Path = append(r.Path, model.Arg(segment))
			}
			if ref := f.text("ref"); ref != "" {
				r.Query = map[string][]string{"ref": {ref}}
			}
			return nil
		},
		filter: fileAnswer,
	},
	{
		name: "list_issues", risk: model.RiskRead, rights: []string{"issues:read"},
		description: "List the issues of a repository, a page of 30 at a time, pull requests left out",
		args: map[string]*schema.Schema{
			"state": {Type: schema.String, Description: "open if not given", Enum: []any{"open", "closed", "all"}},
			"page":  {Type: schema.Integer, Description: "1 if not given", Minimum: new(int64(1)), Maximum: new(int64(maxPage))},
		},
		effect: []string{"state", "page"}, result: []string{"number", "title", "state", "author", "updated"},
		render: func(args schema.Value, _ call, f map[string]any) error {
			state, page := "open", int64(1)
			if s, ok := args.Get("state").Text(); ok {
				state = s
			}
			if n, ok := args.Get("page").Int(); ok {
				page = n
			}
			f["state"], f["page"] = state, page
			return nil
		},
		request: func(f fields, r *model.Request) map[string]string {
			r.Path = append(r.Path, model.Lit("issues"))
			r.Query = map[string][]string{
				"state": {f.text("state")}, "page": {strconv.FormatInt(f.number("page"), 10)}, "per_page": {strconv.Itoa(perPage)},
			}
			return nil
		},
		filter: listAnswer,
	},
	{
		name: "get_issue", risk: model.RiskRead, rights: []string{"issues:read"},
		description: "Read one issue and how many comments it has",
		args:        map[string]*schema.Schema{"number": number()},
		required:    []string{"number"}, effect: []string{"number"},
		result: []string{"number", "title", "body", "state", "author", "comments"},
		render: numbered,
		request: func(f fields, r *model.Request) map[string]string {
			r.Path = append(r.Path, model.Lit("issues"), model.Arg(strconv.FormatInt(f.number("number"), 10)))
			return nil
		},
		filter: issueAnswer,
	},
	{
		name: "create_issue", risk: model.RiskWrite, rights: []string{"issues:write"},
		description: "Open an issue. The body is Markdown without HTML or images",
		args: map[string]*schema.Schema{
			"title": text("one line", 1, maxTitle),
			"body":  text("Markdown", 0, maxBody),
		},
		required: []string{"title"}, effect: []string{"title", "body"}, result: []string{"number"},
		render: func(args schema.Value, c call, f map[string]any) error {
			if err := c.titleOf(args, f); err != nil {
				return err
			}
			return c.bodyOf(args, f, false)
		},
		request: func(f fields, r *model.Request) map[string]string {
			r.Path = append(r.Path, model.Lit("issues"))
			return map[string]string{"title": f.text("title"), "body": f.text("body")}
		},
		filter: madeAnswer("number"),
	},
	{
		name: "comment_issue", risk: model.RiskWrite, rights: []string{"issues:write"},
		description: "Comment on an issue or pull request. The body is Markdown without HTML or images",
		args:        map[string]*schema.Schema{"number": number(), "body": text("Markdown", 1, maxBody)},
		required:    []string{"number", "body"}, effect: []string{"number", "body"}, result: []string{"id"},
		render: func(args schema.Value, c call, f map[string]any) error {
			if err := numbered(args, c, f); err != nil {
				return err
			}
			return c.bodyOf(args, f, true)
		},
		request: func(f fields, r *model.Request) map[string]string {
			r.Path = append(r.Path, model.Lit("issues"), model.Arg(strconv.FormatInt(f.number("number"), 10)), model.Lit("comments"))
			return map[string]string{"body": f.text("body")}
		},
		filter: madeAnswer("id"),
	},
	{
		name: "get_pull_request", risk: model.RiskRead, rights: []string{"pull_requests:read"},
		description: "Read one pull request, without its changes",
		args:        map[string]*schema.Schema{"number": number()},
		required:    []string{"number"}, effect: []string{"number"},
		result: []string{"title", "body", "state", "head", "base", "author"},
		render: numbered,
		request: func(f fields, r *model.Request) map[string]string {
			r.Path = append(r.Path, model.Lit("pulls"), model.Arg(strconv.FormatInt(f.number("number"), 10)))
			return nil
		},
		filter: pullAnswer,
	},
	{
		name: "create_pull_request", risk: model.RiskWrite, rights: []string{"pull_requests:write", "contents:read"},
		description: "Open a pull request from one branch of a repository into another",
		args: map[string]*schema.Schema{
			"title": text("one line", 1, maxTitle),
			"body":  text("Markdown", 0, maxBody),
			"head":  text("the branch with the changes, of the same repository", 1, 255),
			"base":  text("the branch to change", 1, 255),
		},
		required: []string{"title", "head", "base"}, effect: []string{"title", "body", "head", "base"}, result: []string{"number"},
		render: func(args schema.Value, c call, f map[string]any) error {
			if err := c.titleOf(args, f); err != nil {
				return err
			}
			if err := c.bodyOf(args, f, false); err != nil {
				return err
			}
			for _, name := range []string{"head", "base"} {
				branch, _ := args.Get(name).Text()
				// "owner:branch" would take the changes from another repository.
				if !branchName(branch) {
					return bound(name, "this is not the name of a branch of the repository")
				}
				f[name] = branch
			}
			if f["head"] == f["base"] {
				return bound("base", "head and base are the same branch")
			}
			return nil
		},
		request: func(f fields, r *model.Request) map[string]string {
			r.Path = append(r.Path, model.Lit("pulls"))
			return map[string]string{"title": f.text("title"), "body": f.text("body"), "head": f.text("head"), "base": f.text("base")}
		},
		filter: madeAnswer("number"),
	},
}

func numbered(args schema.Value, _ call, f map[string]any) error {
	n, ok := args.Get("number").Int()
	if !ok || n < 1 {
		return bound("number", "a number from 1 is needed")
	}
	f["number"] = n
	return nil
}

// ASCII only, so that no branch passes for another one that looks the same.
var branchText = regexp.MustCompile(`^[A-Za-z0-9._/+@#=,-]{1,255}$`)

// branchName follows git's rules for a reference name.
func branchName(s string) bool {
	if !branchText.MatchString(s) || s == "@" || strings.HasPrefix(s, "-") || strings.HasSuffix(s, ".") ||
		strings.Contains(s, "..") || strings.Contains(s, "@{") {
		return false
	}
	return !slices.ContainsFunc(strings.Split(s, "/"), func(part string) bool {
		return part == "" || strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".lock")
	})
}

func (c call) titleOf(args schema.Value, f map[string]any) error {
	title, _ := args.Get("title").Text()
	if err := connector.CheckLine(title); err != nil {
		return bound("title", err.Error())
	}
	// GitHub trims a title, which would not be the one that was read.
	if title == "" || strings.TrimSpace(title) != title {
		return bound("title", "a title is not empty and does not start or end with a space")
	}
	if n := utf8.RuneCountInString(title); n > c.title {
		return bound("title", "the title has "+strconv.Itoa(n)+" characters, over the limit of "+strconv.Itoa(c.title))
	}
	f["title"] = title
	return nil
}

const (
	footerStart = "Sent by agent "
	footerEnd   = " through Whimsey"
)

// bodyOf writes the body as it will be sent, footer included, so that the
// approver reads all of it.
func (c call) bodyOf(args schema.Value, f map[string]any, required bool) error {
	body, _ := args.Get("body").Text()
	if err := connector.CheckText(body); err != nil {
		return bound("body", err.Error())
	}
	if required && strings.TrimSpace(body) == "" {
		return bound("body", "the body is empty")
	}
	if n := utf8.RuneCountInString(body); n > c.body {
		return bound("body", "the body has "+strconv.Itoa(n)+" characters, over the limit of "+strconv.Itoa(c.body))
	}
	if err := checkMarkup(body); err != nil {
		return bound("body", err.Error())
	}
	if c.footer {
		if !model.ValidAgentName(c.agent) {
			return bound("body", "the footer needs the name of the agent")
		}
		if body != "" {
			body += "\n\n"
		}
		body += footerStart + c.agent + footerEnd
		if utf8.RuneCountInString(body) > maxBody {
			return bound("body", "the body and its footer are longer than GitHub takes")
		}
	}
	f["body"] = body
	return nil
}

// strip takes the agent's footer off a rendered body.
func strip(body, agent string) (string, bool) {
	line := footerStart + agent + footerEnd
	if body == line {
		return "", true
	}
	return strings.CutSuffix(body, "\n\n"+line)
}
