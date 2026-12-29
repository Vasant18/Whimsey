package gmail

import (
	"encoding/json"
	"errors"
	"net/url"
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
	searchPage  = "20"
	maxWords    = 8
	maxDays     = 3650
	maxList     = 100
	maxLabelArg = 20
)

// A word of a search is quoted, so that none is read as an operator. It starts
// with a letter or digit and holds no quote, bracket, colon or space.
var word = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N}._'@+-]{0,63}$`)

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
	items, _ := f[key].([]any)
	out := []string{}
	for _, x := range items {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}

// kind is one tool. effect names all that render leaves; derived are those of
// them that are not arguments, and defaulted those written as empty when not
// given.
type kind struct {
	name, description, right string
	risk                     model.Risk
	args                     map[string]*schema.Schema
	required                 []string
	effect, content          []string
	derived, defaulted       []string
	result                   []string

	offered func(settings) bool
	render  func(args schema.Value, c call, f map[string]any) (external bool, err error)
	valid   func(key string, v any) bool
	request func(f fields) (model.Request, error)
	filter  func(answer map[string]any, on settings) (connector.Result, bool)
}

func (k *kind) tool(on settings) (tool, error) {
	properties := map[string]*schema.Schema{}
	for name, p := range k.args {
		properties[name] = p
	}
	args, err := schema.Compile(schema.Schema{Type: schema.Object, Properties: properties, Required: k.required})
	return tool{k, args, on}, err
}

func readable(s settings) bool   { return len(s.readable) > 0 }
func changeable(s settings) bool { return len(s.changeable) > 0 }

func text(description string, most int) *schema.Schema {
	return &schema.Schema{Type: schema.String, Description: description, MaxLength: new(most)}
}

func list(description string, most int, items *schema.Schema) *schema.Schema {
	return &schema.Schema{Type: schema.Array, Description: description, MaxItems: new(most), Items: items}
}

func labelArg(description string) *schema.Schema { return text(description, 64) }

func idArg() *schema.Schema {
	return &schema.Schema{Type: schema.String, Description: "the ID of a message", MaxLength: new(32), Pattern: `[0-9a-f]+`}
}

func addressList(description string) *schema.Schema {
	return list(description+", each one address as local@domain with no name", maxList, text("an email address", 254))
}

func get(query url.Values, path ...model.Segment) model.Request {
	return model.Request{
		Method: "GET", ReadOnly: true, Path: append(base(), path...), Query: query,
		Header: map[string]string{"Accept": "application/json"},
	}
}

func post(body any, path ...model.Segment) (model.Request, error) {
	data, err := json.Marshal(body)
	if err != nil {
		return model.Request{}, err
	}
	return model.Request{
		Method: "POST", Path: append(base(), path...), Body: data,
		Header: map[string]string{"Accept": "application/json", "Content-Type": "application/json; charset=utf-8"},
	}, nil
}

func base() []model.Segment {
	return []model.Segment{model.Lit("gmail"), model.Lit("v1"), model.Lit("users"), model.Lit("me")}
}

var kinds = []*kind{
	{
		name: "search_messages", right: "gmail.readonly", risk: model.RiskRead, offered: readable,
		description: "Find messages with one allowed label. Gives message IDs; read each with get_message",
		args: map[string]*schema.Schema{
			"label":           labelArg("the ID of a label the connection allows to be searched"),
			"words":           list("words the message holds, all of them", maxWords, text("one word", 64)),
			"from":            text("the sender's address or domain", 254),
			"newer_than_days": {Type: schema.Integer, Description: "only messages of the last days", Minimum: new(int64(1)), Maximum: new(int64(maxDays))},
			"page_cursor":     text("next_cursor of an earlier result", 512),
		},
		required:  []string{"label"},
		effect:    []string{"label", "words", "from", "newer_than_days", "page_cursor"},
		content:   []string{"words"},
		defaulted: []string{"from", "newer_than_days", "page_cursor"},
		result:    []string{"messages.id", "next_cursor"},
		render:    renderSearch, valid: validSearch, request: searchRequest, filter: searchAnswer,
	},
	{
		name: "get_message", right: "gmail.readonly", risk: model.RiskRead, offered: readable,
		description: "Read the headers, plain text and attachment names of one message with an allowed label",
		args:        map[string]*schema.Schema{"id": idArg()},
		required:    []string{"id"}, effect: []string{"id"},
		result: []string{"id", "from", "to", "cc", "bcc", "date", "subject", "body", "attachments.name", "attachments.size"},
		render: func(args schema.Value, _ call, f map[string]any) (bool, error) {
			f["id"], _ = args.Get("id").Text()
			return false, nil
		},
		valid: validSearch,
		request: func(f fields) (model.Request, error) {
			return get(url.Values{"format": {"full"}}, model.Lit("messages"), model.Arg(f.text("id"))), nil
		},
		filter: messageAnswer,
	},
	composing("create_draft", "gmail.compose", "Save a plain text email as a draft. No attachments",
		func(raw encoded) (model.Request, error) {
			return post(map[string]encoded{"message": raw}, model.Lit("drafts"))
		}, draftAnswer),
	composing("send_message", "gmail.send", "Send a plain text email. No attachments",
		func(raw encoded) (model.Request, error) {
			return post(raw, model.Lit("messages"), model.Lit("send"))
		}, sentAnswer),
	{
		name: "modify_labels", right: "gmail.modify", risk: model.RiskWrite, offered: changeable,
		description: "Put labels on a message or take them off. A label that allows reading cannot be put on",
		args: map[string]*schema.Schema{
			"id":     idArg(),
			"add":    list("label IDs to put on", maxLabelArg, labelArg("a label ID")),
			"remove": list("label IDs to take off", maxLabelArg, labelArg("a label ID")),
		},
		required: []string{"id"}, effect: []string{"id", "add", "remove"}, result: []string{"labels"},
		render: renderModify, valid: validModify,
		request: func(f fields) (model.Request, error) {
			return post(map[string][]string{"addLabelIds": f.list("add"), "removeLabelIds": f.list("remove")},
				model.Lit("messages"), model.Arg(f.text("id")), model.Lit("modify"))
		},
		filter: modifiedAnswer,
	},
}

type encoded struct {
	Raw string `json:"raw"`
}

var recipientLists = []string{"to", "cc", "bcc"}

// composing is create_draft and send_message, which take and show the same.
func composing(name, right, description string, request func(encoded) (model.Request, error),
	filter func(map[string]any, settings) (connector.Result, bool)) *kind {
	return &kind{
		name: name, right: right, risk: model.RiskWrite, description: description,
		args: map[string]*schema.Schema{
			"to": addressList("who it is to"), "cc": addressList("copies"), "bcc": addressList("blind copies"),
			"subject": text("one line of plain text", mostSubject),
			"body":    text("plain text", mostBody),
		},
		required: []string{"subject", "body"},
		effect:   []string{"from", "to", "cc", "bcc", "subject", "body", "external_recipients"},
		content:  []string{"subject", "body"},
		derived:  []string{"from", "external_recipients"},
		result:   []string{"id"},
		render:   renderMail, valid: validMail, filter: filter,
		request: func(f fields) (model.Request, error) {
			if len(f.list("to"))+len(f.list("cc"))+len(f.list("bcc")) == 0 {
				return model.Request{}, errors.New("no recipient")
			}
			return request(encoded{raw(letter{
				from: f.text("from"), to: f.list("to"), cc: f.list("cc"), bcc: f.list("bcc"),
				subject: f.text("subject"), body: f.text("body"),
			})})
		},
	}
}

func texts(v schema.Value) []string {
	out := []string{}
	for _, x := range v.Items() {
		s, _ := x.Text()
		out = append(out, s)
	}
	return out
}

func anyList(in []string) []any {
	out := []any{}
	for _, s := range in {
		out = append(out, s)
	}
	return out
}

// renderMail writes into the effect every recipient, the sender, and the text
// as it will be sent, footer included.
func renderMail(args schema.Value, c call, f map[string]any) (bool, error) {
	var lists [][]string
	for _, name := range recipientLists {
		lists = append(lists, texts(args.Get(name)))
	}
	lists, external, err := c.recipients.Check(recipientLists, lists)
	if err != nil {
		return false, err
	}
	subject, _ := args.Get("subject").Text()
	if err := checkSubject(subject); err != nil {
		return false, bound("subject", err.Error())
	}
	if n := utf8.RuneCountInString(subject); n > c.subject {
		return false, bound("subject", "the subject has "+strconv.Itoa(n)+" characters, over the limit of "+strconv.Itoa(c.subject))
	}
	body, _ := args.Get("body").Text()
	if err := connector.CheckText(body); err != nil {
		return false, bound("body", err.Error())
	}
	if strings.TrimSpace(body) == "" {
		return false, bound("body", "the text is empty")
	}
	if n := utf8.RuneCountInString(body); n > c.settings.body {
		return false, bound("body", "the text has "+strconv.Itoa(n)+" characters, over the limit of "+strconv.Itoa(c.settings.body))
	}
	if c.footer {
		if !model.ValidAgentName(c.agent) {
			return false, bound("body", "the footer needs the name of the agent")
		}
		body += connector.Footer(c.agent)
	}
	f["from"] = c.user
	for i, name := range recipientLists {
		f[name] = anyList(lists[i])
	}
	f["subject"], f["body"] = subject, body
	f["external_recipients"] = int64(external)
	return external > 0, nil
}

// checkSubject holds a subject to one line that a mail program shows as it is.
// "=?" starts an encoded word, which is shown as something else.
func checkSubject(s string) error {
	switch {
	case connector.CheckLine(s) != nil:
		return errors.New("the subject is one line with no character that cannot be seen")
	case s == "" || strings.TrimSpace(s) != s:
		return errors.New("the subject is empty, or has space at an end")
	case strings.Contains(s, "=?"):
		return errors.New(`the subject cannot hold "=?", which mail programs decode`)
	}
	return nil
}

func validMail(key string, v any) bool {
	if key == "external_recipients" {
		n, ok := v.(int64)
		return ok && n >= 0 && n <= maxList
	}
	if slices.Contains(recipientLists, key) {
		return each(v, address)
	}
	s, ok := v.(string)
	switch {
	case !ok:
		return false
	case key == "from":
		return address(s)
	case key == "subject":
		return checkSubject(s) == nil && utf8.RuneCountInString(s) <= mostSubject
	case key == "body":
		return connector.CheckText(s) == nil && strings.TrimSpace(s) != "" && len(s) <= 4*mostBody+1024
	}
	return false
}

// address reports whether s is one address written the one way.
func address(s string) bool {
	a, err := connector.Address(s)
	return err == nil && a == s
}

// each reports whether v is a list of strings that all pass.
func each(v any, pass func(string) bool) bool {
	items, ok := v.([]any)
	if !ok || items == nil || len(items) > maxList {
		return false
	}
	return !slices.ContainsFunc(items, func(x any) bool {
		s, ok := x.(string)
		return !ok || !pass(s)
	})
}

func searchWord(s string) bool { return word.MatchString(s) && connector.CheckLine(s) == nil }

// sender is what "from:" may be given: an address or a domain.
func sender(s string) bool {
	if _, err := connector.Address(s); err == nil {
		return true
	}
	_, ok := connector.Domain(s)
	return ok
}

func renderSearch(args schema.Value, c call, f map[string]any) (bool, error) {
	label, _ := args.Get("label").Text()
	if !slices.Contains(c.readable, label) {
		return false, bound("label", "the label is not one this connection allows to be searched")
	}
	words := texts(args.Get("words"))
	for i, w := range words {
		if !searchWord(w) {
			return false, bound("words."+strconv.Itoa(i), "a word starts with a letter or digit and holds no space, quote, bracket or colon")
		}
	}
	from, given := args.Get("from").Text()
	if given && !sender(from) {
		return false, bound("from", "from is one address or one domain")
	}
	cursor, _ := args.Get("page_cursor").Text()
	if !cursorOf.MatchString(cursor) {
		return false, bound("page_cursor", "the cursor is not one a result gave")
	}
	days, _ := args.Get("newer_than_days").Int()
	f["label"], f["words"], f["from"], f["newer_than_days"], f["page_cursor"] = label, anyList(words), from, days, cursor
	return false, nil
}

// validSearch holds the fields of search_messages and get_message.
func validSearch(key string, v any) bool {
	switch key {
	case "words":
		items, ok := v.([]any)
		return ok && len(items) <= maxWords && each(v, searchWord)
	case "newer_than_days":
		n, ok := v.(int64)
		return ok && n >= 0 && n <= maxDays
	}
	s, ok := v.(string)
	if !ok {
		return false
	}
	switch key {
	case "label":
		return labelID.MatchString(s)
	case "from":
		return s == "" || sender(s)
	case "page_cursor":
		return cursorOf.MatchString(s)
	case "id":
		return messageID.MatchString(s)
	}
	return false
}

func searchRequest(f fields) (model.Request, error) {
	var terms []string
	if from := f.text("from"); from != "" {
		terms = append(terms, "from:"+from)
	}
	if days := f.number("newer_than_days"); days != 0 {
		terms = append(terms, "newer_than:"+strconv.FormatInt(days, 10)+"d")
	}
	for _, w := range f.list("words") {
		terms = append(terms, `"`+w+`"`)
	}
	// The label is a parameter of its own, which the words cannot widen.
	q := url.Values{"labelIds": {f.text("label")}, "maxResults": {searchPage}, "includeSpamTrash": {"false"}}
	if len(terms) > 0 {
		q.Set("q", strings.Join(terms, " "))
	}
	if cursor := f.text("page_cursor"); cursor != "" {
		q.Set("pageToken", cursor)
	}
	return get(q, model.Lit("messages")), nil
}

func renderModify(args schema.Value, c call, f map[string]any) (bool, error) {
	add, remove := texts(args.Get("add")), texts(args.Get("remove"))
	for _, list := range []struct {
		name   string
		labels []string
	}{{"add", add}, {"remove", remove}} {
		for i, id := range list.labels {
			field := list.name + "." + strconv.Itoa(i)
			switch {
			case !slices.Contains(c.changeable, id):
				return false, bound(field, "the label is not one this connection allows to be changed")
			case slices.Contains(list.labels[:i], id):
				return false, bound(field, "the label is listed twice")
			case list.name == "add" && slices.Contains(c.readable, id):
				return false, bound(field, "a label that allows a message to be read cannot be put on one")
			case list.name == "add" && slices.Contains(remove, id):
				return false, bound(field, "the label is both put on and taken off")
			}
		}
	}
	if len(add)+len(remove) == 0 {
		return false, bound("add", "no label is changed")
	}
	f["id"], _ = args.Get("id").Text()
	f["add"], f["remove"] = anyList(add), anyList(remove)
	return false, nil
}

func validModify(key string, v any) bool {
	if key == "id" {
		s, ok := v.(string)
		return ok && messageID.MatchString(s)
	}
	return each(v, func(id string) bool { return labelID.MatchString(id) && !slices.Contains(notChangeable, id) })
}
