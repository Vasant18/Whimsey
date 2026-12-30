// Package confluence is the connector for Confluence Cloud, reached through the
// Atlassian gateway. A scope covers a whole site, so the space list, the form
// of a search, the absence of every update, move and delete, and the plainness
// of what is written are all kept here.
package confluence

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

	"github.com/Vasant18/whimsey/internal/adf"
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/schema"
)

const (
	connectorName = "confluence"
	version       = 1

	mostTitle    = 200
	mostBody     = 16000
	defaultLimit = 25
	mostLimit    = 50
	mostStart    = 1000
	mostWords    = 8
	mostSpaces   = 20
	maxCursor    = 512
)

var (
	spaceKey = regexp.MustCompile(`^[A-Za-z0-9~][A-Za-z0-9_.-]{0,254}$`)
	spaceID  = regexp.MustCompile(`^[1-9][0-9]{0,18}$`)
	pageID   = regexp.MustCompile(`^[0-9]{1,19}$`)
	word     = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)
	cursorOf = regexp.MustCompile(`^[A-Za-z0-9_=-]{1,512}$`)
)

// New returns the connector.
func New() connector.Connector { return confluence{} }

type confluence struct{}

func (confluence) Name() string { return connectorName }
func (confluence) Version() int { return version }

// Tools returns every tool: what a token may not do, Atlassian refuses by scope.
func (confluence) Tools(c connector.Connection) ([]connector.Tool, error) {
	s, err := read(c)
	if err != nil {
		return nil, err
	}
	var tools []connector.Tool
	for _, k := range kinds {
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
	cloud       string
	spaces      map[string]string // key to ID
	internal    []string
	title, body int
	footer      bool
}

// keys are the space keys, in order.
func (s settings) keys() []string { return slices.Sorted(maps.Keys(s.spaces)) }

// keyOf is the key of a space ID, if it is listed.
func (s settings) keyOf(id string) (string, bool) {
	for k, v := range s.spaces {
		if v == id {
			return k, true
		}
	}
	return "", false
}

func (s settings) allInternal() bool {
	for k := range s.spaces {
		if !slices.Contains(s.internal, k) {
			return false
		}
	}
	return true
}

func read(c connector.Connection) (settings, error) {
	b := c.Bounds
	s := settings{
		cloud: c.CloudID, spaces: maps.Clone(b.Spaces), internal: slices.Clone(b.InternalSpaces),
		title: b.MaxTitle, body: b.MaxBody, footer: b.Footer,
	}
	fail := func(what string) (settings, error) { return settings{}, errors.New(what) }
	if err := b.Only("spaces", "internal_spaces", "max_title", "max_body", "footer"); err != nil {
		return settings{}, err
	}
	switch {
	case c.Connector != connectorName:
		return fail("the connection is for another connector")
	case c.AppID != 0 || c.InstallationID != 0 || c.Document != "" || c.Operations != nil || c.Tenant != "" || c.Mailbox != "":
		return fail("a confluence connection takes no app, installation, document, operation, tenant or mailbox")
	case c.Auth != (connector.Auth{}) && !(c.Auth.Kind == "basic" && c.Auth.Name == "" && validUser(c.Auth.Username)):
		return fail("auth is only basic with the account's address as username, for a scoped API token")
	case c.CloudID == "":
		return fail("cloud_id names no site")
	case len(s.spaces) == 0 || len(s.spaces) > mostSpaces:
		return fail(fmt.Sprintf("spaces lists from 1 to %d spaces", mostSpaces))
	case s.title < 0 || s.title > mostTitle:
		return fail(fmt.Sprintf("max_title is from 1 to %d", mostTitle))
	case s.body < 0 || s.body > mostBody:
		return fail(fmt.Sprintf("max_body is from 1 to %d", mostBody))
	}
	ids := map[string]string{}
	for key, id := range s.spaces {
		if !spaceKey.MatchString(key) {
			return fail(fmt.Sprintf("spaces: %q is not a space key", key))
		}
		if !spaceID.MatchString(id) {
			return fail(fmt.Sprintf("spaces: the ID of %s is not a number", key))
		}
		// Keys that differ only in case are one space to Confluence.
		for other := range s.spaces {
			if other != key && strings.EqualFold(other, key) {
				return fail(fmt.Sprintf("spaces: %q and %q differ only in case", key, other))
			}
		}
		if other, twice := ids[id]; twice {
			return fail(fmt.Sprintf("spaces: %s and %s have one ID", other, key))
		}
		ids[id] = key
	}
	for i, key := range s.internal {
		if _, listed := s.spaces[key]; !listed {
			return fail(fmt.Sprintf("internal_spaces: %q is not in spaces", key))
		}
		if slices.Contains(s.internal[:i], key) {
			return fail(fmt.Sprintf("internal_spaces lists %q twice", key))
		}
	}
	if s.title == 0 {
		s.title = mostTitle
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
// effect, with every default written in and the text as Confluence will store it.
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
	value, err := t.args.Validate(t.kind.unrender(maps.Clone(e.Fields), c))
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
	no := errors.New("confluence: the effect is not one of this tool")
	f, ok := t.fieldsOf(e)
	if !ok {
		return model.Request{}, no
	}
	r, err := t.kind.build(f, t.on)
	if err != nil || r.Check() != nil {
		return model.Request{}, no
	}
	return r, nil
}

// fieldsOf holds an effect to the tool: its name, version and risk, and exactly
// the fields it declares, each of the form that may be sent and, where it names
// a space, listed.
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
	// A space is named by its key and its ID together, and they are the pair
	// of the file.
	if k, ok := f["space"].(string); ok && t.on.spaces[k] != f.text("space_id") {
		return nil, false
	}
	return f, true
}

// guarded is a tool that writes where something already is, or into a space.
type guarded struct{ tool }

// Guard is the read of the page, or of the space for a page with no parent,
// built from the effect.
func (g guarded) Guard(e model.Effect, _ connector.Connection) (model.Request, error) {
	f, ok := g.fieldsOf(e)
	if !ok {
		return model.Request{}, errors.New("confluence: the effect is not one of this tool")
	}
	switch id := f.text("parent_id"); {
	case g.kind.name == "comment_page":
		return g.on.page(f.text("page_id")), nil
	case id != "":
		return g.on.page(id), nil
	}
	return g.on.request("GET", []model.Segment{model.Lit("api"), model.Lit("v2"), model.Lit("spaces"), model.Arg(f.text("space_id"))}, nil, nil), nil
}

func (s settings) page(id string) model.Request {
	return s.request("GET", []model.Segment{model.Lit("api"), model.Lit("v2"), model.Lit("pages"), model.Arg(id)}, nil, nil)
}

// Admit lets the write go on only if the page is current and in a listed space,
// and, for a new page, in the space it is to be created in. A page with no
// parent is created in a space whose key and ID are those of the file.
func (g guarded) Admit(r model.Response, e model.Effect, _ connector.Connection) error {
	unusable := &model.Error{Code: model.CodeUpstreamError, Message: "the answer to the guard cannot be used"}
	no := bound("", "the page is not where the connection's bounds say")
	answer, ok := connector.Object(r)
	if !ok {
		return unusable
	}
	id, _ := answer["id"].(string)
	if id == "" {
		return unusable
	}
	if e.Tool == "create_page" && e.Fields["parent_id"] == "" {
		key, _ := answer["key"].(string)
		if key == "" {
			return unusable
		}
		if id != e.Fields["space_id"] || key != e.Fields["space"] {
			return no
		}
		return nil
	}
	space, _ := answer["spaceId"].(string)
	status, _ := answer["status"].(string)
	if space == "" || status == "" {
		return unusable
	}
	want, _ := e.Fields["page_id"].(string)
	if e.Tool == "create_page" {
		want = e.Fields["parent_id"].(string)
	}
	_, listed := g.on.keyOf(space)
	switch {
	case id != want || !listed || status != "current":
		return no
	case e.Tool == "create_page" && space != e.Fields["space_id"]:
		return no
	}
	return nil
}

// request makes a request on the site of the connection.
func (s settings) request(method string, path []model.Segment, query map[string][]string, body []byte) model.Request {
	r := model.Request{
		Method: method, ReadOnly: method == "GET", Body: body, Query: query,
		Path:   append([]model.Segment{model.Lit("ex"), model.Lit("confluence"), model.Arg(s.cloud), model.Lit("wiki")}, path...),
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
	case "space":
		k, ok := v.(string)
		_, listed := s.spaces[k]
		return ok && listed
	case "space_id":
		id, ok := v.(string)
		_, listed := s.keyOf(id)
		return ok && listed
	case "spaces":
		l, ok := v.([]any)
		if !ok || len(l) == 0 || len(l) > mostSpaces {
			return false
		}
		for i, x := range l {
			k, ok := x.(string)
			_, listed := s.spaces[k]
			if !ok || !listed || slices.Contains(textsOf(l[:i]), k) {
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
	case "limit":
		n, ok := v.(int64)
		return ok && n >= 1 && n <= mostLimit
	case "start":
		n, ok := v.(int64)
		return ok && n >= 0 && n <= mostStart
	case "page_cursor":
		c, ok := v.(string)
		return ok && (c == "" || cursorOf.MatchString(c))
	case "id", "page_id":
		id, ok := v.(string)
		return ok && pageID.MatchString(id)
	case "parent_id":
		id, ok := v.(string)
		return ok && (id == "" || pageID.MatchString(id))
	case "title":
		text, ok := v.(string)
		n := utf8.RuneCountInString(text)
		return ok && connector.CheckLine(text) == nil && text == strings.TrimSpace(text) && n >= 1 && n <= mostTitle
	case "body":
		text, ok := v.(string)
		return ok && connector.CheckText(text) == nil && strings.TrimSpace(text) != ""
	}
	return false
}

func textsOf(l []any) []string {
	var out []string
	for _, x := range l {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}

// document is a text as the string Confluence takes for a body.
func document(text string) (string, error) {
	b, err := adf.Encode(text)
	return string(b), err
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func bound(field, message string) error {
	return &model.Error{Code: model.CodeBoundViolation, Field: field, Message: message}
}
