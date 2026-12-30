// Package graph is what the Outlook mail and calendar connectors share: the
// reading of a Microsoft Graph connection, the one place a mailbox is named in
// a path, and the plumbing of a tool. No Microsoft permission limits who is
// written to, which folders are read or which calendars are used, so those
// bounds are kept here.
package graph

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/schema"
)

// Me names the signed-in person in a path and in an effect.
const Me = "me"

// Most is what a bound may be raised to.
const (
	MostSubject = 255
	MostBody    = 64 << 10
	MaxList     = 100
)

var (
	idForm = regexp.MustCompile(`^[A-Za-z0-9_=-]{1,512}$`)
	// The folders and calendars Graph names by a word, not by an ID.
	wellKnown = []string{
		"archive", "clutter", "conflicts", "conversationhistory", "deleteditems", "drafts", "inbox", "junkemail",
		"localfailures", "msgfolderroot", "outbox", "recoverableitemsdeletions", "scheduled", "searchfolders",
		"sentitems", "serverfailures", "syncissues", "calendar", "primary",
	}
	instant = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(Z|[+-](0[0-9]|1[0-4]):[0-5][0-9])$`)
)

// ValidID reports whether s is one path segment of the characters of a Graph ID.
func ValidID(s string) bool { return idForm.MatchString(s) }

// ValidContainer reports whether s can be the ID of a folder or a calendar. An
// ID Graph makes is long, so a short value is a display name, and a well-known
// name is not an ID: neither is accepted.
func ValidContainer(s string) bool {
	return ValidID(s) && len(s) >= 16 && !slices.Contains(wellKnown, strings.ToLower(s))
}

// Address reports whether s is one address written the one way.
func Address(s string) bool {
	a, err := connector.Address(s)
	return err == nil && a == s
}

// Moment reads a time with its offset from UTC.
func Moment(s string) (time.Time, bool) {
	if !instant.MatchString(s) {
		return time.Time{}, false
	}
	at, err := time.Parse(time.RFC3339, s)
	if err != nil || at.Year() < 1970 || at.Year() > 2200 {
		return time.Time{}, false
	}
	return at.UTC(), true
}

// Stamp writes a time as Graph is asked for it, in UTC.
func Stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

// Stamped reports whether s is a time as Stamp writes it.
func Stamped(s string) bool {
	at, ok := Moment(s)
	return ok && Stamp(at) == s
}

// Settings is what a connection says, once it is known to be enforceable.
type Settings struct {
	// Mailbox is what the path names: "me", or the one mailbox of an
	// application. Address is who acts, which the approver reads as the sender.
	Mailbox, Address string
	AppOnly          bool
	Recipients       connector.Recipients
	Folders          []string
	Calendars        []string
	// Raw sizes of the connection, 0 when not set.
	Subject, Title, Body int
	Footer               bool
}

// Read checks a connection against the rules every Graph connection follows
// and returns what it says. bounds are the ones its connector enforces.
func Read(c connector.Connection, name string, bounds ...string) (Settings, error) {
	b := c.Bounds
	s := Settings{
		Folders: slices.Clone(b.ReadFolders), Calendars: slices.Clone(b.Calendars),
		Subject: b.MaxSubject, Title: b.MaxTitle, Body: b.MaxBody, Footer: b.Footer,
	}
	fail := func(what string) (Settings, error) { return Settings{}, errors.New(what) }
	if err := b.Only(bounds...); err != nil {
		return Settings{}, err
	}
	switch {
	case c.Connector != name:
		return fail("the connection is for another connector")
	case c.AppID != 0 || c.InstallationID != 0 || c.Auth != (connector.Auth{}) || c.Document != "" || c.Operations != nil || c.CloudID != "":
		return fail("a Microsoft connection takes no app, installation, auth, document, operation or cloud_id")
	case c.Tenant == "":
		return fail("a Microsoft connection needs the tenant: the ID of its directory")
	case (c.User != "") == (c.Mailbox != ""):
		return fail("a connection names its user (acting for a person) or its mailbox (acting as an application), exactly one of them")
	case c.Mode == connector.ModeUser && c.User == "":
		return fail("a connection that acts for a person needs a user, and no mailbox")
	case c.Mode == connector.ModeShared && c.Mailbox == "":
		return fail("a connection that acts as an application needs the one mailbox it reaches, and no user")
	case s.Subject < 0 || s.Subject > MostSubject:
		return fail(fmt.Sprintf("max_subject is from 1 to %d", MostSubject))
	case s.Body < 0 || s.Body > MostBody:
		return fail(fmt.Sprintf("max_body is from 1 to %d", MostBody))
	case len(s.Folders) > 50 || len(s.Calendars) > 20:
		return fail("read_folders lists at most 50 and calendars at most 20")
	}
	who, err := connector.Address(cmpOr(c.User, c.Mailbox))
	if err != nil {
		return fail("user and mailbox are the email address of the account")
	}
	s.Address, s.Mailbox, s.AppOnly = who, Me, c.Mode == connector.ModeShared
	if s.AppOnly {
		s.Mailbox = who
	}
	if s.Recipients, err = connector.RecipientsOf(b); err != nil {
		return Settings{}, err
	}
	for _, list := range []struct {
		name string
		ids  []string
	}{{"read_folders", s.Folders}, {"calendars", s.Calendars}} {
		for i, id := range list.ids {
			if !ValidContainer(id) {
				return fail(fmt.Sprintf("%s: %q is not an ID as Graph names it, and a name is not an ID", list.name, id))
			}
			if slices.Contains(list.ids[:i], id) {
				return fail(fmt.Sprintf("%s lists %q twice", list.name, id))
			}
		}
	}
	return s, nil
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// Base is the start of every path: the one place a user or mailbox is named.
func Base(mailbox string) []model.Segment {
	if mailbox == Me {
		return []model.Segment{model.Lit("v1.0"), model.Lit(Me)}
	}
	return []model.Segment{model.Lit("v1.0"), model.Lit("users"), model.Arg(mailbox)}
}

// Bound is a refusal because of a bound of the connection or a rule of a field.
func Bound(field, message string) error {
	return &model.Error{Code: model.CodeBoundViolation, Field: field, Message: message}
}

// Fields are the values of an effect, each already of its own type.
type Fields map[string]any

func (f Fields) Text(key string) string  { s, _ := f[key].(string); return s }
func (f Fields) Number(key string) int64 { n, _ := f[key].(int64); return n }
func (f Fields) List(key string) []string {
	items, _ := f[key].([]any)
	out := []string{}
	for _, x := range items {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}

// Texts is the strings of a list argument.
func Texts(v schema.Value) []string {
	out := []string{}
	for _, x := range v.Items() {
		s, _ := x.Text()
		out = append(out, s)
	}
	return out
}

// AnyList is a list of strings as an effect holds it.
func AnyList(in []string) []any {
	out := []any{}
	for _, s := range in {
		out = append(out, s)
	}
	return out
}

// Each reports whether v is a list of strings that all pass.
func Each(v any, pass func(string) bool) bool {
	items, ok := v.([]any)
	if !ok || items == nil || len(items) > MaxList {
		return false
	}
	return !slices.ContainsFunc(items, func(x any) bool {
		s, ok := x.(string)
		return !ok || !pass(s)
	})
}

// Call is what one rendering goes by.
type Call struct {
	Settings
	Agent string
}

// Kind is one tool. Effect names all that Render leaves besides "mailbox",
// which every effect holds; Derived are those that are not arguments, and
// Defaulted those written as empty when not given. FooterKeys are the effect
// fields that end with the footer when the connection asks for one.
type Kind struct {
	Name, Description, Right string
	Risk                     model.Risk
	Args                     map[string]*schema.Schema
	Required                 []string
	Effect, Content          []string
	Derived, Defaulted       []string
	FooterKeys               []string
	Result                   []string

	Offered func(Settings) bool
	Render  func(args schema.Value, c Call, f map[string]any) (external bool, err error)
	Valid   func(key string, v any) bool
	Request func(f Fields) (model.Request, error)
	// Filter reads an answer of status 200 to 299. ok is false when it is not
	// what the tool reads.
	Filter func(r model.Response, on Settings) (result connector.Result, ok bool)
	// Missing makes a refused read answer as a thing that is not there.
	Missing bool
}

func (k *Kind) effect() []string { return append([]string{"mailbox"}, k.Effect...) }

// New makes a connector. check holds what only this connector knows about its
// bounds, and may fill in defaults.
func New(name string, version int, bounds []string, check func(*Settings) error, kinds []*Kind) connector.Connector {
	return conn{name, version, bounds, check, kinds}
}

type conn struct {
	name    string
	version int
	bounds  []string
	check   func(*Settings) error
	kinds   []*Kind
}

func (c conn) Name() string { return c.name }
func (c conn) Version() int { return c.version }

func (c conn) read(x connector.Connection) (Settings, error) {
	s, err := Read(x, c.name, c.bounds...)
	if err != nil {
		return Settings{}, err
	}
	return s, c.check(&s)
}

// Tools returns the tools the bounds leave room for. A permission the token
// lacks, Graph refuses.
func (c conn) Tools(x connector.Connection) ([]connector.Tool, error) {
	s, err := c.read(x)
	if err != nil {
		return nil, err
	}
	var tools []connector.Tool
	for _, k := range c.kinds {
		if k.Offered != nil && !k.Offered(s) {
			continue
		}
		properties := map[string]*schema.Schema{}
		maps.Copy(properties, k.Args)
		args, err := schema.Compile(schema.Schema{Type: schema.Object, Properties: properties, Required: k.Required})
		if err != nil {
			return nil, err
		}
		tools = append(tools, tool{c, k, args, s})
	}
	return tools, nil
}

type tool struct {
	c    conn
	kind *Kind
	args *schema.Compiled
	// The connection the tool was made for, which an answer is held to.
	on Settings
}

// Info returns a copy, so no caller can change what the next one is told.
func (t tool) Info() connector.Info {
	k := t.kind
	return connector.Info{
		Name: k.Name, Version: t.c.version, Risk: k.Risk, Description: k.Description, Args: t.args,
		Rights: []string{k.Right}, EffectKeys: slices.Clone(k.effect()), ContentKeys: slices.Clone(k.Content),
		ResultFields: slices.Clone(k.Result), ContentTypes: []string{"application/json"},
		// A write answers with an ID and nothing else.
		TrustedResult: k.Risk != model.RiskRead,
	}
}

// Render checks the arguments against the connection's bounds and returns the
// effect, with every default written in.
func (t tool) Render(args schema.Value, x connector.Connection) (model.Effect, error) {
	s, err := t.c.read(x)
	if err != nil {
		return model.Effect{}, Bound("", "the connection cannot be enforced")
	}
	if t.kind.Offered != nil && !t.kind.Offered(s) {
		return model.Effect{}, Bound("", "the connection allows nothing for this tool")
	}
	fields := map[string]any{"mailbox": s.Mailbox}
	external, err := t.kind.Render(args, Call{s, x.Agent}, fields)
	if err != nil {
		return model.Effect{}, err
	}
	e := model.Effect{Tool: t.kind.Name, ToolVersion: t.c.version, Risk: t.kind.Risk, External: external, Fields: fields}
	if err := connector.CheckEffect(t.Info(), e); err != nil {
		return model.Effect{}, &model.Error{Code: model.CodeInternal, Message: "the effect cannot be shown"}
	}
	return e, nil
}

// Check takes the effect apart into arguments, renders them again on the
// connection as it is now, and accepts only the same effect.
func (t tool) Check(e model.Effect, x connector.Connection) error {
	stale := Bound("", "the effect is not one this connection allows")
	args := maps.Clone(e.Fields)
	delete(args, "mailbox")
	for _, key := range t.kind.Derived {
		delete(args, key)
	}
	for _, key := range t.kind.Defaulted {
		if args[key] == "" || args[key] == int64(0) {
			delete(args, key)
		}
	}
	// Text without this footer renders into another effect, and is refused below.
	if x.Bounds.Footer {
		footer := connector.Footer(x.Agent)
		for _, key := range t.kind.FooterKeys {
			text, ok := args[key].(string)
			switch {
			case !ok:
			case text == strings.TrimSpace(footer):
				delete(args, key)
			default:
				args[key] = strings.TrimSuffix(text, footer)
			}
		}
	}
	value, err := t.args.Validate(args)
	if err != nil {
		return stale
	}
	again, err := t.Render(value, x)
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
	no := errors.New(t.c.name + ": the effect is not one of this tool")
	keys := t.kind.effect()
	if e.Tool != t.kind.Name || e.ToolVersion != t.c.version || e.Risk != t.kind.Risk || len(e.Fields) != len(keys) {
		return model.Request{}, no
	}
	f := Fields{}
	for _, key := range keys {
		ok := false
		if key == "mailbox" {
			s, _ := e.Fields[key].(string)
			ok = s == Me || Address(s)
		} else {
			ok = t.kind.Valid(key, e.Fields[key])
		}
		if !ok {
			return model.Request{}, no
		}
		f[key] = e.Fields[key]
	}
	r, err := t.kind.Request(f)
	if err != nil {
		return model.Request{}, no
	}
	if err := r.Check(); err != nil {
		return model.Request{}, no
	}
	return r, nil
}

var errAnswer = errors.New("microsoft graph: the answer is not what this tool reads")

// Filter reads an answer. Where a write's answer does not say what happened, it
// is not called a failure: the agent would send again.
func (t tool) Filter(r model.Response) (connector.Result, error) {
	if result, ok := t.kind.Filter(r, t.on); ok {
		return result, nil
	}
	if t.kind.Missing {
		// The same words as for a thing that is not there, so that neither
		// tells the other apart.
		return connector.Result{}, &model.Error{Code: model.CodeUpstreamNotFound, Message: "the provider has no such thing"}
	}
	if t.kind.Risk == model.RiskRead {
		return connector.Result{}, errAnswer
	}
	return connector.Result{}, &model.Error{Code: model.CodeOutcomeUnknown,
		Message: "Microsoft Graph's answer does not say whether it was done: check the mailbox before trying again"}
}

// Text is a string argument of at most most characters.
func Text(description string, most int) *schema.Schema {
	return &schema.Schema{Type: schema.String, Description: description, MaxLength: new(most)}
}

// List is a list argument of at most most items.
func List(description string, most int, items *schema.Schema) *schema.Schema {
	return &schema.Schema{Type: schema.Array, Description: description, MaxItems: new(most), Items: items}
}

// Get is a read of a path under the mailbox, which sends no body.
func Get(mailbox string, query url.Values, header map[string]string, path ...model.Segment) model.Request {
	if header == nil {
		header = map[string]string{}
	}
	header["Accept"] = "application/json"
	return model.Request{Method: "GET", ReadOnly: true, Path: append(Base(mailbox), path...), Query: query, Header: header}
}

// Post is a write of one JSON body to a path under the mailbox.
func Post(mailbox string, body any, path ...model.Segment) (model.Request, error) {
	data, err := json.Marshal(body)
	if err != nil {
		return model.Request{}, err
	}
	return model.Request{
		Method: "POST", Path: append(Base(mailbox), path...), Body: data,
		Header: map[string]string{"Accept": "application/json", "Content-Type": "application/json; charset=utf-8"},
	}, nil
}

// A calendar shows a title and a description as they are written, so text that
// HTML would show as something else is refused: a tag, a comment or a
// character reference, those that need no ";" included.
var markup = regexp.MustCompile(`<[A-Za-z!/?]|&(#|[A-Za-z][A-Za-z0-9]*;|(AElig|AMP|Aacute|Acirc|Agrave|Aring|Atilde|Auml|COPY|Ccedil|` +
	`ETH|Eacute|Ecirc|Egrave|Euml|GT|Iacute|Icirc|Igrave|Iuml|LT|Ntilde|Oacute|Ocirc|Ograve|Oslash|Otilde|Ouml|QUOT|REG|THORN|` +
	`Uacute|Ucirc|Ugrave|Uuml|Yacute|aacute|acirc|acute|aelig|agrave|amp|aring|atilde|auml|brvbar|ccedil|cedil|cent|copy|curren|` +
	`deg|divide|eacute|ecirc|egrave|eth|euml|frac12|frac14|frac34|gt|iacute|icirc|iexcl|igrave|iquest|iuml|laquo|lt|macr|micro|` +
	`middot|nbsp|not|ntilde|oacute|ocirc|ograve|ordf|ordm|oslash|otilde|ouml|para|plusmn|pound|quot|raquo|reg|sect|shy|sup1|` +
	`sup2|sup3|szlig|thorn|times|uacute|ucirc|ugrave|uml|uuml|yacute|yen|yuml))`)

// NoMarkup refuses text that holds markup.
func NoMarkup(s string) error {
	if markup.MatchString(s) {
		return errors.New(`text holds HTML, which a calendar would not show as written; write "<" and "&" with a space after them`)
	}
	return nil
}

// AddressOf is the address of a recipient object. Its display name is not
// shown: it is text anyone can write.
func AddressOf(v any) (string, bool) {
	who, _ := v.(map[string]any)
	inner, _ := who["emailAddress"].(map[string]any)
	a, ok := inner["address"].(string)
	return a, ok && a != "" && len(a) <= 254 && connector.CheckLine(a) == nil
}
