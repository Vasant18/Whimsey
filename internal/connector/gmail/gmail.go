// Package gmail is the Gmail connector: the tools of one user's mailbox, held
// to the recipients and labels of a connection. No Google scope limits who is
// written to or what is read, so both are kept here.
package gmail

import (
	"errors"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/schema"
)

const (
	connectorName = "gmail"
	version       = 1

	defaultSubject = 200
	mostSubject    = 998
	defaultBody    = 16000
	mostBody       = 64 << 10
)

var (
	// Labels are named by ID, as the Gmail API names them on a message.
	labelID   = regexp.MustCompile(`^(Label_[0-9]{1,32}|[A-Z][A-Z_]{1,63})$`)
	messageID = regexp.MustCompile(`^[0-9a-f]{1,32}$`)
	draftID   = regexp.MustCompile(`^(r-?[0-9]{1,32}|[0-9a-f]{1,32})$`)
	cursorOf  = regexp.MustCompile(`^[A-Za-z0-9_-]{0,512}$`)
)

// Gmail lets no label call change the last three, and putting a message in the
// trash or among spam is how it is deleted.
var notChangeable = []string{"TRASH", "SPAM", "DRAFT", "SENT", "CHAT"}

// New returns the connector.
func New() connector.Connector { return gmail{} }

type gmail struct{}

func (gmail) Name() string { return connectorName }
func (gmail) Version() int { return version }

// Tools returns the tools the bounds leave room for. A scope the token lacks,
// Google refuses.
func (gmail) Tools(c connector.Connection) ([]connector.Tool, error) {
	s, err := read(c)
	if err != nil {
		return nil, err
	}
	var tools []connector.Tool
	for _, k := range kinds {
		if k.offered != nil && !k.offered(s) {
			continue
		}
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
	user       string
	recipients connector.Recipients
	// readable are the labels whose messages may be searched and read, and
	// changeable those that may be put on or taken off a message.
	readable, changeable []string
	subject, body        int
	footer               bool
}

func read(c connector.Connection) (settings, error) {
	b := c.Bounds
	s := settings{
		readable: slices.Clone(b.SearchFromLabels), changeable: slices.Clone(b.Labels),
		subject: b.MaxSubject, body: b.MaxBody, footer: b.Footer,
	}
	fail := func(what string) (settings, error) { return settings{}, errors.New(what) }
	if err := b.Only("internal_domains", "send_to_domains", "send_to_addresses", "max_recipients", "labels",
		"search_from_labels", "max_subject", "max_body", "footer"); err != nil {
		return settings{}, err
	}
	switch {
	case c.Connector != connectorName:
		return fail("the connection is for another connector")
	case c.Mode != connector.ModeUser:
		return fail("a gmail connection acts for one person: mode is user")
	case c.AppID != 0 || c.InstallationID != 0 || c.Auth != (connector.Auth{}) || c.Document != "" || c.Operations != nil || c.NamesASite():
		return fail("a gmail connection takes no app, installation, auth, document, operation, tenant, mailbox or cloud_id")
	case s.subject < 0 || s.subject > mostSubject:
		return fail(fmt.Sprintf("max_subject is from 1 to %d", mostSubject))
	case s.body < 0 || s.body > mostBody:
		return fail(fmt.Sprintf("max_body is from 1 to %d", mostBody))
	}
	var err error
	if s.user, err = connector.Address(c.User); err != nil {
		return fail("user is the email address of the account")
	}
	if s.recipients, err = connector.RecipientsOf(b); err != nil {
		return settings{}, err
	}
	for _, list := range []struct {
		name   string
		labels []string
	}{{"labels", s.changeable}, {"search_from_labels", s.readable}} {
		for i, id := range list.labels {
			if !labelID.MatchString(id) {
				return fail(fmt.Sprintf("%s: %q is not a label ID, such as INBOX or Label_123; a label's name is not its ID", list.name, id))
			}
			if slices.Contains(list.labels[:i], id) {
				return fail(fmt.Sprintf("%s lists %q twice", list.name, id))
			}
		}
	}
	for _, id := range s.changeable {
		if slices.Contains(notChangeable, id) {
			return fail(fmt.Sprintf("labels: %q cannot be changed by this connector", id))
		}
	}
	if s.subject == 0 {
		s.subject = defaultSubject
	}
	if s.body == 0 {
		s.body = defaultBody
	}
	return s, nil
}

type tool struct {
	kind *kind
	args *schema.Compiled
	// The connection the tool was made for, which an answer is held to.
	on settings
}

// Info returns a copy, so no caller can change what the next one is told.
func (t tool) Info() connector.Info {
	k := t.kind
	return connector.Info{
		Name: k.name, Version: version, Risk: k.risk, Description: k.description, Args: t.args,
		Rights: []string{k.right}, EffectKeys: slices.Clone(k.effect), ContentKeys: slices.Clone(k.content),
		ResultFields: slices.Clone(k.result), ContentTypes: []string{"application/json"},
		// A write answers with IDs and nothing else.
		TrustedResult: k.risk != model.RiskRead,
	}
}

// Render checks the arguments against the connection's bounds and returns the
// effect, with every default written in.
func (t tool) Render(args schema.Value, c connector.Connection) (model.Effect, error) {
	s, err := read(c)
	if err != nil {
		return model.Effect{}, bound("", "the connection cannot be enforced")
	}
	if t.kind.offered != nil && !t.kind.offered(s) {
		return model.Effect{}, bound("", "the connection allows no label for this tool")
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
	args := maps.Clone(e.Fields)
	for _, key := range t.kind.derived {
		delete(args, key)
	}
	// Left out again: what was not given is written as empty.
	for _, key := range t.kind.defaulted {
		if args[key] == "" || args[key] == int64(0) {
			delete(args, key)
		}
	}
	// A body without this footer renders into another one, and is refused below.
	if body, ok := args["body"].(string); ok && c.Bounds.Footer {
		args["body"] = strings.TrimSuffix(body, connector.Footer(c.Agent))
	}
	value, err := t.args.Validate(args)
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
	no := errors.New("gmail: the effect is not one of this tool")
	if e.Tool != t.kind.name || e.ToolVersion != version || e.Risk != t.kind.risk || len(e.Fields) != len(t.kind.effect) {
		return model.Request{}, no
	}
	f := fields{}
	for _, key := range t.kind.effect {
		if !t.kind.valid(key, e.Fields[key]) {
			return model.Request{}, no
		}
		f[key] = e.Fields[key]
	}
	r, err := t.kind.request(f)
	if err != nil {
		return model.Request{}, no
	}
	if err := r.Check(); err != nil {
		return model.Request{}, no
	}
	return r, nil
}

func bound(field, message string) error {
	return &model.Error{Code: model.CodeBoundViolation, Field: field, Message: message}
}
