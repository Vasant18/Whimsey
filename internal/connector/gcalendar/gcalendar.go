// Package gcalendar is the Google Calendar connector. An invitation is mail, so
// attendees are held to the recipient bounds of a connection, and a tool call
// to the calendars it lists.
package gcalendar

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
	connectorName = "gcalendar"
	version       = 1
	right         = "calendar.events"

	defaultTitle = 200
	mostTitle    = 1024
	defaultBody  = 16000
	mostBody     = 64 << 10
	maxLocation  = 1024
)

var (
	calendarID = regexp.MustCompile(`^[A-Za-z0-9._+#@-]{1,254}$`)
	idChars    = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	cursorOf   = regexp.MustCompile(`^[A-Za-z0-9_=-]*$`)
)

// Longer than any ID or cursor Google gives.
const maxID = 1024

func validID(s string) bool     { return len(s) <= maxID && idChars.MatchString(s) }
func validCursor(s string) bool { return len(s) <= maxID && cursorOf.MatchString(s) }

// New returns the connector.
func New() connector.Connector { return gcalendar{} }

type gcalendar struct{}

func (gcalendar) Name() string { return connectorName }
func (gcalendar) Version() int { return version }

func (gcalendar) Tools(c connector.Connection) ([]connector.Tool, error) {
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
	user        string
	recipients  connector.Recipients
	calendars   []string
	title, body int
	footer      bool
}

// own reports whether a calendar is the user's own, which only they write to.
func (s settings) own(calendar string) bool {
	return calendar == "primary" || strings.EqualFold(calendar, s.user)
}

func read(c connector.Connection) (settings, error) {
	b := c.Bounds
	s := settings{calendars: slices.Clone(b.Calendars), title: b.MaxTitle, body: b.MaxBody, footer: b.Footer}
	fail := func(what string) (settings, error) { return settings{}, errors.New(what) }
	if err := b.Only("internal_domains", "send_to_domains", "send_to_addresses", "max_recipients", "calendars",
		"max_title", "max_body", "footer"); err != nil {
		return settings{}, err
	}
	switch {
	case c.Connector != connectorName:
		return fail("the connection is for another connector")
	case c.Mode != connector.ModeUser:
		return fail("a gcalendar connection acts for one person: mode is user")
	case c.AppID != 0 || c.InstallationID != 0 || c.Auth != (connector.Auth{}) || c.Document != "" || c.Operations != nil || c.NamesASite():
		return fail("a gcalendar connection takes no app, installation, auth, document, operation, tenant, mailbox or cloud_id")
	case len(s.calendars) == 0:
		return fail(`calendars lists no calendar; the user's own is "primary"`)
	case s.title < 0 || s.title > mostTitle:
		return fail(fmt.Sprintf("max_title is from 1 to %d", mostTitle))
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
	for i, id := range s.calendars {
		if !validCalendar(id) {
			return fail(fmt.Sprintf("calendars: %q is not a calendar ID", id))
		}
		if slices.Contains(s.calendars[:i], id) {
			return fail(fmt.Sprintf("calendars lists %q twice", id))
		}
	}
	if s.title == 0 {
		s.title = defaultTitle
	}
	if s.body == 0 {
		s.body = defaultBody
	}
	return s, nil
}

func validCalendar(id string) bool { return id != "." && id != ".." && calendarID.MatchString(id) }

type tool struct {
	kind *kind
	args *schema.Compiled
	on   settings
}

// Info returns a copy, so no caller can change what the next one is told.
func (t tool) Info() connector.Info {
	k := t.kind
	return connector.Info{
		Name: k.name, Version: version, Risk: k.risk, Description: k.description, Args: t.args,
		Rights: []string{right}, EffectKeys: slices.Clone(k.effect), ContentKeys: slices.Clone(k.content),
		ResultFields: slices.Clone(k.result), ContentTypes: []string{"application/json"},
		// A write answers with an ID and nothing else.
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
	calendar, _ := args.Get("calendar").Text()
	if !slices.Contains(s.calendars, calendar) {
		return model.Effect{}, bound("calendar", "the calendar is not allowed for this connection")
	}
	fields := map[string]any{"calendar": calendar}
	external, err := t.kind.render(args, call{s, c.Agent}, fields)
	if err != nil {
		return model.Effect{}, err
	}
	// Who else reads a calendar that is not the user's own is not known.
	external = t.kind.risk != model.RiskRead && (external || !s.own(calendar))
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
	delete(args, "external_attendees")
	for _, key := range t.kind.defaulted {
		if args[key] == "" {
			delete(args, key)
		}
	}
	// A description without this footer renders into another one, and is
	// refused below.
	if text, ok := args["description"].(string); ok && c.Bounds.Footer {
		footer := connector.Footer(c.Agent)
		if text == strings.TrimSpace(footer) {
			delete(args, "description")
		} else {
			args["description"] = strings.TrimSuffix(text, footer)
		}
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
	no := errors.New("gcalendar: the effect is not one of this tool")
	if e.Tool != t.kind.name || e.ToolVersion != version || e.Risk != t.kind.risk || len(e.Fields) != len(t.kind.effect) {
		return model.Request{}, no
	}
	f := fields{}
	for _, key := range t.kind.effect {
		if !valid(key, e.Fields[key]) {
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
