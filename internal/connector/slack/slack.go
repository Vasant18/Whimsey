// Package slack is the Slack connector: the tools of a bot token, held to the
// channels of a connection. Slack narrows a bot only by its scopes, so the
// channel list, the absence of direct messages and the plainness of what is
// sent are all kept here.
package slack

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/schema"
)

const (
	connectorName = "slack"
	version       = 1

	// Slack may split a longer message into several.
	maxSent = 4000

	defaultHistory = 20
	maxHistory     = 100
	threadPage     = 100
	maxCursor      = 1024
	channelPage    = 999
)

// An ID starting with D is a direct message and one with U or W is a user, who
// is sent a direct message. Names are lower case, so none passes for an ID.
var (
	channelID = regexp.MustCompile(`^[CG][A-Z0-9]{8,20}$`)
	timestamp = regexp.MustCompile(`^[0-9]{10}\.[0-9]{6}$`)
	cursorOf  = regexp.MustCompile(`^[A-Za-z0-9+/=_-]*$`)
)

// New returns the connector.
func New() connector.Connector { return slack{} }

type slack struct{}

func (slack) Name() string { return connectorName }
func (slack) Version() int { return version }

// Tools returns every tool: what a token may not do, Slack refuses by scope.
func (slack) Tools(c connector.Connection) ([]connector.Tool, error) {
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
	channels, internal []string
	text               int
	footer             bool
}

func read(c connector.Connection) (settings, error) {
	b := c.Bounds
	s := settings{channels: slices.Clone(b.Channels), internal: slices.Clone(b.InternalChannels), text: b.MaxText, footer: b.Footer}
	fail := func(what string) (settings, error) { return settings{}, errors.New(what) }
	if b.DirectMessages {
		return fail("direct_messages: direct messages are not supported")
	}
	if err := b.Only("channels", "internal_channels", "max_text", "footer"); err != nil {
		return settings{}, err
	}
	switch {
	case c.Connector != connectorName:
		return fail("the connection is for another connector")
	case c.AppID != 0 || c.InstallationID != 0 || c.Auth != (connector.Auth{}) || c.Document != "" || c.Operations != nil || c.NamesASite():
		return fail("a slack connection takes no app, installation, auth, document, operation, tenant, mailbox or cloud_id")
	case len(s.channels) == 0:
		return fail("channels lists no channel")
	case s.text < 0 || s.text > maxSent:
		return fail(fmt.Sprintf("max_text is from 1 to %d", maxSent))
	}
	for i, id := range s.channels {
		if !channelID.MatchString(id) {
			return fail(fmt.Sprintf("channels: %q is not a channel ID, which starts with C or G", id))
		}
		if slices.Contains(s.channels[:i], id) {
			return fail(fmt.Sprintf("channels lists %q twice", id))
		}
	}
	for _, id := range s.internal {
		if !slices.Contains(s.channels, id) {
			return fail(fmt.Sprintf("internal_channels: %q is not in channels", id))
		}
	}
	if s.text == 0 {
		s.text = maxSent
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
	var content []string
	if slices.Contains(k.effect, "text") {
		content = []string{"text"}
	}
	return connector.Info{
		Name: k.name, Version: version, Risk: k.risk, Description: k.description, Args: t.args,
		Rights: slices.Clone(k.rights), EffectKeys: slices.Clone(k.effect), ContentKeys: content,
		ResultFields: slices.Clone(k.result), ContentTypes: []string{"application/json"},
		// A write answers with a timestamp and nothing else.
		TrustedResult: k.risk != model.RiskRead,
	}
}

// Render checks the arguments against the connection's bounds and returns the
// effect, with every default written in and the text as Slack will show it.
func (t tool) Render(args schema.Value, c connector.Connection) (model.Effect, error) {
	s, err := read(c)
	if err != nil {
		return model.Effect{}, bound("", "the connection cannot be enforced")
	}
	fields := map[string]any{}
	external := false
	if slices.Contains(t.kind.effect, "channel") {
		channel, _ := args.Get("channel").Text()
		if !slices.Contains(s.channels, channel) {
			return model.Effect{}, bound("channel", "the channel is not allowed for this connection")
		}
		fields["channel"] = channel
		external = t.kind.risk != model.RiskRead && !slices.Contains(s.internal, channel)
	}
	if t.kind.render != nil {
		if err := t.kind.render(args, call{s, c.Agent}, fields); err != nil {
			return model.Effect{}, err
		}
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
	// A text without this footer renders into another one, and is refused below.
	if text, ok := args["text"].(string); ok && c.Bounds.Footer {
		args["text"] = strings.TrimSuffix(text, footer(c.Agent))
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
	no := func() (model.Request, error) {
		return model.Request{}, errors.New("slack: the effect is not one of this tool")
	}
	if e.Tool != t.kind.name || e.ToolVersion != version || e.Risk != t.kind.risk || len(e.Fields) != len(t.kind.effect) {
		return no()
	}
	f := fields{}
	for _, key := range t.kind.effect {
		if !valid(key, e.Fields[key]) {
			return no()
		}
		f[key] = e.Fields[key]
	}
	r := model.Request{
		Method: "GET", ReadOnly: true,
		Path:   []model.Segment{model.Lit("api"), model.Lit(t.kind.method)},
		Header: map[string]string{"Accept": "application/json"},
	}
	if t.kind.risk == model.RiskRead {
		r.Query = t.kind.query(f)
	} else {
		data, err := json.Marshal(messageOf(f))
		if err != nil {
			return no()
		}
		r.Method, r.ReadOnly, r.Body = "POST", false, data
		r.Header["Content-Type"] = "application/json; charset=utf-8"
	}
	if err := r.Check(); err != nil {
		return no()
	}
	return r, nil
}

// valid reports whether a field of an effect has the form that may be sent.
func valid(key string, v any) bool {
	if key == "limit" {
		n, ok := v.(int64)
		return ok && n >= 1 && n <= maxHistory
	}
	s, ok := v.(string)
	if !ok {
		return false
	}
	switch key {
	case "channel":
		return channelID.MatchString(s)
	case "ts", "thread_ts":
		return timestamp.MatchString(s)
	case "cursor":
		return len(s) <= maxCursor && cursorOf.MatchString(s)
	case "text":
		return connector.CheckText(s) == nil && strings.TrimSpace(s) != ""
	}
	return false
}

// message is all that chat.postMessage is given. Everything Slack would by
// default do to a text is switched off; blocks and attachments do not exist.
type message struct {
	Channel        string `json:"channel"`
	ThreadTS       string `json:"thread_ts,omitempty"`
	Text           string `json:"text"`
	ReplyBroadcast *bool  `json:"reply_broadcast,omitempty"`
	LinkNames      bool   `json:"link_names"`
	Mrkdwn         bool   `json:"mrkdwn"`
	UnfurlLinks    bool   `json:"unfurl_links"`
	UnfurlMedia    bool   `json:"unfurl_media"`
	UnfurlAppLinks bool   `json:"unfurl_app_links"`
}

func messageOf(f fields) message {
	m := message{Channel: f.text("channel"), ThreadTS: f.text("thread_ts"), Text: escape(f.text("text"))}
	if m.ThreadTS != "" {
		m.ReplyBroadcast = new(false)
	}
	return m
}

// escape leaves no control sequence: a mention, a link with other words on it
// and a date all start with <, and Slack shows the three entities as written.
func escape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

func pageQuery(q url.Values, f fields) url.Values {
	if cursor := f.text("cursor"); cursor != "" {
		q.Set("cursor", cursor)
	}
	return q
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func bound(field, message string) error {
	return &model.Error{Code: model.CodeBoundViolation, Field: field, Message: message}
}
