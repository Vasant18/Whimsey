package slack

import (
	"net/url"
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

// kind is one tool. effect names all that render leaves, the channel included,
// and the request must use every one of them.
type kind struct {
	name, description, method string
	risk                      model.Risk
	rights                    []string
	args                      map[string]*schema.Schema
	required                  []string
	effect                    []string
	result                    []string

	render func(args schema.Value, c call, f map[string]any) error
	query  func(f fields) url.Values // of a read
	filter func(answer map[string]any, on settings) (connector.Result, error)
}

func (k *kind) tool(on settings) (tool, error) {
	properties := map[string]*schema.Schema{}
	for name, p := range k.args {
		properties[name] = p
	}
	args, err := schema.Compile(schema.Schema{Type: schema.Object, Properties: properties, Required: k.required})
	return tool{k, args, on}, err
}

func channelArg() *schema.Schema {
	return &schema.Schema{Type: schema.String, Description: "the ID of a channel the connection allows, not its name",
		MaxLength: new(21), Pattern: `[CG][A-Z0-9]{8,20}`}
}

func timeArg(description string) *schema.Schema {
	return &schema.Schema{Type: schema.String, Description: description, MaxLength: new(17), Pattern: `[0-9]{10}\.[0-9]{6}`}
}

func cursorArg() *schema.Schema {
	return &schema.Schema{Type: schema.String, Description: "next_cursor of an earlier result",
		MaxLength: new(maxCursor), Pattern: `[A-Za-z0-9+/=_-]*`}
}

func textArg() *schema.Schema {
	return &schema.Schema{Type: schema.String, Description: "plain text", MinLength: new(1), MaxLength: new(maxSent)}
}

var historyRights = []string{"channels:history", "groups:history"}

var kinds = []*kind{
	{
		name: "list_channels", method: "users.conversations", risk: model.RiskRead,
		rights:      []string{"channels:read", "groups:read"},
		description: "List the allowed channels the app is in, with their topics",
		result:      []string{"id", "name", "topic"},
		query: func(fields) url.Values {
			return url.Values{
				"types": {"public_channel,private_channel"}, "exclude_archived": {"true"}, "limit": {strconv.Itoa(channelPage)},
			}
		},
		filter: channelsAnswer,
	},
	{
		name: "read_history", method: "conversations.history", risk: model.RiskRead, rights: historyRights,
		description: "Read the latest messages of a channel, oldest first",
		args: map[string]*schema.Schema{
			"channel": channelArg(), "cursor": cursorArg(),
			"limit": {Type: schema.Integer, Description: "20 if not given", Minimum: new(int64(1)), Maximum: new(int64(maxHistory))},
		},
		required: []string{"channel"}, effect: []string{"channel", "limit", "cursor"},
		result: []string{"messages.user", "messages.text", "messages.ts", "messages.thread_ts", "next_cursor"},
		render: func(args schema.Value, _ call, f map[string]any) error {
			limit := int64(defaultHistory)
			if n, ok := args.Get("limit").Int(); ok {
				limit = n
			}
			f["limit"] = limit
			f["cursor"], _ = args.Get("cursor").Text()
			return nil
		},
		query: func(f fields) url.Values {
			return pageQuery(url.Values{"channel": {f.text("channel")}, "limit": {itoa(f.number("limit"))}}, f)
		},
		filter: historyAnswer,
	},
	{
		name: "read_thread", method: "conversations.replies", risk: model.RiskRead, rights: historyRights,
		description: "Read a thread of a channel, its first message first",
		args: map[string]*schema.Schema{
			"channel": channelArg(), "ts": timeArg("ts of the thread's first message"), "cursor": cursorArg(),
		},
		required: []string{"channel", "ts"}, effect: []string{"channel", "ts", "cursor"},
		result: []string{"messages.user", "messages.text", "messages.ts", "next_cursor"},
		render: func(args schema.Value, _ call, f map[string]any) error {
			f["ts"], _ = args.Get("ts").Text()
			f["cursor"], _ = args.Get("cursor").Text()
			return nil
		},
		query: func(f fields) url.Values {
			return pageQuery(url.Values{"channel": {f.text("channel")}, "ts": {f.text("ts")}, "limit": {strconv.Itoa(threadPage)}}, f)
		},
		filter: threadAnswer,
	},
	{
		name: "post_message", method: "chat.postMessage", risk: model.RiskWrite, rights: []string{"chat:write"},
		description: "Post a plain text message to a channel. Formatting, mentions and link previews are off",
		args:        map[string]*schema.Schema{"channel": channelArg(), "text": textArg()},
		required:    []string{"channel", "text"}, effect: []string{"channel", "text"}, result: []string{"ts"},
		render: func(args schema.Value, c call, f map[string]any) error { return c.textOf(args, f) },
		filter: postedAnswer,
	},
	{
		name: "reply_thread", method: "chat.postMessage", risk: model.RiskWrite, rights: []string{"chat:write"},
		description: "Reply in a thread with plain text. Formatting, mentions and link previews are off",
		args: map[string]*schema.Schema{
			"channel": channelArg(), "thread_ts": timeArg("ts of the thread's first message"), "text": textArg(),
		},
		required: []string{"channel", "thread_ts", "text"}, effect: []string{"channel", "thread_ts", "text"},
		result: []string{"ts"},
		render: func(args schema.Value, c call, f map[string]any) error {
			f["thread_ts"], _ = args.Get("thread_ts").Text()
			return c.textOf(args, f)
		},
		filter: postedAnswer,
	},
}

func footer(agent string) string { return "\n\nSent by agent " + agent + " through Whimsey" }

// textOf writes the text as it will be shown, footer included, so that the
// approver reads all of it.
func (c call) textOf(args schema.Value, f map[string]any) error {
	text, _ := args.Get("text").Text()
	if err := connector.CheckText(text); err != nil {
		return bound("text", err.Error())
	}
	if strings.TrimSpace(text) == "" {
		return bound("text", "the text is empty")
	}
	if n := utf8.RuneCountInString(text); n > c.settings.text {
		return bound("text", "the text has "+strconv.Itoa(n)+" characters, over the limit of "+strconv.Itoa(c.settings.text))
	}
	if c.footer {
		if !model.ValidAgentName(c.agent) {
			return bound("text", "the footer needs the name of the agent")
		}
		text += footer(c.agent)
	}
	if utf8.RuneCountInString(escape(text)) > maxSent {
		return bound("text", "with &, < and > escaped and any footer, the text is over "+strconv.Itoa(maxSent)+" characters")
	}
	f["text"] = text
	return nil
}
