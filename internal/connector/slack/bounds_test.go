package slack

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
)

func TestConnectionRefusals(t *testing.T) {
	for name, change := range map[string]func(*connector.Connection){
		"no channels":               func(c *connector.Connection) { c.Bounds.Channels, c.Bounds.InternalChannels = nil, nil },
		"an empty list of channels": func(c *connector.Connection) { c.Bounds.Channels, c.Bounds.InternalChannels = []string{}, nil },
		"a channel name":            func(c *connector.Connection) { c.Bounds.Channels = []string{"general"} },
		"a name with a hash":        func(c *connector.Connection) { c.Bounds.Channels = append(c.Bounds.Channels, "#general") },
		"a direct message":          func(c *connector.Connection) { c.Bounds.Channels = append(c.Bounds.Channels, "D0123456789") },
		"a user":                    func(c *connector.Connection) { c.Bounds.Channels = append(c.Bounds.Channels, "U0123456789") },
		"a lower-case ID":           func(c *connector.Connection) { c.Bounds.Channels = append(c.Bounds.Channels, "c0123456789") },
		"a channel twice":           func(c *connector.Connection) { c.Bounds.Channels = append(c.Bounds.Channels, inside) },
		"an internal channel not listed": func(c *connector.Connection) {
			c.Bounds.InternalChannels = []string{"C0OTHER0001"}
		},
		"direct messages":         func(c *connector.Connection) { c.Bounds.DirectMessages = true },
		"a negative limit":        func(c *connector.Connection) { c.Bounds.MaxText = -1 },
		"a limit over Slack's":    func(c *connector.Connection) { c.Bounds.MaxText = 4001 },
		"a bound of GitHub":       func(c *connector.Connection) { c.Bounds.Repos = []string{"acme/x"} },
		"a bound of mail":         func(c *connector.Connection) { c.Bounds.MaxBody = 10 },
		"another connector":       func(c *connector.Connection) { c.Connector = "github" },
		"an app":                  func(c *connector.Connection) { c.AppID = 1 },
		"an installation":         func(c *connector.Connection) { c.InstallationID = 1 },
		"auth":                    func(c *connector.Connection) { c.Auth.Kind = "header" },
		"a document":              func(c *connector.Connection) { c.Document = "x.json" },
		"an operation":            func(c *connector.Connection) { c.Operations = []connector.Operation{{ID: "x"}} },
		"an empty operation list": func(c *connector.Connection) { c.Operations = []connector.Operation{} },
	} {
		c := conn()
		change(&c)
		if tools, err := New().Tools(c); err == nil {
			t.Errorf("%s: gave %d tools", name, len(tools))
		}
	}
	all := tools(t, conn())
	if len(all) != len(names) {
		t.Errorf("%d tools", len(all))
	}
}

func TestDefaultLimits(t *testing.T) {
	ok := `{"channel":"C0INTERNAL1","text":"` + strings.Repeat("é", 4000) + `"}`
	rendered(t, "post_message", ok, conn())
	over := `{"channel":"C0INTERNAL1","text":"` + strings.Repeat("é", 4001) + `"}`
	if _, err := render(t, "post_message", over, conn()); err == nil {
		t.Error("4001 characters")
	}
	c := conn()
	c.Bounds.MaxText = 5
	rendered(t, "post_message", `{"channel":"C0INTERNAL1","text":"abcde"}`, c)
	if _, err := render(t, "post_message", `{"channel":"C0INTERNAL1","text":"abcdef"}`, c); code(err) != model.CodeBoundViolation {
		t.Error(err)
	}
}

// Slack splits a longer message, so what is sent is held to 4000, its escapes
// and footer counted.
func TestWhatIsSentIsOneMessage(t *testing.T) {
	for _, g := range []struct {
		text string
		c    connector.Connection
	}{
		{strings.Repeat("&", 801), conn()},
		{strings.Repeat("<", 1001), conn()},
		{strings.Repeat("a", 3990), footed()},
	} {
		args := `{"channel":"C0INTERNAL1","text":"` + g.text + `"}`
		if _, err := render(t, "post_message", args, g.c); code(err) != model.CodeBoundViolation {
			t.Errorf("%.20s: %v", g.text, err)
		}
	}
	rendered(t, "post_message", `{"channel":"C0INTERNAL1","text":"`+strings.Repeat("&", 800)+`"}`, conn())
}

func TestInfo(t *testing.T) {
	want := map[string]struct {
		risk    model.Risk
		rights  []string
		effect  []string
		results []string
	}{
		"list_channels": {model.RiskRead, []string{"channels:read", "groups:read"}, nil, []string{"id", "name", "topic"}},
		"read_history": {model.RiskRead, []string{"channels:history", "groups:history"}, []string{"channel", "limit", "cursor"},
			[]string{"messages.user", "messages.text", "messages.ts", "messages.thread_ts", "next_cursor"}},
		"read_thread": {model.RiskRead, []string{"channels:history", "groups:history"}, []string{"channel", "ts", "cursor"},
			[]string{"messages.user", "messages.text", "messages.ts", "next_cursor"}},
		"post_message": {model.RiskWrite, []string{"chat:write"}, []string{"channel", "text"}, []string{"ts"}},
		"reply_thread": {model.RiskWrite, []string{"chat:write"}, []string{"channel", "thread_ts", "text"}, []string{"ts"}},
	}
	all := tools(t, conn())
	for name, w := range want {
		info := all[name].Info()
		if info.Risk != w.risk || !slices.Equal(info.Rights, w.rights) || !slices.Equal(info.EffectKeys, w.effect) ||
			!slices.Equal(info.ResultFields, w.results) || info.Verified || info.TrustedResult != (w.risk == model.RiskWrite) {
			t.Errorf("%s: %+v", name, info)
		}
		var content []string
		if slices.Contains(w.effect, "text") {
			content = []string{"text"}
		}
		if !slices.Equal(info.ContentKeys, content) {
			t.Errorf("%s: content %q", name, info.ContentKeys)
		}
		if err := connector.CheckInfo(info); err != nil {
			t.Error(err)
		}
		// A caller cannot change what the next one is told.
		info.Rights[0] = "admin"
		if len(info.ResultFields) > 0 {
			info.ResultFields[0] = "blocks"
		}
		if again := all[name].Info(); again.Rights[0] == "admin" || slices.Contains(again.ResultFields, "blocks") {
			t.Errorf("%s: shared", name)
		}
	}
}

func TestOnlyListedChannels(t *testing.T) {
	for _, name := range names[1:] {
		for _, channel := range []string{"C0OTHER0001", "general", "#general", "c0internal1", "U0123456789", "D0123456789",
			"C0INTERNAL1,C0OTHER0001", " C0INTERNAL1", "C0INTERNAL1\n", "C0INTERNAL1\u200b"} {
			e, err := render(t, name, withChannel(sample[name], channel), conn())
			if err == nil {
				t.Errorf("%s: %q rendered %v", name, channel, e.Fields)
			}
		}
		if _, err := render(t, name, withChannel(sample[name], "C0OTHER0001"), conn()); code(err) != model.CodeBoundViolation {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestWritesAreExternalUnlessTheChannelIsInternal(t *testing.T) {
	for _, name := range []string{"post_message", "reply_thread"} {
		for channel, want := range map[string]bool{inside: false, outside: true, private: true} {
			if e := rendered(t, name, withChannel(sample[name], channel), conn()); e.External != want {
				t.Errorf("%s %s: external %v", name, channel, e.External)
			}
		}
		for _, list := range [][]string{nil, {}} {
			c := conn()
			c.Bounds.InternalChannels = list
			if e := rendered(t, name, withChannel(sample[name], inside), c); !e.External {
				t.Errorf("%s: internal with no list %#v", name, list)
			}
		}
	}
	for _, name := range []string{"read_history", "read_thread"} {
		if rendered(t, name, sample[name], conn()).External {
			t.Errorf("%s: a read is external", name)
		}
	}
}

func TestCheckAppliesTheBoundsAgain(t *testing.T) {
	for _, name := range names {
		e := rendered(t, name, sample[name], conn())
		tool := tools(t, conn())[name]
		if err := tool.Check(e, conn()); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if channel, ok := e.Fields["channel"].(string); ok {
			c := conn()
			c.Bounds.Channels = slices.DeleteFunc(c.Bounds.Channels, func(x string) bool { return x == channel })
			c.Bounds.InternalChannels = nil
			if code(tool.Check(e, c)) != model.CodeBoundViolation {
				t.Errorf("%s: a channel taken off the list still runs", name)
			}
		}
		changed := e
		changed.External = !e.External
		if tool.Check(changed, conn()) == nil {
			t.Errorf("%s: external %v passed", name, changed.External)
		}
		extra := e
		extra.Fields = map[string]any{"blocks": "x"}
		for k, v := range e.Fields {
			extra.Fields[k] = v
		}
		if tool.Check(extra, conn()) == nil {
			t.Errorf("%s: an extra field passed", name)
		}
		for key := range e.Fields {
			short := e
			short.Fields = map[string]any{}
			for k, v := range e.Fields {
				if k != key {
					short.Fields[k] = v
				}
			}
			// A default written back in would be another effect.
			if tool.Check(short, conn()) == nil {
				t.Errorf("%s: passed without %s", name, key)
			}
		}
	}
}

func TestCheckHoldsTextToTheBounds(t *testing.T) {
	for _, c := range []connector.Connection{conn(), footed()} {
		for _, name := range []string{"post_message", "reply_thread"} {
			e := rendered(t, name, sample[name], c)
			tool := tools(t, conn())[name]
			if err := tool.Check(e, c); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			smaller := c
			smaller.Bounds.MaxText = 3
			if code(tool.Check(e, smaller)) != model.CodeBoundViolation {
				t.Errorf("%s: over the limit", name)
			}
			bad := e
			bad.Fields = map[string]any{}
			for k, v := range e.Fields {
				bad.Fields[k] = v
			}
			bad.Fields["text"] = "a\u200bb"
			if tool.Check(bad, c) == nil {
				t.Errorf("%s: unseen text passed", name)
			}
		}
	}
}

func TestFooter(t *testing.T) {
	c := footed()
	e := rendered(t, "post_message", `{"channel":"C0INTERNAL1","text":"Done."}`, c)
	if e.Fields["text"] != "Done.\n\nSent by agent triage-bot through Whimsey" {
		t.Fatalf("%q", e.Fields["text"])
	}
	tool := tools(t, conn())["post_message"]
	if err := tool.Check(e, c); err != nil {
		t.Fatal(err)
	}
	// Another agent's effect, or one without its footer, is not this call.
	other := c
	other.Agent = "other-bot"
	if tool.Check(e, other) == nil {
		t.Error("another agent's footer passed")
	}
	bare := e
	bare.Fields = map[string]any{"channel": inside, "text": "Done."}
	if tool.Check(bare, c) == nil {
		t.Error("no footer passed")
	}
	nameless := c
	nameless.Agent = ""
	if _, err := render(t, "post_message", `{"channel":"C0INTERNAL1","text":"Done."}`, nameless); err == nil {
		t.Error("a footer with no agent")
	}
}
