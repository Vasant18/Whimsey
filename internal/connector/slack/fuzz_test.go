package slack

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/respond"
)

// Whatever the arguments, what renders is an effect that can be shown, passes
// the check, and builds a request for an allowed channel with no control
// sequence in it.
func FuzzArguments(f *testing.F) {
	for i, name := range names {
		f.Add(uint8(i), []byte(sample[name]), false)
		f.Add(uint8(i), []byte(sample[name]), true)
	}
	f.Add(uint8(3), []byte(`{"channel":"general","text":"<!channel>"}`), false)
	f.Add(uint8(3), []byte(`{"channel":"C0INTERNAL1","text":"&&<<>>"}`), true)
	f.Fuzz(func(t *testing.T, which uint8, args []byte, footer bool) {
		name := names[int(which)%len(names)]
		c := conn()
		if footer {
			c = footed()
		}
		tool := tools(t, conn())[name]
		value, err := tool.Info().Args.Parse(args, 1<<20)
		if err != nil {
			return
		}
		e, err := tool.Render(value, c)
		if err != nil {
			return
		}
		if err := tool.Check(e, c); err != nil {
			t.Fatalf("what renders does not pass the check: %v", err)
		}
		if _, err := model.CallTree(model.Context{Connection: c.Name, ConnectionVersion: c.Version, Floor: model.FloorNone}, e); err != nil {
			t.Fatal(err)
		}
		r, err := tool.Build(e)
		if err != nil {
			t.Fatalf("what renders does not build: %v", err)
		}
		if err := r.Check(); err != nil {
			t.Fatal(err)
		}
		for _, channel := range r.Query["channel"] {
			if !slices.Contains(c.Bounds.Channels, channel) {
				t.Fatalf("%q leaves the allowed channels", wire(r))
			}
		}
		if len(r.Body) > 0 {
			var body map[string]any
			if err := json.Unmarshal(r.Body, &body); err != nil {
				t.Fatal(err)
			}
			channel, _ := body["channel"].(string)
			text, _ := body["text"].(string)
			if !slices.Contains(c.Bounds.Channels, channel) || body["unfurl_links"] != false || body["link_names"] != false {
				t.Fatalf("%q", r.Body)
			}
			if displayed(t, text) != e.Fields["text"] || connector.CheckText(text) != nil || len([]rune(text)) > maxSent ||
				strings.TrimSpace(text) == "" {
				t.Fatalf("%q sends %q", e.Fields["text"], text)
			}
		}
	})
}

// Whatever Slack answers, filtering does not panic, only listed fields of plain
// kinds come out, and a write returns nothing but a timestamp.
func FuzzAnswers(f *testing.F) {
	for _, body := range []string{
		`{"ok":true,"channels":[{"id":"C0INTERNAL1","name":"a","topic":{"value":"x"}},7,null,[]]}`,
		`{"ok":true,"messages":[{"user":"U1","text":"&lt;","ts":"1700000000.000100"},1],"has_more":true,"response_metadata":{"next_cursor":"a="}}`,
		`{"ok":true,"ts":"1700000000.000100","warning":"message_truncated"}`,
		`{"ok":false,"error":"fatal_error"}`, `{"ok":1}`, `{"ok":true,"messages":[{"bot_id":[1],"text":null}]}`,
	} {
		for which := range names {
			f.Add(uint8(which), []byte(body))
		}
	}
	set := opened()
	f.Fuzz(func(t *testing.T, which uint8, body []byte) {
		tool := tools(t, conn())[names[int(which)%len(names)]]
		info := tool.Info()
		out, err := respond.Process(tool, respond.Answer{Response: model.Response{Status: 200, ContentType: "application/json", Body: body}}, set)
		if err != nil {
			return
		}
		if info.TrustedResult {
			// The result of a write is not marked, so it may hold no free text.
			if out.Data == nil {
				return
			}
			m, _ := out.Data.(map[string]any)
			ts, _ := m["ts"].(string)
			if len(m) != 1 || !timestamp.MatchString(ts) {
				t.Fatalf("%s: %#v", info.Name, out.Data)
			}
			return
		}
		var walk func(v any, path string)
		walk = func(v any, path string) {
			switch x := v.(type) {
			case []any:
				for _, item := range x {
					walk(item, path)
				}
			case map[string]any:
				for k, item := range x {
					walk(item, strings.TrimPrefix(path+"."+k, "."))
				}
			case nil:
			default:
				if !slices.Contains(info.ResultFields, path) {
					t.Fatalf("%s: %q is not listed in %#v", info.Name, path, out.Data)
				}
				if s, ok := x.(string); ok && strings.Contains(s, "<<<") {
					t.Fatalf("a marker in %q", s)
				}
			}
		}
		walk(out.Data, "")
		if info.Name == "list_channels" {
			list, _ := out.Data.([]any)
			for _, item := range list {
				m, _ := item.(map[string]any)
				if id, _ := m["id"].(string); !slices.Contains(conn().Bounds.Channels, id) {
					t.Fatalf("%#v is not an allowed channel", item)
				}
			}
		}
	})
}
