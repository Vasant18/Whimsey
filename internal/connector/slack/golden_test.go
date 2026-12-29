package slack

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
)

var update = flag.Bool("update", false, "rewrite the golden files")

type one struct {
	name, tool, args string
	c                connector.Connection
}

// golden is every effect and request that is written down.
func golden() []one {
	var all []one
	for _, tool := range names {
		all = append(all, one{tool, tool, sample[tool], conn()})
	}
	return append(all,
		one{"read_history_defaults", "read_history", `{"channel":"G0PRIVATE01"}`, conn()},
		one{"read_thread_defaults", "read_thread", `{"channel":"C0INTERNAL1","ts":"1700000000.000100"}`, conn()},
		one{"post_message_footer", "post_message", `{"channel":"C0INTERNAL1","text":"Done."}`, footed()},
		one{"reply_thread_footer", "reply_thread", sample["reply_thread"], footed()},
	)
}

func TestGoldenEffectsAndRequests(t *testing.T) {
	seen := map[string]bool{}
	for _, g := range golden() {
		e := rendered(t, g.tool, g.args, g.c)
		tree, err := model.CallTree(model.Context{Connection: g.c.Name, ConnectionVersion: g.c.Version, Floor: model.FloorNone}, e)
		if err != nil {
			t.Fatal(err)
		}
		got := "args    " + g.args + "\ntree    " + string(tree) + "\n\n" + wire(built(t, e))
		file := filepath.Join("testdata", "golden", g.name+".txt")
		if *update {
			if err := os.WriteFile(file, []byte(got), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if got != string(want) {
			t.Errorf("%s:\n%s\nwant:\n%s", g.name, got, want)
		}
		seen[g.tool] = true

		// The effect that was stored for approval is the one that runs.
		_, stored, err := model.ParseCallTree(tree)
		if err != nil {
			t.Fatal(err)
		}
		if err := tools(t, conn())[g.tool].Check(stored, g.c); err != nil {
			t.Errorf("%s: the stored effect is refused: %v", g.name, err)
		}
	}
	for name := range tools(t, conn()) {
		if !seen[name] {
			t.Errorf("%s has no golden file", name)
		}
	}
}

// What is fixed for every request: none of it comes from an argument.
var fixedQuery = map[string]string{"types": "public_channel,private_channel", "exclude_archived": "true", "limit": "999"}

var switchedOff = []string{"link_names", "mrkdwn", "unfurl_links", "unfurl_media", "unfurl_app_links", "reply_broadcast"}

// displayed is what Slack shows of text that was sent: the three entities are
// its only escapes, and nothing else of the text may be a control sequence.
func displayed(t *testing.T, sent string) string {
	t.Helper()
	if strings.ContainsAny(sent, "<>") {
		t.Errorf("%q is sent with a raw angle bracket", sent)
	}
	rest := strings.NewReplacer("&lt;", "", "&gt;", "", "&amp;", "").Replace(sent)
	if strings.Contains(rest, "&") {
		t.Errorf("%q is sent with a raw ampersand", sent)
	}
	return strings.NewReplacer("&lt;", "<", "&gt;", ">", "&amp;", "&").Replace(sent)
}

// dynamic is every value of a request that is not fixed by the connector, the
// message text as Slack shows it.
func dynamic(t *testing.T, tool string, r model.Request) []string {
	t.Helper()
	var all []string
	for _, s := range r.Path {
		if !s.Literal() {
			t.Errorf("%s: a path segment from an argument", tool)
		}
	}
	for name, values := range r.Query {
		if len(values) != 1 {
			t.Errorf("%s: %s is %q", tool, name, values)
		}
		if name == "limit" && tool != "read_history" {
			want := map[string]string{"list_channels": "999", "read_thread": "100"}[tool]
			if values[0] != want {
				t.Errorf("%s: limit is %q", tool, values[0])
			}
			continue
		}
		if want, ok := fixedQuery[name]; ok && name != "limit" {
			if values[0] != want {
				t.Errorf("%s: %s is %q", tool, name, values[0])
			}
			continue
		}
		all = append(all, values...)
	}
	if len(r.Body) > 0 {
		var body map[string]any
		if err := json.Unmarshal(r.Body, &body); err != nil {
			t.Fatalf("%v in %s", err, r.Body)
		}
		for name, v := range body {
			if slices.Contains(switchedOff, name) {
				if v != false {
					t.Errorf("%s: %s is %v", tool, name, v)
				}
				continue
			}
			s, ok := v.(string)
			if !ok {
				t.Errorf("%s: %s is %T", tool, name, v)
			}
			if name == "text" {
				s = displayed(t, s)
			}
			all = append(all, s)
		}
		need := []string{"link_names", "mrkdwn", "unfurl_links", "unfurl_media", "unfurl_app_links"}
		if tool == "reply_thread" {
			need = append(need, "reply_broadcast")
		}
		for _, name := range need {
			if _, ok := body[name]; !ok {
				t.Errorf("%s: %s is left to Slack's default", tool, name)
			}
		}
	}
	return all
}

func shown(e model.Effect) []string {
	var all []string
	for _, v := range e.Fields {
		switch x := v.(type) {
		case string:
			all = append(all, x)
		case int64:
			all = append(all, strconv.FormatInt(x, 10))
		}
	}
	return all
}

// other is another value the same field could hold.
func other(key string, v any) any {
	switch key {
	case "channel":
		if v == inside {
			return outside
		}
		return inside
	case "ts", "thread_ts":
		return "1700000000.000999"
	case "limit":
		return v.(int64) + 1
	}
	return v.(string) + "x"
}

// Nothing goes to the provider that the approver did not read, and nothing the
// approver reads is left out of what is sent.
func TestRequestHasNothingUnseen(t *testing.T) {
	for _, g := range golden() {
		e := rendered(t, g.tool, g.args, g.c)
		r := built(t, e)
		first := wire(r)
		visible := shown(e)
		for _, v := range dynamic(t, g.tool, r) {
			if !slices.Contains(visible, v) {
				t.Errorf("%s: %q is sent and not in the effect", g.name, v)
			}
		}
		for key, value := range e.Fields {
			changed := e
			changed.Fields = map[string]any{}
			for k, v := range e.Fields {
				changed.Fields[k] = v
			}
			changed.Fields[key] = other(key, value)
			r, err := tools(t, conn())[g.tool].Build(changed)
			if err != nil {
				t.Errorf("%s: %s: %v", g.name, key, err)
			} else if wire(r) == first {
				t.Errorf("%s: %q is shown and changes nothing that is sent", g.name, key)
			}
		}
	}
}

// Build takes exactly the fields of its tool: one more would be shown and not
// sent, one less would be sent as nothing.
func TestBuildTakesOnlyItsOwnFields(t *testing.T) {
	for _, name := range names {
		e := rendered(t, name, sample[name], conn())
		build := tools(t, conn())[name].Build
		try := func(what string, change func(map[string]any, *model.Effect)) {
			bad := e
			bad.Fields = map[string]any{}
			for k, v := range e.Fields {
				bad.Fields[k] = v
			}
			change(bad.Fields, &bad)
			if _, err := build(bad); err == nil {
				t.Errorf("%s: built with %s", name, what)
			}
		}
		try("an extra field", func(f map[string]any, _ *model.Effect) { f["blocks"] = "[]" })
		try("another tool", func(_ map[string]any, e *model.Effect) { e.Tool = "other" })
		try("another version", func(_ map[string]any, e *model.Effect) { e.ToolVersion = 2 })
		try("another risk", func(_ map[string]any, e *model.Effect) { e.Risk = model.RiskIrreversible })
		for key := range e.Fields {
			try("no "+key, func(f map[string]any, _ *model.Effect) { delete(f, key) })
			try(key+" swapped for another field", func(f map[string]any, _ *model.Effect) { delete(f, key); f["extra"] = "x" })
			try(key+" of another kind", func(f map[string]any, _ *model.Effect) { f[key] = true })
			try(key+" as the other kind", func(f map[string]any, _ *model.Effect) {
				if _, text := f[key].(string); text {
					f[key] = int64(7)
				} else {
					f[key] = "7"
				}
			})
			try(key+" as a list", func(f map[string]any, _ *model.Effect) { f[key] = []any{f[key]} })
		}
		if _, ok := e.Fields["channel"]; ok {
			for _, bad := range []string{"", "general", "#general", "U0123456789", "D0123456789", "W0123456789",
				"c0internal1", "C0INTERNAL1,C0PARTNERS1", "C0INTERNAL1 ", "C0INTERNAL1\n", "\u0421" + "0INTERNAL1", "C123"} {
				try("the channel "+bad, func(f map[string]any, _ *model.Effect) { f["channel"] = bad })
			}
		}
		for _, key := range []string{"ts", "thread_ts"} {
			if _, ok := e.Fields[key]; ok {
				for _, bad := range []string{"", "1", "1700000000", "1700000000.0001", "1700000000.000100&x=1", "a.000100"} {
					try(key+" "+bad, func(f map[string]any, _ *model.Effect) { f[key] = bad })
				}
			}
		}
		if _, ok := e.Fields["limit"]; ok {
			for _, bad := range []int64{0, -1, 101} {
				try("limit "+strconv.FormatInt(bad, 10), func(f map[string]any, _ *model.Effect) { f["limit"] = bad })
			}
		}
		if _, ok := e.Fields["cursor"]; ok {
			for _, bad := range []string{" ", "a&channel=x", strings.Repeat("a", 2000)} {
				try("cursor "+bad, func(f map[string]any, _ *model.Effect) { f["cursor"] = bad })
			}
		}
		if _, ok := e.Fields["text"]; ok {
			try("text that is not UTF-8", func(f map[string]any, _ *model.Effect) { f["text"] = "a\xff" })
			try("empty text", func(f map[string]any, _ *model.Effect) { f["text"] = "" })
		}
	}
}
