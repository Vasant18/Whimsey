package slack

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/model"
)

func post(text string) string {
	b, _ := json.Marshal(map[string]string{"channel": inside, "text": text})
	return string(b)
}

// sent is the text of the request that a message makes.
func sent(t *testing.T, text string) string {
	t.Helper()
	var body struct{ Text string }
	if err := json.Unmarshal(built(t, rendered(t, "post_message", post(text), conn())).Body, &body); err != nil {
		t.Fatal(err)
	}
	return body.Text
}

// Mentions, links and dates arrive as the characters the approver read.
func TestNothingIsAControlSequence(t *testing.T) {
	for _, text := range []string{
		"<!channel>", "<!here>", "<!everyone>", "<!subteam^S0123456789>", "<@U0123456789>", "<#C0123456789>",
		"<https://evil.example/?d=x|https://docs.example>", "<https://evil.example|click here>", "<mailto:a@evil.example|help>",
		"<!date^1700000000^{date}^https://evil.example|today>", "a < b > c && d", "&lt;!channel&gt;", "&#60;!channel&#62;",
		"<<!channel>>", "\n> quoted\n", "&", "@channel @here @everyone",
	} {
		e := rendered(t, "post_message", post(text), conn())
		if e.Fields["text"] != text {
			t.Errorf("%q is shown as %q", text, e.Fields["text"])
		}
		if got := displayed(t, sent(t, text)); got != text {
			t.Errorf("%q would be shown by Slack as %q", text, got)
		}
	}
}

func TestOutboundTextIsHeld(t *testing.T) {
	for name, r := range map[string]rune{
		"zero width space": 0x200b, "zero width joiner": 0x200d, "right-to-left override": 0x202e,
		"isolate": 0x2066, "word joiner": 0x2060, "carriage return": 0x0d, "bell": 0x07, "escape": 0x1b, "delete": 0x7f,
		"line separator": 0x2028, "soft hyphen": 0xad, "braille blank": 0x2800, "hangul filler": 0x3164,
		"variation selector": 0xfe0f, "tag character": 0xe0041, "private use": 0xe000, "next line": 0x85,
	} {
		for _, tool := range []string{"post_message", "reply_thread"} {
			args := map[string]string{"channel": inside, "text": "a" + string(r) + "b"}
			if tool == "reply_thread" {
				args["thread_ts"] = "1700000000.000100"
			}
			b, _ := json.Marshal(args)
			if _, err := render(t, tool, string(b), conn()); code(err) != model.CodeBoundViolation {
				t.Errorf("%s in %s: %v", name, tool, err)
			}
		}
	}
	for _, text := range []string{"", " ", "\n\n", "\t", string([]rune{0xa0, 0x3000})} {
		if _, err := render(t, "post_message", post(text), conn()); err == nil {
			t.Errorf("%q is a message", text)
		}
		if _, err := render(t, "post_message", post(text), footed()); err == nil {
			t.Errorf("%q is a message once it has a footer", text)
		}
	}
	rendered(t, "post_message", post("a\tb\nc "+string([]rune{0xe9, 0x6f22, 0x1f389})), conn())
}

func TestBoundViolationsQuoteNothing(t *testing.T) {
	const marker = "zq9-marker"
	for _, args := range []string{
		`{"channel":"C0ZQ9MARKER0","text":"x"}`,
		post(marker + string(rune(0x200b))),
		post(marker + strings.Repeat("x", 5000)),
	} {
		_, err := render(t, "post_message", args, conn())
		if err == nil || strings.Contains(strings.ToLower(err.Error()), "zq9") {
			t.Errorf("%v", err)
		}
	}
}

func TestArgumentsAreStrict(t *testing.T) {
	for name, bad := range map[string][]string{
		"list_channels": {`{"types":"im"}`, `{"cursor":"x"}`, `null`, `[]`},
		"read_history": {`{}`, `{"channel":"C0INTERNAL1","limit":0}`, `{"channel":"C0INTERNAL1","limit":101}`,
			`{"channel":"C0INTERNAL1","limit":1.5}`, `{"channel":"C0INTERNAL1","limit":"5"}`, `{"Channel":"C0INTERNAL1"}`,
			`{"channel":"C0INTERNAL1","channel":"C0PARTNERS1"}`, `{"channel":"C0INTERNAL1","oldest":"0"}`,
			`{"channel":"C0INTERNAL1","cursor":"a b"}`, `{"channel":"C0INTERNAL1","cursor":"a&limit=999"}`,
			`{"channel":["C0INTERNAL1"]}`, `{"channel":null}`},
		"read_thread": {`{"channel":"C0INTERNAL1"}`, `{"channel":"C0INTERNAL1","ts":1700000000}`,
			`{"channel":"C0INTERNAL1","ts":"1700000000"}`, `{"channel":"C0INTERNAL1","ts":"1700000000.000100 "}`,
			`{"channel":"C0INTERNAL1","ts":"p1700000000000100"}`},
		"post_message": {`{"channel":"C0INTERNAL1"}`, `{"text":"x"}`,
			`{"channel":"C0INTERNAL1","text":"x","blocks":[]}`, `{"channel":"C0INTERNAL1","text":"x","attachments":"[]"}`,
			`{"channel":"C0INTERNAL1","text":"x","link_names":true}`, `{"channel":"C0INTERNAL1","text":"x","unfurl_links":true}`,
			`{"channel":"C0INTERNAL1","text":"x","username":"ceo"}`, `{"channel":"C0INTERNAL1","text":"x","thread_ts":"1700000000.000100"}`,
			`{"channel":"C0INTERNAL1","text":["x"]}`, `{"channel":"C0INTERNAL1","text":"x","markdown_text":"[a](http://b)"}`},
		"reply_thread": {`{"channel":"C0INTERNAL1","text":"x"}`,
			`{"channel":"C0INTERNAL1","thread_ts":"","text":"x"}`,
			`{"channel":"C0INTERNAL1","thread_ts":"1700000000.000100","text":"x","reply_broadcast":true}`},
	} {
		for _, args := range bad {
			if e, err := render(t, name, args, conn()); err == nil {
				t.Errorf("%s: %s rendered %v", name, args, e.Fields)
			}
		}
	}
}
