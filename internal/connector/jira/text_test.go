package jira

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/model"
)

// walk reports every node type of a document and whether any node carries a
// mark or an attribute.
func walk(v any, types map[string]bool, extras *int) {
	switch t := v.(type) {
	case map[string]any:
		if s, ok := t["type"].(string); ok {
			types[s] = true
		}
		for k, x := range t {
			if k == "marks" || k == "attrs" {
				*extras++
			}
			walk(x, types, extras)
		}
	case []any:
		for _, x := range t {
			walk(x, types, extras)
		}
	}
}

// What is written is a document of paragraphs, text and line breaks, whatever
// the text holds: no mention, link, macro, panel, media or mark.
func TestWhatIsWrittenIsPlainText(t *testing.T) {
	texts := []string{
		"@everyone and [[SUP-1]] and ~account:5b10 and [x](https://evil.example)",
		"{panel:title=x}text{panel} {code}x{code} !image.png! [~user] *bold* _it_ -del- ??cite?? {color:red}x{color}",
		"<script>alert(1)</script> <a href=\"https://evil.example\">x</a> &amp; &#64;",
		"```go\nfmt.Println()\n```\n\n> quote\n\n- item\n\n1. one\n\n| a | b |",
		`{"type":"mention","attrs":{"id":"5b10"}}`,
		"https://evil.example/a and www.evil.example and mailto:x@y.example",
		"line one\nline two\n\n\n\nline three\n\t\ttabbed",
	}
	for _, text := range texts {
		for _, tool := range []string{"create_issue", "comment_issue"} {
			field := map[string]string{"create_issue": "description", "comment_issue": "body"}[tool]
			args := with(sample[tool], field, text)
			r := built(t, rendered(t, tool, args, conn()))
			var body map[string]any
			if err := json.Unmarshal(r.Body, &body); err != nil {
				t.Fatal(err)
			}
			types, extras := map[string]bool{}, 0
			walk(body, types, &extras)
			delete(types, "")
			for typ := range types {
				if typ != "doc" && typ != "paragraph" && typ != "text" && typ != "hardBreak" {
					t.Errorf("%s: the document holds a %s node for %q", tool, typ, text)
				}
			}
			// The one attribute is the version of the document, and it is not on a node.
			if extras != 0 {
				t.Errorf("%s: %d marks or attributes for %q", tool, extras, text)
			}
			if strings.Contains(string(r.Body), `"marks"`) || strings.Contains(string(r.Body), `"link"`) || strings.Contains(string(r.Body), `"mention"`) {
				t.Errorf("%s: %s", tool, r.Body)
			}
		}
	}
}

// Text that a reader could not see is refused, and the limits are counted in
// characters.
func TestTextLimitsAndUnseenCharacters(t *testing.T) {
	for _, bad := range []string{"a\u202eb", "a\u200bb", "a\u2800b", "a\x00b", "a\x1bb", "   \n\t  ", "a\u2066b", "a\u00adb", "a\ufeffb"} {
		for tool, field := range map[string]string{"create_issue": "description", "comment_issue": "body"} {
			if e, err := render(t, tool, with(sample[tool], field, bad), conn()); err == nil {
				t.Errorf("%s: %q gave %v", tool, bad, e.Fields)
			}
		}
	}
	for _, bad := range []string{"two\nlines", "tab\there", " leading", "trailing ", "a\u202eb", "", "   "} {
		if e, err := render(t, "create_issue", with(sample["create_issue"], "summary", bad), conn()); err == nil {
			t.Errorf("the summary %q gave %v", bad, e.Fields)
		}
	}
	long := strings.Repeat("é", 200)
	if _, err := render(t, "create_issue", with(sample["create_issue"], "summary", long), conn()); err != nil {
		t.Errorf("200 characters of two bytes: %v", err)
	}
	if _, err := render(t, "create_issue", with(sample["create_issue"], "summary", long+"x"), conn()); code(err) != model.CodeBoundViolation {
		t.Errorf("201 characters: %v", err)
	}
	c := conn()
	c.Bounds.MaxSummary, c.Bounds.MaxBody = 10, 20
	if _, err := render(t, "create_issue", with(sample["create_issue"], "summary", "12345678901"), c); err == nil {
		t.Error("a summary over max_summary")
	}
	if _, err := render(t, "comment_issue", with(sample["comment_issue"], "body", strings.Repeat("é", 21)), c); code(err) != model.CodeBoundViolation {
		t.Errorf("a body over max_body: %v", err)
	}
	if _, err := render(t, "comment_issue", with(sample["comment_issue"], "body", strings.Repeat("é", 20)), c); err != nil {
		t.Errorf("a body of max_body: %v", err)
	}
	// The longest body is made of fewer nodes than a document may hold.
	if _, err := render(t, "comment_issue", with(sample["comment_issue"], "body", strings.Repeat("a\n", 8000)), conn()); err != nil {
		t.Errorf("8000 lines: %v", err)
	}
}

// The footer is part of the text the approver reads, and an effect without it
// is not the one that runs.
func TestTheFooterIsPartOfWhatIsApproved(t *testing.T) {
	e := rendered(t, "comment_issue", sample["comment_issue"], footed())
	if !strings.HasSuffix(e.Fields["body"].(string), "\n\nSent by agent triage-bot through Whimsey") {
		t.Errorf("body %q", e.Fields["body"])
	}
	if err := tools(t, conn())["comment_issue"].Check(e, footed()); err != nil {
		t.Error(err)
	}
	without := rendered(t, "comment_issue", sample["comment_issue"], conn())
	if err := tools(t, conn())["comment_issue"].Check(without, footed()); err == nil {
		t.Error("a text with no footer was accepted on a connection that adds one")
	}
	nameless := footed()
	nameless.Agent = ""
	if _, err := render(t, "comment_issue", sample["comment_issue"], nameless); err == nil {
		t.Error("a footer with no agent")
	}
	// A footer that is not the agent's own.
	other := clone(e, func(f map[string]any) {
		f["body"] = strings.Replace(f["body"].(string), "triage-bot", "boss-agent", 1)
	})
	if err := tools(t, conn())["comment_issue"].Check(other, footed()); err == nil {
		t.Error("a footer in another agent's name")
	}
}
