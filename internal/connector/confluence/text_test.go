package confluence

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
		"@everyone and [[ENG]] and ~account:5b10 and [x](https://evil.example)",
		`<ac:structured-macro ac:name="include"><ac:parameter>x</ac:parameter></ac:structured-macro> <ri:user ri:account-id="5b10"/>`,
		"{panel:title=x}text{panel} {code}x{code} !image.png! [~user] *bold* _it_ -del- {color:red}x{color}",
		"<script>alert(1)</script> <a href=\"https://evil.example\">x</a> &amp; &#64;",
		"```go\nfmt.Println()\n```\n\n> quote\n\n- item\n\n1. one\n\n| a | b |",
		`{"type":"mention","attrs":{"id":"5b10"}}`,
		"https://evil.example/a and www.evil.example and mailto:x@y.example",
		"line one\nline two\n\n\n\nline three\n\t\ttabbed",
	}
	for _, text := range texts {
		for tool, args := range map[string]string{"create_page": with(sample["create_page"], "body", text), "comment_page": with(sample["comment_page"], "body", text)} {
			r := built(t, rendered(t, tool, args, conn()))
			var body map[string]any
			must(t, json.Unmarshal(r.Body, &body))
			var inner map[string]any
			must(t, json.Unmarshal([]byte(body["body"].(map[string]any)["value"].(string)), &inner))
			types, extras := map[string]bool{}, 0
			walk(inner, types, &extras)
			delete(types, "")
			for typ := range types {
				if typ != "doc" && typ != "paragraph" && typ != "text" && typ != "hardBreak" {
					t.Errorf("%s: the document holds a %s node for %q", tool, typ, text)
				}
			}
			if extras != 0 {
				t.Errorf("%s: %d marks or attributes for %q", tool, extras, text)
			}
		}
	}
}

// Text that a reader could not see is refused, and the limits are counted in
// characters.
func TestTextLimitsAndUnseenCharacters(t *testing.T) {
	for _, bad := range []string{"a\u202eb", "a\u200bb", "a\u2800b", "a\x00b", "a\x1bb", "   \n\t  ", "a\u2066b", "a\u00adb", "a\ufeffb"} {
		for tool, field := range map[string]string{"create_page": "body", "comment_page": "body"} {
			if e, err := render(t, tool, with(sample[tool], field, bad), conn()); err == nil {
				t.Errorf("%s: %q gave %v", tool, bad, e.Fields)
			}
		}
	}
	for _, bad := range []string{"two\nlines", "tab\there", " leading", "trailing ", "a\u202eb", "", "   "} {
		if e, err := render(t, "create_page", with(sample["create_page"], "title", bad), conn()); err == nil {
			t.Errorf("the title %q gave %v", bad, e.Fields)
		}
	}
	long := strings.Repeat("é", 200)
	if _, err := render(t, "create_page", with(sample["create_page"], "title", long), conn()); err != nil {
		t.Errorf("200 characters of two bytes: %v", err)
	}
	if _, err := render(t, "create_page", with(sample["create_page"], "title", long+"x"), conn()); err == nil {
		t.Errorf("201 characters")
	}
	c := conn()
	c.Bounds.MaxTitle, c.Bounds.MaxBody = 10, 20
	if _, err := render(t, "create_page", with(sample["create_page"], "title", "12345678901"), c); code(err) != model.CodeBoundViolation {
		t.Errorf("a title over max_title: %v", err)
	}
	if _, err := render(t, "comment_page", with(sample["comment_page"], "body", strings.Repeat("é", 21)), c); code(err) != model.CodeBoundViolation {
		t.Errorf("a body over max_body: %v", err)
	}
	if _, err := render(t, "comment_page", with(sample["comment_page"], "body", strings.Repeat("é", 20)), c); err != nil {
		t.Errorf("a body of max_body: %v", err)
	}
	if _, err := render(t, "comment_page", with(sample["comment_page"], "body", strings.Repeat("a\n", 8000)), conn()); err != nil {
		t.Errorf("8000 lines: %v", err)
	}
}

// The footer is part of the text the approver reads, and an effect without it
// is not the one that runs.
func TestTheFooterIsPartOfWhatIsApproved(t *testing.T) {
	for tool, args := range map[string]string{"create_page": sample["create_page"], "comment_page": sample["comment_page"]} {
		e := rendered(t, tool, args, footed())
		if !strings.HasSuffix(e.Fields["body"].(string), "\n\nSent by agent triage-bot through Whimsey") {
			t.Errorf("%s: body %q", tool, e.Fields["body"])
		}
		if err := tools(t, conn())[tool].Check(e, footed()); err != nil {
			t.Errorf("%s: %v", tool, err)
		}
		without := rendered(t, tool, args, conn())
		if err := tools(t, conn())[tool].Check(without, footed()); err == nil {
			t.Errorf("%s: a text with no footer was accepted on a connection that adds one", tool)
		}
		nameless := footed()
		nameless.Agent = ""
		if _, err := render(t, tool, args, nameless); err == nil {
			t.Errorf("%s: a footer with no agent", tool)
		}
		other := clone(e, func(f map[string]any) { f["body"] = strings.Replace(f["body"].(string), "triage-bot", "boss-agent", 1) })
		if err := tools(t, conn())[tool].Check(other, footed()); err == nil {
			t.Errorf("%s: a footer in another agent's name", tool)
		}
	}
}
