package adf

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func tree(t testing.TB, text string) map[string]any {
	t.Helper()
	doc, err := Document(text)
	if err != nil {
		t.Fatalf("%q: %v", text, err)
	}
	return doc
}

// keysOf lists the keys of a node, sorted.
func keysOf(n map[string]any) []string {
	var out []string
	for k := range n {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// onlyPlain walks a document and fails on any node or key outside plain text.
func onlyPlain(t testing.TB, n map[string]any) (count int) {
	t.Helper()
	count = 1
	kind, _ := n["type"].(string)
	var want []string
	switch kind {
	case "doc":
		want = []string{"content", "type", "version"}
		if n["version"] != int64(1) {
			t.Errorf("version %v", n["version"])
		}
	case "paragraph":
		want = []string{"content", "type"}
	case "text":
		want = []string{"text", "type"}
		if s, _ := n["text"].(string); s == "" {
			t.Error("an empty text node")
		}
	case "hardBreak":
		want = []string{"type"}
	default:
		t.Fatalf("node of type %q", kind)
	}
	if got := keysOf(n); !slices.Equal(got, want) {
		t.Errorf("%s has keys %v, want %v", kind, got, want)
	}
	children, _ := n["content"].([]any)
	if kind == "doc" && len(children) == 0 {
		t.Error("a document with no content")
	}
	for _, c := range children {
		count += onlyPlain(t, c.(map[string]any))
	}
	return count
}

// However the text is written, the document holds paragraphs, text and line
// breaks, and nothing else: no mark, link, mention, macro or attribute.
func TestADocumentIsBuiltFromPlainText(t *testing.T) {
	hostile := []string{
		"hello",
		"two\n\nparagraphs",
		"a line\nand a break",
		`{"type":"mention","attrs":{"id":"abc","text":"@someone"}}`,
		"[click here](https://evil.example) and <b>bold</b> and *stars* and {panel}x{panel}",
		"@here @channel [~accountid:123] !image.png! {code}x{code} h1. title",
		`"quoted" \u0000 \\ \n`,
		"tab\tseparated\tcells",
		"   leading and trailing   ",
		"é ünïcode 日本語 😀",
		"\n\n\nleading blank lines\n\n\n\n\ntrailing\n\n\n",
		strings.Repeat("a", 100_000),
	}
	for _, text := range hostile {
		doc := tree(t, text)
		onlyPlain(t, doc)
		// Nothing of the text is lost or added: reading it back gives it.
		got, err := Read(doc)
		if err != nil {
			t.Fatalf("%q: %v", text, err)
		}
		if want := paragraphs(text); got.Text != want {
			t.Errorf("%q came back as %q, want %q", text, got.Text, want)
		}
		if n := got.Notes(); len(n) != 0 {
			t.Errorf("%q: notes %v", text, n)
		}
	}

	// The form is the one Atlassian takes: a doc of paragraphs, a blank line
	// between them, a hard break for a new line.
	data, err := Encode("one\ntwo\n\nthree")
	if err != nil {
		t.Fatal(err)
	}
	want := `{"content":[{"content":[{"text":"one","type":"text"},{"type":"hardBreak"},{"text":"two","type":"text"}],"type":"paragraph"},` +
		`{"content":[{"text":"three","type":"text"}],"type":"paragraph"}],"type":"doc","version":1}`
	if string(data) != want {
		t.Errorf("document\n%s\nwant\n%s", data, want)
	}
	if !json.Valid(data) {
		t.Error("not JSON")
	}
}

// paragraphs is the text a reader should get back: blank lines between
// paragraphs, one newline inside one.
func paragraphs(text string) string {
	var out []string
	var current []string
	flush := func() {
		if len(current) > 0 {
			out = append(out, strings.Join(current, "\n"))
			current = nil
		}
	}
	for line := range strings.SplitSeq(text, "\n") {
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		current = append(current, line)
	}
	flush()
	return strings.Join(out, "\n")
}

// Text a person cannot see is refused, as the connectors refuse it, so no
// reader is shown less than is sent.
func TestABuiltDocumentRefusesWhatCannotBeSeen(t *testing.T) {
	for name, text := range map[string]string{
		"empty":         "",
		"only blanks":   " \n\t\n  ",
		"nul":           "a\x00b",
		"carriage":      "a\rb",
		"bidi":          "a\u202eb",
		"zero width":    "a\u200bb",
		"invalid UTF-8": "a\xffb",
		"filler":        "a\u3164b",
		"escape":        "a\x1bb",
	} {
		if doc, err := Document(text); err == nil {
			t.Errorf("%s: accepted as %v", name, doc)
		}
	}
}

// A document stops at the node limit and says how many nodes the text makes.
func TestABuiltDocumentStopsAtItsLimit(t *testing.T) {
	// Each line is a text node and a break, in one paragraph.
	lines := strings.Repeat("x\n", MaxNodes)
	_, err := Document(lines)
	var limit *LimitError
	if !asLimit(err, &limit) || limit.What != "nodes" || limit.Limit != MaxNodes || limit.Count <= MaxNodes {
		t.Fatalf("%v", err)
	}
	if want := fmt.Sprintf("the document has %d nodes, over the limit of %d", limit.Count, MaxNodes); err.Error() != want {
		t.Errorf("%q, want %q", err, want)
	}
	// Well under the limit is fine.
	text := strings.Repeat("x\n", 5000)
	doc := tree(t, text)
	if n := onlyPlain(t, doc); n > MaxNodes {
		t.Errorf("%d nodes", n)
	}
}

// The error names where the character is, counting characters.
func TestABuiltDocumentSaysWhereTheUnseenCharacterIs(t *testing.T) {
	_, err := Document("caf\u00e9\u200b!")
	if err == nil || !strings.Contains(err.Error(), "U+200B at character 5") {
		t.Errorf("%v", err)
	}
}

// A space of another width is text, and is sent as it was written.
func TestABuiltDocumentKeepsSpacesOfOtherWidths(t *testing.T) {
	for _, text := range []string{"a\u00a0b", "a\u2003b", "a\u3000b"} {
		doc, err := Document(text)
		if err != nil {
			t.Errorf("%q: %v", text, err)
			continue
		}
		para := doc["content"].([]any)[0].(map[string]any)["content"].([]any)[0].(map[string]any)
		if para["text"] != text {
			t.Errorf("%q came out as %q", text, para["text"])
		}
	}
}
