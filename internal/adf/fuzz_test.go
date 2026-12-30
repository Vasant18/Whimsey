package adf

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func FuzzRead(f *testing.F) {
	f.Add([]byte(`{"type":"doc","version":1,"content":[{"type":"paragraph","content":[{"type":"text","text":"hi"}]}]}`))
	f.Add([]byte(`{"type":"mention","attrs":{"text":"@a"},"content":{"type":"x"}}`))
	f.Add([]byte(`{"content":["s",7,null,[{"type":"text","text":"n"}]],"marks":{}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := ReadJSON(data)
		if err != nil {
			return
		}
		if !utf8.ValidString(r.Text) || len(r.Text) > MaxText || r.Nodes > MaxNodes || r.Nodes < 1 {
			t.Fatalf("read %q as %+v", data, r)
		}
		for _, n := range r.Notes() {
			if strings.ContainsAny(n, "\n\r") || len(n) > 300 {
				t.Fatalf("note %q", n)
			}
		}
	})
}

func FuzzBuild(f *testing.F) {
	f.Add("hello\n\nworld")
	f.Add("a\nb\n \nc")
	f.Add("@someone [x](y) {panel}")
	f.Fuzz(func(t *testing.T, text string) {
		doc, err := Document(text)
		if err != nil {
			return
		}
		onlyPlain(t, doc)
		r, err := Read(doc)
		if err != nil {
			t.Fatalf("%q: built and cannot be read: %v", text, err)
		}
		if r.Text != paragraphs(text) || len(r.Notes()) != 0 {
			t.Fatalf("%q came back as %q (%v)", text, r.Text, r.Notes())
		}
	})
}
