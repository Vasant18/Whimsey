package fakeatlassian

import (
	"slices"
	"strings"
)

var nodeTypes = []string{
	"doc", "paragraph", "text", "hardBreak", "mention", "inlineCard", "blockCard", "embedCard", "heading", "codeBlock",
	"bulletList", "orderedList", "listItem", "blockquote", "rule", "panel", "table", "tableRow", "tableCell",
	"tableHeader", "media", "mediaSingle", "mediaGroup", "emoji", "status", "date", "expand",
}

var markTypes = []string{"strong", "em", "code", "link", "strike", "underline", "subsup", "textColor"}

// Seen is what a document of the fake holds: what a person reads, whom it
// notifies and what it links to.
type seen struct {
	shown            strings.Builder
	notified, linked []string
}

// readDocument checks a document as Atlassian's editors do, strictly: an
// unknown node, an unknown mark or an empty text node is refused. It reports
// what the document shows and causes.
func readDocument(v any) (s seen, ok bool) {
	doc, isMap := v.(map[string]any)
	if !isMap || doc["type"] != "doc" || doc["version"] != float64(1) {
		return s, false
	}
	content, isList := doc["content"].([]any)
	if !isList || len(content) == 0 || len(content) > 5000 {
		return s, false
	}
	nodes := 0
	for _, c := range content {
		if !s.walk(c, 1, &nodes) {
			return s, false
		}
		s.shown.WriteString("\n")
	}
	return s, true
}

func (s *seen) walk(v any, depth int, nodes *int) bool {
	*nodes++
	n, isMap := v.(map[string]any)
	if !isMap || depth > 40 || *nodes > 20000 {
		return false
	}
	kind, _ := n["type"].(string)
	if !slices.Contains(nodeTypes, kind) || kind == "doc" {
		return false
	}
	attrs, _ := n["attrs"].(map[string]any)
	switch kind {
	case "text":
		text, _ := n["text"].(string)
		if text == "" {
			return false
		}
		s.shown.WriteString(text)
		marks, _ := n["marks"].([]any)
		for _, m := range marks {
			mark, _ := m.(map[string]any)
			name, _ := mark["type"].(string)
			if !slices.Contains(markTypes, name) {
				return false
			}
			if name == "link" {
				href, _ := object(mark["attrs"])["href"].(string)
				s.linked = append(s.linked, href)
			}
		}
		return true
	case "hardBreak":
		s.shown.WriteString("\n")
	case "mention":
		id, _ := attrs["id"].(string)
		s.notified = append(s.notified, id)
		text, _ := attrs["text"].(string)
		s.shown.WriteString(text)
	case "inlineCard", "blockCard", "embedCard":
		url, _ := attrs["url"].(string)
		s.linked = append(s.linked, url)
		s.shown.WriteString(url)
	case "media":
		id, _ := attrs["id"].(string)
		s.linked = append(s.linked, "media:"+id)
	}
	children, _ := n["content"].([]any)
	for _, c := range children {
		if !s.walk(c, depth+1, nodes) {
			return false
		}
	}
	if kind == "paragraph" || kind == "heading" || kind == "listItem" {
		s.shown.WriteString("\n")
	}
	return true
}

func object(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

// textOf is the plain text a document shows, for a search to look in.
func textOf(v any) string {
	s, ok := readDocument(v)
	if !ok {
		return ""
	}
	return s.shown.String()
}
