package adf

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Vasant18/whimsey/internal/safeout"
	"github.com/Vasant18/whimsey/internal/strictjson"
)

// Document builds the document for text: a paragraph for each run of lines, a
// blank line between runs, a hard break between lines. The text is never read
// as markup, so it sets no mark, link, mention, macro or attribute.
func Document(text string) (map[string]any, error) {
	if !utf8.ValidString(text) {
		return nil, errors.New("the text is not valid UTF-8")
	}
	at := 0
	for _, r := range text {
		at++
		if r != '\n' && r != '\t' && safeout.Invisible(r) && !unicode.Is(unicode.Zs, r) {
			return nil, fmt.Errorf("the text holds a character that cannot be seen: %U at character %d", r, at)
		}
	}
	var blocks []any
	var inline []any
	nodes := 1 // the document
	end := func() {
		if len(inline) > 0 {
			blocks = append(blocks, map[string]any{"type": "paragraph", "content": inline})
			inline = nil
			nodes++
		}
	}
	for line := range strings.SplitSeq(text, "\n") {
		if strings.TrimSpace(line) == "" {
			end()
			continue
		}
		if len(inline) > 0 {
			inline = append(inline, map[string]any{"type": "hardBreak"})
			nodes++
		}
		inline = append(inline, map[string]any{"type": "text", "text": line})
		nodes++
	}
	end()
	if len(blocks) == 0 {
		return nil, errors.New("the text is empty")
	}
	if nodes > MaxNodes {
		return nil, &LimitError{What: "nodes", Count: nodes, Limit: MaxNodes}
	}
	return map[string]any{"type": "doc", "version": int64(1), "content": blocks}, nil
}

// Encode is Document as the bytes of a JSON text, which is how Confluence takes
// a body; Jira takes the tree.
func Encode(text string) ([]byte, error) {
	doc, err := Document(text)
	if err != nil {
		return nil, err
	}
	return strictjson.Canonical(doc)
}
