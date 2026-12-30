// Package adf turns plain text into an Atlassian document and an Atlassian
// document into plain text. What goes out holds only paragraphs, text and line
// breaks, so no mention, link or macro is ever sent. What comes in is hostile:
// all of its text is read, and what is not understood is counted.
package adf

import "fmt"

// The limits of a document, built or read.
const (
	MaxDepth = 40
	MaxNodes = 20_000
	// AnswerDepth is how many levels of JSON an answer may have to hold a
	// document of MaxDepth levels anywhere in it: two for each node, the levels
	// above the document, and the marks and attributes of the last node.
	AnswerDepth = 2*MaxDepth + 32
	// MaxText is the most text a reading keeps.
	MaxText = 512 << 10
)

// LimitError is a document over a limit. Count is how many there were, or one
// over the limit where counting stopped.
type LimitError struct {
	What         string // "nodes" or "levels"
	Count, Limit int
}

func (e *LimitError) Error() string {
	if e.What == "levels" {
		return fmt.Sprintf("the document is nested more than %d levels", e.Limit)
	}
	return fmt.Sprintf("the document has %d %s, over the limit of %d", e.Count, e.What, e.Limit)
}
