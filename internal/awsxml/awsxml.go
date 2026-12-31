// Package awsxml reads the XML answers of AWS. It is strict: a size, depth and
// element cap, no directive, comment or processing instruction, and one of each
// element that is used.
package awsxml

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
)

const (
	MaxBytes    = 1 << 20
	MaxDepth    = 16
	MaxElements = 8192
)

// Why an answer is not read. No text of theirs comes from the answer.
var (
	ErrLarge     = errors.New("awsxml: the answer is over " + strconv.Itoa(MaxBytes) + " bytes")
	ErrDeep      = errors.New("awsxml: the answer is over " + strconv.Itoa(MaxDepth) + " elements deep")
	ErrMany      = errors.New("awsxml: the answer is over " + strconv.Itoa(MaxElements) + " elements")
	ErrDirective = errors.New("awsxml: the answer has a directive, a comment or an instruction")
	ErrSyntax    = errors.New("awsxml: the answer is not well-formed XML in UTF-8")
	ErrShape     = errors.New("awsxml: the answer is not shaped as an answer of AWS")
	ErrMissing   = errors.New("awsxml: an element is missing")
	ErrRepeated  = errors.New("awsxml: an element that is used once is repeated")
)

// Element is one element of an answer. It prints as nothing, since an answer
// may hold a new credential.
type Element struct {
	name     string
	text     []byte
	children []*Element
}

func (Element) Format(f fmt.State, _ rune) { io.WriteString(f, "[xml]") }

// Name is the element's local name.
func (e *Element) Name() string { return e.name }

// All returns the children of a name, in their order.
func (e *Element) All(name string) []*Element {
	var out []*Element
	for _, c := range e.children {
		if c.name == name {
			out = append(out, c)
		}
	}
	return out
}

// Child returns the one child of a name.
func (e *Element) Child(name string) (*Element, error) {
	switch found := e.All(name); len(found) {
	case 0:
		return nil, ErrMissing
	case 1:
		return found[0], nil
	}
	return nil, ErrRepeated
}

// Text returns what the one child of a name holds, as it was sent.
func (e *Element) Text(name string) ([]byte, error) {
	c, err := e.Child(name)
	if err != nil {
		return nil, err
	}
	if len(c.children) > 0 {
		return nil, ErrShape
	}
	return c.text, nil
}

// Parse reads one answer and returns its root element.
func Parse(data []byte) (*Element, error) {
	if len(data) > MaxBytes {
		return nil, ErrLarge
	}
	d := xml.NewDecoder(bytes.NewReader(data))
	var root *Element
	var space string
	var open []*Element
	count := 0
	for first := true; ; first = false {
		token, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			// The decoder's words can quote the answer.
			return nil, ErrSyntax
		}
		switch t := token.(type) {
		case xml.StartElement:
			if len(open) == MaxDepth {
				return nil, ErrDeep
			}
			if count++; count > MaxElements {
				return nil, ErrMany
			}
			e := &Element{name: t.Name.Local}
			switch {
			case root == nil:
				root, space = e, t.Name.Space
			case len(open) == 0 || t.Name.Space != space:
				return nil, ErrShape
			default:
				parent := open[len(open)-1]
				if len(bytes.TrimSpace(parent.text)) > 0 {
					return nil, ErrShape
				}
				parent.text = nil
				parent.children = append(parent.children, e)
			}
			if !onlyNamespaces(t.Attr) {
				return nil, ErrShape
			}
			open = append(open, e)
		case xml.EndElement:
			// The decoder has already matched the names.
			open = open[:len(open)-1]
		case xml.CharData:
			blank := len(bytes.TrimSpace(t)) == 0
			switch {
			case len(open) == 0:
				if !blank {
					return nil, ErrShape
				}
			case len(open[len(open)-1].children) > 0:
				if !blank {
					return nil, ErrShape
				}
			default:
				e := open[len(open)-1]
				e.text = append(e.text, t...)
			}
		case xml.ProcInst:
			// Only the declaration, and only before everything else.
			if !first || t.Target != "xml" {
				return nil, ErrDirective
			}
		default:
			return nil, ErrDirective
		}
	}
	// The decoder has refused an element that is not closed.
	if root == nil {
		return nil, ErrSyntax
	}
	return root, nil
}

// onlyNamespaces reports whether every attribute declares a namespace, each
// once. No attribute of an answer is read.
func onlyNamespaces(attrs []xml.Attr) bool {
	seen := map[xml.Name]bool{}
	for _, a := range attrs {
		if seen[a.Name] || a.Name.Space != "xmlns" && a.Name != (xml.Name{Local: "xmlns"}) {
			return false
		}
		seen[a.Name] = true
	}
	return true
}
