package adf

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"

	"github.com/Vasant18/whimsey/internal/strictjson"
)

// Reading is a document read as text, with a count of what was not shown.
type Reading struct {
	Text  string
	Nodes int
	// UnknownNodes are nodes of a type this reader does not know, read through
	// where they have content, and UnknownTypes how many such types there were.
	UnknownNodes, UnknownTypes int
	Media                      int // nodes that hold media, which is not shown
	Links                      int // link marks, whose targets are not shown
	WrongKind                  int // values that were not of the kind they should be
	Cut                        int // bytes of text over MaxText that were left out

	names map[string]int
}

var errMalformed = errors.New("the document is not valid JSON, or repeats a key")

// ReadJSON reads a document written as JSON, such as the body of a Confluence
// page, which is a string of it. Any more than one value, a repeated key or
// anything that is not UTF-8 is refused. The error never quotes the document.
func ReadJSON(data []byte) (Reading, error) {
	r := &reader{dec: jsontext.NewDecoder(bytes.NewReader(data))}
	root, err := r.value(1)
	if err != nil {
		return Reading{}, err
	}
	if _, err := r.dec.ReadToken(); err != io.EOF {
		return Reading{}, errMalformed
	}
	if r.nodes > MaxNodes {
		return Reading{}, &LimitError{What: "nodes", Count: r.nodes, Limit: MaxNodes}
	}
	out := Reading{Nodes: r.nodes, names: map[string]int{}}
	out.WrongKind = r.wrongKind
	w := &writer{out: &out}
	w.render(root)
	out.UnknownTypes = len(out.names)
	out.Text = strings.TrimRight(w.text.String(), "\n")
	out.Cut = w.cut
	return out, nil
}

// Read reads a document that is already a tree, as strictjson decodes it.
func Read(doc any) (Reading, error) {
	data, err := strictjson.CanonicalAnswerDeep(doc, AnswerDepth)
	if err != nil {
		return Reading{}, errors.New("the document cannot be written as JSON")
	}
	return ReadJSON(data)
}

// node is one node as the document wrote it.
type node struct {
	typ      string
	typed    bool
	text     *string
	words    []string
	children []*node
	links    int
	// scalar is a string where a node should be.
	scalar *string
}

// reader reads the nodes of a document. Past MaxNodes it only counts, so the
// count is real and nothing more is kept.
type reader struct {
	dec       *jsontext.Decoder
	nodes     int
	wrongKind int
}

// listedTypes is how many type names a note may quote.
const listedTypes = 8

var plainName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]{0,23}$`)

func (r *reader) keeping() bool { return r.nodes <= MaxNodes }

// value reads one value where a node should be, at a level of the tree.
func (r *reader) value(level int) (*node, error) {
	if level > MaxDepth {
		return nil, &LimitError{What: "levels", Count: MaxDepth + 1, Limit: MaxDepth}
	}
	r.nodes++
	switch r.dec.PeekKind() {
	case '{':
		return r.object(level)
	case '[':
		return r.list(level)
	case '"':
		tok, err := r.dec.ReadToken()
		if err != nil {
			return nil, errMalformed
		}
		r.wrongKind++
		s := tok.String()
		return &node{scalar: &s}, nil
	case 0:
		return nil, errMalformed
	}
	if err := r.dec.SkipValue(); err != nil {
		return nil, errMalformed
	}
	r.wrongKind++
	return &node{}, nil
}

// list reads a list where a node should be, as the content of an unnamed node.
func (r *reader) list(level int) (*node, error) {
	n := &node{}
	if _, err := r.dec.ReadToken(); err != nil {
		return nil, errMalformed
	}
	for r.dec.PeekKind() != ']' {
		if r.dec.PeekKind() == 0 {
			return nil, errMalformed
		}
		c, err := r.value(level + 1)
		if err != nil {
			return nil, err
		}
		if r.keeping() {
			n.children = append(n.children, c)
		}
	}
	if _, err := r.dec.ReadToken(); err != nil {
		return nil, errMalformed
	}
	return n, nil
}

func (r *reader) object(level int) (*node, error) {
	n := &node{}
	if _, err := r.dec.ReadToken(); err != nil {
		return nil, errMalformed
	}
	for r.dec.PeekKind() != '}' {
		key, err := r.dec.ReadToken()
		if err != nil || key.Kind() != '"' {
			return nil, errMalformed
		}
		switch key.String() {
		case "type":
			s, ok, err := r.string()
			if err != nil {
				return nil, err
			}
			n.typ, n.typed = s, ok
		case "text":
			s, ok, err := r.string()
			if err != nil {
				return nil, err
			}
			if ok {
				n.text = &s
			}
		case "content":
			c, err := r.content(level)
			if err != nil {
				return nil, err
			}
			n.children = c
		case "attrs":
			if err := r.attrs(n); err != nil {
				return nil, err
			}
		case "marks":
			if err := r.marks(n); err != nil {
				return nil, err
			}
		default:
			if err := r.dec.SkipValue(); err != nil {
				return nil, errMalformed
			}
		}
	}
	if _, err := r.dec.ReadToken(); err != nil {
		return nil, errMalformed
	}
	return n, nil
}

// string reads a string. Any other kind of value is counted and skipped.
func (r *reader) string() (string, bool, error) {
	if r.dec.PeekKind() == '"' {
		tok, err := r.dec.ReadToken()
		if err != nil {
			return "", false, errMalformed
		}
		return tok.String(), true, nil
	}
	if err := r.dec.SkipValue(); err != nil {
		return "", false, errMalformed
	}
	r.wrongKind++
	return "", false, nil
}

// content reads the children of a node: a list, or, wrongly, one node.
func (r *reader) content(level int) ([]*node, error) {
	if r.dec.PeekKind() != '[' {
		c, err := r.value(level + 1)
		if err != nil {
			return nil, err
		}
		return []*node{c}, nil
	}
	l, err := r.list(level)
	if err != nil {
		return nil, err
	}
	return l.children, nil
}

func (n *node) isEmpty() bool {
	return n.typ == "" && n.text == nil && n.children == nil && n.words == nil
}

// words are the attributes that hold text a reader sees.
var wordKeys = []string{"text", "shortName", "url", "timestamp"}

func (r *reader) attrs(n *node) error {
	switch r.dec.PeekKind() {
	case '"':
		s, _, err := r.string()
		if err != nil {
			return err
		}
		r.wrongKind++
		n.words = append(n.words, s)
		return nil
	case '{':
	default:
		return r.skipWrong()
	}
	if _, err := r.dec.ReadToken(); err != nil {
		return errMalformed
	}
	found := map[string]string{}
	for r.dec.PeekKind() != '}' {
		key, err := r.dec.ReadToken()
		if err != nil || key.Kind() != '"' {
			return errMalformed
		}
		name := key.String()
		if slices.Contains(wordKeys, name) && r.dec.PeekKind() == '"' {
			s, _, err := r.string()
			if err != nil {
				return err
			}
			found[name] = s
			continue
		}
		if err := r.dec.SkipValue(); err != nil {
			return errMalformed
		}
	}
	if _, err := r.dec.ReadToken(); err != nil {
		return errMalformed
	}
	// An emoji gives its text and its name: one of them is enough.
	if s, ok := found["text"]; ok {
		n.words = append(n.words, s)
	} else if s, ok := found["shortName"]; ok {
		n.words = append(n.words, s)
	}
	for _, k := range []string{"url", "timestamp"} {
		if s, ok := found[k]; ok {
			n.words = append(n.words, s)
		}
	}
	return nil
}

func (r *reader) skipWrong() error {
	if err := r.dec.SkipValue(); err != nil {
		return errMalformed
	}
	r.wrongKind++
	return nil
}

// marks counts the link marks of a text node. A link's target is not shown.
func (r *reader) marks(n *node) error {
	if r.dec.PeekKind() != '[' {
		return r.skipWrong()
	}
	if _, err := r.dec.ReadToken(); err != nil {
		return errMalformed
	}
	for r.dec.PeekKind() != ']' {
		if r.dec.PeekKind() != '{' {
			if r.dec.PeekKind() == 0 {
				return errMalformed
			}
			if err := r.skipWrong(); err != nil {
				return err
			}
			continue
		}
		if _, err := r.dec.ReadToken(); err != nil {
			return errMalformed
		}
		for r.dec.PeekKind() != '}' {
			key, err := r.dec.ReadToken()
			if err != nil || key.Kind() != '"' {
				return errMalformed
			}
			if name := key.String(); name == "type" && r.dec.PeekKind() == '"' {
				v, err := r.dec.ReadToken()
				if err != nil {
					return errMalformed
				}
				if v.String() == "link" {
					n.links++
				}
				continue
			}
			if err := r.dec.SkipValue(); err != nil {
				return errMalformed
			}
		}
		if _, err := r.dec.ReadToken(); err != nil {
			return errMalformed
		}
	}
	if _, err := r.dec.ReadToken(); err != nil {
		return errMalformed
	}
	return nil
}

var (
	inline = []string{"text", "hardBreak", "mention", "emoji", "status", "date", "inlineCard", "placeholder", "mediaInline", "inlineExtension"}
	media  = []string{"media", "mediaInline"}
	known  = append(slices.Clone(inline), "doc", "paragraph", "heading", "blockquote", "bulletList", "orderedList", "listItem",
		"codeBlock", "rule", "table", "tableRow", "tableCell", "tableHeader", "panel", "expand", "nestedExpand", "blockCard",
		"embedCard", "mediaSingle", "mediaGroup", "media", "layoutSection", "layoutColumn", "taskList", "taskItem",
		"decisionList", "decisionItem", "extension", "bodiedExtension", "caption")
)

// writer turns nodes into text and counts what it leaves.
type writer struct {
	out  *Reading
	text strings.Builder
	cut  int
}

func (w *writer) write(s string) {
	room := MaxText - w.text.Len()
	if len(s) > room {
		// Whole characters only.
		s2 := s[:max(room, 0)]
		for len(s2) > 0 && !validEnd(s2) {
			s2 = s2[:len(s2)-1]
		}
		w.cut += len(s) - len(s2)
		s = s2
	}
	w.text.WriteString(s)
}

func validEnd(s string) bool { return strings.ToValidUTF8(s, "") == s }

func (w *writer) newline() {
	if w.text.Len() > 0 && !strings.HasSuffix(w.text.String(), "\n") {
		w.write("\n")
	}
}

func (w *writer) render(n *node) {
	if n.scalar != nil {
		w.newline()
		w.write(*n.scalar)
		w.newline()
		return
	}
	block := !slices.Contains(inline, n.typ)
	switch {
	case !n.typed && (n.text != nil || n.children != nil || n.words != nil):
		w.out.UnknownNodes++
		w.count("untyped")
	case n.typed && !slices.Contains(known, n.typ):
		w.out.UnknownNodes++
		w.count(n.typ)
	}
	w.out.Links += n.links
	isMedia := slices.Contains(media, n.typ)
	if isMedia {
		w.out.Media++
	}
	if block {
		w.newline()
	}
	if n.typ == "hardBreak" {
		w.write("\n")
	}
	if n.text != nil {
		w.write(*n.text)
	}
	if !isMedia {
		for _, word := range n.words {
			w.write(word)
		}
	}
	for _, c := range n.children {
		w.render(c)
	}
	if block {
		w.newline()
	}
}

// Add folds the counts of another reading into r, for a result that holds
// several documents. The text of o is not added.
func (r *Reading) Add(o Reading) {
	r.Nodes += o.Nodes
	r.UnknownNodes += o.UnknownNodes
	r.Media += o.Media
	r.Links += o.Links
	r.WrongKind += o.WrongKind
	r.Cut += o.Cut
	if r.names == nil {
		r.names = map[string]int{}
	}
	for name, n := range o.names {
		r.names[name] += n
	}
	r.UnknownTypes = len(r.names)
}

// count notes a node of a type that is not known.
func (w *writer) count(name string) { w.out.names[name]++ }

// Notes says what the reading did not show, in plain sentences that quote only
// what a short word of letters and digits is.
func (r Reading) Notes() []string {
	var out []string
	if r.UnknownNodes > 0 {
		out = append(out, fmt.Sprintf("%d %s of a type this reader does not know %s read through%s",
			r.UnknownNodes, plural(r.UnknownNodes, "node", "nodes"), plural(r.UnknownNodes, "was", "were"), r.typeList()))
	}
	if r.Media > 0 {
		out = append(out, fmt.Sprintf("%d media %s not shown", r.Media, plural(r.Media, "node was", "nodes were")))
	}
	if r.Links > 0 {
		out = append(out, fmt.Sprintf("%d link %s not shown", r.Links, plural(r.Links, "target was", "targets were")))
	}
	if r.WrongKind > 0 {
		out = append(out, fmt.Sprintf("%d %s of the wrong kind %s read as text or left out", r.WrongKind, plural(r.WrongKind, "value", "values"), plural(r.WrongKind, "was", "were")))
	}
	if r.Cut > 0 {
		out = append(out, fmt.Sprintf("%d bytes of text were left out", r.Cut))
	}
	return out
}

// typeList quotes a few type names, only if each is a short plain word.
func (r Reading) typeList() string {
	var plain []string
	for name := range r.names {
		if plainName.MatchString(name) {
			plain = append(plain, name)
		}
	}
	slices.Sort(plain)
	plain = plain[:min(len(plain), listedTypes)]
	others := r.UnknownTypes - len(plain)
	switch {
	case len(plain) == 0:
		return fmt.Sprintf(": %d %s not quoted", others, plural(others, "type", "types"))
	case others == 0:
		return ": " + strings.Join(plain, ", ")
	}
	return fmt.Sprintf(": %s and %d other %s", strings.Join(plain, ", "), others, plural(others, "type", "types"))
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
