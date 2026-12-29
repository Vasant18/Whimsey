package openapi

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/safeout"
)

const (
	maxNesting = 64
	// What one operation may come to with every $ref followed.
	maxNodes = 2000
	// Of one object or list, so that reading a part again stays cheap.
	maxKeys = 1000
	maxRef  = 512
)

// number is a JSON number as written. A document's examples may hold fractions,
// which a bound may not.
type number string

// parse reads a document. An error says where and quotes nothing: the file
// named may not be a document at all.
func parse(data []byte) (map[string]any, error) {
	if len(data) > connector.MaxDocument {
		return nil, fmt.Errorf("the document has %d bytes, over the limit of %d", len(data), connector.MaxDocument)
	}
	d := jsontext.NewDecoder(bytes.NewReader(data))
	v, err := value(d, 0)
	if err == nil {
		if _, end := d.ReadToken(); end != io.EOF {
			err = errNotJSON
		}
	}
	if errors.Is(err, errDeep) {
		return nil, fmt.Errorf("the document is nested more than %d levels", maxNesting)
	}
	if err != nil {
		return nil, fmt.Errorf("the document is not JSON (near byte %d)", d.InputOffset())
	}
	root, _ := v.(map[string]any)
	version, _ := root["openapi"].(string)
	if !strings.HasPrefix(version, "3.0.") && !strings.HasPrefix(version, "3.1.") {
		return nil, errors.New("the document is not an OpenAPI 3.0 or 3.1 description")
	}
	if _, ok := root["paths"].(map[string]any); !ok {
		return nil, errors.New("the document has no paths")
	}
	return root, nil
}

var (
	errNotJSON = errors.New("not JSON")
	errDeep    = errors.New("nested too deeply")
)

// value reads one value. The decoder refuses a repeated name and bad UTF-8.
func value(d *jsontext.Decoder, depth int) (any, error) {
	if depth > maxNesting {
		return nil, errDeep
	}
	token, err := d.ReadToken()
	if err != nil {
		return nil, errNotJSON
	}
	switch token.Kind() {
	case 'n':
		return nil, nil
	case 't':
		return true, nil
	case 'f':
		return false, nil
	case '"':
		return token.String(), nil
	case '0':
		return number(token.String()), nil
	case '[':
		list := []any{}
		for d.PeekKind() != ']' {
			x, err := value(d, depth+1)
			if err != nil {
				return nil, err
			}
			list = append(list, x)
		}
		_, err = d.ReadToken()
		return list, err
	case '{':
		object := map[string]any{}
		for d.PeekKind() != '}' {
			name, err := d.ReadToken()
			if err != nil || name.Kind() != '"' {
				return nil, errNotJSON
			}
			key := name.String()
			if object[key], err = value(d, depth+1); err != nil {
				return nil, err
			}
		}
		_, err = d.ReadToken()
		return object, err
	}
	return nil, errNotJSON
}

// reader follows the references of one operation and counts what it reads.
type reader struct {
	root  map[string]any
	nodes int
}

func (r *reader) count() error {
	if r.nodes++; r.nodes > maxNodes {
		return fmt.Errorf("with every $ref followed it has more than %d parts", maxNodes)
	}
	return nil
}

// annotation reports a keyword that changes nothing that is sent.
func annotation(key string) bool {
	switch key {
	case "title", "description", "summary", "example", "examples", "default", "deprecated", "externalDocs", "xml":
		return true
	}
	return strings.HasPrefix(key, "x-")
}

// follow gives what a node stands for. seen holds the references passed on the
// way here, so that none leads back to itself.
func (r *reader) follow(v any, seen []string) (map[string]any, []string, error) {
	for {
		if err := r.count(); err != nil {
			return nil, nil, err
		}
		node, ok := v.(map[string]any)
		if !ok {
			return nil, nil, errors.New("a part that should be an object is not an object")
		}
		if err := few("an object", len(node)); err != nil {
			return nil, nil, err
		}
		ref, has := node["$ref"]
		if !has {
			return node, seen, nil
		}
		to, _ := ref.(string)
		if len(to) > maxRef {
			return nil, nil, fmt.Errorf("a $ref of %d bytes is over the limit of %d", len(to), maxRef)
		}
		if !strings.HasPrefix(to, "#/") || strings.Contains(to, "%") {
			return nil, nil, errors.New("it has a $ref to something outside the document")
		}
		for key := range node {
			if key != "$ref" && !annotation(key) {
				return nil, nil, fmt.Errorf("it has %s beside $ref", quote(key))
			}
		}
		if slices.Contains(seen, to) {
			return nil, nil, fmt.Errorf("the $ref %s refers to itself", quote(to))
		}
		seen = append(slices.Clip(seen), to)
		v = any(r.root)
		for _, part := range strings.Split(to[2:], "/") {
			part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
			object, _ := v.(map[string]any)
			if v, ok = object[part]; !ok {
				return nil, nil, fmt.Errorf("the $ref %s points at nothing", quote(to))
			}
		}
	}
}

func few(what string, n int) error {
	if n > maxKeys {
		return fmt.Errorf("%s has %d entries, over the limit of %d", what, n, maxKeys)
	}
	return nil
}

// quote shows a name from a file, cut short.
func quote(s string) string {
	const most = 64
	if runes := []rune(s); len(runes) > most {
		s = string(runes[:most]) + "..."
	}
	return `"` + safeout.Line(s) + `"`
}
