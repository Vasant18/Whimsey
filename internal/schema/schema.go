// Package schema is the subset of JSON Schema that describes a tool's
// arguments. It refuses anything it was not told about, and there are no
// floating point numbers.
package schema

import (
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Vasant18/whimsey/internal/safeout"
	"github.com/Vasant18/whimsey/internal/strictjson"
)

// Type of a value.
type Type string

const (
	Object  Type = "object"
	String  Type = "string"
	Integer Type = "integer"
	Boolean Type = "boolean"
	Array   Type = "array"
)

// Schema is written by a connector and turned into a Compiled.
type Schema struct {
	Type        Type
	Description string

	Properties map[string]*Schema // object; no other key is accepted
	Required   []string

	Items              *Schema // array
	MinItems, MaxItems *int

	MinLength, MaxLength *int   // string, counted in characters
	Pattern              string // string; must match the whole of it

	Minimum, Maximum *int64 // integer

	Enum []any // string or int64, matching Type
}

// Compiled is a checked schema that the writer of the Schema can no longer
// change.
type Compiled struct{ root *node }

type node struct {
	Schema
	match      *regexp.Regexp
	properties map[string]*node
	items      *node
}

const maxDepth = 16

var propertyName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,63}$`)

// Compile refuses a schema that would not mean what it says, such as a length
// bound on an integer. The root must be an object.
func Compile(s Schema) (*Compiled, error) {
	if s.Type != Object {
		return nil, errors.New("schema: the root must be an object")
	}
	root, err := compile(&s, 0)
	if err != nil {
		return nil, fmt.Errorf("schema: %w", err)
	}
	return &Compiled{root}, nil
}

func compile(s *Schema, depth int) (*node, error) {
	if s == nil {
		return nil, errors.New("a schema is missing")
	}
	if depth > maxDepth {
		return nil, errors.New("nested too deeply")
	}
	str, num, list, obj := s.Type == String, s.Type == Integer, s.Type == Array, s.Type == Object
	switch {
	case !str && !num && !list && !obj && s.Type != Boolean:
		return nil, fmt.Errorf("unknown type %q", s.Type)
	case !obj && (s.Properties != nil || s.Required != nil):
		return nil, fmt.Errorf("a %s has no properties", s.Type)
	case !list && (s.Items != nil || s.MinItems != nil || s.MaxItems != nil):
		return nil, fmt.Errorf("a %s has no items", s.Type)
	case !str && (s.MinLength != nil || s.MaxLength != nil || s.Pattern != ""):
		return nil, fmt.Errorf("a %s has no length or pattern", s.Type)
	case !num && (s.Minimum != nil || s.Maximum != nil):
		return nil, fmt.Errorf("a %s has no range", s.Type)
	case !str && !num && s.Enum != nil:
		return nil, fmt.Errorf("a %s has no enum", s.Type)
	case s.Enum != nil && len(s.Enum) == 0:
		return nil, errors.New("an empty enum allows nothing")
	case !ordered(s.MinLength, s.MaxLength) || !ordered(s.MinItems, s.MaxItems):
		return nil, errors.New("bad length bounds")
	case s.Minimum != nil && s.Maximum != nil && *s.Minimum > *s.Maximum:
		return nil, errors.New("the minimum is above the maximum")
	case hidden(s.Description) || hidden(s.Pattern):
		return nil, errors.New("a description or pattern holds a character that cannot be seen")
	}
	n := &node{Schema: Schema{
		Type: s.Type, Description: s.Description, Pattern: s.Pattern,
		Required: slices.Clone(s.Required), Enum: slices.Clone(s.Enum),
		MinItems: clone(s.MinItems), MaxItems: clone(s.MaxItems),
		MinLength: clone(s.MinLength), MaxLength: clone(s.MaxLength),
		Minimum: clone(s.Minimum), Maximum: clone(s.Maximum),
	}}
	for _, v := range n.Enum {
		_, isText := v.(string)
		_, isInt := v.(int64)
		if str && !isText || num && !isInt {
			return nil, fmt.Errorf("an enum value of a %s has another type", s.Type)
		}
		if text, _ := v.(string); hidden(text) {
			return nil, errors.New("an enum value holds a character that cannot be seen")
		}
	}
	if s.Pattern != "" {
		// The pattern must be whole on its own before it is wrapped, or a
		// stray ")" would let it step out of the anchors.
		if _, err := regexp.Compile(s.Pattern); err != nil {
			return nil, err
		}
		match, err := regexp.Compile(`\A(?:` + s.Pattern + `)\z`)
		if err != nil {
			return nil, err
		}
		n.match = match
	}
	if list {
		items, err := compile(s.Items, depth+1)
		if err != nil {
			return nil, err
		}
		n.items = items
	}
	if obj {
		n.properties = map[string]*node{}
		for _, name := range slices.Sorted(maps.Keys(s.Properties)) {
			if !propertyName.MatchString(name) {
				return nil, fmt.Errorf("bad property name %q", name)
			}
			for other := range n.properties {
				if strings.EqualFold(other, name) {
					return nil, fmt.Errorf("properties %q and %q differ only in case", other, name)
				}
			}
			p, err := compile(s.Properties[name], depth+1)
			if err != nil {
				return nil, err
			}
			n.properties[name] = p
		}
		for i, name := range n.Required {
			if n.properties[name] == nil || slices.Contains(n.Required[:i], name) {
				return nil, fmt.Errorf("required %q is not one property", name)
			}
		}
	}
	return n, nil
}

// hidden reports text that the model or an approver could not fully read.
func hidden(s string) bool {
	return !utf8.ValidString(s) || strings.ContainsFunc(s, safeout.Invisible)
}

func ordered(lo, hi *int) bool {
	return (lo == nil || *lo >= 0) && (hi == nil || *hi >= 0) && (lo == nil || hi == nil || *lo <= *hi)
}

func clone[T any](p *T) *T {
	if p == nil {
		return nil
	}
	return new(*p)
}

// Error names the argument by the schema's own names. It never quotes a value
// or a key that the caller sent.
type Error struct {
	Field  string
	Reason string
}

func (e *Error) Error() string {
	if e.Field == "" {
		return "arguments: " + e.Reason
	}
	return "argument " + e.Field + ": " + e.Reason
}

// Parse decodes arguments strictly and validates them.
func (c *Compiled) Parse(data []byte, maxBytes int) (Value, error) {
	tree, err := strictjson.Decode(data, maxBytes)
	if err != nil {
		return Value{}, err
	}
	return c.Validate(tree)
}

// Validate checks a tree of the types strictjson.Decode returns.
func (c *Compiled) Validate(tree any) (Value, error) {
	v, err := c.root.validate("", tree)
	if err != nil {
		return Value{}, err
	}
	return Value{v}, nil
}

func refuse(field, format string, args ...any) error {
	return &Error{Field: field, Reason: fmt.Sprintf(format, args...)}
}

// validate returns its own copy of what it accepted.
func (n *node) validate(field string, v any) (any, error) {
	switch n.Type {
	case Boolean:
		if b, ok := v.(bool); ok {
			return b, nil
		}
	case Integer:
		if i, ok := v.(int64); ok {
			return i, n.integer(field, i)
		}
	case String:
		if s, ok := v.(string); ok {
			return s, n.text(field, s)
		}
	case Array:
		if l, ok := v.([]any); ok {
			return n.list(field, l)
		}
	case Object:
		if m, ok := v.(map[string]any); ok {
			return n.object(field, m)
		}
	}
	return nil, refuse(field, "must be of type %s", n.Type)
}

func (n *node) integer(field string, i int64) error {
	switch {
	case n.Minimum != nil && i < *n.Minimum:
		return refuse(field, "must be at least %d", *n.Minimum)
	case n.Maximum != nil && i > *n.Maximum:
		return refuse(field, "must be at most %d", *n.Maximum)
	case n.Enum != nil && !slices.Contains(n.Enum, any(i)):
		return refuse(field, "is not one of the allowed values")
	}
	return nil
}

func (n *node) text(field, s string) error {
	length := utf8.RuneCountInString(s)
	switch {
	case !utf8.ValidString(s):
		return refuse(field, "is not valid UTF-8")
	case n.MinLength != nil && length < *n.MinLength:
		return refuse(field, "has %d characters, fewer than %d", length, *n.MinLength)
	case n.MaxLength != nil && length > *n.MaxLength:
		return refuse(field, "has %d characters, more than %d", length, *n.MaxLength)
	case n.match != nil && !n.match.MatchString(s):
		return refuse(field, "does not have the required form")
	case n.Enum != nil && !slices.Contains(n.Enum, any(s)):
		return refuse(field, "is not one of the allowed values")
	}
	return nil
}

func (n *node) list(field string, l []any) (any, error) {
	switch {
	case n.MinItems != nil && len(l) < *n.MinItems:
		return nil, refuse(field, "has %d items, fewer than %d", len(l), *n.MinItems)
	case n.MaxItems != nil && len(l) > *n.MaxItems:
		return nil, refuse(field, "has %d items, more than %d", len(l), *n.MaxItems)
	}
	out := make([]any, len(l))
	for i, x := range l {
		v, err := n.items.validate(field+"["+strconv.Itoa(i)+"]", x)
		if err != nil {
			return nil, err
		}
		out[i] = v
	}
	return out, nil
}

func (n *node) object(field string, m map[string]any) (any, error) {
	join := func(name string) string {
		if field == "" {
			return name
		}
		return field + "." + name
	}
	unknown := 0
	for k := range m {
		if n.properties[k] == nil {
			unknown++
		}
	}
	if unknown > 0 {
		return nil, refuse(field, "%d unknown keys; names are case-sensitive", unknown)
	}
	for _, name := range n.Required {
		if _, ok := m[name]; !ok {
			return nil, refuse(join(name), "is required")
		}
	}
	out := make(map[string]any, len(m))
	for _, name := range slices.Sorted(maps.Keys(m)) {
		v, err := n.properties[name].validate(join(name), m[name])
		if err != nil {
			return nil, err
		}
		out[name] = v
	}
	return out, nil
}

// MarshalJSON writes the schema as an agent is shown it.
func (c *Compiled) MarshalJSON() ([]byte, error) {
	return strictjson.Canonical(c.root.publish())
}

func (n *node) publish() map[string]any {
	out := map[string]any{"type": string(n.Type)}
	if n.Description != "" {
		out["description"] = n.Description
	}
	if n.Pattern != "" {
		out["pattern"] = "^(?:" + n.Pattern + ")$"
	}
	if n.Enum != nil {
		out["enum"] = slices.Clone(n.Enum)
	}
	for name, p := range map[string]*int{"minLength": n.MinLength, "maxLength": n.MaxLength, "minItems": n.MinItems, "maxItems": n.MaxItems} {
		if p != nil {
			out[name] = int64(*p)
		}
	}
	for name, p := range map[string]*int64{"minimum": n.Minimum, "maximum": n.Maximum} {
		if p != nil {
			out[name] = *p
		}
	}
	if n.items != nil {
		out["items"] = n.items.publish()
	}
	if n.Type == Object {
		properties := map[string]any{}
		for name, p := range n.properties {
			properties[name] = p.publish()
		}
		required := []any{}
		for _, name := range n.Required {
			required = append(required, name)
		}
		out["properties"], out["required"], out["additionalProperties"] = properties, required, false
	}
	return out
}
