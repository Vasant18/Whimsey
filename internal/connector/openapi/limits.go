package openapi

import (
	"errors"
	"slices"
	"strings"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/schema"
)

// argument finds what a limit names, such as "body.lines.amount". A list on the
// way means each of its items.
func argument(root *schema.Schema, key string) *schema.Schema {
	parts := strings.Split(key, ".")
	if len(parts) < 2 {
		return nil
	}
	s := root
	for _, part := range parts {
		for s.Type == schema.Array {
			s = s.Items
		}
		if s.Type != schema.Object || s.Properties[part] == nil {
			return nil
		}
		s = s.Properties[part]
	}
	for s.Type == schema.Array {
		s = s.Items
	}
	return s
}

// require makes what a limit names part of every call, each list on the way
// holding at least one item.
func require(root *schema.Schema, key string) {
	s := root
	for _, part := range strings.Split(key, ".") {
		if !slices.Contains(s.Required, part) {
			s.Required = append(s.Required, part)
		}
		for s = s.Properties[part]; s.Type == schema.Array; s = s.Items {
			if s.MinItems == nil || *s.MinItems < 1 {
				s.MinItems = new(1)
			}
		}
	}
}

// tighten applies one limit of a connection. The stricter of the document's
// bound and the operator's holds, so no limit can loosen one.
func (im *importer) tighten(s *schema.Schema, l connector.Limit) error {
	switch {
	case l.Maximum == nil && l.Minimum == nil && l.MaxLength == nil && l.Pattern == nil && l.Enum == nil:
		return errors.New("it sets nothing")
	case (l.Maximum != nil || l.Minimum != nil) && s.Type != schema.Integer:
		return errors.New("maximum and minimum are for integers")
	case (l.MaxLength != nil || l.Pattern != nil) && s.Type != schema.String:
		return errors.New("maxLength and pattern are for text")
	case l.MaxLength != nil && *l.MaxLength < 0:
		return errors.New("a length is not negative")
	}
	if l.Maximum != nil && (s.Maximum == nil || *l.Maximum < *s.Maximum) {
		s.Maximum = new(*l.Maximum)
	}
	if l.Minimum != nil && (s.Minimum == nil || *l.Minimum > *s.Minimum) {
		s.Minimum = new(*l.Minimum)
	}
	if s.Minimum != nil && s.Maximum != nil && *s.Minimum > *s.Maximum {
		return errors.New("it leaves the minimum above the maximum")
	}
	if l.MaxLength != nil && (s.MaxLength == nil || *l.MaxLength < *s.MaxLength) {
		s.MaxLength = new(*l.MaxLength)
	}
	if l.Pattern != nil {
		// Two patterns cannot be made into one.
		if s.Pattern != "" {
			return errors.New("the document already gives a pattern")
		}
		if *l.Pattern == "" {
			return errors.New("an empty pattern says nothing")
		}
		s.Pattern = *l.Pattern
		if err := checkPattern(s.Pattern); err != nil {
			return err
		}
	}
	if l.Enum != nil {
		return narrow(s, l.Enum)
	}
	return nil
}

func narrow(s *schema.Schema, values []any) error {
	if s.Type != schema.String && s.Type != schema.Integer {
		return errors.New("an enum is for text and integers")
	}
	var left []any
	for _, v := range values {
		_, isText := v.(string)
		_, isWhole := v.(int64)
		if s.Type == schema.String && !isText || s.Type == schema.Integer && !isWhole {
			return errors.New("an enum value is of another type")
		}
		if s.Enum == nil || slices.Contains(s.Enum, v) {
			left = append(left, v)
		}
	}
	if len(left) == 0 {
		return errors.New("no value of the enum is left")
	}
	s.Enum = left
	return nil
}
