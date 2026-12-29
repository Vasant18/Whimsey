package respond

import (
	"maps"
	"slices"
	"unicode/utf8"

	"github.com/Vasant18/whimsey/internal/strictjson"
)

const (
	cutMark = "[cut]"
	// short is the length under which strings are left alone; past it, list
	// items are left out instead.
	short = 200
)

// cut brings a result under its cap and counts what that took.
type cut struct{ shortened, items, fields int }

func size(v any) (int, error) {
	b, err := strictjson.CanonicalAnswer(v)
	return len(b), err
}

// apply returns the result and, if it was over the cap, the size it had.
func (c *cut) apply(data any, limit int) (any, int, error) {
	full, err := size(data)
	if err != nil || full <= limit {
		return data, 0, err
	}
	// The longest strings give way first: find the greatest length that all can
	// keep.
	low, high := short, limit
	for low < high {
		middle := (low + high + 1) / 2
		n, err := size((&cut{}).shorten(data, middle))
		if err != nil {
			return nil, 0, err
		}
		if n <= limit {
			low = middle
		} else {
			high = middle - 1
		}
	}
	out := c.shorten(data, low)
	n, err := size(out)
	if err != nil {
		return nil, 0, err
	}
	if n <= limit {
		return out, full, nil
	}
	out, _, ok, err := c.fit(out, limit)
	if err != nil {
		return nil, 0, err
	}
	if !ok {
		c.fields++
		return nil, full, nil
	}
	return out, full, nil
}

// shorten copies v with every string held to most bytes.
func (c *cut) shorten(v any, most int) any {
	switch t := v.(type) {
	case string:
		if len(t) <= most {
			return t
		}
		end := max(most-len(cutMark), 0)
		for end > 0 && !utf8.RuneStart(t[end]) {
			end--
		}
		c.shortened++
		return t[:end] + cutMark
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = c.shorten(x, most)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, x := range t {
			out[k] = c.shorten(x, most)
		}
		return out
	}
	return v
}

// fit keeps what of v goes into budget bytes: a list loses its last items, an
// object the fields that do not fit. ok is false if not even that does.
func (c *cut) fit(v any, budget int) (out any, used int, ok bool, err error) {
	switch t := v.(type) {
	case []any:
		list, used := []any{}, len("[]")
		for i, x := range t {
			comma := min(i, 1)
			before := *c
			y, n, ok, err := c.fit(x, budget-used-comma)
			if err != nil {
				return nil, 0, false, err
			}
			// An item that would lose a part is left out whole, unless it is the
			// only one there would be.
			if !ok || i > 0 && (c.items > before.items || c.fields > before.fields) {
				*c = before
				c.items += len(t) - i
				break
			}
			list, used = append(list, y), used+n+comma
		}
		return list, used, used <= budget, nil
	case map[string]any:
		object, used := map[string]any{}, len("{}")
		for _, k := range slices.Sorted(maps.Keys(t)) {
			name, err := size(k)
			if err != nil {
				return nil, 0, false, err
			}
			head := name + len(":") + min(len(object), 1)
			y, n, ok, err := c.fit(t[k], budget-used-head)
			if err != nil {
				return nil, 0, false, err
			}
			if !ok {
				c.fields++
				continue
			}
			object[k], used = y, used+head+n
		}
		return object, used, used <= budget, nil
	}
	n, err := size(v)
	return v, n, n <= budget, err
}
