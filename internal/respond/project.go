package respond

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Vasant18/whimsey/internal/safeout"
	"github.com/Vasant18/whimsey/internal/strictjson"
)

// maxDepth stops a result that goes on for ever.
const maxDepth = 32

// node is a listed field and what is listed under it. A leaf has nothing under
// it and takes a plain value.
type node map[string]node

func listed(fields []string) node {
	root := node{}
	for _, field := range fields {
		at := root
		for _, part := range strings.Split(field, ".") {
			if at[part] == nil {
				at[part] = node{}
			}
			at = at[part]
		}
	}
	return root
}

// projection rebuilds a result from the listed fields alone, so that nothing is
// carried along that was not asked for by name and kind.
type projection struct{ seen, wrong int }

func (p *projection) apply(data any, fields []string) any {
	root := listed(fields)
	// With nothing listed the root would pass for a leaf.
	if len(root) == 0 || data == nil {
		return nil
	}
	out, _ := p.value(data, root, 0)
	return out
}

// value reports false for what has no place in the result.
func (p *projection) value(v any, want node, depth int) (any, bool) {
	p.seen++
	if depth <= maxDepth {
		switch t := v.(type) {
		case nil:
			return nil, true
		case []any:
			out := []any{}
			for _, x := range t {
				if y, ok := p.value(x, want, depth+1); ok {
					out = append(out, y)
				}
			}
			return out, true
		case map[string]any:
			if len(want) > 0 {
				out := map[string]any{}
				for name, under := range want {
					if x, present := t[name]; present {
						if y, ok := p.value(x, under, depth+1); ok {
							out[name] = y
						}
					}
				}
				return out, true
			}
		case string:
			if len(want) == 0 && utf8.ValidString(t) {
				return t, true
			}
		case bool, int64, strictjson.Number, strictjson.Overlong:
			if len(want) == 0 {
				return t, true
			}
		}
	}
	p.wrong++
	return nil, false
}

// prune leaves out the numbers over the limits, once the search for what is cut
// up has read them.
func prune(v any, dropped *int) (any, bool) {
	switch t := v.(type) {
	case strictjson.Overlong:
		*dropped++
		return nil, false
	case []any:
		out := t[:0]
		for _, x := range t {
			if y, ok := prune(x, dropped); ok {
				out = append(out, y)
			}
		}
		return out, true
	case map[string]any:
		for k, x := range t {
			if y, ok := prune(x, dropped); ok {
				t[k] = y
			} else {
				delete(t, k)
			}
		}
	}
	return v, true
}

// each calls f on every string of a result and puts back what it returns. Keys
// are the tool's own field names.
func each(v any, f func(string) any) any {
	switch t := v.(type) {
	case string:
		return f(t)
	case []any:
		for i, x := range t {
			t[i] = each(x, f)
		}
	case map[string]any:
		for k, x := range t {
			t[k] = each(x, f)
		}
	}
	return v
}

// tidy makes every string one a reader sees as it is.
type tidy struct{ removed int }

func (t *tidy) apply(data any) any {
	return each(data, func(s string) any {
		var b strings.Builder
		for _, r := range strings.ReplaceAll(s, "\r\n", "\n") {
			switch {
			case r == '\n' || r == '\t':
			case r == '\r' || r == '\u2028' || r == '\u2029':
				r = '\n'
			case unicode.Is(unicode.Zs, r):
				r = ' '
			case safeout.Invisible(r):
				t.removed++
				continue
			}
			b.WriteRune(r)
		}
		return b.String()
	})
}

var markers = strings.NewReplacer("<<<", "‹‹‹", ">>>", "›››")

// breakMarkers keeps data from closing the markers it will be put between.
func breakMarkers(data any) any {
	return each(data, func(s string) any { return markers.Replace(s) })
}
