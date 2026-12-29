package openapi

import (
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/schema"
)

// A path value holds no separator of any kind: not of segments, of parameters,
// of a list, of a custom method, of a query or of an encoding.
var pathValue = regexp.MustCompile(`^[A-Za-z0-9._~@+=-]{1,256}$`)

func bound(field, message string) error {
	return &model.Error{Code: model.CodeBoundViolation, Field: field, Message: message}
}

// fields writes validated arguments as they will be sent: the operation, and
// each of path, query and body that there is something of.
func (t tool) fields(args schema.Value) (map[string]any, error) {
	out := map[string]any{"operation": t.id, "endpoint": t.endpoint()}
	for _, group := range []string{"path", "query", "body"} {
		s, x := t.root.Properties[group], args.Get(group)
		if s == nil || !x.Present() {
			continue
		}
		got, err := t.walk(s, x, group, group)
		if err != nil {
			return nil, err
		}
		// An empty query is no query. An empty body is still sent.
		if m, _ := got.(map[string]any); group != "body" && len(m) == 0 {
			continue
		}
		out[group] = got
	}
	return out, nil
}

func (t tool) endpoint() string { return t.method + " " + t.path }

func (t tool) walk(s *schema.Schema, v schema.Value, group, field string) (any, error) {
	switch s.Type {
	case schema.Object:
		out := map[string]any{}
		for _, name := range slices.Sorted(maps.Keys(s.Properties)) {
			if x := v.Get(name); x.Present() {
				got, err := t.walk(s.Properties[name], x, group, field+"."+name)
				if err != nil {
					return nil, err
				}
				out[name] = got
			}
		}
		return out, nil
	case schema.Array:
		items := v.Items()
		out := make([]any, len(items))
		for i, x := range items {
			got, err := t.walk(s.Items, x, group, field)
			if err != nil {
				return nil, err
			}
			out[i] = got
		}
		return out, nil
	case schema.Integer:
		n, _ := v.Int()
		if group == "path" {
			return n, t.checkPath(strconv.FormatInt(n, 10), field)
		}
		return n, nil
	case schema.Boolean:
		b, _ := v.Bool()
		return b, nil
	}
	text, _ := v.Text()
	switch group {
	case "path":
		return text, t.checkPath(text, field)
	case "query":
		switch {
		case strings.TrimSpace(text) == "":
			return nil, bound(field, "an empty value may be read as no filter at all")
		case connector.CheckLine(text) != nil:
			return nil, bound(field, "the value holds a line break, a tab or a character that cannot be seen")
		case t.joined[field] && strings.Contains(text, ","):
			return nil, bound(field, "the values are sent joined by commas, so none may hold one")
		}
	default:
		if err := connector.CheckText(text); err != nil {
			return nil, bound(field, err.Error())
		}
	}
	return text, nil
}

func (t tool) checkPath(text, field string) error {
	// Some servers drop a dot at the end, and some read one at the start as a
	// format of the path before it.
	if !pathValue.MatchString(text) || strings.HasPrefix(text, ".") || strings.HasSuffix(text, ".") {
		return bound(field, "a value in the path is 1 to 256 of letters, digits and ._~@+=- with no dot at either end")
	}
	name := strings.TrimPrefix(field, "path.")
	for _, pattern := range t.forbidden[name] {
		if glob(pattern, strings.ToLower(text)) {
			return bound(field, "the value names another path of the API")
		}
	}
	return nil
}

func text(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case int64:
		return strconv.FormatInt(x, 10)
	case bool:
		return strconv.FormatBool(x)
	}
	return ""
}
