package openapi

import (
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/Vasant18/whimsey/internal/schema"
)

const (
	maxPath  = 512
	maxTypes = 8
)

var methods = []string{"get", "put", "post", "delete", "options", "head", "patch", "trace"}

var (
	placeholder = regexp.MustCompile(`^\{([^{}]+)\}$`)
	insideBrace = regexp.MustCompile(`\{[^{}]*\}`)
	literal     = regexp.MustCompile(`^[A-Za-z0-9._~-]+$`)
	suffixJSON  = regexp.MustCompile(`^application/[a-z0-9.-]+\+json$`)
)

// place is where the document has an operation.
type place struct{ path, method string }

// index finds every operation that has an ID.
func index(paths map[string]any) map[string][]place {
	out := map[string][]place{}
	for _, path := range slices.Sorted(maps.Keys(paths)) {
		item, _ := paths[path].(map[string]any)
		for _, method := range methods {
			op, _ := item[method].(map[string]any)
			if id, _ := op["operationId"].(string); id != "" {
				out[id] = append(out[id], place{path, method})
			}
		}
	}
	return out
}

// imported is what the document says of one operation.
type imported struct {
	path, method string
	segments     []string // of the path: a literal, or "{name}"
	summary      string
	// root is the schema of the arguments: an object of path, query and body,
	// each present only if the operation has it.
	root      *schema.Schema
	joined    map[string]bool     // query lists sent as one value, by argument
	forbidden map[string][]string // by path parameter: values that would name another path
	accept    []string
}

func (im *importer) operation(paths map[string]any, at place) (*imported, error) {
	item, _ := paths[at.path].(map[string]any)
	op, _ := item[at.method].(map[string]any)
	switch at.method {
	case "get", "head", "post", "put", "patch", "delete":
	default:
		return nil, fmt.Errorf("a %s is not sent", at.method)
	}
	out := &imported{path: at.path, method: strings.ToUpper(at.method), joined: map[string]bool{},
		root: &schema.Schema{Type: schema.Object, Properties: map[string]*schema.Schema{}}}
	var err error
	if out.segments, err = template(at.path); err != nil {
		return nil, err
	}
	key := "summary"
	if _, has := op[key]; !has {
		key = "description"
	}
	if out.summary, err = describe(op, key); err != nil {
		return nil, err
	}
	if err := im.parameters(out, item, op); err != nil {
		return nil, err
	}
	if err := im.body(out, op); err != nil {
		return nil, err
	}
	out.forbidden = others(paths, at.path, out.segments)
	out.accept = im.answers(op)
	return out, nil
}

// A GET is run without asking, so one that reads as a change is not taken on
// its method alone.
var (
	ending = []string{"delete", "destroy", "remove", "purge", "revoke", "cancel", "deactivate", "disable", "terminate", "wipe"}
	doing  = append([]string{"create", "update", "send", "set", "add", "run", "execute", "trigger", "reset", "approve", "publish"}, ending...)
)

// readsAsChange reports an ID that begins with a verb of change, or an ID or a
// path that holds a verb of undoing.
func readsAsChange(id string, segments []string) bool {
	all := words(id)
	if len(all) > 0 && slices.Contains(doing, all[0]) {
		return true
	}
	for _, s := range segments {
		if !placeholder.MatchString(s) {
			all = append(all, words(s)...)
		}
	}
	return slices.ContainsFunc(all, func(w string) bool { return slices.Contains(ending, w) })
}

func template(path string) ([]string, error) {
	unusable := fmt.Errorf("the path %s cannot be used", quote(path))
	rest, rooted := strings.CutPrefix(path, "/")
	if !rooted || len(path) > maxPath {
		return nil, unusable
	}
	segments := strings.Split(rest, "/")
	for i, s := range segments {
		if placeholder.MatchString(s) {
			if slices.Contains(segments[:i], s) {
				return nil, fmt.Errorf("the parameter %s is twice in the path", quote(s))
			}
			continue
		}
		if strings.ContainsAny(s, "{}") {
			return nil, errors.New("a parameter in the path must be a whole segment")
		}
		if s == "." || s == ".." || !literal.MatchString(s) {
			return nil, unusable
		}
	}
	return segments, nil
}

type parameter struct {
	name, in string
	node     map[string]any
}

// list reads one list of parameters, of the path or of the operation.
func (im *importer) list(owner map[string]any) ([]parameter, error) {
	v, has := owner["parameters"]
	items, ok := v.([]any)
	if has && !ok {
		return nil, errors.New("parameters is not a list")
	}
	var out []parameter
	for _, x := range items {
		node, _, err := im.follow(x, nil)
		if err != nil {
			return nil, err
		}
		name, _ := node["name"].(string)
		in, _ := node["in"].(string)
		if name == "" {
			return nil, errors.New("a parameter has no name")
		}
		if slices.ContainsFunc(out, func(p parameter) bool { return p.name == name && p.in == in }) {
			return nil, fmt.Errorf("the parameter %s is listed twice", quote(name))
		}
		out = append(out, parameter{name, in, node})
	}
	return out, nil
}

func (im *importer) parameters(out *imported, item, op map[string]any) error {
	all, err := im.list(item)
	if err != nil {
		return err
	}
	own, err := im.list(op)
	if err != nil {
		return err
	}
	// The operation's replace those of the path with the same name and place.
	all = slices.DeleteFunc(all, func(p parameter) bool {
		return slices.ContainsFunc(own, func(o parameter) bool { return o.name == p.name && o.in == p.in })
	})
	groups := map[string]*schema.Schema{}
	spelled := map[string]bool{}
	for _, p := range append(all, own...) {
		switch p.in {
		case "path", "query":
		case "header", "cookie":
			return fmt.Errorf("it takes a %s parameter %s", p.in, quote(p.name))
		default:
			return fmt.Errorf("it takes a parameter in %s", quote(p.in))
		}
		if err := checkName(p.name); err != nil {
			return err
		}
		folded := p.in + " " + strings.ToLower(p.name)
		if spelled[folded] {
			return fmt.Errorf("two names differ from %s only in case", quote(p.name))
		}
		spelled[folded] = true
		s, required, err := im.parameter(out, p)
		if err != nil {
			return err
		}
		group := groups[p.in]
		if group == nil {
			group = &schema.Schema{Type: schema.Object, Properties: map[string]*schema.Schema{}}
			groups[p.in] = group
		}
		group.Properties[p.name] = s
		if required {
			group.Required = append(group.Required, p.name)
		}
	}
	for _, s := range out.segments {
		if m := placeholder.FindStringSubmatch(s); m != nil && (groups["path"] == nil || groups["path"].Properties[m[1]] == nil) {
			return fmt.Errorf("the path names %s, which has no parameter", quote(m[1]))
		}
	}
	for name, group := range groups {
		out.root.Properties[name] = group
		if len(group.Required) > 0 {
			slices.Sort(group.Required)
			out.root.Required = append(out.root.Required, name)
		}
	}
	slices.Sort(out.root.Required)
	return nil
}

func (im *importer) parameter(out *imported, p parameter) (*schema.Schema, bool, error) {
	fail := func(what string) (*schema.Schema, bool, error) {
		return nil, false, fmt.Errorf("the %s parameter %s %s", p.in, quote(p.name), what)
	}
	style := map[string]string{"path": "simple", "query": "form"}[p.in]
	if v, has := p.node["style"]; has && v != style {
		return fail("has a style that is not sent")
	}
	explode, err := flag(p.node, "explode")
	if err != nil {
		return nil, false, err
	}
	required, err := flag(p.node, "required")
	if err != nil {
		return nil, false, err
	}
	if p.in == "path" {
		if !required {
			return fail("is not required")
		}
		if !slices.Contains(out.segments, "{"+p.name+"}") {
			return fail("is not in the path")
		}
	}
	if _, has := p.node["schema"]; !has {
		return fail("has no schema")
	}
	s, err := im.schema(p.node["schema"], nil, 2)
	if err != nil {
		return nil, false, err
	}
	switch {
	case s.Type == schema.Object:
		return fail("is an object")
	case s.Type == schema.Array && p.in == "path":
		return fail("is an array")
	case s.Type == schema.Array && (s.Items.Type == schema.Object || s.Items.Type == schema.Array):
		return fail("is an array of arrays or of objects")
	case s.Type == schema.Boolean && p.in == "path":
		return fail("is a boolean")
	}
	if err := checkURLName(p.name, s); err != nil {
		return nil, false, err
	}
	note, err := describe(p.node, "description")
	if err != nil {
		return nil, false, err
	}
	if note != "" {
		s.Description = note
	}
	if s.Type == schema.Array {
		// A list with nothing in it sends nothing, which a provider may well
		// read as "all".
		if s.MinItems == nil || *s.MinItems < 1 {
			s.MinItems = new(1)
		}
		if _, has := p.node["explode"]; has && !explode {
			out.joined["query."+p.name] = true
		}
	}
	return s, required, nil
}

func (im *importer) body(out *imported, op map[string]any) error {
	v, has := op["requestBody"]
	if !has {
		return nil
	}
	if out.method == "GET" || out.method == "HEAD" {
		return fmt.Errorf("a %s cannot carry a body", out.method)
	}
	node, _, err := im.follow(v, nil)
	if err != nil {
		return err
	}
	required, err := flag(node, "required")
	if err != nil {
		return err
	}
	content, _ := node["content"].(map[string]any)
	media, ok := content["application/json"].(map[string]any)
	if !ok {
		return errors.New("its body is not application/json")
	}
	if _, has := media["schema"]; !has {
		return errors.New("its body has no schema")
	}
	s, err := im.schema(media["schema"], nil, 1)
	if err != nil {
		return err
	}
	if s.Type != schema.Object && s.Type != schema.Array {
		return errors.New("its body is not an object or an array")
	}
	out.root.Properties["body"] = s
	if required {
		out.root.Required = append(out.root.Required, "body")
	}
	return nil
}

// answers are the content types of a success that are read.
func (im *importer) answers(op map[string]any) []string {
	types := []string{"application/json"}
	responses, _ := op["responses"].(map[string]any)
	for _, status := range slices.Sorted(maps.Keys(responses)) {
		if !strings.HasPrefix(status, "2") {
			continue
		}
		// An answer that cannot be followed adds no type.
		node, _, err := im.follow(responses[status], nil)
		if err != nil {
			continue
		}
		content, _ := node["content"].(map[string]any)
		if len(content) > maxKeys {
			continue
		}
		for _, media := range slices.Sorted(maps.Keys(content)) {
			if suffixJSON.MatchString(media) && !slices.Contains(types, media) && len(types) < maxTypes {
				types = append(types, media)
			}
		}
	}
	slices.Sort(types)
	return types
}

// others finds, for each parameter of a path, the values that would make the
// request match another path of the document, listed or not: /users/{id} must
// not reach /users/export.
func others(paths map[string]any, own string, segments []string) map[string][]string {
	out := map[string][]string{}
	for _, path := range slices.Sorted(maps.Keys(paths)) {
		if path == own {
			continue
		}
		plain, _, _ := strings.Cut(path, "#")
		plain, _, _ = strings.Cut(plain, "?")
		theirs := strings.Split(strings.Trim(plain, "/"), "/")
		if len(theirs) != len(segments) {
			continue
		}
		globs := make([]string, len(theirs))
		matches := true
		for i, s := range theirs {
			globs[i] = insideBrace.ReplaceAllLiteralString(strings.ToLower(s), "*")
			if !placeholder.MatchString(segments[i]) {
				matches = matches && glob(globs[i], strings.ToLower(segments[i]))
			}
		}
		if !matches {
			continue
		}
		for i, s := range segments {
			m := placeholder.FindStringSubmatch(s)
			if m != nil && strings.Trim(globs[i], "*") != "" {
				// And with a suffix, which some routers take as a format.
				out[m[1]] = append(out[m[1]], globs[i], globs[i]+".*")
			}
		}
	}
	for name := range out {
		slices.Sort(out[name])
		out[name] = slices.Compact(out[name])
	}
	return out
}

// glob reports whether s is what the pattern says, where * is any run.
func glob(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s
	}
	s, ok := strings.CutPrefix(s, parts[0])
	if !ok {
		return false
	}
	for _, part := range parts[1 : len(parts)-1] {
		i := strings.Index(s, part)
		if i < 0 {
			return false
		}
		s = s[i+len(part):]
	}
	return strings.HasSuffix(s, parts[len(parts)-1])
}
