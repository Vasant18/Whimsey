package openapi

import (
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/safeout"
	"github.com/Vasant18/whimsey/internal/schema"
)

const (
	maxDepth       = 12
	maxEnum        = 500
	maxPattern     = 256 // bytes, and the most one part of it may repeat
	maxPatterns    = 200
	maxDescription = 300      // characters shown
	maxProse       = 64 << 10 // bytes read
	maxValue       = 1024     // bytes of one value of an enum
	maxTypeNames   = 8
)

var (
	argName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,63}$`)
	repeat  = regexp.MustCompile(`\{[0-9]+(,[0-9]*)?\}`)
)

// importer turns the parts of one operation into the argument schema. It takes
// only what it knows: any other keyword refuses the operation.
type importer struct {
	reader
	patterns *int // of the whole connection
}

// The keywords that shape a value, by the type each belongs to.
var shapes = map[schema.Type][]string{
	schema.Object:  {"properties", "required", "additionalProperties"},
	schema.Array:   {"items", "minItems", "maxItems"},
	schema.String:  {"minLength", "maxLength", "pattern", "enum"},
	schema.Integer: {"minimum", "maximum", "enum"},
	schema.Boolean: nil,
}

func known(key string) bool {
	switch key {
	case "type", "format", "nullable", "readOnly", "writeOnly":
		return true
	}
	for _, keys := range shapes {
		if slices.Contains(keys, key) {
			return true
		}
	}
	return annotation(key)
}

func (im *importer) schema(v any, seen []string, depth int) (*schema.Schema, error) {
	if depth > maxDepth {
		return nil, fmt.Errorf("its arguments are nested more than %d levels", maxDepth)
	}
	node, seen, err := im.follow(v, seen)
	if err != nil {
		return nil, err
	}
	keys := slices.Sorted(maps.Keys(node))
	for _, key := range keys {
		if !known(key) {
			return nil, fmt.Errorf("it uses %s, which is not supported", quote(key))
		}
	}
	if more, has := node["additionalProperties"]; has && more != false {
		return nil, errors.New("it takes additionalProperties, an object of any shape")
	}
	kind, err := typeOf(node["type"])
	if err != nil {
		return nil, err
	}
	if err := checkFormat(node); err != nil {
		return nil, err
	}
	for _, key := range keys {
		shaping := key != "type" && key != "format" && key != "nullable" && key != "readOnly" && key != "writeOnly" && !annotation(key)
		if shaping && !slices.Contains(shapes[kind], key) {
			return nil, fmt.Errorf("it has %s on a %s", quote(key), kind)
		}
	}
	s := &schema.Schema{Type: kind}
	if s.Description, err = describe(node, "description"); err != nil {
		return nil, err
	}
	switch kind {
	case schema.Object:
		err = im.object(s, node, seen, depth)
	case schema.Array:
		if _, has := node["items"]; !has {
			return nil, errors.New("it has a list with no items, so it would accept anything")
		}
		s.Items, err = im.schema(node["items"], seen, depth+1)
		if err == nil {
			err = errors.Join(length(node, "minItems", &s.MinItems), length(node, "maxItems", &s.MaxItems))
		}
	case schema.String:
		err = errors.Join(length(node, "minLength", &s.MinLength), length(node, "maxLength", &s.MaxLength),
			im.pattern(node, s), enum(node, s))
	case schema.Integer:
		err = errors.Join(whole(node, "minimum", &s.Minimum), whole(node, "maximum", &s.Maximum), enum(node, s))
	}
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (im *importer) object(s *schema.Schema, node map[string]any, seen []string, depth int) error {
	properties, _ := node["properties"].(map[string]any)
	if err := few("an object's properties", len(properties)); err != nil {
		return err
	}
	s.Properties = map[string]*schema.Schema{}
	var set []string // by the server, so never an argument
	spelled := map[string]bool{}
	for _, name := range slices.Sorted(maps.Keys(properties)) {
		if err := checkName(name); err != nil {
			return err
		}
		if spelled[strings.ToLower(name)] {
			return fmt.Errorf("two names differ from %s only in case", quote(name))
		}
		spelled[strings.ToLower(name)] = true
		property, _, err := im.follow(properties[name], seen)
		if err != nil {
			return err
		}
		readOnly, err := flag(property, "readOnly")
		if err != nil {
			return err
		}
		if readOnly {
			set = append(set, name)
			continue
		}
		child, err := im.schema(properties[name], seen, depth+1)
		if err != nil {
			return err
		}
		if err := checkURLName(name, child); err != nil {
			return err
		}
		s.Properties[name] = child
	}
	if len(s.Properties) == 0 {
		return errors.New("it has an object with no properties to give")
	}
	required, has := node["required"]
	list, ok := required.([]any)
	if has && !ok {
		return errors.New("required is not a list")
	}
	if err := few("required", len(list)); err != nil {
		return err
	}
	for _, x := range list {
		name, _ := x.(string)
		if properties[name] == nil {
			return errors.New("required names something that is not a property")
		}
		if !slices.Contains(set, name) {
			s.Required = append(s.Required, name)
		}
	}
	return nil
}

func typeOf(v any) (schema.Type, error) {
	var names []string
	switch t := v.(type) {
	case string:
		names = []string{t}
	case []any:
		if len(t) > maxTypeNames {
			return "", fmt.Errorf("a type has %d names, over the limit of %d", len(t), maxTypeNames)
		}
		for _, x := range t {
			// A null is never sent, so allowing one narrows nothing.
			if name, ok := x.(string); !ok {
				return "", errors.New("a type is not a name")
			} else if name != "null" {
				names = append(names, name)
			}
		}
	}
	switch {
	case len(names) == 0:
		return "", errors.New("a part has no type, so it would accept anything")
	case len(names) > 1:
		return "", errors.New("a part has more than one type")
	case names[0] == "number":
		return "", errors.New("it takes a number that is not an integer")
	}
	kind := schema.Type(names[0])
	if _, ok := shapes[kind]; !ok {
		return "", fmt.Errorf("the type %s is not supported", quote(names[0]))
	}
	return kind, nil
}

func checkFormat(node map[string]any) error {
	v, has := node["format"]
	format, ok := v.(string)
	if has && !ok {
		return errors.New("a format is not a name")
	}
	switch strings.ToLower(format) {
	case "uri", "url", "uri-reference", "uri-template", "iri", "iri-reference", "hostname", "idn-hostname", "host", "fqdn", "ip", "ipv4", "ipv6":
		return fmt.Errorf("it takes a URL or an address (format %s)", quote(format))
	case "password":
		return errors.New("it takes a secret (format password)")
	case "binary", "byte":
		return errors.New("it takes binary content, which is not sent")
	case "float", "double", "decimal":
		return errors.New("it takes a number that is not an integer")
	}
	return nil
}

func checkName(name string) error {
	plain := strings.NewReplacer("-", "", "_", "").Replace(strings.ToLower(name))
	switch {
	case !argName.MatchString(name):
		return fmt.Errorf("the name %s has characters that are not taken", quote(name))
	case model.SecretNamed(name):
		return fmt.Errorf("the name %s reads as a secret's", quote(name))
	case slices.ContainsFunc([]string{"external", "risk", "tool", "tool_version"}, func(own string) bool { return strings.EqualFold(own, name) }):
		return fmt.Errorf("the name %s is one of Whimsey's own", quote(name))
	// Many servers let such a field change the method, and so a read into a write.
	case strings.EqualFold(name, "_method"),
		slices.Contains([]string{"httpmethod", "xhttpmethod", "xhttpmethodoverride", "xmethodoverride", "methodoverride", "httpmethodoverride"}, plain):
		return fmt.Errorf("the name %s can change the method of a request", quote(name))
	}
	return nil
}

var places = []string{"url", "uri", "href", "webhook", "callback", "redirect", "host", "hostname", "endpoint", "header", "path", "filepath"}

// checkURLName refuses text that is named as a URL, a host, a header or a
// path, whatever its format says: the provider may follow it.
func checkURLName(name string, s *schema.Schema) error {
	for s.Type == schema.Array {
		s = s.Items
	}
	if s.Type != schema.String {
		return nil
	}
	end := ""
	if all := words(name); len(all) > 0 {
		end = all[len(all)-1]
	}
	lower := strings.TrimSuffix(strings.ToLower(name), "s")
	if slices.Contains(places, strings.TrimSuffix(end, "s")) ||
		strings.HasSuffix(lower, "url") || strings.HasSuffix(lower, "uri") {
		return fmt.Errorf("%s is named as a URL, a host, a header or a path", quote(name))
	}
	return nil
}

// words splits a name or a path segment into its words, in lower case.
func words(s string) []string {
	var out []string
	word, last := "", ' '
	for _, r := range s + "_" {
		letter := unicode.IsLetter(r) || unicode.IsDigit(r)
		if !letter || unicode.IsUpper(r) && unicode.IsLower(last) {
			if word != "" {
				out = append(out, strings.ToLower(word))
			}
			word = ""
		}
		if letter {
			word += string(r)
		}
		last = r
	}
	return out
}

// describe reads text that a model is shown. Line breaks and wide spaces become
// plain ones; anything that could not be seen refuses.
func describe(node map[string]any, key string) (string, error) {
	v, has := node[key]
	text, ok := v.(string)
	if has && !ok {
		return "", fmt.Errorf("the %s is not text", key)
	}
	if len(text) > maxProse {
		return "", fmt.Errorf("the %s has %d bytes, over the limit of %d", key, len(text), maxProse)
	}
	text = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' || r == '\u2028' || r == '\u2029' || unicode.Is(unicode.Zs, r) {
			return ' '
		}
		return r
	}, strings.ReplaceAll(text, "\r\n", "\n")))
	if strings.ContainsFunc(text, safeout.Invisible) {
		return "", fmt.Errorf("the %s holds a character that cannot be seen", key)
	}
	if runes := []rune(text); len(runes) > maxDescription {
		text = string(runes[:maxDescription]) + " [cut]"
	}
	return text, nil
}

func flag(node map[string]any, key string) (bool, error) {
	v, has := node[key]
	b, ok := v.(bool)
	if has && !ok {
		return false, fmt.Errorf("%s is not true or false", key)
	}
	return b, nil
}

func wholeNumber(v any) (int64, bool) {
	text, ok := v.(number)
	n, err := strconv.ParseInt(string(text), 10, 64)
	return n, ok && err == nil
}

func whole(node map[string]any, key string, into **int64) error {
	v, has := node[key]
	if !has {
		return nil
	}
	n, ok := wholeNumber(v)
	if !ok {
		return fmt.Errorf("%s is not a whole number", key)
	}
	*into = &n
	return nil
}

func length(node map[string]any, key string, into **int) error {
	var n *int64
	if err := whole(node, key, &n); err != nil || n == nil {
		return err
	}
	if *n < 0 || *n > 1<<31-1 {
		return fmt.Errorf("%s is not a whole number of a length", key)
	}
	*into = new(int(*n))
	return nil
}

func checkPattern(pattern string) error {
	if len(pattern) > maxPattern {
		return fmt.Errorf("a pattern of %d bytes is over the limit of %d", len(pattern), maxPattern)
	}
	for _, found := range repeat.FindAllString(pattern, -1) {
		for _, n := range strings.Split(strings.Trim(found, "{}"), ",") {
			if times, err := strconv.Atoi(n); n != "" && (err != nil || times > maxPattern) {
				return fmt.Errorf("a pattern repeats a part more than %d times", maxPattern)
			}
		}
	}
	if _, err := regexp.Compile(pattern); err != nil {
		return errors.New("it has a pattern that cannot be checked")
	}
	return nil
}

func (im *importer) pattern(node map[string]any, s *schema.Schema) error {
	v, has := node["pattern"]
	if !has {
		return nil
	}
	pattern, ok := v.(string)
	if !ok {
		return errors.New("a pattern is not text")
	}
	if *im.patterns++; *im.patterns > maxPatterns {
		return fmt.Errorf("the connection has more than %d patterns", maxPatterns)
	}
	s.Pattern = pattern
	return checkPattern(pattern)
}

func enum(node map[string]any, s *schema.Schema) error {
	v, has := node["enum"]
	if !has {
		return nil
	}
	list, ok := v.([]any)
	if !ok {
		return errors.New("an enum is not a list")
	}
	if len(list) > maxEnum {
		return fmt.Errorf("an enum has %d values, over the limit of %d", len(list), maxEnum)
	}
	for _, x := range list {
		text, isText := x.(string)
		n, isWhole := wholeNumber(x)
		switch {
		case x == nil:
		case len(text) > maxValue:
			return fmt.Errorf("an enum value of %d bytes is over the limit of %d", len(text), maxValue)
		case isText && s.Type == schema.String:
			s.Enum = append(s.Enum, text)
		case isWhole && s.Type == schema.Integer:
			s.Enum = append(s.Enum, n)
		default:
			return errors.New("an enum value is not of the type of its schema")
		}
	}
	if len(s.Enum) == 0 {
		return errors.New("it has an enum that allows nothing")
	}
	return nil
}
