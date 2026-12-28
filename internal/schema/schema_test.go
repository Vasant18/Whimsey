package schema

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func mail() Schema {
	return Schema{Type: Object, Required: []string{"to", "body"}, Properties: map[string]*Schema{
		"to":     {Type: Array, Items: &Schema{Type: String, MaxLength: new(20)}, MinItems: new(1), MaxItems: new(2)},
		"body":   {Type: String, MinLength: new(1), MaxLength: new(5)},
		"repo":   {Type: String, Pattern: `[a-z]+/[a-z]+`},
		"number": {Type: Integer, Minimum: new(int64(1)), Maximum: new(int64(100))},
		"state":  {Type: String, Enum: []any{"open", "closed"}},
		"page":   {Type: Integer, Enum: []any{int64(1), int64(2)}},
		"draft":  {Type: Boolean},
		"meta":   {Type: Object, Properties: map[string]*Schema{"id": {Type: String}}, Required: []string{"id"}},
	}}
}

func compiled(t testing.TB) *Compiled {
	t.Helper()
	c, err := Compile(mail())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

const limit = 1 << 16

const full = `{"to":["a@b.example"],"body":"héllo","repo":"acme/docs","number":100,"state":"open","page":2,"draft":false,"meta":{"id":"x"}}`

func TestStrictArguments(t *testing.T) {
	c := compiled(t)
	if _, err := c.Parse([]byte(full), limit); err != nil {
		t.Fatal(err)
	}
	with := func(extra string) string { return `{"to":["a"],"body":"x",` + extra + `}` }
	cases := []struct{ name, in, field string }{
		{"unknown", with(`"evil":1`), ""},
		{"unknown nested", with(`"meta":{"id":"x","evil":1}`), "meta"},
		{"duplicate", with(`"body":"y"`), ""},
		{"case variant of a known name", `{"To":["a"],"body":"x"}`, ""},
		{"case variant beside it", with(`"Body":"y"`), ""},
		{"fraction", with(`"number":1.0`), ""},
		{"exponent", with(`"number":1e1`), ""},
		{"number as string", with(`"number":"1"`), "number"},
		{"string as number", `{"to":["a"],"body":1}`, "body"},
		{"boolean as string", with(`"draft":"false"`), "draft"},
		{"list as string", `{"to":"a","body":"x"}`, "to"},
		{"object as list", with(`"meta":[]`), "meta"},
		{"null", with(`"draft":null`), "draft"},
		{"null item", `{"to":[null],"body":"x"}`, "to[0]"},
		{"missing", `{"to":["a"]}`, "body"},
		{"missing nested", with(`"meta":{}`), "meta.id"},
		{"short", `{"to":["a"],"body":""}`, "body"},
		{"long", `{"to":["a"],"body":"héllos"}`, "body"},
		{"long item", `{"to":["a","` + strings.Repeat("b", 21) + `"],"body":"x"}`, "to[1]"},
		{"few items", `{"to":[],"body":"x"}`, "to"},
		{"many items", `{"to":["a","b","c"],"body":"x"}`, "to"},
		{"below", with(`"number":0`), "number"},
		{"above", with(`"number":101`), "number"},
		{"pattern", with(`"repo":"acme"`), "repo"},
		{"pattern is the whole string", with(`"repo":"acme/docs/../x"`), "repo"},
		{"pattern with a newline", with(`"repo":"acme/docs\n"`), "repo"},
		{"enum", with(`"state":"OPEN"`), "state"},
		{"integer enum", with(`"page":3`), "page"},
		{"not an object", `[]`, ""},
		{"null document", `null`, ""},
		{"trailing", `{"to":["a"],"body":"x"}{}`, ""},
	}
	for _, tc := range cases {
		v, err := c.Parse([]byte(tc.in), limit)
		if err == nil {
			t.Errorf("%s: accepted", tc.name)
			continue
		}
		if !reflect.DeepEqual(v, Value{}) {
			t.Errorf("%s: a refusal returned arguments", tc.name)
		}
		var e *Error
		if tc.field != "" && (!errors.As(err, &e) || e.Field != tc.field) {
			t.Errorf("%s: %v, want field %q", tc.name, err, tc.field)
		}
	}
}

// Validate is also used on a tree that did not come from strictjson.
func TestValidateRefusesOtherTypes(t *testing.T) {
	c := compiled(t)
	for name, v := range map[string]any{"float": 1.0, "int": 1} {
		tree := map[string]any{"to": []any{"a"}, "body": "x", "number": v}
		if _, err := c.Validate(tree); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := c.Validate(map[string]any{"to": []any{"a"}, "body": "\xff"}); err == nil {
		t.Error("bad UTF-8 accepted")
	}
}

func TestErrorsDoNotQuoteInput(t *testing.T) {
	c := compiled(t)
	marker := "zz" + strings.Repeat("Q", 20)
	for _, in := range []string{
		`{"to":["a"],"body":"x","` + marker + `":1}`,
		`{"to":["a"],"body":"` + marker + `"}`,
		`{"to":["a"],"body":"x","state":"` + marker + `"}`,
		`{"to":["a"],"body":"x","repo":"` + marker + `"}`,
	} {
		_, err := c.Parse([]byte(in), limit)
		if err == nil || strings.Contains(err.Error(), marker[:6]) {
			t.Errorf("%s: %v", in, err)
		}
	}
}

func TestLimitsReportTheCount(t *testing.T) {
	c := compiled(t)
	for in, want := range map[string]string{
		`{"to":["a"],"body":"abcdefg"}`:   "7 characters, more than 5",
		`{"to":["a","b","c"],"body":"x"}`: "3 items, more than 2",
	} {
		if _, err := c.Parse([]byte(in), limit); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", in, err)
		}
	}
	if _, err := c.Parse([]byte(full), 10); err == nil || !strings.Contains(err.Error(), "limit of 10") {
		t.Errorf("size: %v", err)
	}
}

func TestValue(t *testing.T) {
	v, err := compiled(t).Parse([]byte(full), limit)
	if err != nil {
		t.Fatal(err)
	}
	if s, ok := v.Get("body").Text(); !ok || s != "héllo" {
		t.Error("body", s)
	}
	if n, ok := v.Get("number").Int(); !ok || n != 100 {
		t.Error("number", n)
	}
	if b, ok := v.Get("draft").Bool(); !ok || b {
		t.Error("draft", b)
	}
	if l := v.Get("to").Items(); len(l) != 1 {
		t.Error("to", l)
	}
	if s, _ := v.Get("meta").Get("id").Text(); s != "x" {
		t.Error("meta.id", s)
	}
	absent := v.Get("nope").Get("deeper")
	if _, ok := absent.Text(); ok || absent.Present() || absent.Items() != nil || !v.Present() {
		t.Error("absent value")
	}
}

// What a tool is given cannot be changed by the caller afterwards.
func TestValueIsACopy(t *testing.T) {
	tree := map[string]any{"to": []any{"a"}, "body": "x", "meta": map[string]any{"id": "x"}}
	v, err := compiled(t).Validate(tree)
	if err != nil {
		t.Fatal(err)
	}
	tree["to"].([]any)[0] = "evil"
	tree["meta"].(map[string]any)["id"] = "evil"
	if s, _ := v.Get("to").Items()[0].Text(); s != "a" {
		t.Error("list changed", s)
	}
	if s, _ := v.Get("meta").Get("id").Text(); s != "x" {
		t.Error("object changed", s)
	}
}

func TestCompiledIsACopy(t *testing.T) {
	s := mail()
	c, err := Compile(s)
	if err != nil {
		t.Fatal(err)
	}
	*s.Properties["body"].MaxLength = 1000
	s.Properties["evil"] = &Schema{Type: String}
	s.Required[0] = "evil"
	s.Properties["state"].Enum[0] = "merged"
	if _, err := c.Parse([]byte(`{"to":["a"],"body":"abcdef"}`), limit); err == nil {
		t.Error("the bound was loosened after compiling")
	}
	if _, err := c.Parse([]byte(`{"to":["a"],"body":"x","evil":"1"}`), limit); err == nil {
		t.Error("a property was added after compiling")
	}
	if _, err := c.Parse([]byte(`{"to":["a"],"body":"x","state":"open"}`), limit); err != nil {
		t.Error(err)
	}
}

func TestCompileRefuses(t *testing.T) {
	obj := func(p *Schema) Schema { return Schema{Type: Object, Properties: map[string]*Schema{"a": p}} }
	cycle := &Schema{Type: Array}
	cycle.Items = cycle
	cases := map[string]Schema{
		"root is not an object":     {Type: String},
		"no type":                   obj(&Schema{}),
		"number":                    obj(&Schema{Type: "number"}),
		"nil property":              obj(nil),
		"length on an integer":      obj(&Schema{Type: Integer, MaxLength: new(1)}),
		"minimum length on a list":  obj(&Schema{Type: Array, Items: &Schema{Type: String}, MinLength: new(1)}),
		"maximum on a string":       obj(&Schema{Type: String, Maximum: new(int64(1))}),
		"minimum on a boolean":      obj(&Schema{Type: Boolean, Minimum: new(int64(1))}),
		"pattern on an integer":     obj(&Schema{Type: Integer, Pattern: "1"}),
		"items on a string":         obj(&Schema{Type: String, Items: &Schema{Type: String}}),
		"item bound on a string":    obj(&Schema{Type: String, MaxItems: new(1)}),
		"required on a string":      obj(&Schema{Type: String, Required: []string{"a"}}),
		"properties on a list":      obj(&Schema{Type: Array, Items: &Schema{Type: String}, Properties: map[string]*Schema{}}),
		"enum on a boolean":         obj(&Schema{Type: Boolean, Enum: []any{true}}),
		"empty enum":                obj(&Schema{Type: String, Enum: []any{}}),
		"enum of another type":      obj(&Schema{Type: String, Enum: []any{int64(1)}}),
		"enum int":                  obj(&Schema{Type: Integer, Enum: []any{1}}),
		"list without items":        obj(&Schema{Type: Array}),
		"negative length":           obj(&Schema{Type: String, MinLength: new(-1)}),
		"negative maximum length":   obj(&Schema{Type: String, MaxLength: new(-1)}),
		"lengths crossed":           obj(&Schema{Type: String, MinLength: new(2), MaxLength: new(1)}),
		"items crossed":             obj(&Schema{Type: Array, Items: &Schema{Type: String}, MinItems: new(2), MaxItems: new(1)}),
		"range crossed":             obj(&Schema{Type: Integer, Minimum: new(int64(2)), Maximum: new(int64(1))}),
		"bad pattern":               obj(&Schema{Type: String, Pattern: "("}),
		"pattern that escapes":      obj(&Schema{Type: String, Pattern: `a)|(?:b`}),
		"required but undeclared":   {Type: Object, Required: []string{"a"}},
		"required twice":            {Type: Object, Properties: map[string]*Schema{"a": {Type: String}}, Required: []string{"a", "a"}},
		"bad name":                  {Type: Object, Properties: map[string]*Schema{"a b": {Type: String}}},
		"names differing by case":   {Type: Object, Properties: map[string]*Schema{"a": {Type: String}, "A": {Type: String}}},
		"contains itself":           obj(cycle),
		"description with controls": obj(&Schema{Type: String, Description: "a\x1b"}),
	}
	for name, s := range cases {
		if _, err := Compile(s); err == nil {
			t.Errorf("%s: compiled", name)
		}
	}
}

// Everything in the published schema is read by the model.
func TestPublishedTextHidesNothing(t *testing.T) {
	for name, hidden := range map[string]string{
		"U+FE0F": "a\ufe0f", "U+E0100": "a\U000e0100", "U+3164": "a\u3164", "U+2800": "a\u2800", "invalid UTF-8": "a\xff",
	} {
		for where, p := range map[string]*Schema{
			"description": {Type: String, Description: hidden},
			"enum":        {Type: String, Enum: []any{hidden}},
			"pattern":     {Type: String, Pattern: hidden},
		} {
			if _, err := Compile(Schema{Type: Object, Properties: map[string]*Schema{"a": p}}); err == nil {
				t.Errorf("%s in a %s compiled", name, where)
			}
		}
		if _, err := Compile(Schema{Type: Object, Description: hidden}); err == nil {
			t.Errorf("%s in the root description compiled", name)
		}
	}
}

func TestPublishedSchema(t *testing.T) {
	c, err := Compile(Schema{Type: Object, Required: []string{"b", "a"}, Properties: map[string]*Schema{
		"a": {Type: String, Description: "the a", Pattern: "x+", MinLength: new(1), MaxLength: new(3)},
		"b": {Type: Array, Items: &Schema{Type: Integer, Minimum: new(int64(0)), Maximum: new(int64(9))}, MinItems: new(1), MaxItems: new(2)},
		"c": {Type: String, Enum: []any{"y"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	want := `{"additionalProperties":false,"properties":{` +
		`"a":{"description":"the a","maxLength":3,"minLength":1,"pattern":"^(?:x+)$","type":"string"},` +
		`"b":{"items":{"maximum":9,"minimum":0,"type":"integer"},"maxItems":2,"minItems":1,"type":"array"},` +
		`"c":{"enum":["y"],"type":"string"}},"required":["b","a"],"type":"object"}`
	if string(got) != want {
		t.Fatalf("got %s", got)
	}
}

func FuzzArguments(f *testing.F) {
	f.Add([]byte(full))
	f.Add([]byte(`{"to":["a"],"body":"x","BODY":1}`))
	c := compiled(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		v, err := c.Parse(data, limit)
		if err != nil {
			return
		}
		body, ok := v.Get("body").Text()
		if !ok || body == "" || len([]rune(body)) > 5 {
			t.Fatalf("body %q out of bounds: %s", body, data)
		}
		if n := len(v.Get("to").Items()); n < 1 || n > 2 {
			t.Fatalf("to has %d: %s", n, data)
		}
		if n, ok := v.Get("number").Int(); ok && (n < 1 || n > 100) {
			t.Fatalf("number %d: %s", n, data)
		}
		if repo, ok := v.Get("repo").Text(); ok && strings.Count(repo, "/") != 1 {
			t.Fatalf("repo %q: %s", repo, data)
		}
	})
}
