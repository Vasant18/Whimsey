package model

import (
	"encoding/json"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/strictjson"
)

func goodContext() Context {
	return Context{Connection: "gmail-support", ConnectionVersion: "9c1f04d2a7b35e60", Floor: FloorAsk, Tainted: true}
}

func goodEffect() Effect {
	return Effect{Tool: "send_message", ToolVersion: 1, Risk: RiskWrite, External: true, Fields: map[string]any{
		"to": []any{"pat@customer.example"}, "cc": []any{}, "subject": "Your refund", "external_recipients": int64(1),
	}}
}

func TestCallTreeBytes(t *testing.T) {
	got, err := CallTree(goodContext(), goodEffect())
	if err != nil {
		t.Fatal(err)
	}
	want := `{"ctx":{"connection":"gmail-support","connection_version":"9c1f04d2a7b35e60","floor":"ask","tainted":true},` +
		`"effect":{"cc":[],"external":true,"external_recipients":1,"risk":"write","subject":"Your refund",` +
		`"to":["pat@customer.example"],"tool":"send_message","tool_version":1}}`
	if string(got) != want {
		t.Fatalf("got %s", got)
	}
}

// The required keys are those of the tree schema.
func TestCallTreeMatchesTheSchema(t *testing.T) {
	var s struct {
		Properties map[string]struct {
			Required []string `json:"required"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(readDoc(t, "formats/tree.schema.json"), &s); err != nil {
		t.Fatal(err)
	}
	data, err := CallTree(goodContext(), Effect{Tool: "list_channels", ToolVersion: 1, Risk: RiskRead})
	if err != nil {
		t.Fatal(err)
	}
	var tree map[string]map[string]any
	if err := json.Unmarshal(data, &tree); err != nil {
		t.Fatal(err)
	}
	for part, spec := range s.Properties {
		if len(tree[part]) != len(spec.Required) {
			t.Errorf("%s: %v", part, tree[part])
		}
		for _, k := range spec.Required {
			if _, ok := tree[part][k]; !ok {
				t.Errorf("%s: %s is missing", part, k)
			}
		}
	}
}

func TestEffectRefusals(t *testing.T) {
	cases := map[string]func(*Effect){
		"tool name":          func(e *Effect) { e.Tool = "Send" },
		"no version":         func(e *Effect) { e.ToolVersion = 0 },
		"risk":               func(e *Effect) { e.Risk = "harmless" },
		"sets risk":          func(e *Effect) { e.Fields["risk"] = "read" },
		"sets external":      func(e *Effect) { e.Fields["external"] = false },
		"sets tool":          func(e *Effect) { e.Fields["Tool"] = "other" },
		"sets tool version":  func(e *Effect) { e.Fields["TOOL_VERSION"] = int64(9) },
		"float":              func(e *Effect) { e.Fields["n"] = 1.5 },
		"int":                func(e *Effect) { e.Fields["n"] = 1 },
		"string slice":       func(e *Effect) { e.Fields["to"] = []string{"a"} },
		"nil":                func(e *Effect) { e.Fields["n"] = nil },
		"nil list":           func(e *Effect) { e.Fields["to"] = []any(nil) },
		"nil object":         func(e *Effect) { e.Fields["to"] = map[string]any(nil) },
		"token key":          func(e *Effect) { e.Fields["page_token"] = "x" },
		"nested secret key":  func(e *Effect) { e.Fields["body"] = []any{map[string]any{"ApiKey": "x"}} },
		"key with a newline": func(e *Effect) { e.Fields["a\nb"] = "x" },
		"key not ASCII":      func(e *Effect) { e.Fields["é"] = "x" },
		"empty key":          func(e *Effect) { e.Fields[""] = "x" },
		"long key":           func(e *Effect) { e.Fields[strings.Repeat("k", 129)] = "x" },
		"bad UTF-8":          func(e *Effect) { e.Fields["body"] = "\xff" },
		"case variant keys":  func(e *Effect) { e.Fields["Subject"] = "other" },
		"contains itself":    func(e *Effect) { m := map[string]any{}; m["a"] = m; e.Fields["a"] = m },
		"too large":          func(e *Effect) { e.Fields["body"] = strings.Repeat("a", MaxTreeBytes) },
	}
	for name, change := range cases {
		e := goodEffect()
		change(&e)
		if out, err := CallTree(goodContext(), e); err == nil {
			t.Errorf("%s: wrote %d bytes", name, len(out))
		}
	}
	for name, change := range map[string]func(*Context){
		"connection": func(c *Context) { c.Connection = "Gmail" },
		"version":    func(c *Context) { c.ConnectionVersion = "1" },
		"floor":      func(c *Context) { c.Floor = "" },
	} {
		c := goodContext()
		change(&c)
		if _, err := CallTree(c, goodEffect()); err == nil {
			t.Errorf("context %s accepted", name)
		}
	}
	c := goodContext()
	c.Connection = ReservedConnection
	if _, err := CallTree(c, goodEffect()); err != nil {
		t.Errorf("Whimsey's own connection: %v", err)
	}
}

func TestSecretNamedIsAgentShieldsPattern(t *testing.T) {
	for _, k := range []string{"secret", "page_token", "Password", "credentials", "Authorization", "apikey", "api_key", "API-KEY", "private_note", "cookie", "session_id"} {
		if !SecretNamed(k) || ValidKey(k) {
			t.Errorf("%q allowed", k)
		}
	}
	for _, k := range []string{"body", "page_cursor", "recipient_fingerprint", "api", "key", "author"} {
		if SecretNamed(k) {
			t.Errorf("%q refused", k)
		}
	}
}

func randomField(r *rand.Rand, depth int) any {
	n := 5
	if depth > 3 {
		n = 3
	}
	words := []string{"", "a", "<b>&\u2028", "é 😀", "\n\t\"\\"}
	switch r.IntN(n) {
	case 0:
		return words[r.IntN(len(words))]
	case 1:
		return int64(r.Uint64())
	case 2:
		return r.IntN(2) == 0
	case 3:
		l := []any{}
		for range r.IntN(4) {
			l = append(l, randomField(r, depth+1))
		}
		return l
	}
	m := map[string]any{}
	for range r.IntN(4) {
		m[string(rune('a'+r.IntN(20)))] = randomField(r, depth+1)
	}
	return m
}

// A held call is built again from its stored bytes: the context and effect
// that come back must be the ones that went in.
func TestCallTreeRoundTrip(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	for i := range 2000 {
		ctx := goodContext()
		ctx.Tainted = r.IntN(2) == 0
		e := Effect{Tool: "do_it", ToolVersion: 1 + r.IntN(3), Risk: RiskIrreversible, External: r.IntN(2) == 0, Fields: map[string]any{}}
		for range r.IntN(5) {
			e.Fields["f"+string(rune('a'+r.IntN(20)))] = randomField(r, 0)
		}
		data, err := CallTree(ctx, e)
		if err != nil {
			t.Fatalf("%d: %v", i, err)
		}
		gotCtx, gotEffect, err := ParseCallTree(data)
		if err != nil {
			t.Fatalf("%d: %v: %s", i, err, data)
		}
		if gotCtx != ctx || !reflect.DeepEqual(gotEffect, e) {
			t.Fatalf("%d: %+v %+v", i, gotCtx, gotEffect)
		}
	}
}

func TestParseCallTreeRefusesOtherBytes(t *testing.T) {
	good, err := CallTree(goodContext(), goodEffect())
	if err != nil {
		t.Fatal(err)
	}
	s := string(good)
	cases := map[string]string{
		"not JSON":          "x",
		"spaced":            strings.Replace(s, ",", ", ", 1),
		"extra root key":    strings.Replace(s, `{"ctx"`, `{"a":1,"ctx"`, 1),
		"extra ctx key":     strings.Replace(s, `"ctx":{`, `"ctx":{"a":1,`, 1),
		"no tainted":        strings.Replace(s, `,"tainted":true`, ``, 1),
		"tainted as string": strings.Replace(s, `"tainted":true`, `"tainted":"true"`, 1),
		"no external":       strings.Replace(s, `"external":true,`, ``, 1),
		"version as string": strings.Replace(s, `"tool_version":1`, `"tool_version":"1"`, 1),
		"duplicate key":     strings.Replace(s, `"subject":`, `"subject":"a","subject":`, 1),
		"unknown floor":     strings.Replace(s, `"floor":"ask"`, `"floor":"no"`, 1),
		"secret key":        strings.Replace(s, `"subject"`, `"session"`, 1),
		"no effect":         `{"ctx":{},"effect":null}`,
		"list":              `[]`,
	}
	for name, in := range cases {
		if in == s {
			t.Fatalf("%s: the case changes nothing", name)
		}
		c, e, err := ParseCallTree([]byte(in))
		if err == nil || c != (Context{}) || e.Tool != "" {
			t.Errorf("%s: %v", name, err)
		}
	}
	if strictjson.Hash(good) == "" {
		t.Fatal("no hash")
	}
}

func FuzzParseCallTree(f *testing.F) {
	good, _ := CallTree(goodContext(), goodEffect())
	f.Add(good)
	f.Fuzz(func(t *testing.T, data []byte) {
		c, e, err := ParseCallTree(data)
		if err != nil {
			return
		}
		again, err := CallTree(c, e)
		if err != nil || string(again) != string(data) {
			t.Fatalf("%q reads as something else", data)
		}
	})
}

func TestAnAnswersNumberIsNeverPartOfACall(t *testing.T) {
	for _, v := range []any{strictjson.Number("1.5"), strictjson.Overlong{}, 1.5} {
		for _, fields := range []map[string]any{{"a": v}, {"a": []any{v}}, {"a": map[string]any{"b": v}}} {
			e := Effect{Tool: "t", ToolVersion: 1, Risk: RiskRead, Fields: fields}
			if _, err := CallTree(Context{Connection: "c", ConnectionVersion: "0123456789abcdef", Floor: FloorNone}, e); err == nil {
				t.Errorf("%#v is part of a call", v)
			}
		}
	}
}
