package connector

import (
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/schema"
)

type tool struct{ info Info }

func (t tool) Info() Info { return t.info }
func (t tool) Render(schema.Value, Connection) (model.Effect, error) {
	return model.Effect{}, nil
}
func (tool) Check(model.Effect, Connection) error      { return nil }
func (tool) Build(model.Effect) (model.Request, error) { return model.Request{}, nil }
func (tool) Filter(model.Response) (Result, error)     { return Result{}, nil }

type fake struct {
	name    string
	version int
	tools   []Tool
}

func (f fake) Name() string                     { return f.name }
func (f fake) Version() int                     { return f.version }
func (f fake) Tools(Connection) ([]Tool, error) { return f.tools, nil }

func args(t *testing.T) *schema.Compiled {
	t.Helper()
	c, err := schema.Compile(schema.Schema{Type: schema.Object})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func info(t *testing.T, name string, risk model.Risk) Info {
	return Info{Name: name, Version: 1, Risk: risk, Description: "does " + name, Args: args(t),
		EffectKeys: []string{"to", "body", "size"}, ContentKeys: []string{"body"}}
}

func conn() Connection {
	return Connection{Name: "git-hub", Version: "0123456789abcdef", Connector: "fake", Credential: "key", Mode: ModeShared}
}

func registry(t *testing.T, tools ...Tool) *Registry {
	t.Helper()
	r, err := NewRegistry(fake{name: "fake", version: 1, tools: tools})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// AgentShield hides a value under a secret-like name and then refuses the
// approval, so no tool may declare one.
func TestNoSecretNamedKeys(t *testing.T) {
	for _, key := range []string{"page_token", "api_key", "session", "Password", "private"} {
		i := info(t, "search", model.RiskRead)
		i.EffectKeys = []string{"to", key}
		i.ContentKeys = nil
		if _, err := registry(t, tool{i}).Tools(conn()); err == nil {
			t.Errorf("declared key %q accepted", key)
		}
		e := model.Effect{Tool: "search", ToolVersion: 1, Risk: model.RiskRead,
			Fields: map[string]any{"to": []any{map[string]any{key: "x"}}}}
		if err := CheckEffect(i, e); err == nil {
			t.Errorf("effect with nested key %q accepted", key)
		}
	}
}

func TestInfoRefusals(t *testing.T) {
	cases := map[string]func(*Info){
		"name":                 func(i *Info) { i.Name = "Send" },
		"version":              func(i *Info) { i.Version = 0 },
		"risk":                 func(i *Info) { i.Risk = "" },
		"no description":       func(i *Info) { i.Description = "" },
		"hidden description":   func(i *Info) { i.Description = "a\x1b[2J" },
		"no schema":            func(i *Info) { i.Args = nil },
		"reserved key":         func(i *Info) { i.EffectKeys = []string{"risk"} },
		"reserved key by case": func(i *Info) { i.EffectKeys = []string{"Tool"}; i.ContentKeys = nil },
		"key twice":            func(i *Info) { i.EffectKeys = []string{"body", "body"} },
		"content not declared": func(i *Info) { i.ContentKeys = []string{"subject"} },
		"negative result size": func(i *Info) { i.MaxResult = -1 },
		"result over the cap":  func(i *Info) { i.MaxResult = DefaultMaxResult + 1 },
	}
	for name, change := range cases {
		i := info(t, "send", model.RiskWrite)
		change(&i)
		if err := CheckInfo(i); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	i := info(t, "send", model.RiskWrite)
	if err := CheckInfo(i); err != nil {
		t.Fatal(err)
	}
	if i.ResultLimit() != DefaultMaxResult || i.TrustedResult || i.Verified {
		t.Error("the defaults must be the careful ones")
	}
	i.MaxResult = 10
	if i.ResultLimit() != 10 {
		t.Error("limit")
	}
}

// A description is read by the model and by the approver.
func TestDescriptionHidesNothing(t *testing.T) {
	for name, d := range map[string]string{
		"U+FE0F": "send\ufe0f", "U+E0100": "send\U000e0100", "U+3164": "send \u3164", "U+2800": "send \u2800",
		"invalid UTF-8": "send\xff", "newline": "send\nmail",
	} {
		i := info(t, "send", model.RiskWrite)
		i.Description = d
		if err := CheckInfo(i); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestEffectMustMatchItsTool(t *testing.T) {
	i := info(t, "send", model.RiskIrreversible)
	good := func() model.Effect {
		return model.Effect{Tool: "send", ToolVersion: 1, Risk: model.RiskIrreversible,
			Fields: map[string]any{"to": []any{"a"}, "body": "hello", "size": int64(5)}}
	}
	if err := CheckEffect(i, good()); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*model.Effect){
		"another tool":     func(e *model.Effect) { e.Tool = "other" },
		"another version":  func(e *model.Effect) { e.ToolVersion = 2 },
		"lower risk":       func(e *model.Effect) { e.Risk = model.RiskRead },
		"undeclared key":   func(e *model.Effect) { e.Fields["bcc"] = []any{} },
		"undeclared below": func(e *model.Effect) { e.Fields["to"] = []any{map[string]any{"bcc": "x"}} },
		"float":            func(e *model.Effect) { e.Fields["size"] = 1.5 },
	}
	for name, change := range cases {
		e := good()
		change(&e)
		if err := CheckEffect(i, e); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestRegistry(t *testing.T) {
	read, del := tool{info(t, "read", model.RiskRead)}, tool{info(t, "delete", model.RiskIrreversible)}
	r := registry(t, read, del)
	c := conn()
	c.Unattended = []string{"delete"}
	got, err := r.Tools(c)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got["read"] == nil || got["delete"] == nil {
		t.Fatalf("tools %v", got)
	}
	for name, change := range map[string]func(*Connection){
		"unknown connector":           func(c *Connection) { c.Connector = "other" },
		"unattended tool that is not": func(c *Connection) { c.Unattended = []string{"drop"} },
		"unattended read":             func(c *Connection) { c.Unattended = []string{"read"} },
		"bad connection":              func(c *Connection) { c.Name = "whimsey" },
	} {
		c := conn()
		change(&c)
		if _, err := r.Tools(c); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := registry(t, read, read).Tools(conn()); err == nil {
		t.Error("two tools of one name accepted")
	}
	if _, err := registry(t, nil).Tools(conn()); err == nil {
		t.Error("a nil tool accepted")
	}
	for name, list := range map[string][]Connector{
		"nil":        {nil},
		"bad name":   {fake{name: "Git Hub", version: 1}},
		"no version": {fake{name: "a"}},
		"twice":      {fake{name: "a", version: 1}, fake{name: "a", version: 2}},
	} {
		if _, err := NewRegistry(list...); err == nil {
			t.Errorf("%s registered", name)
		}
	}
}

func TestOutboundTextPlain(t *testing.T) {
	hidden := []rune{0, '\b', 0x0b, '\r', 0x1b, 0x7f, 0x85, 0x9b, 0xad, 0x34f, 0x61c, 0x115f, 0x180e, 0x200b, 0x200c, 0x200d,
		0x200e, 0x200f, 0x2028, 0x2029, 0x202a, 0x202d, 0x202e, 0x2060, 0x2064, 0x2066, 0x2069, 0x2800, 0x3164,
		0x1d159, 0xe000, 0xfe0f, 0xfeff, 0xffa0, 0xfff9, 0xe0001, 0xe0041, 0xe0100}
	for _, r := range hidden {
		in := "pay " + string(r) + "now"
		for name, check := range map[string]func(string) error{"text": CheckText, "line": CheckLine} {
			if err := check(in); err == nil {
				t.Errorf("%s accepts %U", name, r)
			}
		}
	}
	if err := CheckText("bad\xffbyte"); err == nil {
		t.Error("invalid UTF-8 accepted")
	}
	// Spaces and letters of other scripts are visible and stay.
	visible := "Héllo,  wörld 　 界 שלום 😀 <b> & \\"
	if err := CheckText(visible + "\n\tsecond line"); err != nil {
		t.Error(err)
	}
	if err := CheckLine(visible); err != nil {
		t.Error(err)
	}
	for _, in := range []string{"Subject\nBcc: a@b", "a\tb"} {
		if CheckLine(in) == nil {
			t.Errorf("CheckLine accepts %q", in)
		}
	}
	err := CheckText("ab‮cd")
	if err == nil || !strings.Contains(err.Error(), "U+202E at character 3") || strings.Contains(err.Error(), "ab") {
		t.Errorf("the message must name the character and its place, and quote nothing: %v", err)
	}
}

// The result fields are all an agent ever sees, so the list must read one way.
func TestResultFieldsReadOneWay(t *testing.T) {
	check := func(fields ...string) error {
		i := info(t, "read_one", model.RiskRead)
		i.ResultFields = fields
		return CheckInfo(i)
	}
	for _, good := range [][]string{
		nil, {}, {"id"}, {"id", "title", "customer.name", "customer.id", "labels"},
	} {
		if err := check(good...); err != nil {
			t.Errorf("%q: %v", good, err)
		}
	}
	for _, bad := range [][]string{
		{""}, {"."}, {"a."}, {".a"}, {"a..b"}, {"id", "id"}, {"id", "ID"}, {"a.b", "A.c"}, {"a", "a.b"}, {"a.b", "a"},
		{"a\nb"}, {"password"}, {"user.api_key"},
	} {
		if check(bad...) == nil {
			t.Errorf("%q: allowed", bad)
		}
	}
}

// A field that is cut has to be shown, and so does the count of what was cut.
func TestALengthForAFieldNeedsTheFieldAndTheCount(t *testing.T) {
	check := func(fields []string, longest map[string]int) error {
		i := info(t, "read_one", model.RiskRead)
		i.ResultFields, i.Longest = fields, longest
		return CheckInfo(i)
	}
	if err := check([]string{"a.b", "cut"}, map[string]int{"a.b": 1}); err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{
		"a field not listed": check([]string{"a.b", "cut"}, map[string]int{"a.c": 1}),
		"no length":          check([]string{"a", "cut"}, map[string]int{"a": 0}),
		"no count":           check([]string{"a"}, map[string]int{"a": 1}),
		"the count itself":   check([]string{"cut"}, map[string]int{"cut": 1}),
	} {
		if err == nil {
			t.Errorf("%s: allowed", name)
		}
	}
}
