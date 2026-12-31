package connector

import (
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/model"
)

func TestConnectionCheck(t *testing.T) {
	if err := conn().Check(); err != nil {
		t.Fatal(err)
	}
	user := conn()
	user.Mode, user.User, user.Agents = ModeUser, "support@acme.example", []string{"support-agent"}
	if err := user.Check(); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*Connection){
		"name":                   func(c *Connection) { c.Name = "A" },
		"reserved name":          func(c *Connection) { c.Name = "whimsey" },
		"version":                func(c *Connection) { c.Version = "" },
		"connector":              func(c *Connection) { c.Connector = "" },
		"credential":             func(c *Connection) { c.Credential = "a b" },
		"mode":                   func(c *Connection) { c.Mode = "" },
		"no user":                func(c *Connection) { c.User = "" },
		"long user":              func(c *Connection) { c.User = strings.Repeat("a", 255) },
		"no agents":              func(c *Connection) { c.Agents = nil },
		"a call for a bad agent": func(c *Connection) { c.Agent = "a\nb" },
		"bad agent":              func(c *Connection) { c.Agents = []string{"*"} },
	}
	for name, change := range cases {
		c := user
		change(&c)
		if err := c.Check(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestAllows(t *testing.T) {
	c := conn()
	if !c.Allows("any") {
		t.Error("a shared connection with no list serves every agent")
	}
	c.Agents = []string{"a"}
	if c.Allows("b") || !c.Allows("a") {
		t.Error("a list on a shared connection still restricts it")
	}
	c.Mode, c.Agents = ModeUser, nil
	if c.Allows("a") {
		t.Error("a user connection with no list serves nobody")
	}
	c.Mode, c.Agents = "other", []string{"a"}
	if c.Allows("a") {
		t.Error("an unknown mode serves nobody")
	}
}

// An operator who empties the list must not thereby open the connection to all.
func TestEmptyAgentList(t *testing.T) {
	c := conn()
	c.Agents = []string{}
	if c.Allows("any") {
		t.Error("an empty list allows every agent")
	}
	if err := c.Check(); err == nil || !strings.Contains(err.Error(), "agents is empty; remove the key to serve every agent") {
		t.Errorf("Check: %v", err)
	}
	data, err := os.ReadFile("../../docs/architecture/formats/connection.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Properties struct {
			Agents struct {
				MinItems int `json:"minItems"`
			} `json:"agents"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(data, &doc); err != nil || doc.Properties.Agents.MinItems != 1 {
		t.Errorf("the schema must refuse an empty list too: %v %+v", err, doc)
	}
}

// Every bound is refused unless the connector says it enforces it.
func TestBoundsOnly(t *testing.T) {
	fields := reflect.TypeFor[Bounds]()
	for i := range fields.NumField() {
		var b Bounds
		f := reflect.ValueOf(&b).Elem().Field(i)
		switch f.Kind() {
		case reflect.Slice:
			f.Set(reflect.MakeSlice(f.Type(), 0, 0))
		case reflect.Map:
			f.Set(reflect.MakeMap(f.Type()))
		case reflect.Bool:
			f.SetBool(true)
		case reflect.Int:
			f.SetInt(1)
		case reflect.Pointer:
			f.Set(reflect.New(f.Type().Elem()))
		default:
			t.Fatalf("%s: teach the test this kind", fields.Field(i).Name)
		}
		name := fields.Field(i).Tag.Get("toml")
		if err := b.Only(); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
		if err := b.Only(name); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := (Bounds{}).Only(); err != nil {
		t.Error(err)
	}
}

// The structs carry exactly the keys of the connection schema.
func TestConnectionMatchesTheSchema(t *testing.T) {
	data, err := os.ReadFile("../../docs/architecture/formats/connection.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	keys := func(path ...string) []string {
		node := doc
		for _, p := range path {
			node = node[p].(map[string]any)
		}
		var out []string
		for k := range node["properties"].(map[string]any) {
			out = append(out, k)
		}
		slices.Sort(out)
		return out
	}
	tags := func(t reflect.Type) []string {
		var out []string
		for i := range t.NumField() {
			if tag := t.Field(i).Tag.Get("toml"); tag != "-" {
				out = append(out, tag)
			}
		}
		slices.Sort(out)
		return out
	}
	for name, c := range map[string]struct {
		got  reflect.Type
		want []string
	}{
		"connection": {reflect.TypeFor[Connection](), keys()},
		"bounds":     {reflect.TypeFor[Bounds](), keys("$defs", "bounds")},
		"operation":  {reflect.TypeFor[Operation](), keys("$defs", "operation")},
		"limit":      {reflect.TypeFor[Limit](), keys("$defs", "operation", "properties", "limits", "additionalProperties")},
		"auth":       {reflect.TypeFor[Auth](), keys("properties", "auth")},
		"selftest":   {reflect.TypeFor[Selftest](), keys("properties", "selftest")},
		"lease":      {reflect.TypeFor[Lease](), keys("properties", "lease")},
		"grant":      {reflect.TypeFor[Grant](), keys("$defs", "grant")},
	} {
		if got := tags(c.got); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, schema has %v", name, got, c.want)
		}
	}
}

// The effect fields written down for each tool must be ones AgentShield shows.
func TestDocumentedEffectFields(t *testing.T) {
	data, err := os.ReadFile("../../docs/architecture/connectors.md")
	if err != nil {
		t.Fatal(err)
	}
	column, found := -1, 0
	for line := range strings.Lines(string(data)) {
		cells := strings.Split(line, "|")
		if len(cells) < 3 {
			column = -1
			continue
		}
		if i := slices.IndexFunc(cells, func(c string) bool { return strings.TrimSpace(c) == "Effect fields" }); i >= 0 {
			column = i
			continue
		}
		if column < 0 || strings.HasPrefix(line, "|---") {
			continue
		}
		for _, f := range strings.Split(cells[column], ",") {
			key, _, _ := strings.Cut(strings.TrimSpace(f), " ")
			if key == "—" {
				continue
			}
			found++
			if !model.ValidKey(key) {
				t.Errorf("%s: %q cannot be an effect key", strings.TrimSpace(cells[1]), key)
			}
		}
	}
	if found < 40 {
		t.Fatalf("only %d fields were read from connectors.md", found)
	}
}

// The keys that name a directory, a mailbox or a site are checked in their form
// before any connector sees them.
func TestTheKeysOfASiteAreChecked(t *testing.T) {
	const id = "abcdef01-abcd-4bcd-8bcd-abcdef012345"
	c := conn()
	c.Tenant, c.CloudID, c.Mailbox = id, id, "support@acme.example"
	if err := c.Check(); err != nil {
		t.Fatal(err)
	}
	if !c.NamesASite() || conn().NamesASite() {
		t.Error("NamesASite")
	}
	for _, only := range []Connection{{Tenant: id}, {Mailbox: "a@b.example"}, {CloudID: id}} {
		if !only.NamesASite() {
			t.Errorf("%+v names no site", only)
		}
	}
	// A capital in any one group is refused.
	parts := strings.Split(id, "-")
	for i := range parts {
		loud := slices.Clone(parts)
		loud[i] = strings.ToUpper(loud[i])
		c := conn()
		c.Tenant = strings.Join(loud, "-")
		if err := c.Check(); err == nil {
			t.Errorf("a capital in group %d accepted", i)
		}
	}
	for name, change := range map[string]func(*Connection){
		"a tenant in capitals":    func(c *Connection) { c.Tenant = strings.ToUpper(id) },
		"a short tenant":          func(c *Connection) { c.Tenant = id[1:] },
		"a tenant with a suffix":  func(c *Connection) { c.Tenant = id + "0" },
		"a tenant that is a name": func(c *Connection) { c.Tenant = "common" },
		"a tenant with a line":    func(c *Connection) { c.Tenant = id + "\n" },
		"a cloud ID in capitals":  func(c *Connection) { c.CloudID = strings.ToUpper(id) },
		"a cloud ID with spaces":  func(c *Connection) { c.CloudID = " " + id },
		"a long mailbox":          func(c *Connection) { c.Mailbox = strings.Repeat("a", 255) },
	} {
		c := conn()
		change(&c)
		if err := c.Check(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// A grant cannot reach past the connection's own list of agents, even in a
// connection that was never checked.
func TestAGrantIsForAnAdmittedAgent(t *testing.T) {
	c := Connection{Connector: "github", Mode: ModeShared, Agents: []string{"fix-bot"},
		Lease: &Lease{Grants: []Grant{{Name: "g", Agents: []string{"fix-bot", "other-bot"}}}}}
	if _, ok := c.GrantFor("g", "fix-bot"); !ok || !c.Lends("fix-bot") {
		t.Error("the admitted agent gets no grant")
	}
	if _, ok := c.GrantFor("g", "other-bot"); ok || c.Lends("other-bot") {
		t.Error("an agent the connection does not admit gets a grant")
	}
}
