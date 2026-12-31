package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/broker"
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/connector/github"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/schema"
	"github.com/Vasant18/whimsey/internal/testkit/recovery"
	"github.com/Vasant18/whimsey/policy"
)

const good = `schema = "whimsey.config/1"
data_dir = "data"
connections_dir = "connections"
listen = "127.0.0.1:18100"

[agentshield]
url = "https://shield.acme.example:8790"
plane_token_file = "plane-token"
issuer_keys = ["sha256:0000000000000000000000000000000000000000000000000000000000000000"]
`

func write(t *testing.T, dir, name, content string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDefaultsAndPaths(t *testing.T) {
	dir := t.TempDir()
	c, err := Load(write(t, dir, "whimsey.toml", good, 0o600))
	if err != nil {
		t.Fatal(err)
	}
	if c.DataDir != filepath.Join(dir, "data") || c.Plane != "whimsey" || c.TaintWindow != time.Hour ||
		c.Limits != broker.DefaultLimits || c.ShieldTimeout != 5*time.Second {
		t.Errorf("%+v", c)
	}
	c, err = Load(write(t, dir, "whimsey.toml", good+"[taint]\nwindow = \"15m\"\n[limits]\nexternal_writes_per_day = 0\n", 0o600))
	if err != nil {
		t.Fatal(err)
	}
	if c.Limits.ExternalWritesPerDay != 0 || c.Limits.CallsPerMinute != 60 || c.TaintWindow != 15*time.Minute {
		t.Errorf("%+v", c)
	}
}

func TestRefusals(t *testing.T) {
	dir := t.TempDir()
	line := func(old, new string) string { return strings.Replace(good, old, new, 1) }
	for name, content := range map[string]string{
		"not toml":                 "x = [",
		"unknown key":              "extra = 1\n" + good,
		"unknown table":            good + "[fail]\nopen = true\n",
		"key in another case":      line(`data_dir = "data"`, `Data_Dir = "data"`),
		"the same key twice cased": line(`listen = "127.0.0.1:18100"`, "listen = \"127.0.0.1:18100\"\nListen = \"127.0.0.1:1\""),
		"a float":                  good + "[limits]\nheld_total = 1.5\n",
		"a date":                   good + "[taint]\nwindow = 1979-05-27\n",
		"another schema":           line("whimsey.config/1", "whimsey.config/2"),
		"no data dir":              line(`data_dir = "data"`, ""),
		"plain on the network":     line("127.0.0.1:18100", "0.0.0.0:18100"),
		"a name to listen on":      line("127.0.0.1:18100", "localhost:18100"),
		"a short taint window":     good + "[taint]\nwindow = \"14m59s\"\n",
		"no calls":                 good + "[limits]\ncalls_per_minute = 0\n",
		"less than no writes":      good + "[limits]\nexternal_writes_per_day = -1\n",
		"no issuer key":            line(`issuer_keys = ["sha256:0000000000000000000000000000000000000000000000000000000000000000"]`, "issuer_keys = []"),
		"half of tls":              line("[agentshield]", "[tls]\ncert = \"c\"\n\n[agentshield]"),
		"an empty export table":    good + "[export]\n",
		"no recipient file":        good + "[export]\nfingerprint = \"" + strings.Repeat("a", 32) + "\"\n",
		"no fingerprint":           good + "[export]\nrecipient_file = \"x\"\n",
		"a short fingerprint":      good + "[export]\nrecipient_file = \"x\"\nfingerprint = \"abcd\"\n",
		"http public url":          "public_url = \"http://x\"\n" + good,
		"too large":                good + "#" + strings.Repeat("x", maxConfig),
	} {
		if _, err := Load(write(t, dir, "whimsey.toml", content, 0o600)); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	if _, err := Load(dir); err == nil {
		t.Error("a directory was read")
	}
}

func TestPlaneTokenIsPrivate(t *testing.T) {
	dir := t.TempDir()
	c := &Config{PlaneTokenFile: write(t, dir, "token", "abc123\n", 0o600)}
	if got, err := c.PlaneToken(); got != "abc123" || err != nil {
		t.Fatal(got, err)
	}
	if err := os.Chmod(c.PlaneTokenFile, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := c.PlaneToken(); err == nil {
		t.Error("read a file others can read")
	}
}

const gh = `schema = "whimsey.connection/1"
connector = "github"
credential = "github-app"
mode = "shared"
app_id = 123456
installation_id = 7654321

[bounds]
repos = ["acme/support"]
permissions_max = { issues = "write" }
`

// cut is a connector with a tool that cannot be undone.
type cut struct{}

func (cut) Name() string { return "openapi" }
func (cut) Version() int { return 1 }
func (cut) Tools(connector.Connection) ([]connector.Tool, error) {
	return []connector.Tool{purge{}}, nil
}

type purge struct{ connector.Tool }

func (purge) Info() connector.Info {
	args, err := schema.Compile(schema.Schema{Type: schema.Object})
	if err != nil {
		panic(err)
	}
	return connector.Info{Name: "purge", Version: 1, Risk: model.RiskIrreversible, Description: "removes all", Args: args}
}

func registry(t *testing.T) *connector.Registry {
	t.Helper()
	r, err := connector.NewRegistry(github.New(), cut{})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestConnections(t *testing.T) {
	r := registry(t)
	parse := func(content string) (broker.Link, error) {
		return ParseConnection("github", []byte(content), t.TempDir(), r)
	}
	first, err := parse(gh)
	if err != nil {
		t.Fatal(err)
	}
	// The version is of what the file says, not of how it says it.
	same, err := parse("# a comment\n" + strings.Replace(gh, "app_id = 123456", "app_id   =   123456", 1))
	if err != nil || same.Connection.Version != first.Connection.Version || len(first.Connection.Version) != 16 {
		t.Fatal(first.Connection.Version, same.Connection.Version, err)
	}
	other, err := parse(strings.Replace(gh, "acme/support", "acme/docs", 1))
	if err != nil || other.Connection.Version == first.Connection.Version {
		t.Fatal("a change of bounds kept the version", err)
	}
	if first.Connection.Agents != nil {
		t.Error("an absent agents list is not absent")
	}
	for name, content := range map[string]string{
		"empty agents":       "agents = []\n" + gh,
		"a bound in case":    strings.Replace(gh, "repos =", "Repos =", 1),
		"two spellings":      strings.Replace(gh, "repos = [\"acme/support\"]", "repos = [\"acme/support\"]\nREPOS = [\"evil/all\"]", 1),
		"unknown bound":      gh + "force = true\n",
		"bound not enforced": gh + "max_text = 10\n",
		"unknown key":        "admin = true\n" + gh,
		"version given":      "version = \"0\"\n" + gh,
		"name given":         "Name = \"x\"\n" + gh,
		"agent given":        "Agent = \"x\"\n" + gh,
		"unknown connector":  strings.Replace(gh, `"github"`, `"slack"`, 1),
		"record content":     "record_content = true\n" + gh,
		"no schema":          strings.Replace(gh, "schema = \"whimsey.connection/1\"\n", "", 1),
		"ca file missing":    "ca_file = \"nowhere.pem\"\n" + gh,
	} {
		if _, err := parse(content); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	for _, name := range []string{"whimsey", "Git Hub", "../x"} {
		if _, err := ParseConnection(name, []byte(gh), ".", r); err == nil {
			t.Errorf("%q: taken as a name", name)
		}
	}

	dir := t.TempDir()
	write(t, dir, "connections/github.toml", gh, 0o644)
	write(t, dir, "connections/readme.md", "not a connection", 0o644)
	write(t, dir, "connections/.github.toml.swp.toml", "junk", 0o644)
	c := &Config{ConnectionsDir: filepath.Join(dir, "connections")}
	links, err := c.Connections(r)
	if err != nil || !slices.Equal(SortedNames(links), []string{"github"}) {
		t.Fatal(SortedNames(links), err)
	}
	write(t, dir, "connections/broken.toml", "x", 0o644)
	if links, err := c.Connections(r); err == nil || links != nil {
		t.Error("one bad file did not stop them all")
	}
}

func TestPolicyCheck(t *testing.T) {
	r := registry(t)
	link, err := ParseConnection("github", []byte(gh), ".", r)
	if err != nil {
		t.Fatal(err)
	}
	ops := link
	ops.Connection = connector.Connection{Name: "ops", Version: "0123456789abcdef", Connector: "openapi", Credential: "k", Mode: connector.ModeShared}
	links := []broker.Link{link, ops}
	check := func(text string) ([]string, []string) {
		t.Helper()
		findings, notes, err := CheckPolicy([]byte(text), links, r)
		if err != nil {
			t.Fatal(err)
		}
		return findings, notes
	}
	findings, notes := check(policy.Shipped)
	if len(findings) != 0 || len(notes) != 3 {
		t.Errorf("the shipped policy: %q %q", findings, notes)
	}
	floor := "[[rule]]\nname = \"f\"\nwhen = 'call.args.ctx.floor == \"ask\"'\neffect = \"ask\"\n"
	role := func(allow string) string {
		return "anonymous = \"deny\"\napprovers = 2\n[[role]]\nname = \"a\"\nallow = [" + allow + "]\n" + floor
	}
	for name, c := range map[string]struct {
		text  string
		found int
	}{
		"clean":                         {role(`"github:get_*", "ops:x*", "github:comment_issue"`), 1},
		"anonymous":                     {strings.Replace(role(`"github:get_issue"`), `"deny"`, `"allow"`, 1), 1},
		"no floor rule":                 {"anonymous = \"deny\"\n", 1},
		"a narrower floor rule":         {"anonymous = \"deny\"\n" + strings.Replace(floor, `== "ask"'`, `== "ask" && false'`, 1), 1},
		"a floor rule that allows":      {"anonymous = \"deny\"\n" + strings.Replace(floor, `effect = "ask"`, `effect = "allow"`, 1), 1},
		"unknown tool":                  {role(`"github:delete_repo"`), 1},
		"irreversible allowed":          {role(`"ops:purge"`), 1},
		"irreversible allowed by glob":  {role(`"*:*"`), 2},
		"the export allowed":            {role(`"whimsey:vault_export"`), 1},
		"the export asked":              {strings.Replace(role(""), "allow = []", `ask = ["whimsey:vault_export"]`, 1), 0},
		"a tool Whimsey does not have":  {role(`"whimsey:vault_import"`), 1},
		"irreversible asked is not one": {strings.Replace(role(""), "allow = []", `ask = ["ops:purge"]`, 1), 0},
		"not a permission":              {role(`"github"`), 1},
	} {
		if name == "clean" {
			c.found = 1 // ops has no tool beginning with x
		}
		if findings, _ := check(c.text); len(findings) != c.found {
			t.Errorf("%s: %q", name, findings)
		}
	}
	if _, _, err := CheckPolicy([]byte("x = ["), links, r); err == nil {
		t.Error("not TOML")
	}
}

func TestTheExportRecipient(t *testing.T) {
	dir := t.TempDir()
	key, other := recovery.New(t), recovery.Other(t)
	write(t, dir, "glass.pub", string(key.Public), 0o600)
	load := func(file, fingerprint string) *Config {
		t.Helper()
		c, err := Load(write(t, dir, "whimsey.toml",
			good+"[export]\nrecipient_file = \""+file+"\"\nfingerprint = \""+fingerprint+"\"\n", 0o600))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	r, err := load("glass.pub", key.Fingerprint).Recipient()
	if err != nil || r.Fingerprint() != key.Fingerprint {
		t.Fatal(r, err)
	}
	for _, c := range []*Config{load("glass.pub", other.Fingerprint), load("missing.pub", key.Fingerprint)} {
		if r, err := c.Recipient(); err == nil || r != nil {
			t.Fatal("taken")
		}
	}
	c, err := Load(write(t, dir, "whimsey.toml", good, 0o600))
	if err != nil {
		t.Fatal(err)
	}
	if r, err := c.Recipient(); r != nil || err != nil {
		t.Fatal(r, err)
	}
}

const lent = gh + `
[[lease.grant]]
name = "push-fix"
agents = ["fix-bot"]
max_minutes = 30
repositories = ["acme/support"]
permissions = { issues = "write" }
`

func TestAGrantStaysWithinItsConnection(t *testing.T) {
	r := registry(t)
	parse := func(content string) (broker.Link, error) {
		return ParseConnection("github", []byte(content), t.TempDir(), r)
	}
	link, err := parse(lent)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := link.Connection.GrantFor("push-fix", "fix-bot"); !ok {
		t.Error("the listed agent gets no grant")
	}
	for _, who := range []string{"other-bot", ""} {
		if _, ok := link.Connection.GrantFor("push-fix", who); ok {
			t.Errorf("%q gets a grant", who)
		}
	}
	if same, err := parse(strings.Replace(lent, "max_minutes = 30", "max_minutes = 10", 1)); err != nil ||
		same.Connection.Version == link.Connection.Version {
		t.Fatal("a change of a grant kept the version", err)
	}
	line := func(old, new string) string {
		changed := strings.Replace(lent, old, new, 1)
		if changed == lent {
			t.Fatal("nothing changed by ", old)
		}
		return changed
	}
	grant := lent[len(gh):]
	for name, content := range map[string]string{
		"a repository outside": line(`repositories = ["acme/support"]`, `repositories = ["acme/other"]`),
		"one of two outside":   line(`repositories = ["acme/support"]`, `repositories = ["acme/support", "evil/support"]`),
		"a repository twice":   line(`repositories = ["acme/support"]`, `repositories = ["acme/support", "Acme/Support"]`),
		"a permission above":   strings.Replace(lent, `permissions_max = { issues = "write" }`, `permissions_max = { issues = "read" }`, 1),
		"contents written without a lease": strings.Replace(gh, `permissions_max = { issues = "write" }`,
			`permissions_max = { issues = "write", contents = "write" }`, 1),
		"contents above read": strings.Replace(strings.Replace(lent, `permissions = { issues = "write" }`, `permissions = { contents = "write" }`, 1),
			`permissions_max = { issues = "write" }`, `permissions_max = { issues = "write", contents = "read" }`, 1),
		"a permission not held":   line(`permissions = { issues = "write" }`, `permissions = { actions = "read" }`),
		"admin":                   line(`permissions = { issues = "write" }`, `permissions = { issues = "admin" }`),
		"61 minutes":              line("max_minutes = 30", "max_minutes = 61"),
		"no minutes":              line("max_minutes = 30", ""),
		"less than one":           line("max_minutes = 30", "max_minutes = -1"),
		"no agents":               line(`agents = ["fix-bot"]`, ""),
		"an empty list of them":   line(`agents = ["fix-bot"]`, "agents = []"),
		"an agent twice":          line(`agents = ["fix-bot"]`, `agents = ["fix-bot", "fix-bot"]`),
		"a bad agent":             line(`agents = ["fix-bot"]`, `agents = ["*"]`),
		"an agent not admitted":   "agents = [\"other-bot\"]\n" + lent,
		"no name":                 line(`name = "push-fix"`, ""),
		"a name twice":            lent + grant,
		"over the grants":         gh + strings.Repeat(grant, connector.MostGrants+1),
		"an unknown key":          lent + "all = true\n",
		"a key in another case":   line("max_minutes", "Max_minutes"),
		"a lease with no grant":   gh + "[lease]\n",
		"a lease of another kind": gh + "[lease]\ncredential = \"minter\"\n",
	} {
		if _, err := parse(content); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	// Only a github connection lends in this release.
	other := strings.Replace(lent, `connector = "github"`, `connector = "openapi"`, 1)
	c := link.Connection
	c.Connector = "openapi"
	if err := c.Check(); err == nil {
		t.Error("another connector lends")
	}
	if _, err := parse(other); err == nil {
		t.Error("another connector lends")
	}
}

func TestAGitHubGrantNamesBothBounds(t *testing.T) {
	r := registry(t)
	for name, change := range map[string][2]string{
		"no repositories":     {`repositories = ["acme/support"]`, ""},
		"empty repositories":  {`repositories = ["acme/support"]`, "repositories = []"},
		"no permissions":      {`permissions = { issues = "write" }` + "\n", ""},
		"empty permissions":   {`permissions = { issues = "write" }`, "permissions = {}"},
		"an empty table":      {`permissions = { issues = "write" }`, "[lease.grant.permissions]"},
		"an empty repository": {`repositories = ["acme/support"]`, `repositories = [""]`},
		"an empty permission": {`permissions = { issues = "write" }`, `permissions = { issues = "" }`},
	} {
		// The grant's own lines are the last of each in the file.
		at := strings.LastIndex(lent, change[0])
		if at < 0 {
			t.Fatal(name)
		}
		content := lent[:at] + change[1] + lent[at+len(change[0]):]
		if _, err := ParseConnection("github", []byte(content), t.TempDir(), r); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
}

// The permission a lease needs is one the check knows, where a grant is there.
func TestPolicyCheckKnowsALease(t *testing.T) {
	r := registry(t)
	policy := `anonymous = "deny"
[[role]]
name = "fixer"
allow = ["github:lease"]
[[rule]]
name = "floor"
when = 'call.args.ctx.floor == "ask"'
effect = "ask"
`
	for content, known := range map[string]bool{lent: true, gh: false} {
		link, err := ParseConnection("github", []byte(content), t.TempDir(), r)
		if err != nil {
			t.Fatal(err)
		}
		findings, _, err := CheckPolicy([]byte(policy), []broker.Link{link}, r)
		if err != nil || (len(findings) == 0) != known {
			t.Errorf("known %v: %v %v", known, findings, err)
		}
	}
}
