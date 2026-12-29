package connector

import (
	"errors"
	"fmt"
	"reflect"
	"slices"

	"github.com/Vasant18/whimsey/internal/model"
)

// Mode says who a connection acts for.
type Mode string

const (
	ModeShared Mode = "shared"
	ModeUser   Mode = "user"
)

// MaxDocument bounds an API document.
const MaxDocument = 16 << 20

// Connection is one configured use of a connector, as written in its file.
type Connection struct {
	Name    string `toml:"-"` // the file name
	Version string `toml:"-"` // hash of the file's content and the connector's version
	Agent   string `toml:"-"` // who this call is for; set by the broker, for a footer
	// DocumentData is what the file named by Document holds.
	DocumentData []byte `toml:"-"`

	Schema         string      `toml:"schema"`
	Connector      string      `toml:"connector"`
	Credential     string      `toml:"credential"`
	Mode           Mode        `toml:"mode"`
	User           string      `toml:"user"`
	Agents         []string    `toml:"agents"`
	BaseURL        string      `toml:"base_url"`
	CAFile         string      `toml:"ca_file"`
	AppID          int64       `toml:"app_id"`
	InstallationID int64       `toml:"installation_id"`
	Document       string      `toml:"document"`
	Auth           Auth        `toml:"auth"`
	Bounds         Bounds      `toml:"bounds"`
	Operations     []Operation `toml:"operation"`
	Unattended     []string    `toml:"unattended"`
	RecordContent  bool        `toml:"record_content"`
	Selftest       Selftest    `toml:"selftest"`
}

// Auth is how the generic connector sends its credential.
type Auth struct {
	Kind     string `toml:"kind"`
	Name     string `toml:"name"`
	Username string `toml:"username"`
}

// Selftest names what a live self-test may write to.
type Selftest struct {
	Target string `toml:"target"`
}

// Bounds limit what a connection may do. A connector names the ones it
// enforces with Only, so none is ever set and silently ignored.
type Bounds struct {
	Repos            []string          `toml:"repos"`
	InternalRepos    []string          `toml:"internal_repos"`
	PermissionsMax   map[string]string `toml:"permissions_max"`
	Channels         []string          `toml:"channels"`
	InternalChannels []string          `toml:"internal_channels"`
	DirectMessages   bool              `toml:"direct_messages"`
	InternalDomains  []string          `toml:"internal_domains"`
	SendToDomains    []string          `toml:"send_to_domains"`
	SendToAddresses  []string          `toml:"send_to_addresses"`
	MaxRecipients    *int              `toml:"max_recipients"` // nil means the default; 0 is refused
	Labels           []string          `toml:"labels"`
	SearchFromLabels []string          `toml:"search_from_labels"`
	Calendars        []string          `toml:"calendars"`
	MaxTitle         int               `toml:"max_title"`
	MaxSubject       int               `toml:"max_subject"`
	MaxBody          int               `toml:"max_body"`
	MaxText          int               `toml:"max_text"`
	Footer           bool              `toml:"footer"`
}

// Only refuses a bound that is set and not in the list.
func (b Bounds) Only(enforced ...string) error {
	v := reflect.ValueOf(b)
	for i := range v.NumField() {
		name := v.Type().Field(i).Tag.Get("toml")
		if !v.Field(i).IsZero() && !slices.Contains(enforced, name) {
			return fmt.Errorf("the bound %q is not one this connector enforces", name)
		}
	}
	return nil
}

// Operation is one allowed operation of the generic connector.
type Operation struct {
	ID       string           `toml:"id"`
	Tool     string           `toml:"tool"`
	Risk     model.Risk       `toml:"risk"`
	External *bool            `toml:"external"` // nil means true for a write
	Fields   []string         `toml:"fields"`
	Limits   map[string]Limit `toml:"limits"`
}

// Limit tightens one parameter of an operation.
type Limit struct {
	Maximum   *int64  `toml:"maximum"`
	Minimum   *int64  `toml:"minimum"`
	MaxLength *int    `toml:"maxLength"`
	Pattern   *string `toml:"pattern"`
	Enum      []any   `toml:"enum"`
}

// Check refuses a connection that does not say enough to be enforced.
func (c Connection) Check() error {
	fail := func(what string) error { return fmt.Errorf("connection %q: %s", c.Name, what) }
	switch {
	case !model.ValidConnectionName(c.Name):
		return errors.New("connection: bad name")
	case !model.ValidConnectionVersion(c.Version):
		return fail("no version")
	case !model.ValidConnectionName(c.Connector):
		return fail("no connector")
	case !model.ValidCredentialName(c.Credential):
		return fail("bad credential name")
	case c.Agent != "" && !model.ValidAgentName(c.Agent):
		return fail("bad agent name")
	case c.Mode != ModeShared && c.Mode != ModeUser:
		return fail("mode must be shared or user")
	case c.Agents != nil && len(c.Agents) == 0:
		return fail("agents is empty; remove the key to serve every agent")
	case c.Mode == ModeUser && (c.User == "" || len(c.User) > 254 || len(c.Agents) == 0):
		return fail("a user connection needs a user and the agents that may use it")
	}
	for _, a := range c.Agents {
		if !model.ValidAgentName(a) {
			return fail("bad agent name")
		}
	}
	return nil
}

// Allows reports whether an agent may use the connection at all. A list of
// agents restricts a shared connection too, and an empty list admits nobody.
func (c Connection) Allows(agent string) bool {
	if c.Mode == ModeShared && c.Agents == nil {
		return true
	}
	return (c.Mode == ModeShared || c.Mode == ModeUser) && slices.Contains(c.Agents, agent)
}
