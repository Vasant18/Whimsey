package connector

import (
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"

	"github.com/Vasant18/whimsey/internal/model"
)

var uuid = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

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
	Tenant         string      `toml:"tenant"`
	Mailbox        string      `toml:"mailbox"`
	CloudID        string      `toml:"cloud_id"`
	Region         string      `toml:"region"`
	RoleARN        string      `toml:"role_arn"`
	Auth           Auth        `toml:"auth"`
	Bounds         Bounds      `toml:"bounds"`
	Operations     []Operation `toml:"operation"`
	Unattended     []string    `toml:"unattended"`
	RecordContent  bool        `toml:"record_content"`
	Selftest       Selftest    `toml:"selftest"`
	Lease          *Lease      `toml:"lease"` // nil lends nothing
}

// Lease is what a connection may lend an agent for a short time.
type Lease struct {
	Grants []Grant `toml:"grant"`
}

// Grant is one thing the operator allows to be lent. An agent names it and
// composes nothing.
type Grant struct {
	Name         string            `toml:"name"`
	Agents       []string          `toml:"agents"`
	MaxMinutes   int               `toml:"max_minutes"`
	Repositories []string          `toml:"repositories"`
	Permissions  map[string]string `toml:"permissions"`
	S3Read       []string          `toml:"s3_read"`
	S3Write      []string          `toml:"s3_write"`
	LogGroups    []string          `toml:"log_groups"`
}

const (
	// MostGrants bounds one connection's grants, and MostMinutes a lease.
	MostGrants  = 32
	MostMinutes = 60
)

// GrantFor is the grant of that name, if it lists the agent.
func (c Connection) GrantFor(name, agent string) (Grant, bool) {
	if c.Lease == nil || agent == "" || !c.Allows(agent) {
		return Grant{}, false
	}
	for _, g := range c.Lease.Grants {
		if g.Name == name && slices.Contains(g.Agents, agent) {
			return g, true
		}
	}
	return Grant{}, false
}

// Lends reports whether any grant of the connection lists the agent.
func (c Connection) Lends(agent string) bool {
	return c.Lease != nil && slices.ContainsFunc(c.Lease.Grants, func(g Grant) bool {
		_, ok := c.GrantFor(g.Name, agent)
		return ok
	})
}

// checkLease holds what every grant must say. What a GitHub grant may name is for
// its connector.
func (c Connection) checkLease() error {
	switch {
	case c.Lease == nil:
		return nil
	case c.Connector != "github" && !c.IsAWS():
		return errors.New("only a github, awss3 or awslogs connection lends in this release; remove [lease]")
	case len(c.Lease.Grants) == 0:
		return errors.New("[lease] lists no grant")
	case len(c.Lease.Grants) > MostGrants:
		return fmt.Errorf("%d grants, over the limit of %d", len(c.Lease.Grants), MostGrants)
	}
	for i, g := range c.Lease.Grants {
		fail := func(what string) error { return fmt.Errorf("lease grant %d: %s", i+1, what) }
		switch {
		case !model.ValidConnectionName(g.Name):
			return fail("name is lower-case letters, digits and hyphens")
		case slices.ContainsFunc(c.Lease.Grants[:i], func(o Grant) bool { return o.Name == g.Name }):
			return fail("the name is used twice")
		case len(g.Agents) == 0:
			return fail("agents lists no agent")
		case g.MaxMinutes < 1 || g.MaxMinutes > MostMinutes:
			return fail(fmt.Sprintf("max_minutes is from 1 to %d", MostMinutes))
		}
		for n, a := range g.Agents {
			switch {
			case !model.ValidAgentName(a):
				return fail("bad agent name")
			case slices.Contains(g.Agents[:n], a):
				return fail("an agent is listed twice")
			case !c.Allows(a):
				return fail("it lists an agent that the connection does not")
			}
		}
		if c.IsAWS() {
			if err := c.checkAWSGrant(g); err != nil {
				return fail(err.Error())
			}
		} else if g.S3Read != nil || g.S3Write != nil || g.LogGroups != nil {
			return fail("s3_read, s3_write and log_groups are for an AWS grant")
		}
	}
	return nil
}

// NamesASite reports a key that names a Microsoft directory, a mailbox or an
// Atlassian site. Only the connectors of those providers take one.
func (c Connection) NamesASite() bool { return c.Tenant != "" || c.Mailbox != "" || c.CloudID != "" }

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
	ReadFolders      []string          `toml:"read_folders"`
	Projects         []string          `toml:"projects"`
	InternalProjects []string          `toml:"internal_projects"`
	IssueTypes       []string          `toml:"issue_types"`
	MaxSummary       int               `toml:"max_summary"`
	Spaces           map[string]string `toml:"spaces"`
	InternalSpaces   []string          `toml:"internal_spaces"`
	S3Read           []string          `toml:"s3_read"`
	S3Write          []string          `toml:"s3_write"`
	LogGroups        []string          `toml:"log_groups"`
	Zones            []string          `toml:"zones"`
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
	case c.Tenant != "" && !uuid.MatchString(c.Tenant):
		return fail("tenant is a directory ID in lower case: eight, four, four, four and twelve hexadecimal digits")
	case c.CloudID != "" && !uuid.MatchString(c.CloudID):
		return fail("cloud_id is a site's ID in lower case: eight, four, four, four and twelve hexadecimal digits")
	case len(c.Mailbox) > 254:
		return fail("mailbox is at most 254 characters")
	}
	for _, a := range c.Agents {
		if !model.ValidAgentName(a) {
			return fail("bad agent name")
		}
	}
	if err := c.checkAWS(); err != nil {
		return fail(err.Error())
	}
	if err := c.checkLease(); err != nil {
		return fail(err.Error())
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
