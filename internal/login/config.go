//go:build unix

package login

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/Vasant18/whimsey/internal/agentlogin"
	"github.com/Vasant18/whimsey/internal/strictjson"
)

const (
	// SchemaName is the value of "schema" in the file.
	SchemaName = "whimsey.login/1"
	// DefaultListen is where serve listens unless the file says another port.
	DefaultListen = "127.0.0.1:18109"
	// DefaultTTL is the life, in seconds, a token asks for unless the file says.
	DefaultTTL = 300

	maxConfig = 64 << 10
)

var (
	nameForm   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	pinForm    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	listenForm = regexp.MustCompile(`^127\.0\.0\.1:([0-9]{1,5})$`)
)

// Config is the file whimsey-login.json, read.
type Config struct {
	Agent    string
	KeyFile  string
	StateDir string

	ShieldURL, ShieldCAFile string
	IssuerKeys              []string
	WhimseyURL, Plane       string
	WhimseyCAFile           string

	Scopes     []string
	AllScopes  bool
	TTLSeconds int

	Listen           string
	ClientSecretFile string
}

type file struct {
	Schema      string `json:"schema"`
	Agent       string `json:"agent"`
	KeyFile     string `json:"key_file"`
	StateDir    string `json:"state_dir"`
	AgentShield *struct {
		URL        string   `json:"url"`
		IssuerKeys []string `json:"issuer_keys"`
		CAFile     string   `json:"ca_file"`
	} `json:"agentshield"`
	Whimsey *struct {
		URL    string `json:"url"`
		Plane  string `json:"plane"`
		CAFile string `json:"ca_file"`
	} `json:"whimsey"`
	Scopes           *[]string `json:"scopes"`
	AllScopes        *bool     `json:"all_scopes"`
	TTL              *int64    `json:"ttl_s"`
	Listen           *string   `json:"listen"`
	ClientSecretFile string    `json:"client_secret_file"`
}

func refused(format string, args ...any) error {
	return exit(ExitUsage, fmt.Errorf("the configuration is refused: "+format, args...))
}

// ParseConfig reads the file as strict JSON, and holds it to the schema. An
// error names the member that is wrong and never quotes the file.
func ParseConfig(data []byte) (Config, error) {
	var f file
	if err := strictjson.Unmarshal(data, maxConfig, &f); err != nil {
		return Config{}, refused("%v", err)
	}
	if f.Schema != SchemaName {
		return Config{}, refused("schema is %s", SchemaName)
	}
	if f.AgentShield == nil || f.Whimsey == nil {
		return Config{}, refused("agentshield and whimsey are needed")
	}
	c := Config{
		Agent: f.Agent, KeyFile: f.KeyFile, StateDir: f.StateDir,
		ShieldURL: f.AgentShield.URL, ShieldCAFile: f.AgentShield.CAFile, IssuerKeys: f.AgentShield.IssuerKeys,
		WhimseyURL: f.Whimsey.URL, Plane: f.Whimsey.Plane, WhimseyCAFile: f.Whimsey.CAFile,
		TTLSeconds: DefaultTTL, Listen: DefaultListen, ClientSecretFile: f.ClientSecretFile,
	}
	if f.AllScopes != nil {
		c.AllScopes = *f.AllScopes
	}
	// A scopes list that is there, even an empty one, is not "no scopes".
	if f.Scopes != nil {
		if c.AllScopes {
			return Config{}, refused("scopes and all_scopes are not given together")
		}
		c.Scopes = *f.Scopes
		if len(c.Scopes) == 0 {
			return Config{}, refused("scopes is empty: list the scopes, or say all_scopes")
		}
	}
	if f.TTL != nil {
		if *f.TTL < agentlogin.MinTTL.Milliseconds()/1000 || *f.TTL > agentlogin.MaxTTL.Milliseconds()/1000 {
			return Config{}, refused("ttl_s is 60 to 900")
		}
		c.TTLSeconds = int(*f.TTL)
	}
	if f.Listen != nil {
		c.Listen = *f.Listen
	}
	if err := c.Validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}

// LoadConfig reads a configuration file. It holds no secret, so a link to it is
// followed and others may read it; it is a regular file of at most 64 KiB.
func LoadConfig(path string) (Config, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return Config{}, exit(ExitUsage, fmt.Errorf("the configuration file cannot be read: %w", pathError(err)))
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return Config{}, refused("the file is not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxConfig+1))
	if err != nil {
		return Config{}, exit(ExitUsage, fmt.Errorf("the configuration file cannot be read: %w", pathError(err)))
	}
	if len(data) > maxConfig {
		return Config{}, refused("the file is over %d bytes", maxConfig)
	}
	return ParseConfig(data)
}

// pathError drops the path from an error of the system, which the caller names.
func pathError(err error) error {
	var p *os.PathError
	if errors.As(err, &p) {
		return p.Err
	}
	return err
}

// withDefaults fills what the file leaves out.
func (c Config) withDefaults() Config {
	if c.TTLSeconds == 0 {
		c.TTLSeconds = DefaultTTL
	}
	if c.Listen == "" {
		c.Listen = DefaultListen
	}
	return c
}

func absolute(p string) bool { return p != "" && filepath.IsAbs(p) && !strings.ContainsRune(p, 0) }

// Validate holds a configuration to the schema, whether it came from a file or
// from code.
func (c Config) Validate() error {
	switch {
	case !nameForm.MatchString(c.Agent):
		return refused("agent is 1 to 64 letters, digits, dots, dashes and underscores")
	case !nameForm.MatchString(c.Plane):
		return refused("whimsey.plane is 1 to 64 letters, digits, dots, dashes and underscores")
	case !absolute(c.KeyFile), !absolute(c.StateDir):
		return refused("key_file and state_dir are full paths")
	case c.ClientSecretFile != "" && !absolute(c.ClientSecretFile):
		return refused("client_secret_file is a full path")
	case c.ShieldCAFile != "" && !absolute(c.ShieldCAFile), c.WhimseyCAFile != "" && !absolute(c.WhimseyCAFile):
		return refused("ca_file is a full path")
	case agentlogin.ValidURL(c.ShieldURL) != nil:
		return refused("agentshield.url is https://host[:port], or http:// to a loopback address")
	case agentlogin.ValidURL(c.WhimseyURL) != nil:
		return refused("whimsey.url is https://host[:port], or http:// to a loopback address")
	case len(c.IssuerKeys) == 0 || len(c.IssuerKeys) > agentlogin.MaxPins:
		return refused("agentshield.issuer_keys holds 1 to %d keys", agentlogin.MaxPins)
	case c.AllScopes && len(c.Scopes) > 0:
		return refused("scopes and all_scopes are not given together")
	case !c.AllScopes && len(c.Scopes) == 0:
		return refused("scopes is needed unless all_scopes is true")
	case len(c.Scopes) > agentlogin.MaxScopes:
		return refused("scopes holds at most %d scopes", agentlogin.MaxScopes)
	case c.TTLSeconds < 60 || c.TTLSeconds > 900:
		return refused("ttl_s is 60 to 900")
	}
	for _, pin := range c.IssuerKeys {
		if !pinForm.MatchString(pin) {
			return refused("an issuer key is sha256: and 64 hex digits")
		}
	}
	for _, s := range c.Scopes {
		if !agentlogin.ValidScope(s) {
			return refused("a scope is connection:tool")
		}
	}
	if sorted := slices.Sorted(slices.Values(c.Scopes)); len(slices.Compact(sorted)) != len(c.Scopes) {
		return refused("a scope is listed twice")
	}
	if c.Listen != "" {
		return checkListen(c.Listen)
	}
	return nil
}

// checkListen accepts 127.0.0.1 and a port, and nothing else.
func checkListen(listen string) error {
	m := listenForm.FindStringSubmatch(listen)
	if m == nil {
		return refused("listen is 127.0.0.1 and a port")
	}
	if n, err := strconv.Atoi(m[1]); err != nil || n > 65535 || strconv.Itoa(n) != m[1] {
		return refused("the port of listen is 0 to 65535")
	}
	return nil
}
