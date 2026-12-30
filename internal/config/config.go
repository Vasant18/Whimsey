// Package config reads whimsey.toml and the connection files. A key that is not
// known exactly as it is spelled stops the load: nothing an operator wrote is
// ignored.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/Vasant18/whimsey/internal/broker"
	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/egress"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/safeout"
	"github.com/Vasant18/whimsey/internal/strictjson"
	"github.com/Vasant18/whimsey/internal/vault"
)

const (
	configSchema     = "whimsey.config/1"
	connectionSchema = "whimsey.connection/1"
	// DefaultPath is used when neither a flag nor WHIMSEY_CONFIG names a file.
	DefaultPath = "/etc/whimsey/whimsey.toml"

	maxConfig      = 64 << 10
	maxCA          = 1 << 20
	maxToken       = 4 << 10
	maxConnections = 100
	maxLimit       = 100000
	minTaintWindow = 15 * time.Minute
)

// Config is whimsey.toml, checked, with every path made absolute or relative to
// the file's own directory.
type Config struct {
	DataDir        string
	ConnectionsDir string
	Listen         string
	PublicURL      string
	// TLSCert and TLSKey are empty for plain HTTP, only on a loopback address.
	TLSCert, TLSKey string

	ShieldURL      string
	Plane          string
	PlaneTokenFile string
	IssuerKeys     []string
	ShieldCAFile   string
	ShieldTimeout  time.Duration

	KeyFile     string
	TaintWindow time.Duration
	Limits      broker.Limits

	// ExportFile and ExportFingerprint name who an export is sealed to; both
	// are empty where none is configured.
	ExportFile, ExportFingerprint string
}

type file struct {
	Schema         string     `toml:"schema"`
	DataDir        string     `toml:"data_dir"`
	ConnectionsDir string     `toml:"connections_dir"`
	Listen         string     `toml:"listen"`
	PublicURL      string     `toml:"public_url"`
	TLS            *tlsTable  `toml:"tls"`
	AgentShield    shield     `toml:"agentshield"`
	Key            keyTable   `toml:"key"`
	Taint          taintTable `toml:"taint"`
	Limits         limits     `toml:"limits"`
	Export         *export    `toml:"export"`
}

type tlsTable struct {
	Cert string `toml:"cert"`
	Key  string `toml:"key"`
}

type shield struct {
	URL            string   `toml:"url"`
	Plane          string   `toml:"plane"`
	PlaneTokenFile string   `toml:"plane_token_file"`
	IssuerKeys     []string `toml:"issuer_keys"`
	CAFile         string   `toml:"ca_file"`
	Timeout        string   `toml:"timeout"`
}

type keyTable struct {
	File string `toml:"file"`
}

type taintTable struct {
	Window string `toml:"window"`
}

type limits struct {
	CallsPerMinute       *int `toml:"calls_per_minute"`
	ExternalWritesPerDay *int `toml:"external_writes_per_day"`
	HeldPerAgent         *int `toml:"held_per_agent"`
	HeldTotal            *int `toml:"held_total"`
}

type export struct {
	RecipientFile string `toml:"recipient_file"`
	Fingerprint   string `toml:"fingerprint"`
}

var keyID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// ReadFile reads a regular file of at most max bytes.
func ReadFile(path string, max int) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	// Opening a pipe would wait for a writer.
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", safeout.Line(path))
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > max {
		return nil, fmt.Errorf("%s: over the limit of %d bytes", safeout.Line(path), max)
	}
	return data, nil
}

// decode reads TOML into a struct and gives back the parsed tree, which holds
// only strings, integers, booleans, lists and tables.
func decode(data []byte, into any) (map[string]any, error) {
	var tree map[string]any
	if err := toml.Unmarshal(data, &tree); err != nil {
		return nil, fmt.Errorf("not TOML: %s", safeout.Line(err.Error()))
	}
	if tree == nil {
		tree = map[string]any{}
	}
	if err := spelled(tree, reflect.TypeOf(into), ""); err != nil {
		return nil, err
	}
	d := toml.NewDecoder(bytes.NewReader(data)).DisallowUnknownFields()
	if err := d.Decode(into); err != nil {
		return nil, fmt.Errorf("a value of the wrong kind: %s", safeout.Line(err.Error()))
	}
	return tree, nil
}

// spelled holds every key to the exact name of a field: the decoder alone would
// take "Repos" for "repos" and let one quietly replace the other.
func spelled(v any, t reflect.Type, at string) error {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch x := v.(type) {
	case map[string]any:
		for key, value := range x {
			name := strings.TrimPrefix(at+"."+key, ".")
			switch t.Kind() {
			case reflect.Struct:
				field, ok := fieldNamed(t, key)
				if !ok {
					return fmt.Errorf("unknown key %q", safeout.Line(name))
				}
				if err := spelled(value, field, name); err != nil {
					return err
				}
			case reflect.Map:
				if err := spelled(value, t.Elem(), name); err != nil {
					return err
				}
			default:
				return fmt.Errorf("%q is not a table", safeout.Line(at))
			}
		}
	case []any:
		elem := t
		if t.Kind() == reflect.Slice {
			elem = t.Elem()
		}
		for _, value := range x {
			if err := spelled(value, elem, at); err != nil {
				return err
			}
		}
	case string, int64, bool:
	default:
		return fmt.Errorf("%q: only strings, whole numbers, booleans, lists and tables are read", safeout.Line(at))
	}
	return nil
}

func fieldNamed(t reflect.Type, key string) (reflect.Type, bool) {
	for i := range t.NumField() {
		if name := t.Field(i).Tag.Get("toml"); name == key && name != "-" {
			return t.Field(i).Type, true
		}
	}
	return nil, false
}

// Load reads and checks a configuration file.
func Load(path string) (*Config, error) {
	data, err := ReadFile(path, maxConfig)
	if err != nil {
		return nil, fmt.Errorf("configuration: %w", err)
	}
	var f file
	if _, err := decode(data, &f); err != nil {
		return nil, fmt.Errorf("configuration: %w", err)
	}
	c, err := f.check(filepath.Dir(path))
	if err != nil {
		return nil, fmt.Errorf("configuration: %w", err)
	}
	return c, nil
}

func (f file) check(dir string) (*Config, error) {
	at := func(p string) string {
		if p == "" || filepath.IsAbs(p) {
			return p
		}
		return filepath.Join(dir, p)
	}
	switch {
	case f.Schema != configSchema:
		return nil, fmt.Errorf("schema must be %q", configSchema)
	case f.DataDir == "" || f.ConnectionsDir == "":
		return nil, errors.New("data_dir and connections_dir are needed")
	case f.Export != nil && (f.Export.RecipientFile == "" || !keyID.MatchString(f.Export.Fingerprint)):
		return nil, errors.New("[export] needs recipient_file and fingerprint, the 32 hex characters of the key's ID")
	}
	c := &Config{
		DataDir: at(f.DataDir), ConnectionsDir: at(f.ConnectionsDir), Listen: f.Listen, PublicURL: f.PublicURL,
		ShieldURL: f.AgentShield.URL, Plane: f.AgentShield.Plane, PlaneTokenFile: at(f.AgentShield.PlaneTokenFile),
		IssuerKeys: f.AgentShield.IssuerKeys, ShieldCAFile: at(f.AgentShield.CAFile), KeyFile: at(f.Key.File),
		ShieldTimeout: 5 * time.Second, TaintWindow: time.Hour, Limits: broker.DefaultLimits,
	}
	if f.Export != nil {
		c.ExportFile, c.ExportFingerprint = at(f.Export.RecipientFile), f.Export.Fingerprint
	}
	listen, err := netip.ParseAddrPort(f.Listen)
	if err != nil {
		return nil, errors.New("listen is an IP address and a port, such as 127.0.0.1:18100")
	}
	if f.TLS != nil {
		if f.TLS.Cert == "" || f.TLS.Key == "" {
			return nil, errors.New("[tls] needs cert and key")
		}
		c.TLSCert, c.TLSKey = at(f.TLS.Cert), at(f.TLS.Key)
	} else if !listen.Addr().IsLoopback() {
		return nil, errors.New("plain HTTP is only served on a loopback address; add [tls]")
	}
	if f.PublicURL != "" {
		if u, err := url.Parse(f.PublicURL); err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			return nil, errors.New("public_url is an https URL")
		}
	}
	if c.Plane == "" {
		c.Plane = "whimsey"
	}
	switch {
	case c.ShieldURL == "" || c.PlaneTokenFile == "" || len(c.IssuerKeys) == 0:
		return nil, errors.New("[agentshield] needs url, plane_token_file and issuer_keys")
	case !model.ValidPlaneName(c.Plane):
		return nil, errors.New("[agentshield] plane is not a plane name")
	}
	duration := func(into *time.Duration, value, name string, least, most time.Duration) error {
		if value == "" {
			return nil
		}
		d, err := time.ParseDuration(value)
		if err != nil || d < least || d > most {
			return fmt.Errorf("%s is a duration from %v to %v", name, least, most)
		}
		*into = d
		return nil
	}
	if err := errors.Join(
		duration(&c.ShieldTimeout, f.AgentShield.Timeout, "[agentshield] timeout", 100*time.Millisecond, time.Minute),
		duration(&c.TaintWindow, f.Taint.Window, "[taint] window", minTaintWindow, 30*24*time.Hour),
	); err != nil {
		return nil, err
	}
	for _, l := range []struct {
		name  string
		from  *int
		into  *int
		least int
	}{
		{"calls_per_minute", f.Limits.CallsPerMinute, &c.Limits.CallsPerMinute, 1},
		{"external_writes_per_day", f.Limits.ExternalWritesPerDay, &c.Limits.ExternalWritesPerDay, 0},
		{"held_per_agent", f.Limits.HeldPerAgent, &c.Limits.HeldPerAgent, 1},
		{"held_total", f.Limits.HeldTotal, &c.Limits.HeldTotal, 1},
	} {
		if l.from == nil {
			continue
		}
		// The held calls are kept in memory, and each minute's calls too.
		if *l.from < l.least || *l.from > maxLimit {
			return nil, errors.New("[limits] " + l.name + " is from " + strconv.Itoa(l.least) + " to " + strconv.Itoa(maxLimit))
		}
		*l.into = *l.from
	}
	return c, nil
}

// PlaneToken reads the token this plane proves itself with. The file is private
// to its owner, or a systemd credential.
func (c *Config) PlaneToken() (string, error) {
	info, err := os.Stat(c.PlaneTokenFile)
	if err != nil {
		return "", fmt.Errorf("plane token: %w", err)
	}
	given := os.Getenv("CREDENTIALS_DIRECTORY")
	credential := given != "" && filepath.Dir(c.PlaneTokenFile) == filepath.Clean(given) && info.Mode().Perm() == 0o440
	if info.Mode().Perm()&0o077 != 0 && !credential {
		return "", errors.New("plane token: others can read the file; chmod 600 it")
	}
	data, err := ReadFile(c.PlaneTokenFile, maxToken)
	if err != nil {
		return "", fmt.Errorf("plane token: %w", err)
	}
	return strings.TrimRight(string(data), "\r\n"), nil
}

// Recipient reads the recipient file of [export], or gives nil where there is
// none.
func (c *Config) Recipient() (*vault.Recipient, error) {
	if c.ExportFile == "" {
		return nil, nil
	}
	data, err := ReadFile(c.ExportFile, vault.MaxKeyFile)
	if err != nil {
		return nil, fmt.Errorf("[export] recipient_file: %w", err)
	}
	return vault.ParseRecipient(data, c.ExportFingerprint)
}

// Connections reads every connection file, or none. A file that is not named
// *.toml is left alone.
func (c *Config) Connections(registry *connector.Registry) ([]broker.Link, error) {
	entries, err := os.ReadDir(c.ConnectionsDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("connections: %s is not there", safeout.Line(c.ConnectionsDir))
	}
	if err != nil {
		return nil, fmt.Errorf("connections: %w", err)
	}
	var out []broker.Link
	for _, e := range entries {
		name, ok := strings.CutSuffix(e.Name(), ".toml")
		if !ok || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		if len(out) >= maxConnections {
			return nil, fmt.Errorf("connections: over the limit of %d", maxConnections)
		}
		data, err := ReadFile(filepath.Join(c.ConnectionsDir, e.Name()), maxConfig)
		if err != nil {
			return nil, fmt.Errorf("connection %s: %w", safeout.Line(name), err)
		}
		link, err := ParseConnection(name, data, c.ConnectionsDir, registry)
		if err != nil {
			return nil, fmt.Errorf("connection %s: %w", safeout.Line(name), err)
		}
		out = append(out, link)
	}
	return out, nil
}

// ParseConnection reads one connection file and checks its connector can enforce
// it. dir is where a relative ca_file is.
func ParseConnection(name string, data []byte, dir string, registry *connector.Registry) (broker.Link, error) {
	return ParseConnectionWithin(name, data, dir, "", registry)
}

// ParseConnectionWithin is ParseConnection for a file that someone else wrote:
// a file it names must lie inside root, and no other is opened. An empty root
// is no limit.
func ParseConnectionWithin(name string, data []byte, dir, root string, registry *connector.Registry) (broker.Link, error) {
	none := broker.Link{}
	inside := func(path string) error {
		if root == "" {
			return nil
		}
		rel, err := filepath.Rel(root, beside(dir, path))
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return errors.New("it names a file outside its own folders")
		}
		return nil
	}
	if !model.ValidConnectionName(name) || name == model.ReservedConnection {
		return none, errors.New("the file's name is not a connection name")
	}
	var c connector.Connection
	tree, err := decode(data, &c)
	if err != nil {
		return none, err
	}
	if c.Schema != connectionSchema {
		return none, fmt.Errorf("schema must be %q", connectionSchema)
	}
	version, ok := registry.Version(c.Connector)
	if !ok {
		return none, fmt.Errorf("there is no connector %q in this release", safeout.Line(c.Connector))
	}
	parts := map[string]any{"connector_version": int64(version), "file": tree}
	// Only the generic connector has a document, and what it holds is as much
	// part of the connection as what the file says.
	if c.Connector == "openapi" {
		if _, err := egress.Join(c.BaseURL); err != nil {
			return none, errors.New("base_url is an https URL with a lower-case host and a plain path")
		}
		if err := inside(c.Document); c.Document != "" && err != nil {
			return none, fmt.Errorf("document: %w", err)
		}
		if c.DocumentData, err = readDocument(dir, c.Document); err != nil {
			return none, fmt.Errorf("document: %w", err)
		}
		parts["document_sha256"] = strictjson.Hash(c.DocumentData)
	}
	canonical, err := strictjson.Canonical(parts)
	if err != nil {
		return none, errors.New("it cannot be written in one form")
	}
	c.Name, c.Version = name, strictjson.Hash(canonical)[:16]
	if c.RecordContent {
		return none, errors.New("record_content is not built yet; remove it")
	}
	if _, err := registry.Tools(c); err != nil {
		return none, errors.New(safeout.Line(err.Error()))
	}
	link := broker.Link{Connection: c}
	if c.CAFile != "" {
		if err := inside(c.CAFile); err != nil {
			return none, fmt.Errorf("ca_file: %w", err)
		}
		if link.CA, err = ReadFile(beside(dir, c.CAFile), maxCA); err != nil {
			return none, fmt.Errorf("ca_file: %w", err)
		}
		if !bytes.Contains(link.CA, []byte("-----BEGIN CERTIFICATE-----")) {
			return none, errors.New("ca_file holds no certificate")
		}
	}
	return link, nil
}

// beside takes a path of a connection file from the file's own directory.
func beside(dir, path string) string {
	if filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(dir, path)
}

// readDocument reads the API document a connection names; none named is for the
// connector to refuse.
func readDocument(dir, path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	return ReadFile(beside(dir, path), connector.MaxDocument)
}

// SortedNames are the connection names of links, for messages.
func SortedNames(links []broker.Link) []string {
	var names []string
	for _, l := range links {
		names = append(names, l.Connection.Name)
	}
	slices.Sort(names)
	return names
}
