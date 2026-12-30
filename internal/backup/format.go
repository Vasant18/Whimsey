//go:build unix

// Package backup writes and reads the archive of a vault, its chain and the
// connection files, and puts one back into an empty home. The file is in
// docs/architecture/backup.md. It holds no key and no plain secret, and what it
// reads is hostile until every digest and the chain have been checked.
package backup

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/safeout"
	"github.com/Vasant18/whimsey/internal/strictjson"
)

const (
	// Magic begins every archive; the number is the major version.
	Magic    = "whimsey-backup/1\n"
	magicTag = "whimsey-backup/"
	// Schema is the manifest's own version.
	Schema = "whimsey.backup/1"

	// DefaultMaxBytes bounds the files of one archive together.
	DefaultMaxBytes int64 = 16 << 30
	maxManifest           = 1 << 20
	maxFiles              = 2000
	maxVaultEntries       = 1000
	maxConfigFiles        = 1000
	maxConnections        = 100
	maxHeader             = 4 << 10
	maxEntry              = 256 << 10
	maxState              = 4 << 20
	maxConfigFile         = 16 << 20
	maxParts              = 6
	maxPath               = 200
)

var (
	// ErrArchive is a file that is not a whole archive of this release.
	ErrArchive = errors.New("not a usable archive")
	// ErrChain is a chain that does not verify, or not the one the archive names.
	ErrChain = errors.New("the chain does not verify")
	// ErrHome is a home that is not empty, or not a folder.
	ErrHome = errors.New("the home is not empty")
	// ErrRunning is a data directory that a server or a command holds.
	ErrRunning = errors.New("the data directory is in use; stop the server first")
	// ErrSecret is a secret in plain form where a backup would carry it.
	ErrSecret = errors.New("a plain secret")
)

// refusal is ErrArchive with its reason, which reads as the reason alone.
type refusal string

func (r refusal) Error() string      { return string(r) }
func (refusal) Is(target error) bool { return target == ErrArchive }

func refused(format string, args ...any) error { return refusal(fmt.Sprintf(format, args...)) }

// Area is the part of a host that a file belongs to.
type Area string

const (
	AreaVault  Area = "vault"
	AreaChain  Area = "chain"
	AreaState  Area = "state"
	AreaConfig Area = "config"
)

var areaOrder = []Area{AreaVault, AreaChain, AreaState, AreaConfig}

// The chain and state files a backup holds, each by the name it has on disk.
var (
	chainFiles = []string{"000001.jsonl", "checkpoints.jsonl", "keys.json"}
	stateFiles = []string{"limits.json", "taint.json"}
)

// File is one file of the archive.
type File struct {
	Area   Area   `json:"area"`
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Chain is what verification said of the chain when it was backed up.
type Chain struct {
	Records        int64  `json:"records"`
	Checkpoints    int64  `json:"checkpoints"`
	Head           string `json:"head"`
	LastCheckpoint string `json:"last_checkpoint"`
}

// Connection is a connection file and the version it has when loaded.
type Connection struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Manifest heads the archive and lists what follows.
type Manifest struct {
	Schema         string       `json:"schema"`
	CreatedMs      int64        `json:"created_ms"`
	VaultID        string       `json:"vault_id"`
	KeySource      string       `json:"key_source"`
	Generation     int64        `json:"generation"`
	Chain          Chain        `json:"chain"`
	ConnectionsDir string       `json:"connections_dir"`
	Connections    []Connection `json:"connections"`
	Files          []File       `json:"files"`
}

var (
	hexID      = regexp.MustCompile(`^[0-9a-f]{32}$`)
	hexSum     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	hexVersion = regexp.MustCompile(`^[0-9a-f]{16}$`)
	part       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	entryPath  = regexp.MustCompile(`^entries\.([1-9][0-9]{0,9})/([0-9a-f]{32})\.([1-9][0-9]{0,9})\.json$`)
	sources    = []string{"passphrase", "shamir", "keyfile"}
)

// pathOK says whether a file's path has the closed form of its area.
func (m *Manifest) pathOK(f File) bool {
	switch f.Area {
	case AreaVault:
		if f.Path == "vault.json" {
			return true
		}
		found := entryPath.FindStringSubmatch(f.Path)
		return found != nil && found[1] == fmt.Sprint(m.Generation)
	case AreaChain:
		return slices.Contains(chainFiles, f.Path)
	case AreaState:
		return slices.Contains(stateFiles, f.Path)
	case AreaConfig:
		parts := strings.Split(f.Path, "/")
		if len(f.Path) > maxPath || len(parts) > maxParts {
			return false
		}
		for _, p := range parts {
			if !part.MatchString(p) {
				return false
			}
		}
		return true
	}
	return false
}

func (f File) limit(total int64) int64 {
	switch {
	case f.Area == AreaVault && f.Path == "vault.json":
		return maxHeader
	case f.Area == AreaVault:
		return maxEntry
	case f.Area == AreaState:
		return maxState
	case f.Area == AreaConfig:
		return maxConfigFile
	}
	return total
}

func sortKey(f File) (int, string) { return slices.Index(areaOrder, f.Area), f.Path }

// check holds a manifest to every rule of the format. total is the most that
// all the files may hold together.
func (m *Manifest) check(total int64) error {
	switch {
	case m.Schema != Schema:
		return refused("the manifest is %q, not %q", safeout.Line(m.Schema), Schema)
	case !hexID.MatchString(m.VaultID):
		return refused("the vault ID is not 32 hex characters")
	case !slices.Contains(sources, m.KeySource):
		return refused("the key source is not one that a vault has")
	case m.Generation < 1 || m.Generation > 1<<31-1:
		return refused("the vault generation is out of range")
	case m.Chain.Records < 1 || m.Chain.Checkpoints < 1 || !hexSum.MatchString(m.Chain.Head) || len(m.Chain.LastCheckpoint) > 1<<10:
		return refused("the chain's records, checkpoints, head or last checkpoint are not valid")
	case !part.MatchString(m.ConnectionsDir):
		return refused("the connections folder is not a plain name")
	case len(m.Files) > maxFiles:
		return refused("%d files, over the limit of %d", len(m.Files), maxFiles)
	case len(m.Connections) > maxConnections:
		return refused("%d connections, over the limit of %d", len(m.Connections), maxConnections)
	}
	counts := map[Area]int{}
	var sum int64
	var last File
	folders, paths := map[string]bool{}, map[string]bool{}
	for i, f := range m.Files {
		if !m.pathOK(f) {
			return refused("file %d, %s, has a name that an archive cannot hold", i+1, safeout.Line(f.Path))
		}
		if !hexSum.MatchString(f.SHA256) {
			return refused("file %d has a digest that is not 64 hex characters", i+1)
		}
		if f.Size < 0 || f.Size > f.limit(total) {
			return refused("%s is %d bytes, over the limit of %d", safeout.Line(f.Path), f.Size, f.limit(total))
		}
		if sum += f.Size; sum > total {
			return refused("the files hold %d bytes, over the limit of %d", sum, total)
		}
		if i > 0 {
			a, b := sortKey(last)
			c, d := sortKey(f)
			if a > c || a == c && b >= d {
				return refused("%s is out of order or listed twice", safeout.Line(f.Path))
			}
		}
		last = f
		counts[f.Area]++
		// Two names that differ in case are one on some file systems.
		key := string(f.Area) + "/" + strings.ToLower(f.Path)
		if paths[key] {
			return refused("%s is the same name as another in a different case", safeout.Line(f.Path))
		}
		paths[key] = true
		for p := f.Path; strings.Contains(p, "/"); {
			p = p[:strings.LastIndex(p, "/")]
			folders[string(f.Area)+"/"+strings.ToLower(p)] = true
		}
	}
	for key := range paths {
		if folders[key] {
			return refused("a file is also a folder of another")
		}
	}
	if counts[AreaVault] > maxVaultEntries+1 {
		return refused("%d vault files, over the limit of %d", counts[AreaVault]-1, maxVaultEntries)
	}
	if counts[AreaConfig] > maxConfigFiles {
		return refused("%d configuration files, over the limit of %d", counts[AreaConfig], maxConfigFiles)
	}
	if counts[AreaChain] != len(chainFiles) {
		return refused("the chain is not its %d files", len(chainFiles))
	}
	if counts[AreaVault] < 2 || !slices.ContainsFunc(m.Files, func(f File) bool { return f.Area == AreaVault && f.Path == "vault.json" }) {
		return refused("the vault is missing its header or its entries")
	}
	return m.checkConnections()
}

// checkConnections wants every connection to have its file and every file of
// the connections folder to be a connection.
func (m *Manifest) checkConnections() error {
	have := map[string]bool{}
	for _, f := range m.Files {
		if f.Area != AreaConfig {
			continue
		}
		dir, name, ok := strings.Cut(f.Path, "/")
		if ok && dir == m.ConnectionsDir && !strings.Contains(name, "/") {
			// The server loads each *.toml there, so each is a connection; a
			// file of another kind is one that a connection names.
			if base, isToml := strings.CutSuffix(name, ".toml"); isToml {
				if !model.ValidConnectionName(base) {
					return refused("%s is not a connection file", safeout.Line(f.Path))
				}
				have[base] = true
			}
		}
	}
	listed := map[string]bool{}
	for _, c := range m.Connections {
		if !model.ValidConnectionName(c.Name) || !hexVersion.MatchString(c.Version) || listed[c.Name] {
			return refused("a connection is not valid or is listed twice")
		}
		if !have[c.Name] {
			return refused("connection %s has no file", safeout.Line(c.Name))
		}
		listed[c.Name] = true
	}
	if len(have) != len(listed) {
		return refused("a connection file is not listed")
	}
	if !slices.IsSortedFunc(m.Connections, func(a, b Connection) int { return strings.Compare(a.Name, b.Name) }) {
		return refused("the connections are not in order")
	}
	return nil
}

// encode writes a manifest in the one form a reader accepts.
func (m *Manifest) encode() ([]byte, error) {
	if m.Connections == nil {
		m.Connections = []Connection{}
	}
	return json.Marshal(m)
}

// parseManifest reads a manifest, which must be exactly what encode writes.
func parseManifest(data []byte, total int64) (*Manifest, error) {
	if tree, err := strictjson.Decode(data, maxManifest); err == nil {
		if top, ok := tree.(map[string]any); ok {
			if schema, _ := top["schema"].(string); strings.HasPrefix(schema, "whimsey.backup/") && schema != Schema {
				return nil, refused("it is %s, which a newer release of whimsey made; this one reads %s", safeout.Line(schema), Schema)
			}
		}
	}
	m := &Manifest{}
	if err := strictjson.Unmarshal(data, maxManifest, m); err != nil {
		return nil, refused("the manifest: %s", safeout.Line(err.Error()))
	}
	again, err := m.encode()
	if err != nil || !bytes.Equal(again, data) {
		return nil, refused("the manifest is not in the form this release writes")
	}
	if err := m.check(total); err != nil {
		return nil, err
	}
	return m, nil
}
