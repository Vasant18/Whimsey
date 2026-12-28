//go:build unix

package chain

import (
	"cmp"
	"errors"
	"maps"
	"slices"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/vault"
)

// versionKeys names, for each record of a credential, the key that holds the
// version it is at afterwards.
var versionKeys = map[Kind]string{
	KindCredAdd: "version", KindCredRotate: "version", KindCredConfirm: "version", KindCredRevoke: "version",
	KindCredRefreshStart: "from_version", KindCredRefreshDone: "to_version",
}

// credential reads what a cred record says. A record of another kind says
// nothing, and ok is false.
func credential(kind Kind, body map[string]any) (name string, version int64, ok bool, err error) {
	key, ok := versionKeys[kind]
	if !ok {
		return "", 0, false, nil
	}
	name, _ = body["name"].(string)
	version, _ = body[key].(int64)
	if !model.ValidCredentialName(name) || version < 1 {
		return "", 0, false, errors.New("a credential record without a name and a version")
	}
	return name, version, true, nil
}

// apply brings the versions the records show up to date with one of them.
func apply(versions map[string]int64, kind Kind, name string, version int64) {
	switch kind {
	case KindCredRevoke:
		delete(versions, name)
	case KindCredRefreshStart:
	default:
		versions[name] = version
	}
}

// Difference is a credential on which the chain and the vault do not agree. A
// version of 0 is one that does not have it.
type Difference struct {
	Name     string
	Recorded int64 // by the chain
	Held     int64 // by the vault
}

// Compare holds what the records show against what the vault holds, by name.
// The vault cannot see that a whole entry is gone, or an older one put back,
// after a restart; the chain can. It cannot see the whole data directory put
// back: that takes a checkpoint saved outside it.
func Compare(recorded map[string]int64, held []vault.Info) []Difference {
	var differences []Difference
	left := maps.Clone(recorded)
	for _, h := range held {
		if left[h.Name] != h.Version {
			differences = append(differences, Difference{h.Name, left[h.Name], h.Version})
		}
		delete(left, h.Name)
	}
	for name, version := range left {
		differences = append(differences, Difference{Name: name, Recorded: version})
	}
	slices.SortFunc(differences, func(a, b Difference) int { return cmp.Compare(a.Name, b.Name) })
	return differences
}

// Credentials is the version of each credential as the records show it. Compare
// it with vault.List after unsealing.
func (c *Chain) Credentials() map[string]int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.credentials)
}
