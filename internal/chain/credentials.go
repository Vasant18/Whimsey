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

// versionKeys is the body key that holds the version, for each cred kind.
var versionKeys = map[Kind]string{
	KindCredAdd: "version", KindCredRotate: "version", KindCredConfirm: "version", KindCredRevoke: "version",
	KindCredRefreshStart: "from_version", KindCredRefreshDone: "to_version",
}

// Credential is an entry ID and version: a name added again has a new ID.
type Credential struct {
	ID      string
	Version int64
}

// credential reads a cred record; ok is false for any other kind.
func credential(kind Kind, body map[string]any) (name string, c Credential, ok bool, err error) {
	key, ok := versionKeys[kind]
	if !ok {
		return "", Credential{}, false, nil
	}
	name, _ = body["name"].(string)
	c.ID, _ = body["id"].(string)
	c.Version, _ = body[key].(int64)
	if !model.ValidCredentialName(name) || !model.ValidHexID(c.ID) || c.Version < 1 {
		return "", Credential{}, false, errors.New("a credential record without a name, an entry ID and a version")
	}
	return name, c, true, nil
}

// apply brings what the records show up to date with one of them.
func apply(credentials map[string]Credential, kind Kind, name string, c Credential) {
	switch kind {
	case KindCredRevoke:
		// Revoking another entry takes nothing away from this one.
		if credentials[name].ID == c.ID {
			delete(credentials, name)
		}
	case KindCredRefreshStart:
	default:
		credentials[name] = c
	}
}

// Difference is a disagreement; a zero Credential is one that side lacks.
type Difference struct {
	Name     string
	Recorded Credential // by the chain
	Held     Credential // by the vault
}

// Compare cannot show a whole data directory put back: that takes a saved checkpoint.
func Compare(recorded map[string]Credential, held []vault.Held) []Difference {
	var differences []Difference
	left := maps.Clone(recorded)
	for _, h := range held {
		if have := (Credential{h.ID, h.Version}); left[h.Name] != have {
			differences = append(differences, Difference{h.Name, left[h.Name], have})
		}
		delete(left, h.Name)
	}
	for name, c := range left {
		differences = append(differences, Difference{Name: name, Recorded: c})
	}
	slices.SortFunc(differences, func(a, b Difference) int { return cmp.Compare(a.Name, b.Name) })
	return differences
}

// Credentials is compared with vault.Held, never with List, which checks nothing.
func (c *Chain) Credentials() map[string]Credential {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.credentials)
}
