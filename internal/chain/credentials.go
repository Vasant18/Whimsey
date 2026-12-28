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

// Credential is one version of one vault entry. A name that is revoked and added
// again is a new entry, so the ID tells the two apart.
type Credential struct {
	ID      string
	Version int64
}

// credential reads what a cred record says. A record of another kind says
// nothing, and ok is false.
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

// Difference is a credential on which the chain and the vault do not agree. The
// zero Credential is one that does not have it.
type Difference struct {
	Name     string
	Recorded Credential // by the chain
	Held     Credential // by the vault
}

// Compare holds what the records show against what the vault holds, by name.
// The vault cannot see that a whole entry is gone, or an older one put back,
// after a restart; the chain can. It cannot see the whole data directory put
// back: that takes a checkpoint saved outside it.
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

// Credentials is each credential as the records show it. After unsealing,
// compare it with the vault's Held, not its List, which reads unchecked files.
func (c *Chain) Credentials() map[string]Credential {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.credentials)
}
