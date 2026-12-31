//go:build unix

package vault

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/statefs"
)

var (
	ErrNothingToConfirm = errors.New("vault: no new version is waiting to be confirmed")
	ErrVersionChanged   = errors.New("vault: the credential changed in the meantime")
)

// Info is what is shown about a credential. It is read without the key, so it
// proves nothing until the entry is used.
type Info struct {
	Name         string
	ID           string // the entry's: a name revoked and added again has another
	Kind         Kind
	Version      int64
	State        string
	CreatedMs    int64
	Origins      []string
	AllowPrivate []string
	Fingerprint  string
}

func (e *entry) info() Info {
	return Info{e.Name, e.ID, e.Kind, e.Version, e.State, e.CreatedMs, e.Origins, e.AllowPrivate, e.Fingerprint}
}

// newEntry checks a secret and seals it into e.
func newEntry(e entry, kek []byte, vaultID string, secret []byte) (*entry, error) {
	d, err := parseDocument(e.Kind, secret)
	if err != nil {
		return nil, err
	}
	defer d.wipe()
	e.Schema, e.Fingerprint = entrySchema, fingerprint(d.primary())
	if e.Origins == nil {
		e.Origins = []string{}
	}
	if e.AllowPrivate == nil {
		e.AllowPrivate = []string{}
	}
	e.seal(kek, vaultID, secret)
	return &e, nil
}

// openGeneration opens a directory of entries that must already exist.
func openGeneration(vaultDir *statefs.Dir, generation int64) (*statefs.Dir, error) {
	name := generationName(generation)
	names, err := vaultDir.Names()
	if err != nil {
		return nil, err
	}
	if !slices.Contains(names, name) {
		return nil, damaged(name, "the entries are missing")
	}
	return vaultDir.Sub(name)
}

func readEntry(dir *statefs.Dir, r ref, name string) (*entry, error) {
	file := entryName(r.id, r.version)
	data, err := dir.ReadFile(file, maxEntry)
	if err != nil {
		return nil, damaged(file, err)
	}
	e, err := parseEntry(data)
	if err != nil {
		return nil, damaged(file, err)
	}
	if e.ID != r.id || e.Version != r.version || e.Name != name || e.Kind != r.kind {
		return nil, damaged(file, "it holds another entry")
	}
	return e, nil
}

// unchanged holds the disk to what was there when this process last looked.
func (v *Vault) unchanged() (map[string][]*entry, error) {
	groups, err := readGeneration(v.dir, v.head.Generation)
	if err != nil {
		return nil, err
	}
	for name, versions := range groups {
		live := versions[len(versions)-1]
		if v.index[name] != (ref{live.ID, live.Version, live.Kind}) {
			return nil, damaged(entryName(live.ID, live.Version), "it was put there by someone else")
		}
	}
	if len(groups) != len(v.index) {
		return nil, damaged(generationName(v.head.Generation), "a credential was removed by someone else")
	}
	return groups, nil
}

// change runs one change to the entries. Whether or not it fails, the vault then
// reads the disk again, and seals itself if that does not hold together.
func (v *Vault) change(f func(dir *statefs.Dir, groups map[string][]*entry) error) error {
	v.write.Lock()
	defer v.write.Unlock()
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.key == nil {
		return ErrSealed
	}
	groups, err := v.unchanged()
	if err != nil {
		return err
	}
	dir, err := openGeneration(v.dir, v.head.Generation)
	if err != nil {
		return err
	}
	defer dir.Close()
	err = f(dir, groups)
	index, marks, loadErr := v.load(v.head, v.key.bytes())
	if loadErr != nil {
		v.sealLocked()
		return errors.Join(err, loadErr)
	}
	v.index = index
	// Added only, never taken out: an old secret may still work at its provider.
	v.known.Keep(marks...)
	return err
}

// live is the newest version of a credential, proved to be as it was sealed, so
// that nothing of it is copied on the word of the file alone.
func (v *Vault) live(groups map[string][]*entry, name string) (*entry, []*entry, error) {
	versions := groups[name]
	if len(versions) == 0 {
		return nil, nil, ErrNotFound
	}
	live := versions[len(versions)-1]
	d, err := openEntry(live, v.key.bytes(), v.head.VaultID)
	if err != nil {
		return nil, nil, err
	}
	d.wipe()
	return live, versions[:len(versions)-1], nil
}

func room(groups map[string][]*entry) error {
	n := 0
	for _, versions := range groups {
		n += len(versions)
	}
	if n >= maxEntries {
		return fmt.Errorf("vault: %d entry files is the limit of %d; remove one first", n, maxEntries)
	}
	return nil
}

// ownName is a key Whimsey keeps for itself, which is never listed or used
// as a credential.
func ownName(name string) bool { return name == signingKeyName || name == heldKeyName }

func (k Kind) ownKey() bool { return k == KindSigningKey || k == KindHeldKey }

// userName refuses the names Whimsey keeps for its own keys.
func userName(name string) error {
	if !model.ValidCredentialName(name) || ownName(name) {
		return fmt.Errorf("vault: a name is a lower-case letter then letters, digits or \"-\", at most 64, and not %q or %q", signingKeyName, heldKeyName)
	}
	return nil
}

// CheckNew reports whether a credential of this name and these destinations
// could be added, before anything is asked of a provider for it.
func CheckNew(name string, kind Kind, origins, allowPrivate []string) error {
	if err := userName(name); err != nil {
		return err
	}
	return checkDestinations(kind, origins, allowPrivate)
}

// Add seals a new credential. secret is the JSON document of its kind.
func (v *Vault) Add(name string, kind Kind, origins, allowPrivate []string, secret []byte) (Info, error) {
	if err := userName(name); err != nil {
		return Info{}, err
	}
	if kind.ownKey() || !knownKind(kind) {
		return Info{}, errors.New("vault: a credential is an api-key, app-key, oauth-refresh, oauth-client or aws-access-key")
	}
	if err := checkDestinations(kind, origins, allowPrivate); err != nil {
		return Info{}, fmt.Errorf("vault: %w", err)
	}
	var added Info
	err := v.change(func(dir *statefs.Dir, groups map[string][]*entry) error {
		if groups[name] != nil {
			return ErrExists
		}
		if err := room(groups); err != nil {
			return err
		}
		e, err := newEntry(entry{
			ID: model.NewHexID(), Name: name, Kind: kind, Version: 1, State: stateCurrent,
			CreatedMs: v.clock.Now().UnixMilli(), Origins: slices.Clone(origins), AllowPrivate: slices.Clone(allowPrivate),
		}, v.key.bytes(), v.head.VaultID, secret)
		if err != nil {
			return err
		}
		added = e.info()
		return writeFile(dir, entryName(e.ID, e.Version), e.encode())
	})
	if err != nil {
		return Info{}, err
	}
	return added, nil
}

// Held is one credential as unsealing opened it, or as this vault has changed it
// since.
type Held struct {
	Name, ID string
	Version  int64
}

// Held lists what the unsealed vault holds, by name. Unlike List it reads no
// file, so it says nothing while sealed.
func (v *Vault) Held() ([]Held, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.key == nil {
		return nil, ErrSealed
	}
	held := []Held{}
	for name, r := range v.index {
		if !ownName(name) {
			held = append(held, Held{name, r.id, r.version})
		}
	}
	slices.SortFunc(held, func(a, b Held) int { return strings.Compare(a.Name, b.Name) })
	return held, nil
}

// List describes every credential file, sealed or not. It checks none of them.
func (v *Vault) List() ([]Info, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return listFiles(v.dir)
}

// List reads the credentials of a data directory without the lock, so it works
// beside a running server. It changes nothing.
func List(dataDir string) ([]Info, error) {
	data, err := statefs.Open(dataDir)
	if err != nil {
		return nil, fmt.Errorf("vault: the data directory: %w", err)
	}
	defer data.Close()
	names, err := data.Names()
	if err != nil {
		return nil, fmt.Errorf("vault: the data directory: %w", err)
	}
	if !slices.Contains(names, vaultDirName) {
		return nil, errors.New("vault: there is no vault here; run init")
	}
	dir, err := data.Sub(vaultDirName)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	list, err := listFiles(dir)
	// A change by the server may move a file while it is read.
	for range 3 {
		if err != nil {
			list, err = listFiles(dir)
		}
	}
	return list, err
}

func listFiles(dir *statefs.Dir) ([]Info, error) {
	h, err := readHeader(dir)
	if err != nil {
		return nil, err
	}
	groups, err := readGeneration(dir, h.Generation)
	if err != nil {
		return nil, err
	}
	list := []Info{}
	for name, versions := range groups {
		if !ownName(name) {
			list = append(list, versions[len(versions)-1].info())
		}
	}
	slices.SortFunc(list, func(a, b Info) int { return strings.Compare(a.Name, b.Name) })
	return list, nil
}

// decrypt opens one version of a credential this process knows.
func (v *Vault) decrypt(name string, version int64) (*entry, *document, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.key == nil {
		return nil, nil, ErrSealed
	}
	r, ok := v.index[name]
	if !ok {
		return nil, nil, ErrNotFound
	}
	if version != 0 {
		if version > r.version {
			return nil, nil, ErrNotFound
		}
		r.version = version
	}
	dir, err := openGeneration(v.dir, v.head.Generation)
	if err != nil {
		return nil, nil, err
	}
	defer dir.Close()
	e, err := readEntry(dir, r, name)
	if err != nil {
		return nil, nil, err
	}
	d, err := openEntry(e, v.key.bytes(), v.head.VaultID)
	if err != nil {
		return nil, nil, err
	}
	return e, d, nil
}

// Use opens the live version of a credential, gives it to use, and overwrites
// its secrets when use returns.
func (v *Vault) Use(name string, use func(Credential) error) error {
	if ownName(name) {
		return ErrNotFound
	}
	e, d, err := v.decrypt(name, 0)
	if err != nil {
		return err
	}
	defer d.wipe()
	c := Credential{
		Name: e.Name, Kind: e.Kind, Version: e.Version, Origins: e.Origins,
		ClientID: string(d.clientID), TokenURL: string(d.tokenURL), RevokeURL: string(d.revokeURL), Scopes: d.scopes,
		Account: string(d.account), BodyFormat: orDefault(d.bodyFormat, "form"), ClientAuth: orDefault(d.clientAuth, "basic"),
		Value: newSecret(d.value), PrivateKeyPEM: newSecret(d.privateKey),
		ClientSecret: newSecret(d.clientSecret), RefreshToken: newSecret(d.refreshToken),
		AccessKeyID: newSecret(d.accessKeyID), SecretAccessKey: newSecret(d.secretAccessKey),
	}
	for _, p := range e.AllowPrivate {
		c.AllowPrivate = append(c.AllowPrivate, netip.MustParsePrefix(p)) // parseEntry checked it
	}
	// Wiping through each holder also empties the copies use may have kept.
	defer func() {
		for _, s := range []Secret{c.Value, c.PrivateKeyPEM, c.ClientSecret, c.RefreshToken, c.AccessKeyID, c.SecretAccessKey} {
			s.wipe()
		}
	}()
	return use(c)
}

// Rotate adds a new version, used from now on. The one before it is kept until
// Confirm.
func (v *Vault) Rotate(name string, secret []byte) (Info, error) {
	if err := userName(name); err != nil {
		return Info{}, err
	}
	return v.rotate(name, secret)
}

func (v *Vault) rotate(name string, secret []byte) (Info, error) {
	var added Info
	err := v.change(func(dir *statefs.Dir, groups map[string][]*entry) error {
		live, older, err := v.live(groups, name)
		if err != nil {
			return err
		}
		next, err := v.successor(groups, live, stateUnconfirmed, secret)
		if err != nil {
			return err
		}
		added = next.info()
		if err := writeFile(dir, entryName(next.ID, next.Version), next.encode()); err != nil {
			return err
		}
		// A version that was never confirmed is not the one to keep.
		if live.State == stateUnconfirmed && len(older) > 0 {
			return removeName(dir, entryName(live.ID, live.Version))
		}
		live.State = statePrevious
		return writeFile(dir, entryName(live.ID, live.Version), live.encode())
	})
	if err != nil {
		return Info{}, err
	}
	return added, nil
}

// successor seals the next version of a credential, to the same destinations.
func (v *Vault) successor(groups map[string][]*entry, live *entry, state string, secret []byte) (*entry, error) {
	if err := room(groups); err != nil {
		return nil, err
	}
	if live.Version >= maxVersion {
		return nil, fmt.Errorf("vault: version %d is the last there can be", live.Version)
	}
	next := *live
	next.Version, next.State, next.CreatedMs = live.Version+1, state, v.clock.Now().UnixMilli()
	return newEntry(next, v.key.bytes(), v.head.VaultID, secret)
}

// Confirm erases the versions before the newest one.
func (v *Vault) Confirm(name string) error {
	if err := userName(name); err != nil {
		return err
	}
	return v.confirm(name)
}

func (v *Vault) confirm(name string) error {
	return v.change(func(dir *statefs.Dir, groups map[string][]*entry) error {
		live, older, err := v.live(groups, name)
		if err != nil {
			return err
		}
		if live.State != stateUnconfirmed && len(older) == 0 {
			return ErrNothingToConfirm
		}
		live.State = stateCurrent
		if err := writeFile(dir, entryName(live.ID, live.Version), live.encode()); err != nil {
			return err
		}
		return erase(dir, older)
	})
}

// erase removes versions, the oldest first.
func erase(dir *statefs.Dir, versions []*entry) error {
	for _, e := range versions {
		if err := removeName(dir, entryName(e.ID, e.Version)); err != nil {
			return err
		}
	}
	return nil
}

// Replace stores the refresh token a provider gave in exchange for the one in
// version from. Nothing else of the secret changes. When it returns nil the new
// token is on disk.
func (v *Vault) Replace(name string, from int64, refreshToken []byte) (Info, error) {
	if err := userName(name); err != nil {
		return Info{}, err
	}
	var added Info
	err := v.change(func(dir *statefs.Dir, groups map[string][]*entry) error {
		live, older, err := v.live(groups, name)
		if err != nil {
			return err
		}
		if live.Kind != KindOAuthRefresh {
			return errors.New("vault: only a refresh token is replaced")
		}
		if live.Version != from {
			return ErrVersionChanged
		}
		d, err := openEntry(live, v.key.bytes(), v.head.VaultID)
		if err != nil {
			return err
		}
		defer d.wipe()
		clear(d.refreshToken)
		// A copy, which is wiped here; the caller goes on to use its own.
		d.refreshToken = bytes.Clone(refreshToken)
		secret, err := d.encodeRefresh()
		if err != nil {
			return err
		}
		defer clear(secret)
		next, err := v.successor(groups, live, live.State, secret)
		if err != nil {
			return err
		}
		added = next.info()
		if err := writeFile(dir, entryName(next.ID, next.Version), next.encode()); err != nil {
			return err
		}
		if live.State == stateUnconfirmed {
			return erase(dir, []*entry{live}) // the confirmed one before it stays
		}
		return erase(dir, append(older, live))
	})
	if err != nil {
		return Info{}, err
	}
	return added, nil
}

// Remove erases a credential. Its newest version goes last, so that stopping
// halfway never brings an older one back.
func (v *Vault) Remove(name string) error {
	if err := userName(name); err != nil {
		return err
	}
	return v.change(func(dir *statefs.Dir, groups map[string][]*entry) error {
		if groups[name] == nil {
			return ErrNotFound
		}
		return erase(dir, groups[name])
	})
}
