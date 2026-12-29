//go:build unix

package vault

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/clock"
)

func TestAddListUse(t *testing.T) {
	e := newEnv(t, SourceKeyFile)
	docs := goodDocuments(t)
	for name, c := range map[string]struct {
		kind   Kind
		fields map[string]any
	}{
		"b-key": {KindAPIKey, docs[KindAPIKey][0]}, "a-app": {KindAppKey, docs[KindAppKey][0]},
		"google": {KindOAuthRefresh, docs[KindOAuthRefresh][1]}, "svc": {KindOAuthClient, docs[KindOAuthClient][0]},
	} {
		info, err := e.Add(name, c.kind, []string{"https://api.example"}, []string{"10.0.0.0/8"}, doc(t, c.fields))
		must(t, err)
		if info.Version != 1 || info.State != "current" || info.CreatedMs != e.clock.Now().UnixMilli() || len(info.Fingerprint) != 4 {
			t.Errorf("%s: %+v", name, info)
		}
	}
	check := func() {
		t.Helper()
		var kept []Credential
		for _, name := range []string{"b-key", "a-app", "google", "svc"} {
			must(t, e.Use(name, func(c Credential) error {
				if c.Name != name || !slices.Equal(c.Origins, []string{"https://api.example"}) ||
					len(c.AllowPrivate) != 1 || c.AllowPrivate[0].String() != "10.0.0.0/8" {
					t.Errorf("%s: %+v", name, c)
				}
				switch c.Kind {
				case KindAPIKey:
					if string(c.Value.Reveal()) != docs[KindAPIKey][0]["value"] || c.ClientSecret.Len() != 0 {
						t.Error("api key")
					}
				case KindAppKey:
					if string(c.PrivateKeyPEM.Reveal()) != docs[KindAppKey][0]["pem"] || c.Value.Len() != 0 {
						t.Error("app key")
					}
				case KindOAuthRefresh:
					want := docs[KindOAuthRefresh][1]
					if string(c.RefreshToken.Reveal()) != want["refresh_token"] || string(c.ClientSecret.Reveal()) != want["client_secret"] ||
						c.ClientID != "cid" || c.TokenURL != want["token_url"] || c.RevokeURL != want["revoke_url"] || len(c.Scopes) != 2 {
						t.Error("refresh")
					}
				case KindOAuthClient:
					if string(c.ClientSecret.Reveal()) != docs[KindOAuthClient][0]["client_secret"] || c.RefreshToken.Len() != 0 {
						t.Error("client")
					}
				}
				kept = append(kept, c)
				return nil
			}))
		}
		for _, c := range kept {
			if c.Value.Len()+c.PrivateKeyPEM.Len()+c.ClientSecret.Len()+c.RefreshToken.Len() != 0 {
				t.Errorf("%s: a secret outlived its use", c.Name)
			}
		}
	}
	check()
	must(t, e.restart())
	check()

	sealedThenListed := func() []string {
		t.Helper()
		list, err := e.List()
		must(t, err)
		var names []string
		for _, i := range list {
			names = append(names, i.Name)
		}
		return names
	}
	want := []string{"a-app", "b-key", "google", "svc"}
	if got := sealedThenListed(); !slices.Equal(got, want) {
		t.Errorf("list %v", got)
	}
	e.open()
	if got := sealedThenListed(); !slices.Equal(got, want) {
		t.Errorf("list while sealed %v", got)
	}
	out := printed(e.Vault)
	must(t, e.unseal())
	out += printed(e.Vault)
	if strings.Count(out, "[vault]") < 10 || leaks(out, string(readRaw(t, e.key))) {
		t.Errorf("a printed vault: %s", out)
	}

	sentinel := errors.New("from the caller")
	if err := e.Use("b-key", func(Credential) error { return sentinel }); err != sentinel {
		t.Error(err)
	}
	if err := e.Use("absent", func(Credential) error { t.Error("called"); return nil }); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
	if err := e.Use(signingKeyName, func(Credential) error { t.Error("the signing key was given out"); return nil }); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
}

func TestAddRefusals(t *testing.T) {
	e := newEnv(t, SourceKeyFile)
	e.add("taken", filler("t-", 4))
	before := e.files()
	good := apiDoc(filler("v-", 4))
	marker := "Zebra" + "Marker"
	for label, c := range map[string]struct {
		name    string
		kind    Kind
		origins []string
		private []string
		secret  []byte
	}{
		"taken name":      {"taken", KindAPIKey, testOrigins, nil, good},
		"bad name":        {marker, KindAPIKey, testOrigins, nil, good},
		"our name":        {signingKeyName, KindAPIKey, testOrigins, nil, good},
		"signing key":     {"n", KindSigningKey, nil, nil, doc(t, goodDocuments(t)[KindSigningKey][0])},
		"unknown kind":    {"n", "password", testOrigins, nil, good},
		"no origin":       {"n", KindAPIKey, nil, nil, good},
		"empty origins":   {"n", KindAPIKey, []string{}, nil, good},
		"bad origin":      {"n", KindAPIKey, []string{"https://" + marker + "/x"}, nil, good},
		"everything open": {"n", KindAPIKey, testOrigins, []string{"0.0.0.0/0"}, good},
		"bad secret":      {"n", KindAPIKey, testOrigins, nil, []byte(marker)},
		"wrong kind":      {"n", KindAppKey, testOrigins, nil, good},
	} {
		_, err := e.Add(c.name, c.kind, c.origins, c.private, c.secret)
		if err == nil {
			t.Errorf("%s: added", label)
		} else if strings.Contains(err.Error(), marker) {
			t.Errorf("%s: the error repeats the input: %v", label, err)
		}
		if label == "taken name" && !errors.Is(err, ErrExists) {
			t.Error(err)
		}
	}
	if after := e.files(); len(after) != len(before) {
		t.Error("a refused credential left a file")
	}
	e.Seal()
	if _, err := e.Add("n", KindAPIKey, testOrigins, nil, good); !errors.Is(err, ErrSealed) {
		t.Errorf("sealed: %v", err)
	}
	for label, err := range map[string]error{
		"confirm": e.Confirm("taken"), "remove": e.Remove("taken"), "confirm signing": e.ConfirmSigningKey(),
	} {
		if !errors.Is(err, ErrSealed) {
			t.Errorf("%s while sealed: %v", label, err)
		}
	}
	if _, err := e.Rotate("taken", good); !errors.Is(err, ErrSealed) {
		t.Errorf("rotate while sealed: %v", err)
	}
	if _, err := e.Sign(1, []byte("m")); !errors.Is(err, ErrSealed) {
		t.Errorf("sign while sealed: %v", err)
	}
}

// versions reads which versions of a credential are on disk, and their states.
func (e *env) versions(name string) []string {
	e.t.Helper()
	groups, err := readGeneration(e.dir, e.head.Generation)
	must(e.t, err)
	var got []string
	for _, en := range groups[name] {
		got = append(got, string(rune('0'+en.Version))+" "+en.State)
	}
	return got
}

func TestRotateAndConfirm(t *testing.T) {
	e := newEnv(t, SourceKeyFile)
	first, second, third := filler("one-", 4), filler("two-", 4), filler("tri-", 4)
	e.add("github", first)
	expect := func(value string, versions ...string) {
		t.Helper()
		if got, err := e.value("github"); got != value || err != nil {
			t.Fatalf("wrong value %v", err)
		}
		if got := e.versions("github"); !slices.Equal(got, versions) {
			t.Fatalf("versions %v, want %v", got, versions)
		}
	}
	if err := e.Confirm("github"); !errors.Is(err, ErrNothingToConfirm) {
		t.Error(err)
	}
	info, err := e.Rotate("github", apiDoc(second))
	must(t, err)
	if info.Version != 2 || info.State != "unconfirmed" || !slices.Equal(info.Origins, testOrigins) {
		t.Errorf("%+v", info)
	}
	expect(second, "1 previous", "2 unconfirmed")
	must(t, e.restart())
	expect(second, "1 previous", "2 unconfirmed")
	// A second try replaces the unconfirmed one and keeps the confirmed one.
	_, err = e.Rotate("github", apiDoc(third))
	must(t, err)
	expect(third, "1 previous", "3 unconfirmed")
	must(t, e.Confirm("github"))
	expect(third, "3 current")
	must(t, e.restart())
	expect(third, "3 current")

	if _, err := e.Rotate("absent", apiDoc(second)); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
	if _, err := e.Rotate("github", []byte("{}")); err == nil {
		t.Error("an empty secret was taken")
	}
	expect(third, "3 current")
	if _, err := e.Rotate(signingKeyName, apiDoc(second)); err == nil {
		t.Error("the signing key was rotated by name")
	}
}

func TestReplaceRefreshToken(t *testing.T) {
	e := newEnv(t, SourceKeyFile)
	fields := goodDocuments(t)[KindOAuthRefresh][1]
	fields["refresh_token"] = "first"
	_, err := e.Add("google", KindOAuthRefresh, testOrigins, nil, doc(t, fields))
	must(t, err)
	use := func() (got string, version int64) {
		t.Helper()
		must(t, e.Use("google", func(c Credential) error {
			got, version = string(c.RefreshToken.Reveal()), c.Version
			// Only the token changes.
			if string(c.ClientSecret.Reveal()) != fields["client_secret"] || c.ClientID != fields["client_id"] ||
				c.TokenURL != fields["token_url"] || c.RevokeURL != fields["revoke_url"] ||
				!slices.Equal(c.Scopes, fields["scopes"].([]string)) || !slices.Equal(c.Origins, testOrigins) {
				t.Errorf("something else changed: %+v", c)
			}
			return nil
		}))
		return got, version
	}
	second := []byte(`sec"ond\token`)
	info, err := e.Replace("google", 1, second)
	must(t, err)
	if string(second) != `sec"ond\token` {
		t.Error("the caller's token was overwritten; it has yet to be used")
	}
	if got, v := use(); got != string(second) || v != 2 || info.Version != 2 || info.State != "current" {
		t.Errorf("%s %d %+v", got, v, info)
	}
	if got := e.versions("google"); !slices.Equal(got, []string{"2 current"}) {
		t.Errorf("the replaced token is still there: %v", got)
	}
	if _, err := e.Replace("google", 1, []byte("late")); !errors.Is(err, ErrVersionChanged) {
		t.Errorf("a late answer: %v", err)
	}
	for name, bad := range map[string]string{"empty": "", "a return": "a\r\nb", "not utf-8": "a\xff"} {
		if _, err := e.Replace("google", 2, []byte(bad)); err == nil {
			t.Errorf("%s: stored", name)
		}
	}
	// While a rotation waits, the confirmed version is still kept.
	fields["refresh_token"] = "rotated"
	_, err = e.Rotate("google", doc(t, fields))
	must(t, err)
	_, err = e.Replace("google", 3, []byte("exchanged"))
	must(t, err)
	if got := e.versions("google"); !slices.Equal(got, []string{"2 previous", "4 unconfirmed"}) {
		t.Errorf("%v", got)
	}
	e.add("plain", filler("p-", 4))
	if _, err := e.Replace("plain", 1, []byte("token")); err == nil || !strings.Contains(err.Error(), "only a refresh token") {
		t.Errorf("an api key replaced as a refresh token: %v", err)
	}
	// The new token is on disk when Replace returns.
	must(t, e.restart())
	if got, _ := use(); got != "exchanged" {
		t.Error(got)
	}
}

// The list is read from the files, so it works while a server holds the vault.
func TestListFromTheFiles(t *testing.T) {
	e := newEnv(t, SourceKeyFile)
	e.add("github", filler("tok-", 4))
	list, err := List(e.data)
	must(t, err)
	if len(list) != 1 || list[0].Name != "github" || list[0].Version != 1 {
		t.Errorf("%+v", list)
	}
	empty := filepath.Join(t.TempDir(), "data")
	lockData(t, empty)
	if _, err := List(empty); err == nil {
		t.Error("a list of no vault")
	}
	if _, err := os.Lstat(filepath.Join(empty, "vault")); !errors.Is(err, os.ErrNotExist) {
		t.Error("reading made a directory")
	}
}

func TestRemove(t *testing.T) {
	e := newEnv(t, SourceKeyFile)
	e.add("github", filler("one-", 4))
	_, err := e.Rotate("github", apiDoc(filler("two-", 4)))
	must(t, err)
	e.add("other", filler("oth-", 4))
	must(t, e.Remove("github"))
	if _, err := e.value("github"); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
	if got := e.versions("github"); got != nil {
		t.Errorf("left %v", got)
	}
	if err := e.Remove("github"); !errors.Is(err, ErrNotFound) {
		t.Error(err)
	}
	if err := e.Remove(signingKeyName); err == nil {
		t.Error("the signing key was removed")
	}
	must(t, e.restart())
}

func TestSigningKey(t *testing.T) {
	e := newEnv(t, SourceKeyFile)
	version, public, err := e.SigningKey()
	must(t, err)
	message := []byte("checkpoint")
	verify := func(version int64, public ed25519.PublicKey) {
		t.Helper()
		sig, err := e.Sign(version, message)
		must(t, err)
		if !ed25519.Verify(public, message, sig) {
			t.Errorf("version %d does not verify", version)
		}
	}
	verify(version, public)
	next, nextPublic, err := e.RotateSigningKey()
	must(t, err)
	if next != version+1 || nextPublic.Equal(public) {
		t.Fatal("not a new key")
	}
	verify(version, public)
	verify(next, nextPublic)
	must(t, e.ConfirmSigningKey())
	if _, err := e.Sign(version, message); err == nil {
		t.Error("the erased key still signs")
	}
	for _, v := range []int64{0, -1, next + 1} {
		if _, err := e.Sign(v, message); err == nil {
			t.Errorf("version %d signed", v)
		}
	}
	must(t, e.restart())
	got, gotPublic, err := e.SigningKey()
	if err != nil || got != next || !gotPublic.Equal(nextPublic) {
		t.Errorf("after a restart: %d %v", got, err)
	}
	if list, err := e.List(); err != nil || len(list) != 0 {
		t.Errorf("the signing key is listed: %v %v", list, err)
	}
}

// Files rolled back, removed or added behind a running vault are noticed.
func TestChangedBehindTheVault(t *testing.T) {
	for name, attack := range map[string]func(t *testing.T, e *env, path string, first []byte){
		"rolled back to an old version": func(t *testing.T, e *env, path string, first []byte) {
			_, err := e.Rotate("github", apiDoc(filler("new-", 4)))
			must(t, err)
			must(t, e.Confirm("github"))
			must(t, os.Remove(e.file("github")))
			writeRaw(t, path, first)
			if _, err := e.value("github"); !errors.Is(err, ErrDamaged) {
				t.Errorf("the old version was used: %v", err)
			}
		},
		"a removed credential put back": func(t *testing.T, e *env, path string, first []byte) {
			must(t, e.Remove("github"))
			writeRaw(t, path, first)
			if _, err := e.value("github"); !errors.Is(err, ErrNotFound) {
				t.Errorf("a removed credential was used: %v", err)
			}
		},
		"a credential deleted": func(t *testing.T, e *env, path string, _ []byte) { must(t, os.Remove(path)) },
		"a file added": func(t *testing.T, e *env, _ string, _ []byte) {
			writeRaw(t, filepath.Join(e.generation(), "notes.txt"), nil)
		},
		"a file added above": func(t *testing.T, e *env, _ string, _ []byte) {
			writeRaw(t, filepath.Join(e.data, "vault", "notes.txt"), nil)
		},
		"the entries gone": func(t *testing.T, e *env, _ string, _ []byte) { must(t, os.RemoveAll(e.generation())) },
	} {
		e := newEnv(t, SourceKeyFile)
		e.add("github", filler("old-", 4))
		path := e.file("github")
		attack(t, e, path, readRaw(t, path))
		if _, err := e.Add("fresh", KindAPIKey, testOrigins, nil, apiDoc(filler("f-", 4))); !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: a change went ahead: %v", name, err)
		}
	}
}

// An erased version that is put back beside the live one is never used, and goes
// at the next unseal.
func TestErasedVersionPutBack(t *testing.T) {
	e := newEnv(t, SourceKeyFile)
	e.add("github", filler("old-", 4))
	path := e.file("github")
	first := readRaw(t, path)
	value := filler("new-", 4)
	_, err := e.Rotate("github", apiDoc(value))
	must(t, err)
	must(t, e.Confirm("github"))
	writeRaw(t, path, first)
	for range 2 {
		if got, err := e.value("github"); got != value || err != nil {
			t.Fatalf("the erased version came back: %v", err)
		}
		must(t, e.restart())
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Error("it is still there")
	}
}

func TestLimits(t *testing.T) {
	e := newEnv(t, SourceKeyFile)
	for i := range maxEntries - 1 {
		writeRaw(t, filepath.Join(e.generation(), entryName(hex32[:28]+fmt.Sprintf("%04x", i), 1)), []byte("x"))
	}
	writeRaw(t, filepath.Join(e.generation(), entryName(hex32[:28]+"ffff", 1)), []byte("x"))
	if _, err := e.List(); err == nil || !strings.Contains(err.Error(), "1001 files, over the limit of 1000") {
		t.Errorf("%v", err)
	}
}

func TestInitRefusals(t *testing.T) {
	base := t.TempDir()
	data := filepath.Join(base, "data")
	lock := lockData(t, data)
	e := newEnv(t, SourceKeyFile)
	key := filepath.Join(base, "key")
	long := Hide([]byte(testPassphrase))
	for name, opts := range map[string]KeyOptions{
		"no source":              {},
		"unknown source":         {Source: "kms"},
		"no passphrase":          {Source: SourcePassphrase},
		"short passphrase":       {Source: SourcePassphrase, Passphrase: Hide([]byte("short"))},
		"passphrase and file":    {Source: SourcePassphrase, Passphrase: long, KeyFile: key},
		"passphrase and shares":  {Source: SourcePassphrase, Passphrase: long, Shares: 3},
		"keyfile and passphrase": {Source: SourceKeyFile, KeyFile: key, Passphrase: long},
		"keyfile and threshold":  {Source: SourceKeyFile, KeyFile: key, Threshold: 2},
		"no key file":            {Source: SourceKeyFile},
		"key file inside":        {Source: SourceKeyFile, KeyFile: filepath.Join(data, "key")},
		"threshold 1":            {Source: SourceShamir, Threshold: 1, Shares: 3},
		"threshold over":         {Source: SourceShamir, Threshold: 4, Shares: 3},
		"256 shares":             {Source: SourceShamir, Threshold: 2, Shares: 256},
		"no counts":              {Source: SourceShamir},
	} {
		if _, err := Init(data, lock, e.clock, opts, func(Shares) error { return nil }); err == nil {
			t.Fatalf("%s: a vault was made", name)
		}
	}
	shamir := KeyOptions{Source: SourceShamir, Threshold: 2, Shares: 3}
	if _, err := Init(data, lock, e.clock, shamir, nil); err == nil {
		t.Fatal("shares with nobody to receive them")
	}
	gone := errors.New("the terminal went away")
	if _, err := Init(data, lock, e.clock, shamir, func(Shares) error { return gone }); !errors.Is(err, gone) {
		t.Fatal(err)
	}
	if _, err := Open(data, lock, e.clock); err == nil {
		t.Fatal("there is a vault after a failed init")
	}
	if _, err := Init(data, nil, e.clock, shamir, nil); err == nil {
		t.Fatal("no lock")
	}
	if _, err := Open(e.data, nil, e.clock); err == nil {
		t.Fatal("no lock")
	}
	// What failed left nothing in the way.
	_, err := Init(data, lock, e.clock, KeyOptions{Source: SourceKeyFile, KeyFile: key}, nil)
	must(t, err)
	before := readRaw(t, filepath.Join(data, "vault", headerName))
	if _, err := Init(data, lock, e.clock, KeyOptions{Source: SourceKeyFile, KeyFile: key}, nil); err == nil {
		t.Fatal("a vault was made over a vault")
	}
	if string(before) != string(readRaw(t, filepath.Join(data, "vault", headerName))) {
		t.Error("the header changed")
	}
}

func TestShareByShare(t *testing.T) {
	e := newEnv(t, SourceShamir)
	e.open()
	give := func(line string) (int, int, error) { return e.UnsealShare(Hide([]byte(line))) }
	have, need, err := give(e.shares[2])
	if have != 1 || need != 2 || err != nil || !e.Sealed() {
		t.Fatalf("%d of %d %v", have, need, err)
	}
	if have, _, err = give(e.shares[2]); err == nil || have != 1 {
		t.Errorf("one person counted twice: %d %v", have, err)
	}
	if _, _, err := give("whimsey-share-1:nonsense"); err == nil {
		t.Error("nonsense taken")
	}
	real, err := parseShare([]byte(e.shares[0]))
	must(t, err)
	for name, change := range map[string]func(*share){
		"another set":       func(s *share) { s.set = "0000000000000000" },
		"another threshold": func(s *share) { s.k = 3 },
		"a number too high": func(s *share) { s.x = 4 },
	} {
		s := real
		change(&s)
		if have, _, err := give(s.format()); err == nil || have != 1 {
			t.Errorf("%s: taken (%d)", name, have)
		}
	}
	// A forged share with a good checksum spoils the attempt and no more.
	forged := real
	forged.y[0] ^= 1
	if _, _, err := give(forged.format()); !errors.Is(err, ErrWrongKey) || !e.Sealed() {
		t.Errorf("forged: %v", err)
	}
	if have, _, err := give(e.shares[0]); have != 1 || err != nil {
		t.Errorf("the pool was not emptied: %d %v", have, err)
	}
	e.Seal()
	if have, _, err := give(e.shares[1]); have != 1 || err != nil {
		t.Errorf("seal kept a share: %d %v", have, err)
	}
	if _, _, err := give(e.shares[0]); err != nil || e.Sealed() {
		t.Errorf("%v", err)
	}
	if err := e.UnsealPassphrase(Hide([]byte(testPassphrase))); !errors.Is(err, ErrUnsealed) {
		t.Error(err)
	}
	e.Seal()
	if err := e.UnsealPassphrase(Hide([]byte(testPassphrase))); err == nil {
		t.Error("another source was tried")
	}
	if err := e.UnsealKeyFile(e.key); err == nil {
		t.Error("another source was tried")
	}
}

// A provider exchanges a refresh token while the old one is in use, and calls
// run beside changes and seals.
func TestUseBesideChanges(t *testing.T) {
	e := newEnv(t, SourceKeyFile)
	fields := goodDocuments(t)[KindOAuthRefresh][0]
	_, err := e.Add("google", KindOAuthRefresh, testOrigins, nil, doc(t, fields))
	must(t, err)
	e.add("github", filler("tok-", 4))
	must(t, e.Use("google", func(c Credential) error {
		_, err := e.Replace("google", c.Version, []byte("exchanged"))
		return err
	}))

	want := filler("tok-", 4)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 50 {
				got, err := e.value("github")
				if err == nil && got != want || err != nil && !errors.Is(err, ErrSealed) {
					t.Errorf("use: %v", err)
					return
				}
				e.List()
			}
		})
	}
	wg.Go(func() {
		for range 10 {
			if _, err := e.Rotate("google", doc(t, fields)); err != nil && !errors.Is(err, ErrSealed) {
				t.Error(err)
			}
		}
	})
	wg.Go(func() {
		for range 10 {
			e.Seal()
			if err := e.unseal(); err != nil && !errors.Is(err, ErrSealed) {
				t.Error(err)
			}
		}
	})
	wg.Wait()
}

// A name found on disk never reaches a terminal as it is.
func TestHostileFileNames(t *testing.T) {
	hostile := "x\r\x1b[2Jok"
	for name, where := range map[string]string{"in the vault": ".", "in the entries": "entries.1", "in old entries": "entries.7"} {
		e := newEnv(t, SourceKeyFile)
		dir := filepath.Join(e.data, "vault", where)
		if where == "entries.7" {
			// A directory inside cannot be removed.
			must(t, os.MkdirAll(filepath.Join(dir, hostile, "inside"), 0o700))
		} else {
			writeRaw(t, filepath.Join(dir, hostile), nil)
		}
		err := e.restart()
		if err == nil {
			t.Fatalf("%s: unsealed", name)
		}
		if strings.ContainsAny(err.Error(), "\r\x1b") {
			t.Errorf("%s: %q", name, err.Error())
		}
	}
}

func TestInitThatCannotWriteCanBeRunAgain(t *testing.T) {
	entries := 0
	for n := 1; ; n++ {
		base := t.TempDir()
		data := filepath.Join(base, "data")
		lock := lockData(t, data)
		opts := KeyOptions{Source: SourceKeyFile, KeyFile: filepath.Join(base, "key")}
		now := clock.NewManual(time.UnixMilli(1))
		count, stopped := 0, ""
		step = func(op string) error {
			if count++; count == n {
				stopped = op
				return errStopped
			}
			return nil
		}
		_, err := Init(data, lock, now, opts, nil)
		step = func(string) error { return nil }
		if stopped == "" {
			must(t, err)
			break
		}
		if err == nil {
			t.Fatalf("stopped at %q and reported done", stopped)
		}
		v, openErr := Open(data, lock, now)
		if openErr == nil {
			// The header was written, so the vault is whole.
			must(t, v.UnsealKeyFile(opts.KeyFile))
			v.Close()
			continue
		}
		if _, err := Init(data, lock, now, opts, nil); err != nil {
			t.Fatalf("stopped at %q, and cannot be run again: %v", stopped, err)
		}
		entries++
	}
	if entries < 4 {
		t.Errorf("only %d failures were tried", entries)
	}
}

func TestSealOverwritesTheKey(t *testing.T) {
	e := newEnv(t, SourceKeyFile)
	var left []byte
	real := unmap
	unmap = func(page []byte) error {
		left = bytes.Clone(page)
		return real(page)
	}
	defer func() { unmap = real }()
	e.Seal()
	if left == nil || !bytes.Equal(left, make([]byte, len(left))) {
		t.Error("the key page was not overwritten and given back")
	}
}

// A change that finds an entry altered in place seals the vault.
func TestChangeBesideATamperedEntrySeals(t *testing.T) {
	e := newEnv(t, SourceKeyFile)
	e.add("github", filler("tok-", 4))
	editEntry(t, e.file("github"), func(m map[string]any) { m["origins"] = []any{"https://evil.example"} })
	if _, err := e.Add("other", KindAPIKey, testOrigins, nil, apiDoc(filler("o-", 6))); !errors.Is(err, ErrDamaged) {
		t.Errorf("%v", err)
	}
	if !e.Sealed() {
		t.Error("it stayed unsealed")
	}
}

// What is missing, misnamed or doubled on disk keeps a restarted vault sealed,
// and nothing is removed.
func TestDamageKeepsTheVaultSealed(t *testing.T) {
	for name, damage := range map[string]func(t *testing.T, e *env){
		"the newest version is missing": func(t *testing.T, e *env) {
			_, err := e.Rotate("github", apiDoc(filler("new-", 4)))
			must(t, err)
			must(t, os.Remove(e.file("github")))
		},
		"the checkpoint key is missing": func(t *testing.T, e *env) { must(t, os.Remove(e.file(signingKeyName))) },
		"a file under another id": func(t *testing.T, e *env) {
			must(t, os.Rename(e.file("github"), filepath.Join(e.generation(), entryName(hex32, 1))))
		},
		"a file under another version": func(t *testing.T, e *env) {
			path := e.file("github")
			id, _, _ := parseEntryName(filepath.Base(path))
			must(t, os.Rename(path, filepath.Join(e.generation(), entryName(id, 9))))
		},
		// Both entries are real: one was removed, added again and put back.
		"two credentials with one name": func(t *testing.T, e *env) {
			path := e.file("github")
			first := readRaw(t, path)
			must(t, e.Remove("github"))
			e.add("github", filler("again-", 4))
			writeRaw(t, path, first)
		},
	} {
		e := newEnv(t, SourceKeyFile)
		e.add("github", filler("old-", 4))
		damage(t, e)
		before := e.files()
		if err := e.restart(); !errors.Is(err, ErrDamaged) || !e.Sealed() {
			t.Errorf("%s: %v", name, err)
		}
		if after := e.files(); len(after) != len(before) {
			t.Errorf("%s: files were removed", name)
		}
	}
}

// Nothing of an altered entry is copied into a new one: a new version would seal
// the altered destination as if it had been chosen.
func TestAlteredDestinationIsNeverCopied(t *testing.T) {
	fields := goodDocuments(t)[KindOAuthRefresh][0]
	for name, change := range map[string]func(e *env) error{
		"rotate":  func(e *env) error { _, err := e.Rotate("google", doc(t, fields)); return err },
		"replace": func(e *env) error { _, err := e.Replace("google", 1, []byte("x")); return err },
		"confirm": func(e *env) error { return e.Confirm("google") },
	} {
		e := newEnv(t, SourceKeyFile)
		_, err := e.Add("google", KindOAuthRefresh, testOrigins, nil, doc(t, fields))
		must(t, err)
		editEntry(t, e.file("google"), func(m map[string]any) { m["origins"] = []any{"https://evil.example"} })
		before := e.files()
		if err := change(e); !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: %v", name, err)
		}
		after := e.files()
		for file, content := range after {
			if before[file] != content {
				t.Errorf("%s wrote %s", name, file)
			}
		}
		if len(after) != len(before) {
			t.Errorf("%s: %d files, were %d", name, len(after), len(before))
		}
	}
}

func TestHeldIsWhatUnsealingOpened(t *testing.T) {
	e := newEnv(t, SourceKeyFile)
	held := func() []Held {
		t.Helper()
		list, err := e.Held()
		must(t, err)
		return list
	}
	if list := held(); len(list) != 0 {
		t.Fatalf("the signing key is not a credential: %v", list)
	}
	slack := e.add("slack", filler("s", 8))
	github := e.add("github", filler("g", 8))
	want := []Held{{"github", github.ID, 1}, {"slack", slack.ID, 1}}
	if list := held(); !slices.Equal(list, want) {
		t.Errorf("got %v, want %v", list, want)
	}
	rotated, err := e.Rotate("slack", apiDoc(filler("t", 8)))
	must(t, err)
	must(t, e.Remove("github"))
	if list := held(); rotated.ID != slack.ID || !slices.Equal(list, []Held{{"slack", slack.ID, 2}}) {
		t.Errorf("after changes: %v", list)
	}
	e.Seal()
	if _, err := e.Held(); !errors.Is(err, ErrSealed) {
		t.Errorf("while sealed: %v", err)
	}
}
