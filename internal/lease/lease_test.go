//go:build unix

package lease

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/clock"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/statefs"
	"github.com/Vasant18/whimsey/internal/vault"
)

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// unsealAgain unseals the vault of setup.
func unsealAgain(t testing.TB, data string, v *vault.Vault) {
	t.Helper()
	must(t, v.UnsealKeyFile(filepath.Join(filepath.Dir(data), "kek")))
}

// setup is a data directory with an unsealed vault.
func setup(t testing.TB) (string, *statefs.Lock, *vault.Vault) {
	t.Helper()
	root := t.TempDir()
	data, key := filepath.Join(root, "data"), filepath.Join(root, "kek")
	d, err := statefs.Create(data)
	must(t, err)
	defer d.Close()
	lock, err := d.Lock()
	must(t, err)
	t.Cleanup(func() { lock.Close() })
	_, err = vault.Init(data, lock, clock.System{}, vault.KeyOptions{Source: vault.SourceKeyFile, KeyFile: key}, nil)
	must(t, err)
	v, err := vault.Open(data, lock, clock.System{})
	must(t, err)
	t.Cleanup(func() { v.Close() })
	must(t, v.UnsealKeyFile(key))
	return data, lock, v
}

var value = []byte("ghs_" + strings.Repeat("Qx4v", 9))

func secret() Secret {
	return Secret{Token: bytes.Clone(value), BaseURL: "https://github.acme.example", Origins: []string{"https://github.acme.example"},
		Repositories: []string{"acme/support"}, Permissions: map[string]string{"contents": "write"}}
}

func made() Lease {
	return Lease{ID: model.NewCallID(), Agent: "fix-bot", Connection: "github", Grant: "push-fix", Credential: "app",
		Provider: GitHub, CreatedMs: 1000, EndsMs: 2000, DiesMs: 3000}
}

// The parts of a session, built at run time.
var (
	sessionKey    = []byte("ASIA" + strings.Repeat("Q4VX", 4))
	sessionSecret = []byte(strings.Repeat("s3cr+Et/", 5))
	sessionToken  = []byte(strings.Repeat("Tok3n+Of/", 12))
)

func awsSession() Secret {
	return Secret{Token: bytes.Clone(sessionToken), KeyID: bytes.Clone(sessionKey), SecretKey: bytes.Clone(sessionSecret),
		SessionID: "AROAEXAMPLE000000000:lease-call_x", RoleARN: "arn:aws:iam::123456789012:role/whimsey-support",
		Region: "eu-west-1", S3Read: []string{"acme-reports/daily/"}}
}

func open(t testing.TB, data string, lock *statefs.Lock) *Store {
	t.Helper()
	s, err := Open(data, lock)
	must(t, err)
	t.Cleanup(func() { s.Close() })
	return s
}

func TestLeaseFilesAreSealed(t *testing.T) {
	data, lock, v := setup(t)
	s := open(t, data, lock)
	l := made()
	must(t, s.Add(l, secret(), v))
	if err := s.Add(l, secret(), v); err == nil {
		t.Fatal("added twice")
	}
	path := filepath.Join(data, "leases", l.ID+".json")
	written, err := os.ReadFile(path)
	must(t, err)
	info, err := os.Stat(path)
	must(t, err)
	encoded, _ := json.Marshal(value)
	for _, plain := range []string{string(value), strings.Trim(string(encoded), `"`), "acme/support", "github.acme.example"} {
		if bytes.Contains(written, []byte(plain)) {
			t.Error("in clear: ", plain)
		}
	}
	if info.Mode().Perm() != 0o600 {
		t.Error(info.Mode())
	}

	// After a restart it opens.
	again := open(t, data, lock)
	got, err := again.Secret(l.ID, v)
	must(t, err)
	if !bytes.Equal(got.Token, value) || got.Permissions["contents"] != "write" || len(again.List()) != 1 {
		t.Fatalf("%v", again.List())
	}
	if text := fmt.Sprintf("%v %+v %#v %s", got, got, &got, []Secret{got}); strings.Contains(text, string(value[4:])) {
		t.Error("printed: ", text)
	}

	// Each field that says what the lease is, changed.
	for field, change := range map[string]any{
		"agent": "other-bot", "connection": "github-two", "grant": "triage", "credential": "other-app",
		"created_ms": 1001, "ends_ms": 2999, "provider_ends_ms": 9000000, "revoke_failed": true, "ended": true,
	} {
		var doc map[string]any
		must(t, json.Unmarshal(written, &doc))
		doc[field] = change
		changed, err := json.Marshal(doc)
		must(t, err)
		must(t, os.WriteFile(path, changed, 0o600))
		// As after a restart, and as under the running process.
		if _, err := open(t, data, lock).Secret(l.ID, v); !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: after a restart %v", field, err)
		}
	}
	// Two files' sealed parts changed over.
	other := made()
	must(t, s.Add(other, secret(), v))
	var one, two file
	second, err := os.ReadFile(filepath.Join(data, "leases", other.ID+".json"))
	must(t, err)
	must(t, json.Unmarshal(written, &one))
	must(t, json.Unmarshal(second, &two))
	one.Key, one.Payload = two.Key, two.Payload
	changed, err := json.Marshal(one)
	must(t, err)
	must(t, os.WriteFile(path, changed, 0o600))
	if _, err := s.Secret(l.ID, v); !errors.Is(err, ErrDamaged) {
		t.Error("another lease's box: ", err)
	}
	// A box sealed as a held call's is not a lease's.
	one.Key, one.Payload, err = v.SealPayload(bound(one.lease()), []byte(`{"token":"YWJjZGVmZ2hpamts"}`))
	must(t, err)
	changed, err = json.Marshal(one)
	must(t, err)
	must(t, os.WriteFile(path, changed, 0o600))
	if _, err := s.Secret(l.ID, v); !errors.Is(err, ErrDamaged) {
		t.Error("a held call's box: ", err)
	}
	// What changes in a lease's life is not sealed, and keeps it openable.
	must(t, os.WriteFile(path, written, 0o600))
	s = open(t, data, lock)
	must(t, s.Mark(l.ID, true, true, v))
	got, err = s.Secret(l.ID, v)
	must(t, err)
	reopened := open(t, data, lock)
	if got, _ := reopened.Get(l.ID); !got.RevokeFailed || !got.Ended {
		t.Errorf("%+v", got)
	}
	got, err = reopened.Secret(l.ID, v)
	must(t, err)
	if !bytes.Equal(got.Token, value) {
		t.Error("another value after a change")
	}
	// A change that cannot be written is kept in this process, and the file
	// stays one that opens.
	v.Seal()
	if err := reopened.Mark(l.ID, false, false, v); err == nil {
		t.Error("written while sealed")
	}
	if now, _ := reopened.Get(l.ID); now.RevokeFailed || now.Ended {
		t.Errorf("not kept: %+v", now)
	}
	unsealAgain(t, data, v)
	_, err = reopened.Secret(l.ID, v)
	must(t, err)
	_, err = open(t, data, lock).Secret(l.ID, v)
	must(t, err)
	must(t, reopened.Remove(l.ID))
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Error("not removed")
	}
	v.Seal()
	if _, err := s.Secret(other.ID, v); !errors.Is(err, vault.ErrSealed) {
		t.Error(err)
	}
	if err := s.Add(made(), secret(), v); !errors.Is(err, vault.ErrSealed) {
		t.Error(err)
	}
}

func TestAFileThatIsNotALeaseStopsTheStart(t *testing.T) {
	for name, content := range map[string]struct{ file, text string }{
		"another name":  {"notes.txt", "x"},
		"not JSON":      {model.NewCallID() + ".json", "{"},
		"another's ID":  {model.NewCallID() + ".json", `{"schema":"whimsey.lease/1","id":"` + model.NewCallID() + `"}`},
		"nothing in it": {model.NewCallID() + ".json", `{}`},
	} {
		data, lock, _ := setup(t)
		open(t, data, lock)
		must(t, os.WriteFile(filepath.Join(data, "leases", content.file), []byte(content.text), 0o600))
		if _, err := Open(data, lock); !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAnAWSSessionIsSealed(t *testing.T) {
	data, lock, v := setup(t)
	s := open(t, data, lock)
	l := made()
	l.Connection, l.Credential, l.Provider = "reports", "aws", AWS
	must(t, s.Add(l, awsSession(), v))
	path := filepath.Join(data, "leases", l.ID+".json")
	written, err := os.ReadFile(path)
	must(t, err)
	plain := []string{"AROAEXAMPLE", "role/whimsey-support", "acme-reports"}
	for _, part := range [][]byte{sessionKey, sessionSecret, sessionToken} {
		encoded, _ := json.Marshal(part)
		plain = append(plain, string(part), strings.Trim(string(encoded), `"`))
	}
	for _, p := range plain {
		if bytes.Contains(written, []byte(p)) {
			t.Error("in clear: ", p)
		}
	}
	got, err := open(t, data, lock).Secret(l.ID, v)
	must(t, err)
	if len(got.Values()) != 3 || !bytes.Equal(got.KeyID, sessionKey) || !bytes.Equal(got.SecretKey, sessionSecret) ||
		!bytes.Equal(got.Token, sessionToken) || got.SessionID != awsSession().SessionID || got.Region != "eu-west-1" {
		t.Fatalf("%d values", len(got.Values()))
	}
	if text := fmt.Sprintf("%v %+v %#v %s", got, got, &got, []Secret{got}); strings.Contains(text, string(sessionSecret[:8])) ||
		strings.Contains(text, string(sessionKey[4:])) {
		t.Error("printed: ", text)
	}
	got.Wipe()
	for _, part := range got.Values() {
		if bytes.ContainsFunc(part, func(r rune) bool { return r != 0 }) {
			t.Error("a part was not wiped")
		}
	}
	// A session is not read as a token of GitHub, which Whimsey would try to revoke.
	var doc map[string]any
	must(t, json.Unmarshal(written, &doc))
	doc["provider"] = GitHub
	changed, err := json.Marshal(doc)
	must(t, err)
	must(t, os.WriteFile(path, changed, 0o600))
	if _, err := open(t, data, lock).Secret(l.ID, v); !errors.Is(err, ErrDamaged) {
		t.Error("the provider changed: ", err)
	}
	// Nor by the seal alone: a secret that either provider's lease could hold.
	both, whole := made(), awsSession()
	both.Provider, whole.Origins = AWS, []string{"https://github.acme.example"}
	must(t, s.Add(both, whole, v))
	path = filepath.Join(data, "leases", both.ID+".json")
	written, err = os.ReadFile(path)
	must(t, err)
	must(t, os.WriteFile(path, bytes.Replace(written, []byte(`"provider":"aws"`), []byte(`"provider":"github"`), 1), 0o600))
	if _, err := s.Secret(both.ID, v); err != nil {
		t.Fatal("as the running process holds it: ", err)
	}
	if _, err := open(t, data, lock).Secret(both.ID, v); !errors.Is(err, ErrDamaged) {
		t.Error("the provider changed: ", err)
	}
	if l.Revocable() || !made().Revocable() {
		t.Error("which provider's lease can be revoked")
	}
}

func TestALeaseWithoutAllItNeedsIsNotKept(t *testing.T) {
	data, lock, v := setup(t)
	s := open(t, data, lock)
	for name, change := range map[string]func(*Secret){
		"no token":      func(x *Secret) { x.Token = nil },
		"no key ID":     func(x *Secret) { x.KeyID = nil },
		"no secret key": func(x *Secret) { x.SecretKey = nil },
		"no session ID": func(x *Secret) { x.SessionID = "" },
		"no role":       func(x *Secret) { x.RoleARN = "" },
	} {
		l, x := made(), awsSession()
		l.Provider = AWS
		change(&x)
		if err := s.Add(l, x, v); err == nil {
			t.Error(name)
		}
	}
	for name, change := range map[string]func(*Secret){
		"no token":   func(x *Secret) { x.Token = nil },
		"no origins": func(x *Secret) { x.Origins = nil },
	} {
		x := secret()
		change(&x)
		if err := s.Add(made(), x, v); err == nil {
			t.Error("github, ", name)
		}
	}
	l := made()
	l.Provider = "cloudflare"
	if err := s.Add(l, secret(), v); err == nil {
		t.Error("a provider that does not lend")
	}
}

// A whole lease under another's name would be one lease held twice, and ended
// once.
func TestALeaseUnderAnotherNameStopsTheStart(t *testing.T) {
	data, lock, v := setup(t)
	s := open(t, data, lock)
	l := made()
	must(t, s.Add(l, secret(), v))
	written, err := os.ReadFile(filepath.Join(data, "leases", l.ID+".json"))
	must(t, err)
	must(t, os.WriteFile(filepath.Join(data, "leases", model.NewCallID()+".json"), written, 0o600))
	if _, err := Open(data, lock); !errors.Is(err, ErrDamaged) {
		t.Fatal(err)
	}
}

func FuzzLeaseFile(f *testing.F) {
	id := "call_" + strings.Repeat("0a", 16)
	l := made()
	l.ID = id
	whole, err := json.Marshal(written(l, vault.Box{Nonce: "n", Ciphertext: "c"}, vault.Box{Nonce: "n", Ciphertext: "c"}))
	must(f, err)
	f.Add(whole)
	f.Add([]byte(`{}`))
	f.Add(bytes.Replace(whole, []byte(`"provider":"github"`), []byte(`"provider":"aws"`), 1))
	f.Add(bytes.Replace(whole, []byte(`"provider":"github"`), []byte(`"provider":"cloudflare"`), 1))
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := parse(data, id)
		if err != nil {
			return
		}
		l := got.lease()
		if got.ID != id || !l.valid() || got.Schema != schemaName {
			t.Fatalf("taken: %q", data)
		}
	})
}
