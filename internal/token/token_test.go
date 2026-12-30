package token

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/clock"
)

var epoch = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

type signer struct {
	priv ed25519.PrivateKey
	key  Key
}

func newSigner(t testing.TB) signer {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return signer{priv: priv, key: Key{Public: pub}}
}

func (s signer) kid() string { return KeyID(s.key.Public) }

func (s signer) claims() map[string]any {
	return map[string]any{
		"iss": "veilcp", "sub": "support-bot", "roles": []string{"support-agent"}, "aud": []string{"whimsey"},
		"iat": epoch.Unix(), "exp": epoch.Unix() + 300, "jti": strings.Repeat("a1", 16),
		"kid": s.kid(), "lk": strings.Repeat("b2", 8),
	}
}

func (s signer) signRaw(payload []byte) string {
	body := base64.RawURLEncoding.EncodeToString(payload)
	sig := ed25519.Sign(s.priv, []byte("veil agent token v1\x00"+body))
	return "v1." + body + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (s signer) sign(t testing.TB, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return s.signRaw(payload)
}

// with returns a signed token whose claims are changed; a nil value removes one.
func (s signer) with(t testing.TB, changes map[string]any) string {
	t.Helper()
	c := s.claims()
	maps.Copy(c, changes)
	for k, v := range changes {
		if v == nil {
			delete(c, k)
		}
	}
	return s.sign(t, c)
}

func verifier(t testing.TB, clk clock.Clock, signers ...signer) *Verifier {
	t.Helper()
	var pins []string
	var keys []Key
	for _, s := range signers {
		pins = append(pins, Fingerprint(s.key.Public))
		keys = append(keys, s.key)
	}
	v, err := NewVerifier("whimsey", pins, clk)
	if err != nil {
		t.Fatal(err)
	}
	v.SetKeys(keys)
	return v
}

func refused(t *testing.T, v *Verifier, name, tok string, want error) {
	t.Helper()
	c, err := v.Verify(tok)
	if !errors.Is(err, want) {
		t.Errorf("%s: got %v, want %v", name, err, want)
	}
	if c.Agent != "" || c.Bearer() != "" {
		t.Errorf("%s: a refused token still gave claims", name)
	}
}

func TestAGoodTokenGivesItsClaims(t *testing.T) {
	s := newSigner(t)
	v := verifier(t, clock.NewManual(epoch), s)
	tok := s.sign(t, s.claims())
	c, err := v.Verify(tok)
	if err != nil {
		t.Fatal(err)
	}
	if c.Agent != "support-bot" || c.ID != strings.Repeat("a1", 16) || c.Scopes != nil ||
		!c.Issued.Equal(epoch) || !c.Expires.Equal(epoch.Add(5*time.Minute)) || c.Bearer() != tok {
		t.Errorf("claims: %s %s %v %v %v", c.Agent, c.ID, c.Scopes, c.Issued, c.Expires)
	}
}

func TestClaimsNeverPrintTheToken(t *testing.T) {
	s := newSigner(t)
	tok := s.sign(t, s.claims())
	c, err := verifier(t, clock.NewManual(epoch), s).Verify(tok)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{fmt.Sprintf("%v %+v %#v %v", c, c, &c, []any{c}), string(encoded)} {
		if strings.Contains(out, tok[3:30]) {
			t.Errorf("the token is printed: %s", out)
		}
	}
}

func TestWrongAudienceRefused(t *testing.T) {
	s := newSigner(t)
	v := verifier(t, clock.NewManual(epoch), s)
	for name, aud := range map[string]any{
		"absent": nil, "empty": []string{}, "another plane": []string{"laptop"}, "a prefix": []string{"whimse"},
		"longer": []string{"whimsey-2"}, "another case": []string{"Whimsey"}, "a star": []string{"*"}, "empty name": []string{""},
	} {
		refused(t, v, name, s.with(t, map[string]any{"aud": aud}), ErrAudience)
	}
	c, err := v.Verify(s.with(t, map[string]any{"aud": []string{"laptop", "whimsey"}}))
	if err != nil || !slices.Equal(c.Audience, []string{"laptop", "whimsey"}) {
		t.Errorf("one of two audiences: %v %v", c.Audience, err)
	}
}

func TestLifetime(t *testing.T) {
	s := newSigner(t)
	clk := clock.NewManual(epoch)
	v := verifier(t, clk, s)
	now := epoch.Unix()
	for _, c := range []struct {
		name     string
		iat, exp int64
		want     error
	}{
		{"expires now", now - 300, now, ErrExpired},
		{"expired", now - 600, now - 1, ErrExpired},
		{"one second left", now - 299, now + 1, nil},
		{"the longest life", now, now + 900, nil},
		{"too long", now, now + 901, ErrClaims},
		{"ends when it starts", now + 1, now + 1, ErrClaims},
		{"ends before it starts", now + 10, now + 5, ErrClaims},
		{"a clock a little ahead", now + 60, now + 360, nil},
		{"a clock too far ahead", now + 61, now + 361, ErrNotYet},
		{"no start", 0, now + 300, ErrClaims},
		{"a negative start", -1, now + 300, ErrClaims},
		{"a lifetime that overflows", -9e18, 9e18, ErrClaims},
		{"a huge one", 1, 1 << 62, ErrClaims},
	} {
		tok := s.with(t, map[string]any{"iat": c.iat, "exp": c.exp})
		if c.want == nil {
			if _, err := v.Verify(tok); err != nil {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		refused(t, v, c.name, tok, c.want)
	}
}

// A token is a bearer token: it may be used again until it expires, never after.
func TestAReplayedTokenEndsWhenItExpires(t *testing.T) {
	s := newSigner(t)
	clk := clock.NewManual(epoch)
	v := verifier(t, clk, s)
	tok := s.sign(t, s.claims())
	for range 3 {
		if _, err := v.Verify(tok); err != nil {
			t.Fatal(err)
		}
		clk.Advance(99 * time.Second)
	}
	clk.Advance(3 * time.Second)
	refused(t, v, "replayed after it expired", tok, ErrExpired)
}

func TestOnlyPinnedKeysSign(t *testing.T) {
	pinnedKey, other := newSigner(t), newSigner(t)
	clk := clock.NewManual(epoch)
	v, err := NewVerifier("whimsey", []string{Fingerprint(pinnedKey.key.Public)}, clk)
	if err != nil {
		t.Fatal(err)
	}
	good := pinnedKey.sign(t, pinnedKey.claims())
	refused(t, v, "no keys fetched yet", good, ErrSignature)

	unpinned := v.SetKeys([]Key{pinnedKey.key, other.key})
	if len(unpinned) != 1 || unpinned[0] != Fingerprint(other.key.Public) {
		t.Errorf("unpinned: %v", unpinned)
	}
	refused(t, v, "served but not pinned", other.sign(t, other.claims()), ErrSignature)
	refused(t, v, "another key under a pinned id", other.with(t, map[string]any{"kid": pinnedKey.kid()}), ErrSignature)
	refused(t, v, "a pinned key under another id", pinnedKey.with(t, map[string]any{"kid": other.kid()}), ErrSignature)
	refused(t, v, "an unknown id", pinnedKey.with(t, map[string]any{"kid": "0000000000000000"}), ErrSignature)
	refused(t, v, "no id", pinnedKey.with(t, map[string]any{"kid": nil}), ErrSignature)

	v.SetKeys([]Key{other.key})
	refused(t, v, "a pinned key no longer served", good, ErrSignature)
	v.SetKeys(nil)
	refused(t, v, "nothing served", good, ErrSignature)
	if v.Usable() {
		t.Error("usable with no key")
	}
}

func TestARetiredKeyStopsAfterTheLongestToken(t *testing.T) {
	s := newSigner(t)
	clk := clock.NewManual(epoch)
	retired := s.key
	retired.Retired = epoch
	for name, keys := range map[string][]Key{
		"retired": {retired}, "listed as both": {s.key, retired}, "listed as both, the other way": {retired, s.key},
	} {
		clk := clock.NewManual(epoch)
		v := verifier(t, clk, s)
		v.SetKeys(keys)
		tok := s.with(t, map[string]any{"iat": epoch.Unix(), "exp": epoch.Unix() + 900})
		// Whoever holds a key that was retired signs nothing new with it.
		late := s.with(t, map[string]any{"iat": epoch.Unix() + 1, "exp": epoch.Unix() + 900})
		clk.Advance(14 * time.Minute)
		if _, err := v.Verify(tok); err != nil {
			t.Errorf("%s: inside the grace: %v", name, err)
		}
		refused(t, v, name+": signed after the retirement", late, ErrSignature)
		clk.Advance(2*time.Minute - time.Second)
		if !v.Usable() {
			t.Errorf("%s: not usable inside the grace", name)
		}
		clk.Advance(time.Second)
		refused(t, v, name+": after the grace", tok, ErrSignature)
		if v.Usable() {
			t.Errorf("%s: usable after the grace", name)
		}
	}
	v := verifier(t, clk, s)
	old := s.key
	old.Retired = epoch.Add(-time.Hour)
	other := newSigner(t)
	if got := v.SetKeys([]Key{old, {Public: other.key.Public, Retired: epoch.Add(-time.Hour)}}); len(got) != 0 {
		t.Errorf("a key that can sign nothing is no warning: %v", got)
	}
}

func TestPins(t *testing.T) {
	good := "sha256:" + strings.Repeat("0", 64)
	for name, pins := range map[string][]string{
		"absent": nil, "empty": {}, "empty text": {""}, "a key id": {"sha256:" + strings.Repeat("0", 16)},
		"upper case": {"sha256:" + strings.Repeat("A", 64)}, "no prefix": {strings.Repeat("0", 64)}, "one bad of two": {good, "x"},
		"a trailing line": {good + "\n"},
	} {
		if _, err := NewVerifier("whimsey", pins, clock.System{}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, plane := range map[string]string{"empty": "", "bad": "Whim sey"} {
		if _, err := NewVerifier(plane, []string{good}, clock.System{}); err == nil {
			t.Errorf("plane %s: accepted", name)
		}
	}
	if _, err := NewVerifier("whimsey", []string{good}, nil); err == nil {
		t.Error("no clock: accepted")
	}
}

func TestClaimsAreStrict(t *testing.T) {
	s := newSigner(t)
	v := verifier(t, clock.NewManual(epoch), s)
	for name, change := range map[string]map[string]any{
		"another issuer": {"iss": "other"}, "no issuer": {"iss": nil}, "no agent": {"sub": nil}, "empty agent": {"sub": ""},
		"an agent with a slash": {"sub": "a/b"}, "an agent with a newline": {"sub": "a\nb"},
		"no token id": {"jti": nil}, "a short token id": {"jti": "abc"}, "a token id with a space": {"jti": "aaaa aaaa"},
		"no login key": {"lk": nil}, "empty login key": {"lk": ""}, "a long login key": {"lk": strings.Repeat("a", 65)},
		"an unknown claim": {"admin": true}, "another case": {"Sub": "root"}, "a fraction": {"exp": 1.5},
		"a list for the agent": {"sub": []string{"a"}}, "scopes as text": {"scopes": "github:*"},
	} {
		refused(t, v, name, s.with(t, change), ErrClaims)
	}
	base, err := json.Marshal(s.claims())
	if err != nil {
		t.Fatal(err)
	}
	open := strings.TrimSuffix(string(base), "}")
	for name, payload := range map[string]string{
		"a repeated claim": open + `,"sub":"root"}`,
		"a variant claim":  open + `,"SUB":"root"}`,
		"null scopes":      open + `,"scopes":null}`,
		"trailing data":    string(base) + `{}`,
		"a list":           `[` + string(base) + `]`,
		"not JSON":         `{`,
		"invalid UTF-8":    open + `,"scopes":["` + "\xff" + `:a"]}`,
	} {
		refused(t, v, name, s.signRaw([]byte(payload)), ErrClaims)
	}
}

func TestOnlyOneSpellingIsAToken(t *testing.T) {
	s := newSigner(t)
	v := verifier(t, clock.NewManual(epoch), s)
	tok := s.sign(t, s.claims())
	parts := strings.Split(tok, ".")
	body, sig := parts[1], parts[2]
	alphabet := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	// The last character of a 64-byte signature has four unused bits.
	last := strings.IndexByte(alphabet, sig[len(sig)-1])
	for name, bad := range map[string]string{
		"empty": "", "one part": "v1", "two parts": "v1." + body, "four parts": tok + ".x",
		"no version": "." + body + "." + sig, "another version": "v2." + body + "." + sig, "upper version": "V1." + body + "." + sig,
		"a space before": " " + tok, "a newline after": tok + "\n", "a carriage return after": tok + "\r",
		"a newline in the signature":         "v1." + body + "." + sig[:10] + "\n" + sig[10:],
		"a carriage return in the signature": "v1." + body + "." + sig[:10] + "\r" + sig[10:],
		"padding":                            tok + "==", "unused bits set": tok[:len(tok)-1] + string(alphabet[last+1]),
		"no signature": "v1." + body + ".", "a short signature": "v1." + body + "." + sig[:40],
		"a zero signature": "v1." + body + "." + strings.Repeat("A", 86),
		"no claims":        "v1.." + sig,
	} {
		if _, err := v.Verify(bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSizeLimit(t *testing.T) {
	s := newSigner(t)
	v := verifier(t, clock.NewManual(epoch), s)
	var under, over string
	for n := 2000; ; n++ {
		tok := s.with(t, map[string]any{"roles": []string{strings.Repeat("r", n)}})
		if len(tok) > 4096 {
			over = tok
			break
		}
		under = tok
	}
	if _, err := v.Verify(under); err != nil {
		t.Errorf("%d bytes: %v", len(under), err)
	}
	refused(t, v, "over the limit", over, ErrMalformed)
}

// Nothing but Ed25519 over the text of the claims, under the token's own domain.
func TestNoOtherSignatureWillDo(t *testing.T) {
	s := newSigner(t)
	v := verifier(t, clock.NewManual(epoch), s)
	payload, err := json.Marshal(s.claims())
	if err != nil {
		t.Fatal(err)
	}
	body := base64.RawURLEncoding.EncodeToString(payload)
	enc := base64.RawURLEncoding.EncodeToString
	mac := hmac.New(sha256.New, s.key.Public)
	mac.Write([]byte("veil agent token v1\x00" + body))
	for name, sig := range map[string][]byte{
		"HMAC with the public key": mac.Sum(nil),
		"HMAC padded to 64 bytes":  append(mac.Sum(nil), mac.Sum(nil)...),
		"no domain":                ed25519.Sign(s.priv, []byte(body)),
		"the login domain":         ed25519.Sign(s.priv, []byte("veil agent login v1\x00"+body)),
		"the decoded claims":       ed25519.Sign(s.priv, append([]byte("veil agent token v1\x00"), payload...)),
		"64 zeros":                 make([]byte, 64),
	} {
		want := ErrSignature
		if len(sig) != ed25519.SignatureSize {
			want = ErrMalformed
		}
		refused(t, v, name, "v1."+body+"."+enc(sig), want)
	}
}

func TestScopesNarrow(t *testing.T) {
	s := newSigner(t)
	v := verifier(t, clock.NewManual(epoch), s)
	permits := func(scopes any, connection, tool string) bool {
		t.Helper()
		c, err := v.Verify(s.with(t, map[string]any{"scopes": scopes}))
		if err != nil {
			t.Fatal(err)
		}
		return c.Permits(connection, tool)
	}
	if !permits(nil, "github", "get_issue") {
		t.Error("a token with no scopes is not narrowed")
	}
	if permits([]string{}, "github", "get_issue") {
		t.Error("an empty list of scopes permits")
	}
	for _, c := range []struct {
		scope, connection, tool string
		want                    bool
	}{
		{"github:get_issue", "github", "get_issue", true}, {"github:get_issue", "github", "get_issues", false},
		{"github:get_issues", "github", "get_issue", false}, {"github:get_issue*x", "github", "get_issue", false},
		{"github:get_issue", "github-2", "get_issue", false}, {"github:*", "github", "get_issue", true},
		{"*:*", "github", "get_issue", true}, {"git*:get_*", "github", "get_issue", true},
		{"github:get_*", "github", "comment_issue", false}, {"*:get_issue", "slack", "get_issue", true},
		{"*", "github", "get_issue", false}, {"github", "github", "get_issue", false}, {":get_issue", "github", "get_issue", false},
		{"github:", "github", "", false}, {"g*b:*e", "github", "get_issue", true}, {"github:get:*", "github", "get:x", false},
	} {
		if got := permits([]string{c.scope}, c.connection, c.tool); got != c.want {
			t.Errorf("%s permits %s:%s = %v", c.scope, c.connection, c.tool, got)
		}
	}
	if (Claims{}).Permits("github", "get_issue") {
		t.Error("claims that were never verified permit")
	}
}
