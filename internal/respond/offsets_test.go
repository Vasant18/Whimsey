package respond

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/scan"
)

// kind is a secret and the stretch of it that must never be shown.
type kind struct {
	secret   string
	from, to int
}

func kinds() map[string]kind {
	after := func(prefix, secret string) kind { return kind{secret, len(prefix), len(secret)} }
	pemKey := func(seed string) kind {
		begin := "-----BEGIN " + "PRIVATE KEY-----\n"
		body := random(seed+"1") + random(seed+"2") + "\n" + random(seed+"3")
		return kind{begin + body + "\n-----END " + "PRIVATE KEY-----", len(begin), len(begin) + len(body)}
	}
	held := func(seed string) kind { return kind{random(seed), 0, 40} }
	return map[string]kind{
		"a held key":           held("stored"),
		"a held client secret": held("client secret"),
		"a held refresh token": after("1//0", "1//0"+random("refresh")),
		"a held minted token":  after("ghs_", minted),
		"a held private key":   pemKey("held"),
		"a private key":        pemKey("loose"),
		"a GitHub token":       after("ghp_", "ghp_"+random("loose")[:36]),
		"a fine-grained token": after("github_pat_", "github_pat_"+random("fine")),
		"a Slack token":        after("xoxb-", "xoxb-"+"123456789012-"+random("slack")[:24]),
		"an AWS key ID":        after("AKIA", "AKIA"+strings.ToUpper(random("aws")[:16])),
		"a Stripe key":         after("sk_live_", "sk_live_"+random("stripe")[:24]),
		"a JWT":                after("eyJ", "eyJ"+random("h")[:20]+"."+random("c")+"."+random("s")),
	}
}

// holds is a set that knows the held kinds.
func holds(t *testing.T) *scan.Set {
	s := known(t)
	for name, k := range kinds() {
		if strings.HasPrefix(name, "a held") {
			if err := s.Add(name, []byte(k.secret)); err != nil {
				t.Fatal(err)
			}
		}
	}
	return s
}

// encodings spell a text, and say how many bytes each byte of it becomes.
var encodings = map[string]struct {
	ratio float64
	spell func(string) string
}{
	"plain":        {1, func(s string) string { return s }},
	"base64":       {4.0 / 3, func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }},
	"base64 url":   {4.0 / 3, func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }},
	"base64 twice": {16.0 / 9, func(s string) string { return b64(b64(s)) }},
	"url":          {3, func(s string) string { return eachByte(s, "%%%02X") }},
	"json":         {6, func(s string) string { return eachByte(s, `\u%04x`) }},
	"hex":          {2, func(s string) string { return hex.EncodeToString([]byte(s)) }},
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func eachByte(s, format string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		fmt.Fprintf(&b, format, c)
	}
	return b.String()
}

// However a secret is spelled and wherever it is cut in two, the answer is
// refused or shows no 12 bytes of it.
func TestASecretCutAtAnyOffsetIsRefusedOrClean(t *testing.T) {
	for name, k := range kinds() {
		for encoding, e := range encodings {
			t.Run(name+"/"+encoding, func(t *testing.T) {
				t.Parallel()
				set := holds(t)
				text := e.spell(k.secret)
				from := int(math.Ceil(float64(k.from) * e.ratio))
				to := min(int(float64(k.to)*e.ratio), len(text))
				window := int(math.Ceil(12 * e.ratio))
				for at := 1; at < len(text); at += sampled {
					for layout, a := range map[string]Answer{
						"two fields": body(map[string]any{"a": text[:at], "b": text[at:]}),
						"two items":  body(map[string]any{"list": []any{text[:at], text[at:]}}),
					} {
						r, err := Process(reads("a", "b", "list"), a, set)
						if err != nil {
							continue
						}
						out := shown(t, r, nil)
						if hits, ferr := set.Find(out); ferr != nil || len(hits) > 0 {
							t.Fatalf("cut at %d, %s: %v %v in %s", at, layout, hits, ferr, out)
						}
						data := canonical(t, r.Data)
						// The answer is JSON, which spells a backslash twice.
						data = strings.ReplaceAll(data, `\\`, `\`)
						data = strings.ReplaceAll(data, `\n`, "\n")
						for i := from; i+window <= to; i++ {
							if strings.Contains(data, text[i:i+window]) {
								t.Fatalf("cut at %d, %s: %q is shown in %s", at, layout, text[i:i+window], data)
							}
						}
					}
				}
			})
		}
	}
}
