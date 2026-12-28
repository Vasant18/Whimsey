//go:build unix

package vault

import (
	"bytes"
	"encoding/base64"
	"encoding/gob"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"encoding/xml"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"text/template"
)

// filler builds a test value at run time, so no secret is written in the code.
func filler(prefix string, n int) string { return prefix + strings.Repeat("Qz7", n) }

// leaks reports whether out shows the secret in any form a printer might use.
func leaks(out, secret string) bool {
	part := secret[:6]
	var decimal, gosyntax []string
	for _, b := range []byte(part) {
		decimal = append(decimal, fmt.Sprint(b))
		gosyntax = append(gosyntax, fmt.Sprintf("0x%x", b))
	}
	for _, form := range []string{
		part, hex.EncodeToString([]byte(part)), strings.ToUpper(hex.EncodeToString([]byte(part))),
		base64.StdEncoding.EncodeToString([]byte(part)),
		strings.Join(decimal, " "), strings.Join(decimal, ","), strings.Join(gosyntax, ", "),
	} {
		if strings.Contains(out, form) {
			return true
		}
	}
	return false
}

type outer struct {
	Exported Secret
	hidden   Secret
	deeper   *struct{ s []Secret }
}

func printed(v any) string {
	var b strings.Builder
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%o", "%b", "%p", "%c", "%U", "%e", "%t", "%-20.3s", "%08v", "%T"} {
		fmt.Fprintf(&b, verb+"\n", v)
	}
	b.WriteString(fmt.Sprint(v) + fmt.Sprintln(v) + fmt.Errorf("x: %w %v", nil, v).Error() + fmt.Sprintf("%!", v))
	return b.String()
}

func TestSecretTypeNeverPrints(t *testing.T) {
	plain := filler("zq-plain-", 6)
	s := newSecret([]byte(plain))
	if string(s.Reveal()) != plain || s.Len() != len(plain) {
		t.Fatal("the holder cannot read it")
	}
	nested := outer{Exported: s, hidden: s, deeper: &struct{ s []Secret }{[]Secret{s}}}
	shares := newShares([]string{plain})
	values := map[string]any{
		"value": s, "pointer": &s, "struct": nested, "struct pointer": &nested, "slice": []Secret{s},
		"map": map[string]Secret{"a": s}, "key material": Credential{Value: s, ClientSecret: s},
		"shares": shares, "shares pointer": &shares, "hidden": Hide([]byte(plain)),
		"options": KeyOptions{Passphrase: Hide([]byte(plain))}, "options pointer": &KeyOptions{Passphrase: Hide([]byte(plain))},
	}
	for name, v := range values {
		if out := printed(v); leaks(out, plain) {
			t.Errorf("%s printed: %s", name, out)
		}
		var log bytes.Buffer
		for _, h := range []slog.Handler{slog.NewTextHandler(&log, nil), slog.NewJSONHandler(&log, nil)} {
			slog.New(h).Info("m", "v", v, slog.Any("w", v))
		}
		if leaks(log.String(), plain) {
			t.Errorf("%s logged: %s", name, log.String())
		}
		for how, marshal := range map[string]func(any) ([]byte, error){
			"json": json.Marshal, "xml": xml.Marshal,
			"json v2": func(v any) ([]byte, error) { return jsonv2.Marshal(v) },
			"gob": func(v any) ([]byte, error) {
				var b bytes.Buffer
				err := gob.NewEncoder(&b).Encode(v)
				return b.Bytes(), err
			},
		} {
			if out, err := marshal(v); leaks(string(out), plain) || err != nil && leaks(err.Error(), plain) {
				t.Errorf("%s serialised by %s: %s %v", name, how, out, err)
			}
		}
		var page bytes.Buffer
		template.Must(template.New("t").Parse(`{{.}} {{printf "%s %v %x" . . .}}`)).Execute(&page, v)
		if leaks(page.String(), plain) {
			t.Errorf("%s in a template: %s", name, page.String())
		}
	}
	// Serialising a secret fails loudly; it does not write a placeholder that
	// could be stored and read back as the value.
	for _, v := range []any{s, &s, []Secret{s}, shares, Hide([]byte(plain))} {
		if out, err := json.Marshal(v); err == nil {
			t.Errorf("%T was serialised as %s", v, out)
		}
	}
}

func TestWipedSecretIsEmpty(t *testing.T) {
	b := []byte(filler("zq-wipe-", 4))
	s := newSecret(b)
	copied := s
	held := s.Reveal()
	s.wipe()
	if s.Reveal() != nil || copied.Reveal() != nil || copied.Len() != 0 {
		t.Error("a wiped secret still reads")
	}
	for _, x := range [][]byte{b, held} {
		if !bytes.Equal(x, make([]byte, len(x))) {
			t.Error("the bytes were not overwritten")
		}
	}
	var zero Secret
	if zero.Reveal() != nil || zero.Len() != 0 {
		t.Error("the zero Secret holds something")
	}
	zero.wipe()
}
