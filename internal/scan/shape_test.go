package scan

import (
	"encoding/base64"
	"strings"
	"testing"
)

func shaped() map[string]string {
	pem := func(label string) string {
		return "-----BEGIN " + label + "-----\n" + filler("pem", 64) + "\n-----END " + label + "-----"
	}
	return map[string]string{
		"github classic": secretOf("ghp_", "g", 36), "github oauth": secretOf("gho_", "g", 36),
		"github user": secretOf("ghu_", "g", 36), "github install": secretOf("ghs_", "g", 36),
		"github refresh":  secretOf("ghr_", "g", 36),
		"github long":     secretOf("ghs_", "g", 20) + "." + filler("g2", 20) + "." + filler("g3", 20),
		"github grained":  secretOf("github_pat_", "g", 22) + "_" + filler("g4", 59),
		"slack bot":       "xoxb-" + "123456789012-" + filler("s", 24),
		"slack user":      "xoxp-" + "123456789012-" + filler("s", 24),
		"slack app":       "xapp-" + "1-" + filler("s", 24),
		"google access":   secretOf("ya29.", "y", 60),
		"google refresh":  secretOf("1//0", "r", 60),
		"google client":   secretOf("GOCSPX-", "c", 28),
		"aws":             "AKIA" + strings.ToUpper(filler("aws", 16)),
		"aws temporary":   "ASIA" + strings.ToUpper(filler("aws", 16)),
		"stripe":          secretOf("sk_live_", "s", 24),
		"stripe test":     secretOf("sk_test_", "s", 24),
		"stripe narrow":   secretOf("rk_live_", "s", 24),
		"stripe hook":     secretOf("whsec_", "s", 32),
		"jwt":             "eyJ" + filler("h", 20) + "." + filler("c", 30) + "." + filler("s", 40),
		"jwt unsigned":    "eyJ" + filler("h", 20) + "." + filler("c", 30) + ".",
		"rsa key":         pem("RSA " + "PRIVATE KEY"),
		"key":             pem("PRIVATE " + "KEY"),
		"openssh key":     pem("OPENSSH " + "PRIVATE KEY"),
		"pgp key":         pem("PGP " + "PRIVATE KEY BLOCK"),
		"encrypted key":   pem("ENCRYPTED " + "PRIVATE KEY"),
		"key without end": "-----BEGIN " + "PRIVATE " + "KEY-----\n" + filler("open", 64),
	}
}

func TestTextShapedLikeATokenIsReplaced(t *testing.T) {
	for name, token := range shaped() {
		got, n := Redact("before " + token + "\nafter")
		if n != 1 || !strings.HasPrefix(got, "before [secret]") || strings.Contains(got, token[len(token)-12:]) {
			t.Errorf("%s: %d, %q", name, n, got)
		}
		for encoding, text := range map[string]string{
			"base64": base64.StdEncoding.EncodeToString([]byte("x " + token)),
			"url":    percentAll(token, "%%%02X"),
		} {
			if shaped, err := Hidden(text); err != nil || !shaped {
				t.Errorf("%s in %s: %v %v", name, encoding, shaped, err)
			}
		}
	}
	two := shaped()["aws"] + " and " + shaped()["stripe"]
	if got, n := Redact(two); n != 2 || got != "[secret] and [secret]" {
		t.Errorf("%d %q", n, got)
	}
}

func TestOrdinaryTextIsLeftAlone(t *testing.T) {
	for _, text := range []string{
		"", "the ghp_ prefix, xoxb- tokens and ya29. are not tokens",
		"ASIA and AKIA are places; sk_live_ is a prefix", "eyJ is how base64 JSON starts, e.g. eyJhbGci.",
		"-----BEGIN CERTIFICATE-----\n" + filler("cert", 64), "-----BEGIN PUBLIC KEY-----\n" + filler("pub", 64),
		"- ghp_\n- xoxb-\n- sk_live_\nprefixes of GitHub,\nSlack and Stripe", "https://github.com/acme/support/pull/12", base64.StdEncoding.EncodeToString([]byte(strings.Repeat("plain ", 20))),
	} {
		got, n := Redact(text)
		hidden, err := Hidden(text)
		if n != 0 || got != text || hidden || err != nil {
			t.Errorf("%q: %d %v %v", text, n, hidden, err)
		}
	}
}

// A character nobody sees must not take a token out of its shape.
func TestAnUnseenCharacterDoesNotHideAShape(t *testing.T) {
	for name, token := range shaped() {
		for breaker, c := range map[string]string{"zero width space": "\u200b", "NUL": "\x00", "CRLF": "\r\n"} {
			for _, at := range []int{2, len(token) / 2, len(token) - 3} {
				broken := token[:at] + c + token[at:]
				got, n := Redact("before " + broken + " after")
				if n != 1 || !strings.HasPrefix(got, "before [secret]") || strings.Contains(got, token[len(token)-3:]+" after") {
					t.Errorf("%s with %s at %d: %d, %q", name, breaker, at, n, got)
				}
				if hidden, err := Hidden(broken); err != nil || !hidden {
					t.Errorf("%s with %s at %d: not seen: %v %v", name, breaker, at, hidden, err)
				}
			}
		}
	}
}
