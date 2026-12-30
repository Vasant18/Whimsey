//go:build unix

package agentlogin

import (
	"strings"
	"testing"
)

// The answers of AgentShield are hostile input: any bytes are read or refused,
// and what is refused is a fixed word that holds none of them.
func FuzzLoginAnswer(f *testing.F) {
	f.Add([]byte(`{"token":"v1.a.b","jti":"abcdefgh","expires_ms":1}`))
	f.Add([]byte(`{"token":null}`))
	f.Add([]byte("\xff"))
	f.Fuzz(func(t *testing.T, data []byte) {
		tok, err := readAnswer(data)
		if err != nil {
			if f, ok := err.(*Failure); !ok || f.Reason != AnswerUnreadable || strings.Contains(err.Error(), string(data)) && len(data) > 3 {
				t.Fatalf("%v", err)
			}
			return
		}
		if tok == "" {
			t.Fatal("an answer with no token was read")
		}
	})
}

func FuzzIssuerKeys(f *testing.F) {
	f.Add([]byte(`[{"kid":"a","public":"` + strings.Repeat("A", 43) + `=","created_ms":1,"retired_ms":0}]`))
	f.Add([]byte(`[]`))
	f.Fuzz(func(t *testing.T, data []byte) {
		keys, err := readKeys(data)
		if err != nil {
			return
		}
		for _, k := range keys {
			if len(k.Public) != 32 {
				t.Fatal("a key of the wrong size was read")
			}
		}
	})
}

func FuzzClassify(f *testing.F) {
	f.Add(401, []byte(`{"error":"the agent's clock is more than 1m0s from the control plane's"}`))
	f.Fuzz(func(t *testing.T, status int, body []byte) {
		switch classify(status, body) {
		case Unreachable, Refused, Clock, Rate:
		default:
			t.Fatal("not a reason of a login")
		}
	})
}
