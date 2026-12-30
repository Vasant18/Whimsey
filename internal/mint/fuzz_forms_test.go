package mint

import (
	"encoding/json"
	"net/url"
	"testing"
	"unicode/utf8"
)

// Whatever the values are, a request is a JSON object or a form that reads back
// to exactly the values, or it is refused.
func FuzzTokenRequest(f *testing.F) {
	f.Add("json", []byte("code-1"), []byte("verifier-1"), []byte(`sec"ret\<>&=+/`), false)
	f.Add("form", []byte("c&d=e"), []byte("v+/ "), []byte("s%20"), true)
	f.Add("", []byte{0xff, 0xfe}, []byte{}, []byte("\x00"), false)
	f.Fuzz(func(t *testing.T, format string, code, verifier, secret []byte, noPKCE bool) {
		s := SignIn{ClientID: "client-1", ClientSecret: secret, Code: code, Verifier: verifier,
			RedirectURI: "http://127.0.0.1:17950/cb", BodyFormat: format, NoPKCE: noPKCE}
		body, contentType, err := s.request()
		if err != nil {
			if format == "json" && utf8.Valid(code) && utf8.Valid(verifier) && utf8.Valid(secret) {
				t.Fatalf("valid text refused: %v", err)
			}
			return
		}
		got := map[string]string{}
		switch contentType {
		case jsonType:
			if format != "json" || json.Unmarshal(body, &got) != nil {
				t.Fatalf("%q as %s: %q", format, contentType, body)
			}
		case formType:
			q, err := url.ParseQuery(string(body))
			if format == "json" || err != nil {
				t.Fatalf("%q as %s: %q", format, contentType, body)
			}
			for k := range q {
				got[k] = q.Get(k)
			}
		default:
			t.Fatalf("content type %q", contentType)
		}
		if got["code"] != string(code) && utf8.Valid(code) || got["client_secret"] != string(secret) && utf8.Valid(secret) {
			t.Fatalf("a value did not survive: %q", body)
		}
		if _, has := got["code_verifier"]; has == noPKCE {
			t.Fatalf("verifier present %v with NoPKCE %v", has, noPKCE)
		}
	})
}
