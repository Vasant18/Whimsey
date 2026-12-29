package model

import (
	"strings"
	"testing"
)

func TestAuthHeadersAndUsers(t *testing.T) {
	for _, name := range []string{"Authorization", "X-Api-Key", "apikey"} {
		if !ValidAuthHeader(name) {
			t.Errorf("%q refused", name)
		}
	}
	for _, name := range []string{"", "Host", "content-length", "Transfer-Encoding", "Cookie", "X Key", "X-Key:", "X\r\nHost", "X_Key", strings.Repeat("a", 65)} {
		if ValidAuthHeader(name) {
			t.Errorf("%q allowed", name)
		}
	}
	if !ValidBasicUser("") || !ValidBasicUser("billing@acme.example") {
		t.Error("a plain user is refused")
	}
	for _, u := range []string{"a:b", "a\nb", "é", strings.Repeat("a", 257)} {
		if ValidBasicUser(u) {
			t.Errorf("%q allowed", u)
		}
	}
}
