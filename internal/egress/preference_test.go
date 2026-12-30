//go:build unix

package egress

import (
	"net/url"
	"testing"
)

func TestOnlyTheTextBodyPreferenceIsSent(t *testing.T) {
	s := newStub(t, nil)
	c := New(Options{})
	ask := func(value string) error {
		r := get("me")
		r.Header = map[string]string{"Prefer": value}
		_, err := send(t, c, s, r)
		return err
	}
	if err := ask(`outlook.body-content-type="text"`); err != nil {
		t.Fatal(err)
	}
	if got := s.requests()[0].header.Get("Prefer"); got != `outlook.body-content-type="text"` {
		t.Errorf("Prefer is %q", got)
	}
	for _, bad := range []string{
		`outlook.body-content-type="html"`, `outlook.body-content-type="text", odata.maxpagesize=1`, `return=minimal`,
		`outlook.body-content-type=text`, `outlook.timezone="UTC"`, ``, `outlook.body-content-type="text" `,
	} {
		before := len(s.requests())
		if err := ask(bad); err == nil || len(s.requests()) != before {
			t.Errorf("Prefer %q was sent: %v", bad, err)
		}
	}
}

func TestAQueryIsWrittenWithPercentSpaces(t *testing.T) {
	s := newStub(t, nil)
	r := get("me")
	r.Query = url.Values{"$filter": {"a ge 1 and b eq 'x+y'"}, "$top": {"5"}}
	r.Header = map[string]string{"Accept": "application/json"}
	if _, err := send(t, New(Options{}), s, r); err != nil {
		t.Fatal(err)
	}
	want := "$filter=a%20ge%201%20and%20b%20eq%20%27x%2By%27&$top=5"
	if got := s.requests()[0].query; got != want {
		t.Errorf("the query is %q, want %q", got, want)
	}
}
