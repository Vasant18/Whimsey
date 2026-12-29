package connector

import (
	"errors"
	"net/mail"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/model"
)

// refusedAddresses are forms that can name another recipient than the one a
// reader takes them for.
var refusedAddresses = []string{
	"", " ", "a", "@acme.example", "a@", "a@@acme.example", "a@acme.example@evil.example",
	"a@acme.example, b@evil.example", "a@acme.example,b@evil.example", "a@acme.example;b@evil.example",
	"a@acme.example b@evil.example", "Pat <a@evil.example>", "<a@evil.example>", "a@acme.example <a@evil.example>",
	`"a@acme.example" <a@evil.example>`, `"a@acme.example"@evil.example`, `"a,b"@acme.example`, `"a b"@acme.example`,
	"a@acme.example (b@evil.example)", "(x)a@acme.example", "a(x)@acme.example",
	"team: a@evil.example;", "undisclosed-recipients:;", "@relay.example:a@acme.example",
	"a@[192.0.2.1]", "a@192.0.2.1", "a@[IPv6:2001:db8::1]",
	"a%evil.example@acme.example", "evil.example!a@acme.example", "a/b@acme.example",
	"a\r\nBcc: e@evil.example@acme.example", "a@acme.example\r\nBcc: e@evil.example", "a@acme.example\n",
	"a@acme.example\x00", "a@acme.example\t", " a@acme.example", "a@acme.example ",
	"=?utf-8?q?a?=@acme.example", "a@=?utf-8?q?acme?=.example",
	".a@acme.example", "a.@acme.example", "a..b@acme.example", "a@acme..example", "a@.acme.example",
	"a@acme.example.", "a@-acme.example", "a@acme-.example", "a@acme_x.example", "a@acme",
	// Letters that only look like others, or lower-case into ASCII.
	"a@аcme.example", "а@acme.example", "a＠acme.example", "a@acme。example",
	"a@Kacme.example", "a@acme.examſple", "a@acme.example​", "a@acme­.example",
	strings.Repeat("a", 65) + "@acme.example", "a@" + strings.Repeat("a", 64) + ".example",
	"a@" + strings.Repeat("abcdefghi.", 26) + "example",
}

func TestAddressHasOneReading(t *testing.T) {
	for _, s := range refusedAddresses {
		if got, err := Address(s); err == nil {
			t.Errorf("%q accepted as %q", s, got)
		}
	}
	for in, want := range map[string]string{
		"a@acme.example": "a@acme.example", "Pat.Doe+x@ACME.Example": "Pat.Doe+x@acme.example",
		"a_b-c@sub.xn--80ak6aa92e.com": "a_b-c@sub.xn--80ak6aa92e.com", "1@2.example": "1@2.example",
	} {
		if got, err := Address(in); err != nil || got != want {
			t.Errorf("%q: %q, %v", in, got, err)
		}
	}
}

func bounds() Bounds {
	return Bounds{
		SendToDomains: []string{"ACME.example", "customer.example"}, SendToAddresses: []string{"Ceo@Partner.example"},
		InternalDomains: []string{"Acme.Example"}, MaxRecipients: new(3),
	}
}

func TestRecipientBounds(t *testing.T) {
	r, err := RecipientsOf(bounds())
	if err != nil {
		t.Fatal(err)
	}
	for address, want := range map[string]struct{ allowed, internal bool }{
		"a@acme.example": {true, true}, "A@ACME.EXAMPLE": {true, true}, "a@customer.example": {true, false},
		"ceo@partner.example": {true, false}, "CEO@partner.EXAMPLE": {true, false},
		"cfo@partner.example": {false, false}, "a@sub.acme.example": {false, false},
		"a@evilacme.example": {false, false}, "a@acme.example.evil.example": {false, false},
		"a@acme.examplex": {false, false}, "ceo@partner.example.evil.example": {false, false},
		"xceo@partner.example": {false, false},
	} {
		if r.Allowed(address) != want.allowed || r.Internal(address) != want.internal {
			t.Errorf("%s: allowed %v internal %v", address, r.Allowed(address), r.Internal(address))
		}
	}
}

func TestEveryListIsCheckedTogether(t *testing.T) {
	r, err := RecipientsOf(bounds())
	if err != nil {
		t.Fatal(err)
	}
	names := []string{"to", "cc", "bcc"}
	out, external, err := r.Check(names, [][]string{{"a@ACME.example"}, nil, {"b@customer.example", "ceo@partner.example"}})
	if err != nil || external != 2 || !slices.Equal(out[0], []string{"a@acme.example"}) || len(out[1]) != 0 || len(out[2]) != 2 {
		t.Fatal(out, external, err)
	}
	for name, lists := range map[string][][]string{
		"a stranger in to":   {{"a@evil.example"}, nil, nil},
		"a stranger in cc":   {{"a@acme.example"}, {"a@evil.example"}, nil},
		"a stranger in bcc":  {{"a@acme.example"}, nil, {"a@evil.example"}},
		"over the limit":     {{"a@acme.example", "b@acme.example"}, {"c@acme.example"}, {"d@acme.example"}},
		"twice in one":       {{"a@acme.example", "A@acme.example"}, nil, nil},
		"twice in two":       {{"a@acme.example"}, nil, {"a@ACME.example"}},
		"a list in one item": {{"a@acme.example,e@evil.example"}, nil, nil},
		"nobody":             {nil, {}, nil},
	} {
		_, _, err := r.Check(names, lists)
		var e *model.Error
		if !errors.As(err, &e) || e.Code != model.CodeBoundViolation && e.Code != model.CodeBadRequest {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAStarIsWrittenOut(t *testing.T) {
	r, err := RecipientsOf(Bounds{SendToDomains: []string{"*"}})
	if err != nil {
		t.Fatal(err)
	}
	if !r.Allowed("a@anywhere.example") || r.Internal("a@anywhere.example") {
		t.Error("a star allows every domain and makes none internal")
	}
	if _, _, err := r.Check([]string{"to"}, [][]string{{
		"a@a.example", "b@a.example", "c@a.example", "d@a.example", "e@a.example", "f@a.example",
	}}); err == nil {
		t.Error("the default limit is five")
	}
}

func TestRecipientBoundsThatCannotBeEnforced(t *testing.T) {
	for name, b := range map[string]Bounds{
		"no bound":                 {},
		"empty lists":              {SendToDomains: []string{}, SendToAddresses: []string{}},
		"only internal domains":    {InternalDomains: []string{"acme.example"}},
		"a pattern":                {SendToDomains: []string{"*.acme.example"}},
		"a star beside others":     {SendToDomains: []string{"*", "acme.example"}},
		"an address for a domain":  {SendToDomains: []string{"a@acme.example"}},
		"a domain for an address":  {SendToAddresses: []string{"acme.example"}},
		"a star for an address":    {SendToAddresses: []string{"*"}},
		"an empty domain":          {SendToDomains: []string{""}},
		"a non-ASCII domain":       {SendToDomains: []string{"аcme.example"}},
		"every domain internal":    {SendToDomains: []string{"*"}, InternalDomains: []string{"*"}},
		"a top domain as internal": {SendToDomains: []string{"*"}, InternalDomains: []string{"example"}},
		"a domain twice":           {SendToDomains: []string{"acme.example", "ACME.example"}},
		"a limit of none":          {SendToDomains: []string{"acme.example"}, MaxRecipients: new(0)},
		"a negative limit":         {SendToDomains: []string{"acme.example"}, MaxRecipients: new(-1)},
		"a limit over the most":    {SendToDomains: []string{"acme.example"}, MaxRecipients: new(101)},
	} {
		if _, err := RecipientsOf(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Whatever is accepted is read by a mail library as that one address and
// nothing else, also in a list.
func FuzzAddress(f *testing.F) {
	for _, s := range refusedAddresses {
		f.Add(s)
	}
	f.Add("Pat.Doe+x@ACME.Example")
	f.Fuzz(func(t *testing.T, s string) {
		got, err := Address(s)
		if err != nil {
			return
		}
		if !strings.EqualFold(got, s) || got != strings.TrimSpace(got) {
			t.Fatalf("%q became %q", s, got)
		}
		for _, r := range got {
			if r <= ' ' || r > '~' || strings.ContainsRune(`",;:<>()[]\%!`, r) {
				t.Fatalf("%q accepted", s)
			}
		}
		list, err := mail.ParseAddressList(got + ", z@z.example")
		if err != nil || len(list) != 2 || list[0].Address != got || list[0].Name != "" {
			t.Fatalf("%q read as %v, %v", got, list, err)
		}
		again, err := Address(got)
		if err != nil || again != got || strings.Count(got, "@") != 1 {
			t.Fatalf("%q then %q, %v", got, again, err)
		}
	})
}
