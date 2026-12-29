package openapi

import "testing"

func TestABlankQueryValueIsRefused(t *testing.T) {
	for _, v := range []string{" ", "   ", " ", "　", "  "} {
		for _, args := range []string{`{"query":{"q":"` + v + `"}}`, `{"query":{"tag":["a","` + v + `"]}}`} {
			if _, err := render(t, conn(), conn(), "list_invoices", args); err == nil {
				t.Errorf("%q was sent", args)
			}
		}
	}
}
