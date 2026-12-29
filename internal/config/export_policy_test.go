package config

import (
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/policy"
)

func TestOneApproverCannotReleaseTheVault(t *testing.T) {
	r, err := connector.NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	floor := "[[rule]]\nname = \"f\"\nwhen = 'call.args.ctx.floor == \"ask\"'\neffect = \"ask\"\n"
	reported := func(top, list, permission string) bool {
		t.Helper()
		text := "anonymous = \"deny\"\n" + top + "[[role]]\nname = \"ops\"\n" + list + " = [\"" + permission + "\"]\n" + floor
		findings, _, err := CheckPolicy([]byte(text), nil, r)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range findings {
			if strings.Contains(f, "approvers") {
				return true
			}
		}
		return false
	}
	for _, permission := range []string{"whimsey:vault_export", "whimsey:*", "*:*", "*:vault_*", "w*:*export"} {
		for _, list := range []string{"ask", "allow"} {
			for _, top := range []string{"", "approvers = 0\n", "approvers = 1\n"} {
				if !reported(top, list, permission) {
					t.Errorf("%q %s %s: one person can approve an export, and nothing says so", top, list, permission)
				}
			}
			if reported("approvers = 2\n", list, permission) {
				t.Errorf("%s %s: two approvers are reported", list, permission)
			}
		}
	}
	if reported("approvers = 1\n", "ask", "github:*") {
		t.Error("a role that cannot export is reported")
	}
	for line := range strings.Lines(policy.Shipped) {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") && strings.Contains(line, "vault_export") {
			t.Errorf("the shipped policy grants the export: %s", line)
		}
	}
}
