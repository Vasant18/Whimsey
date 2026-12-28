package model

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
)

func readDoc(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile("../../docs/architecture/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// pattern reads a "pattern" from a schema of the formats folder.
func pattern(t *testing.T, file string, path ...string) *regexp.Regexp {
	t.Helper()
	var node any
	if err := json.Unmarshal(readDoc(t, "formats/"+file), &node); err != nil {
		t.Fatal(err)
	}
	for _, p := range path {
		node = node.(map[string]any)[p]
	}
	return regexp.MustCompile(node.(map[string]any)["pattern"].(string))
}

func TestNamesMatchTheSchemas(t *testing.T) {
	long := strings.Repeat("a", 70)
	candidates := []string{"", "a", "A", "1a", "-a", "_a", "a-b", "a_b", "a.b", "a b", "a\n", "a/b", "..", "é",
		long[:31], long[:32], long[:33], long[:63], long[:64], long[:65],
		"call_" + strings.Repeat("0", 32), "call_" + strings.Repeat("0", 31), "call_" + strings.Repeat("g", 32),
		strings.Repeat("f", 16), strings.Repeat("f", 32), strings.Repeat("F", 32)}
	for name, c := range map[string]struct {
		got  func(string) bool
		want *regexp.Regexp
	}{
		"connection": {ValidConnectionName, pattern(t, "api.schema.json", "$defs", "call_request", "properties", "connection")},
		"tool":       {ValidToolName, pattern(t, "api.schema.json", "$defs", "call_request", "properties", "tool")},
		"call id":    {ValidCallID, pattern(t, "api.schema.json", "$defs", "call_id")},
		"credential": {ValidCredentialName, pattern(t, "connection.schema.json", "properties", "credential")},
		"plane":      {ValidPlaneName, pattern(t, "config.schema.json", "properties", "agentshield", "properties", "plane")},
		"entry id":   {ValidHexID, pattern(t, "entry.schema.json", "properties", "id")},
		"version":    {ValidConnectionVersion, pattern(t, "tree.schema.json", "properties", "ctx", "properties", "connection_version")},
	} {
		for _, s := range candidates {
			if c.got(s) != c.want.MatchString(s) {
				t.Errorf("%s %q: got %v", name, s, c.got(s))
			}
		}
	}
	if ValidConnectionName(ReservedConnection) {
		t.Error("an operator may not take the reserved name")
	}
	for _, s := range []string{"", "a b", "a/b", "a\n", long[:65], "é"} {
		if ValidAgentName(s) {
			t.Errorf("agent %q accepted", s)
		}
	}
	for _, s := range []string{"support-agent", "Ops.bot_1", ".."} {
		if !ValidAgentName(s) {
			t.Errorf("agent %q refused", s)
		}
	}
}

func TestIDs(t *testing.T) {
	a, b := NewCallID(), NewCallID()
	if a == b || !ValidCallID(a) {
		t.Fatalf("call IDs %q %q", a, b)
	}
	if !ValidHexID(NewHexID()) || !strings.HasPrefix(NewErrorID(), "err_") {
		t.Fatal("bad ID")
	}
}

// The table in api.md is the contract for codes and statuses.
func TestCodesMatchTheDocumentedTable(t *testing.T) {
	row := regexp.MustCompile("(?m)^\\| `([a-z_]+)` \\| ([0-9]{3}) \\|")
	rows := row.FindAllStringSubmatch(string(readDoc(t, "api.md")), -1)
	if len(rows) != len(statuses) {
		t.Fatalf("api.md lists %d codes, the table has %d", len(rows), len(statuses))
	}
	for _, r := range rows {
		if got := Code(r[1]).Status(); r[2] != itoa(got) {
			t.Errorf("%s: status %d, api.md says %s", r[1], got, r[2])
		}
		if _, ok := statuses[Code(r[1])]; !ok {
			t.Errorf("%s is not defined", r[1])
		}
	}
	if Code("nonsense").Status() != 500 {
		t.Error("an unknown code must be a server error")
	}
	e := &Error{Code: CodeDenied, Message: "AgentShield denied the call"}
	if e.Error() != "AgentShield denied the call (denied)" {
		t.Errorf("Error() = %q", e.Error())
	}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }
