//go:build unix

package login

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The helper's file in docs/examples is one the helper accepts, and narrows to read tools.
func TestTheExampleFileIsAcceptedAndNarrow(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "examples", "whimsey-login.json"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParseConfig(data)
	if err != nil {
		t.Fatal(err)
	}
	if c.AllScopes || len(c.Scopes) == 0 || c.Listen != DefaultListen {
		t.Errorf("the example is not narrow, or not on the helper's port: %+v", c)
	}
	for _, s := range c.Scopes {
		if strings.Contains(s, "create") || strings.Contains(s, "send") || strings.Contains(s, "comment") {
			t.Errorf("the example asks for a write: %s", s)
		}
	}
}

// Each client example is JSON, starts the helper or names its port, and holds no secret.
func TestTheClientExamplesStartTheHelperOrNameItsPort(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "docs", "examples", "clients", "*.json"))
	if err != nil || len(files) < 6 {
		t.Fatalf("examples: %v %v", files, err)
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var v any
		if err := json.Unmarshal(data, &v); err != nil {
			t.Errorf("%s: %v", f, err)
		}
		text := string(data)
		stdio := strings.Contains(text, `"stdio"`) && strings.Contains(text, "whimsey-login")
		http := strings.Contains(text, "http://127.0.0.1:"+strings.TrimPrefix(DefaultListen, "127.0.0.1:")+"/mcp")
		if stdio == http {
			t.Errorf("%s runs the helper over stdio or names its address, and not both", f)
		}
		if http && !strings.Contains(text, "Bearer ${") {
			t.Errorf("%s: the pairing secret must come from outside the file", f)
		}
	}
}
