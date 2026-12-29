package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// The published schema says what the loader takes.
func TestTheConfigSchemaMatchesTheLoader(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "docs", "architecture", "formats", "config.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	type property struct {
		Pattern string `json:"pattern"`
		Maximum int    `json:"maximum"`
	}
	var schema struct {
		Properties map[string]struct {
			Properties map[string]property `json:"properties"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatal(err)
	}
	if got := schema.Properties["export"].Properties["fingerprint"].Pattern; got != keyID.String() {
		t.Errorf("fingerprint: the schema says %s, the loader %s", got, keyID)
	}
	for _, name := range []string{"calls_per_minute", "external_writes_per_day", "held_per_agent", "held_total"} {
		if got := schema.Properties["limits"].Properties[name].Maximum; got != maxLimit {
			t.Errorf("%s: the schema allows %d, the loader %d", name, got, maxLimit)
		}
	}
}
