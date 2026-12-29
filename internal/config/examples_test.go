package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/connector/gcalendar"
	"github.com/Vasant18/whimsey/internal/connector/github"
	"github.com/Vasant18/whimsey/internal/connector/gmail"
	"github.com/Vasant18/whimsey/internal/connector/slack"
	"github.com/Vasant18/whimsey/policy"
)

// The example that customers copy loads, and its policy holds up.
func TestCompanyExample(t *testing.T) {
	dir := filepath.Join("..", "..", "examples", "company")
	cfg, err := Load(filepath.Join(dir, "whimsey.toml"))
	if err != nil {
		t.Fatal(err)
	}
	registry, err := connector.NewRegistry(github.New(), slack.New(), gmail.New(), gcalendar.New())
	if err != nil {
		t.Fatal(err)
	}
	links, err := cfg.Connections(registry)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(SortedNames(links), " "); got != "calendar github gmail slack" {
		t.Errorf("connections: %s", got)
	}
	data, err := os.ReadFile(filepath.Join(dir, "policy.toml"))
	if err != nil {
		t.Fatal(err)
	}
	findings, notes, err := CheckPolicy(data, links, registry)
	if err != nil || len(findings) != 0 || len(notes) != 0 {
		t.Errorf("policy: %v %v %v", findings, notes, err)
	}
	// The rules are the shipped ones.
	rules := func(s string) string { return s[strings.Index(s, "[[rule]]"):] }
	shipped := rules(policy.Shipped)
	for _, block := range strings.Split(rules(string(data)), "[[rule]]") {
		if !strings.Contains(shipped, strings.TrimSpace(block)) {
			t.Errorf("a rule that is not shipped: %s", block)
		}
	}
}
