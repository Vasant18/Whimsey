package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
	confluenceconnector "github.com/Vasant18/whimsey/internal/connector/confluence"
	"github.com/Vasant18/whimsey/internal/connector/gcalendar"
	"github.com/Vasant18/whimsey/internal/connector/github"
	"github.com/Vasant18/whimsey/internal/connector/gmail"
	jiraconnector "github.com/Vasant18/whimsey/internal/connector/jira"
	outlookconnector "github.com/Vasant18/whimsey/internal/connector/outlook"
	"github.com/Vasant18/whimsey/internal/connector/outlookcalendar"
	"github.com/Vasant18/whimsey/internal/connector/slack"
	"github.com/Vasant18/whimsey/policy"
)

// The examples that customers copy load, and their policies hold up.
func TestExamples(t *testing.T) {
	for folder, want := range map[string]string{
		"company":             "calendar github gmail slack",
		"microsoft-atlassian": "confluence jira outlook outlookcalendar slack",
	} {
		t.Run(folder, func(t *testing.T) { checkExample(t, folder, want) })
	}
}

func checkExample(t *testing.T, folder, want string) {
	dir := filepath.Join("..", "..", "examples", folder)
	cfg, err := Load(filepath.Join(dir, "whimsey.toml"))
	if err != nil {
		t.Fatal(err)
	}
	registry, err := connector.NewRegistry(github.New(), slack.New(), gmail.New(), gcalendar.New(),
		outlookconnector.New(), outlookcalendar.New(), jiraconnector.New(), confluenceconnector.New())
	if err != nil {
		t.Fatal(err)
	}
	links, err := cfg.Connections(registry)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(SortedNames(links), " "); got != want {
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
