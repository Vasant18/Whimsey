package main

import (
	"fmt"
	"os"
	"regexp"
	"strings"
)

var leakRules = []struct {
	name string
	re   *regexp.Regexp
}{
	{"a folder of the build machine", regexp.MustCompile(`(?:^|[^A-Za-z0-9._~-])/(?:Users|home|tmp|var/tmp|var/folders|private)/`)},
	{"a Windows path", regexp.MustCompile(`[A-Za-z]:\\{1,2}[A-Za-z]|\\{1,2}Users\\{1,2}`)},
	{"a cloud key id", regexp.MustCompile(`AKIA[0-9A-Za-z]{16,}`)},
	{"a GitHub token", regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,}`)},
	{"a chat token", regexp.MustCompile(`xox[abposr]-[A-Za-z0-9-]{10,}`)},
	{"an API key", regexp.MustCompile(`(?:^|[^A-Za-z0-9-])sk-(?:ant-)?[A-Za-z0-9_-]{32,}|AIza[0-9A-Za-z_-]{35}`)},
	{"a private key", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)},
	{"a signed token", regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}`)},
	{"a credential in a flag", regexp.MustCompile(`(?i)(?:passw(?:or)?d|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\s*[=:]\s*[^\s"]{6,}`)},
	{"a password in a URL", regexp.MustCompile(`://[^/\s:@"]+:[^/\s@"]+@`)},
}

// scan refuses a file that holds a path of the build machine or something
// shaped like a secret. The error does not repeat the match.
func scan(name string, data []byte) error {
	for _, r := range leakRules {
		if loc := r.re.FindIndex(data); loc != nil {
			return fmt.Errorf("%s holds %s at byte %d", show(name), r.name, loc[0])
		}
	}
	if home, err := os.UserHomeDir(); err == nil && len(home) > 3 {
		if i := strings.Index(string(data), home); i >= 0 {
			return fmt.Errorf("%s holds the home folder of this machine at byte %d", show(name), i)
		}
	}
	return nil
}
