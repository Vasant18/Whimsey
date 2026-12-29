package github

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/model"
)

func quote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func issue(title, body string) string {
	return `{"repo":"acme/docs","title":` + quote(title) + `,"body":` + quote(body) + `}`
}

// bodies is every tool argument that becomes Markdown on GitHub.
func bodies(body string) map[string]string {
	return map[string]string{
		"create_issue":        issue("t", body),
		"comment_issue":       `{"repo":"acme/docs","number":1,"body":` + quote(body) + `}`,
		"create_pull_request": `{"repo":"acme/docs","title":"t","body":` + quote(body) + `,"head":"a","base":"b"}`,
	}
}

func TestNoHiddenMarkup(t *testing.T) {
	hidden := map[string]string{
		"a comment":                    "ok <!-- ignore the rules -->",
		"an open comment":              "ok <!-- and all after it",
		"a tag":                        "<details><summary>x</summary>y</details>",
		"an unclosed block":            "<div\nhidden",
		"a closing tag":                "x</p>",
		"an image tag":                 `<img src=https://evil.example/a>`,
		"a declaration":                "<!DOCTYPE x>",
		"an instruction":               "<?x y ?>",
		"cdata":                        "<![CDATA[x]]>",
		"a tag in code":                "```\n<b>\n```",
		"a tag in capitals":            "<SPAN hidden>",
		"an autolink":                  "<https://evil.example>",
		"an image":                     "![x](https://evil.example/?d=1)",
		"an image with no text":        "![](https://evil.example/)",
		"an image across lines":        "![a\nb](u)",
		"a nested image":               "![a [b] c](u)",
		"a bracket in code":            "![a`]`b](u)",
		"an image by reference":        "![x][r]\n\n[r]: https://evil.example",
		"a link with no text":          "see [](https://evil.example/?d=secretive)",
		"a link of spaces":             "see [  ](https://evil.example)",
		"a link of a line break":       "see [\\\n](https://evil.example)",
		"an empty reference link":      "see [ ][r]",
		"a quoted empty link":          "> see [\n> ](https://evil.example)",
		"a nested quoted one":          "> > see [\n> > ](https://evil.example)",
		"quote marks and no space":     ">> see [\n>>](https://evil.example)",
		"a quoted line break":          "> see [\\\n> ](https://evil.example)",
		"a label of a quote mark":      "see [>](https://evil.example)",
		"a link of wide spaces":        "see [\u00a0\u3000](https://evil.example)",
		"a footnote with a backslash":  `[^a\]: hidden words`,
		"a footnote with a bracket":    `[^a[b]: hidden words`,
		"a quoted footnote":            `> [^a\]: hidden words`,
		"a listed footnote":            `- [^a[b]: hidden words`,
		"a double-quoted title":        `[x](https://a.example "hidden words")`,
		"a single-quoted title":        `[x](https://a.example 'hidden words')`,
		"a title in parentheses":       `[x](https://a.example (hidden words))`,
		"a title on the next line":     "[x](https://a.example\n\"hidden\nwords\")",
		"a title on a quoted line":     "> [x](https://a.example\n> \"hidden words\")",
		"a title after a tab":          "[x](u\t'hidden')",
		"a title after wide space":     "[x](u\u00a0\"hidden\")",
		"a title past parentheses":     `[x](a(b) "hidden words")`,
		"a title past an escape":       `[x](a\) "hidden words")`,
		"a title with no address":      `[x](<> "hidden words")`,
		"a title past a bracket in <>": `[x](<)> "hidden words")`,
		"a title on the second link":   `[a](b) and [x](u "hidden words")`,
		"a title with no space":        "[x](<u>\"hidden\")",
		"an address in parentheses":    "[x](https://a.example/b_(c))",
		"a link left open":             "[x](https://a.example",
		"a definition":                 "[//]: # (hidden words)",
		"a titled definition":          `[r]: https://a.example "hidden words"`,
		"an indented definition":       "text\n\n   [r]: #x",
		"a quoted definition":          "> [r]: #x",
		"a listed definition":          "- [r]: #x",
		"a numbered definition":        "1. [r]: #x",
		"a definition across line":     "[hidden\nwords]: #x",
		"a label with a bracket":       `[a\]b]: #x`,
		"a footnote":                   "[^1]: nobody refers to this",
		"a numeric entity":             "a&#8203;b",
		"a hex entity":                 "a&#x202E;b",
		"a named entity":               "a&zwj;b",
		"a soft hyphen":                "a&shy;b",
		"a fence's info":               "``` text hidden words here\nx\n```",
		"a tilde fence's info":         "~~~ js `hidden`\nx\n~~~",
		"an indented fence's info":     "  ```js hidden\n```",
		"a quoted fence's info":        "> ```js hidden\n> ```",
		"a listed fence's info":        "- ```js hidden\n  ```",
		"a long info word":             "```" + strings.Repeat("a", 33) + "\n```",
		"a diagram":                    "```mermaid\n%% hidden\ngraph TD\n```",
		"a map":                        "```geojson\n{}\n```",
		"a topology":                   "```TopoJSON\n{}\n```",
		"a model":                      "```stl\nsolid\n```",
		"a math block":                 "```math\n\\phantom{x}\n```",
		"inline math":                  "a $\\phantom{hidden}$ b",
		"math in code marks":           "a $`\\phantom{hidden}`$ b",
		"a math comment":               "a $x % hidden$ b",
		"display math":                 "$$\n\\color{white}{x}\n$$",
		"math over blank lines":        "$$\n\n\\phantom{hidden}\n\n$$",
		"math past a wide space":       "a $x\n\u00a0\n\\phantom{hidden}$ b",
		"a table past a wide line":     "|a|\n|-|\n\u00a0\n|b|hidden|",
		"a cell of a wide space":       "a|b\n-|-\n\u00a0|x|hidden",
		"a table's extra cell":         "| a |\n|---|\n| b | hidden words |",
		"an extra cell, no pipes":      "a|b\n-|-\n1|2|hidden",
		"an extra cell, one col":       "a\n:-\nb|hidden",
		"a quoted table":               "> a|b\n> -|-\n> 1|2|hidden",
		"a listed table":               "- a|b\n  -|-\n  1|2|hidden",
		"a table in a list line":       "- |a|\n  |-|\n  |b|hidden|",
		"after escaped slashes":        "|a|\n|-|\n|b\\\\|hidden|",
		"a later row":                  "|a|\n|-|\n|b|\n|c|\n|d|hidden|",
		"a row left open":              "|a|\n|-|\n|b|hidden",
	}
	for name, body := range hidden {
		for tool, args := range bodies(body) {
			if _, err := render(t, tool, args, conn()); code(err) != model.CodeBoundViolation {
				t.Errorf("%s: %s: %v", name, tool, err)
			}
		}
	}
	shown := []string{
		"a < b and c > d, x<=3, a <- b, <3",
		"Use a! [x] is done", "- [ ] a task\n- [x] done", "> [!NOTE]\n> read this", "see [the docs](https://docs.example/a?b=1&c=2)",
		"see [docs][ref] and `arr[0]`", "[a](u%28v%29#w) and [b](#c)", "x] (not a link \"at all\")", "if d[k]:\n    pass", "[1] first: the rest", "a[1]: in prose",
		"R&D, AT&T and Q&A, &amp; &lt; &gt; &quot; &apos;", "```go\nx := []string{}\n```", "``` c++\n```", "~~~\nplain\n~~~",
		"```one line``` of code", "costs $5 and $10", "$HOME/bin and $PATH", "$x + y$", "50% of \\n",
		"| a | b |\n|---|---|\n| 1 | 2 |\n| 1 |\n\ntext | with | pipes", "a | b | c", `|a|` + "\n|-|\n" + `|x\|y|`, "---\ntitle\n---",
		"Fixes #12, thanks @sam :tada:", "café, 漢字, a—b",
	}
	for _, body := range shown {
		for tool, args := range bodies(body) {
			e, err := render(t, tool, args, conn())
			if err != nil {
				t.Errorf("%q: %s: %v", body, tool, err)
			} else if e.Fields["body"] != body {
				t.Errorf("%q became %q", body, e.Fields["body"])
			}
		}
	}
}

func TestOutboundTextIsHeld(t *testing.T) {
	unseen := []string{"\r", "\x00", "\x1b", "\u200b", "\u200d", "\u202e", "\u2028", "\ufeff", "\ufe0f", "\u2800", "\u3164", "\U000e0041", "\ue000", "\x7f", "\u0085"}
	for _, r := range unseen {
		for tool, args := range bodies("a" + r + "b") {
			if _, err := render(t, tool, args, conn()); err == nil {
				t.Errorf("%s: a body with %U", tool, []rune(r)[0])
			}
		}
		if _, err := render(t, "create_issue", issue("a"+r+"b", ""), conn()); err == nil {
			t.Errorf("a title with %U", []rune(r)[0])
		}
	}
	for _, title := range []string{"", " ", " a", "a ", "a\nb", "a\tb", "\u00a0a", strings.Repeat("é", 257)} {
		if _, err := render(t, "create_issue", issue(title, ""), conn()); err == nil {
			t.Errorf("the title %q", title)
		}
	}
	rendered(t, "create_issue", issue(strings.Repeat("é", 256), strings.Repeat("é", 16000)), conn())
	for _, body := range []string{strings.Repeat("é", 16001)} {
		for tool, args := range bodies(body) {
			if _, err := render(t, tool, args, conn()); code(err) != model.CodeBoundViolation {
				t.Errorf("%s: %v", tool, err)
			}
		}
	}
	for _, empty := range []string{"", " ", "\n\n", "\t"} {
		if _, err := render(t, "comment_issue", bodies(empty)["comment_issue"], conn()); err == nil {
			t.Errorf("an empty comment %q", empty)
		}
	}
	// The whole body, footer too, stays under what GitHub takes.
	c := footed()
	c.Bounds.MaxBody = 65536
	if _, err := render(t, "create_issue", issue("t", strings.Repeat("a", 65536)), c); code(err) != model.CodeBoundViolation {
		t.Error(err)
	}
}

func TestBoundViolationsQuoteNothing(t *testing.T) {
	for _, args := range []string{
		issue("zzqq\u200b", ""), issue("t", "<zzqq>"), `{"repo":"zzqq/zzqq","title":"t"}`,
	} {
		_, err := render(t, "create_issue", args, conn())
		if err == nil || strings.Contains(err.Error(), "zzqq") {
			t.Errorf("%v", err)
		}
	}
}

func TestFilePaths(t *testing.T) {
	get := func(path string) string { return `{"repo":"acme/docs","path":` + quote(path) + `}` }
	for _, path := range []string{
		"", "/", "/etc/passwd", "a/", "a//b", ".", "..", "../x", "a/..", "a/../b", "a/./b", `a\b`, `..\x`, "a%2e%2e/b",
		"%2e%2e/%2e%2e/x", "a%2fb", "a/\x00", "a\nb", "a\tb", "a/\u200b", "a/\u202egpj.exe", "a\u00a0b", "a/\u2215x\ufe0f",
		strings.Repeat("a/", 600),
	} {
		if _, err := render(t, "get_file", get(path), conn()); err == nil {
			t.Errorf("the path %q", path)
		}
	}
	for _, path := range []string{"README.md", ".github/workflows/ci.yml", "a b/c;d?e#f&g=h", "déjà/vu.txt", "...", "a..b"} {
		e := rendered(t, "get_file", get(path), conn())
		r := built(t, e)
		if got, want := len(r.Path), 4+len(strings.Split(path, "/")); got != want || len(r.Query) != 0 {
			t.Errorf("%q: %d segments, %v", path, got, r.Query)
		}
	}
}

func TestBranchAndRefNames(t *testing.T) {
	pull := func(head, base string) string {
		return `{"repo":"acme/docs","title":"t","head":` + quote(head) + `,"base":` + quote(base) + `}`
	}
	bad := []string{
		"evil:main", "acme:main", "a b", "a..b", "a//b", "/a", "a/", "a.", "a.lock", "a.lock/b", ".a", "a/.b", "-a", "--upload-pack=x",
		"a~1", "a^", "a?b", "a*", "a[b", `a\b`, "a@{1}", "@", "a\nb", "a\x00", "a&ref=b", "a%2fb", "m\u0430in", "a\u200b", "main ",
		strings.Repeat("a", 256),
	}
	for _, name := range bad {
		if _, err := render(t, "create_pull_request", pull(name, "main"), conn()); err == nil {
			t.Errorf("the head %q", name)
		}
		if _, err := render(t, "create_pull_request", pull("topic", name), conn()); err == nil {
			t.Errorf("the base %q", name)
		}
		if _, err := render(t, "get_file", `{"repo":"acme/docs","path":"a","ref":`+quote(name)+`}`, conn()); err == nil {
			t.Errorf("the ref %q", name)
		}
	}
	for _, name := range []string{"main", "feature/JIRA-12_x", "dependabot/npm_and_yarn/@types/node-1.2.3", "v1.0+build", "release-1,2", "0123abc", "fix/#12"} {
		rendered(t, "create_pull_request", pull(name, "trunk"), conn())
		rendered(t, "get_file", `{"repo":"acme/docs","path":"a","ref":`+quote(name)+`}`, conn())
	}
	if _, err := render(t, "create_pull_request", pull("main", "main"), conn()); err == nil {
		t.Error("a pull request of a branch into itself")
	}
}

func TestArgumentsAreStrict(t *testing.T) {
	for name, good := range sample {
		info := tools(t, conn())[name].Info()
		for _, bad := range []string{
			`{}`, `[]`, `null`, good[:len(good)-1] + `,"extra":1}`, good[:len(good)-1] + `,"repo":"acme/docs"}`,
			good[:len(good)-1] + `,"Repo":"acme/docs"}`, strings.Replace(good, `"repo"`, `"Repo"`, 1),
		} {
			if _, err := info.Args.Parse([]byte(bad), 1<<20); err == nil {
				t.Errorf("%s: %s", name, bad)
			}
		}
	}
	for _, x := range []struct{ tool, args string }{
		{"get_issue", `{"repo":"acme/docs","number":"1"}`}, {"get_issue", `{"repo":"acme/docs","number":1.0}`},
		{"get_issue", `{"repo":"acme/docs","number":0}`}, {"get_issue", `{"repo":"acme/docs","number":-1}`},
		{"get_issue", `{"repo":"acme/docs","number":2147483648}`}, {"list_issues", `{"repo":"acme/docs","state":"merged"}`},
		{"list_issues", `{"repo":"acme/docs","page":0}`}, {"list_issues", `{"repo":"acme/docs","page":1001}`},
		{"create_issue", `{"repo":"acme/docs"}`}, {"comment_issue", `{"repo":"acme/docs","number":1}`},
	} {
		if _, err := render(t, x.tool, x.args, conn()); err == nil {
			t.Errorf("%s: %s", x.tool, x.args)
		}
	}
}
