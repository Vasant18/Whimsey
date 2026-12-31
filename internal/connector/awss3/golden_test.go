package awss3

import (
	"flag"
	"maps"
	"os"
	"path/filepath"
	"testing"

	"github.com/Vasant18/whimsey/internal/model"
)

var update = flag.Bool("update", false, "rewrite the golden files")

// golden is every effect and request that is written down.
func golden() (all []struct{ name, tool, args string }) {
	add := func(name, tool, args string) {
		all = append(all, struct{ name, tool, args string }{name, tool, args})
	}
	for _, tool := range names {
		add(tool, tool, sample[tool])
	}
	add("list_objects_whole_bucket", "list_objects", `{"bucket":"acme-logs","prefix":""}`)
	add("put_object_empty", "put_object", `{"bucket":"acme-agent-drop","key":"inbox/a/b/.hidden","text":""}`)
	return all
}

func TestGoldenEffectsAndRequests(t *testing.T) {
	seen := map[string]bool{}
	for _, g := range golden() {
		e := rendered(t, g.tool, g.args)
		c := conn()
		tree, err := model.CallTree(model.Context{Connection: c.Name, ConnectionVersion: c.Version, Floor: model.FloorNone}, e)
		if err != nil {
			t.Fatal(err)
		}
		got := "args    " + g.args + "\ntree    " + string(tree) + "\n\n" + wire(built(t, e))
		file := filepath.Join("testdata", "golden", g.name+".txt")
		if *update {
			if err := os.WriteFile(file, []byte(got), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if got != string(want) {
			t.Errorf("%s:\n%s\nwant:\n%s", g.name, got, want)
		}
		seen[g.tool] = true

		// The effect that was stored for approval is the one that runs.
		_, stored, err := model.ParseCallTree(tree)
		if err != nil {
			t.Fatal(err)
		}
		if err := tools(t, c)[g.tool].Check(stored, c); err != nil {
			t.Errorf("%s: the stored effect is refused: %v", g.name, err)
		}
	}
	for name := range tools(t, conn()) {
		if !seen[name] {
			t.Errorf("%s has no golden file", name)
		}
	}
}

// Every field of an effect changes what is sent, and the request is the same
// however often it is built.
func TestRequestHasNothingUnseen(t *testing.T) {
	// A bucket listed whole for reading, twice, takes the same key and prefix.
	c := conn()
	c.Bounds.S3Read = []string{"acme-reports/", "acme-logs/"}
	c.Bounds.S3Write = []string{"acme-agent-drop/", "acme-other-drop/"}
	for _, x := range []struct {
		tool   string
		fields map[string]any
		other  map[string]any
	}{
		{"list_objects", map[string]any{"bucket": "acme-logs", "prefix": "a/"}, map[string]any{"bucket": "acme-reports", "prefix": "b/"}},
		{"get_object", map[string]any{"bucket": "acme-logs", "key": "a"}, map[string]any{"bucket": "acme-reports", "key": "b"}},
		{"put_object", map[string]any{"bucket": "acme-agent-drop", "key": "a", "text": "t"},
			map[string]any{"bucket": "acme-other-drop", "key": "b", "text": "u"}},
	} {
		tool := tools(t, c)[x.tool]
		e := model.Effect{Tool: x.tool, ToolVersion: version, Risk: tool.Info().Risk, External: x.tool == "put_object", Fields: x.fields}
		first, err := tool.Build(e)
		if err != nil {
			t.Fatal(err)
		}
		if len(x.other) != len(tool.Info().EffectKeys) {
			t.Errorf("%s: not every field is tried", x.tool)
		}
		for key, value := range x.other {
			changed := e
			changed.Fields = maps.Clone(e.Fields)
			changed.Fields[key] = value
			r, err := tool.Build(changed)
			if err != nil {
				t.Errorf("%s: %s: %v", x.tool, key, err)
			} else if wire(r) == wire(first) {
				t.Errorf("%s: %q is shown and changes nothing that is sent", x.tool, key)
			}
		}
		if again, err := tool.Build(e); err != nil || wire(again) != wire(first) {
			t.Errorf("%s is built two ways: %v", x.tool, err)
		}
	}
}
