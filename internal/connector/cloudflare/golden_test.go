package cloudflare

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
	add("list_records_all", "list_records", `{"zone":"example.org"}`)
	add("list_records_apex", "list_records", `{"zone":"example.org","name":"@","type":"TXT"}`)
	add("list_records_underscore", "list_records", `{"zone":"example.com","name":"_dmarc"}`)
	add("purge_urls_apex", "purge_urls", `{"zone":"example.org","host":"@","paths":[""]}`)
	add("purge_urls_encoded", "purge_urls", `{"zone":"example.com","host":"api.eu","paths":["a b/café/x<y>\"z\"","@evil.test/:80/~a&b=c;d,e!f'(g)*h+i$j|k[l]"]}`)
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
	c := conn()
	for _, x := range []struct {
		tool          string
		fields, other map[string]any
	}{
		{"list_records", map[string]any{"zone": "example.com", "name": "www", "type": "A"},
			map[string]any{"zone": "example.org", "name": "api", "type": "MX"}},
		{"purge_urls", map[string]any{"zone": "example.com", "host": "www", "paths": []any{"a"}},
			map[string]any{"zone": "example.org", "host": "api", "paths": []any{"b"}}},
		{"purge_everything", map[string]any{"zone": "example.com"}, map[string]any{"zone": "example.org"}},
	} {
		tool := tools(t, c)[x.tool]
		info := tool.Info()
		e := model.Effect{Tool: x.tool, ToolVersion: version, Risk: info.Risk, External: info.Risk != model.RiskRead, Fields: x.fields}
		if err := tool.Check(e, c); err != nil {
			t.Fatalf("%s: %v", x.tool, err)
		}
		first, err := tool.Build(e)
		if err != nil {
			t.Fatal(err)
		}
		if len(x.other) != len(info.EffectKeys) {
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
		// An effect that was changed after it was rendered is not run.
		for name, change := range map[string]func(*model.Effect){
			"risk":     func(e *model.Effect) { e.Risk = model.RiskIrreversible },
			"external": func(e *model.Effect) { e.External = !e.External },
			"version":  func(e *model.Effect) { e.ToolVersion++ },
			"field": func(e *model.Effect) {
				e.Fields = maps.Clone(e.Fields)
				e.Fields["more"] = "x"
			},
		} {
			changed := e
			change(&changed)
			if err := tool.Check(changed, c); err == nil {
				t.Errorf("%s: a changed %s is accepted", x.tool, name)
			}
		}
	}
}

// What an approver is asked to allow, and what the floor follows from.
func TestToolsSayWhatTheyAre(t *testing.T) {
	want := map[string]struct {
		risk     model.Risk
		external bool
		right    string
	}{
		"list_records":     {model.RiskRead, false, "DNS Read"},
		"purge_urls":       {model.RiskWrite, true, "Cache Purge"},
		"purge_everything": {model.RiskWrite, true, "Cache Purge"},
	}
	all := tools(t, conn())
	if len(all) != len(want) {
		t.Fatalf("%d tools", len(all))
	}
	for name, w := range want {
		info := all[name].Info()
		e := rendered(t, name, sample[name])
		if info.Risk != w.risk || e.Risk != w.risk || e.External != w.external || len(info.Rights) != 1 || info.Rights[0] != w.right {
			t.Errorf("%s: %v %v %v", name, info.Risk, e.External, info.Rights)
		}
		if info.TrustedResult || info.Verified {
			t.Errorf("%s: trusted %v, verified %v", name, info.TrustedResult, info.Verified)
		}
	}
}
