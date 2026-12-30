package outlookcalendar

import (
	"flag"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
)

var update = flag.Bool("update", false, "rewrite the golden files")

type one struct {
	name, tool, args string
	c                connector.Connection
}

// statuses are what Graph answers each tool with.
var statuses = map[string]int{"list_events": 200, "get_event": 200, "create_event": 201}

func golden() []one {
	var all []one
	for _, tool := range names {
		all = append(all, one{tool, tool, sample[tool], conn()})
	}
	return append(all,
		one{"list_events_defaults", "list_events", `{"calendar":"` + mine + `","from":"2027-01-04T00:00:00Z","to":"2027-01-05T00:00:00Z"}`, conn()},
		one{"list_events_application", "list_events", sample["list_events"], application()},
		one{"get_event_application", "get_event", sample["get_event"], application()},
		one{"create_event_application", "create_event", sample["create_event"], application()},
		one{"create_event_alone", "create_event", `{"calendar":"` + team + `","title":"Release freeze","start":"2027-01-04T00:00:00Z","end":"2027-01-06T00:00:00Z"}`, conn()},
		one{"create_event_footer", "create_event", sample["create_event"], footed()},
		one{"create_event_footer_alone", "create_event", `{"calendar":"` + mine + `","title":"Release freeze","start":"2027-01-04T00:00:00Z","end":"2027-01-06T00:00:00Z"}`, footed()},
	)
}

func TestGoldenEffectsRequestsAndAnswers(t *testing.T) {
	seen := map[string]bool{}
	for _, g := range golden() {
		e := rendered(t, g.tool, g.args, g.c)
		tree, err := model.CallTree(model.Context{Connection: g.c.Name, ConnectionVersion: g.c.Version, Floor: model.FloorNone}, e)
		if err != nil {
			t.Fatal(err)
		}
		got := "args    " + g.args + "\ntree    " + string(tree) + "\n\n" + wire(built(t, e, g.c))
		if g.name == g.tool {
			body, err := os.ReadFile(filepath.Join("testdata", "answers", g.tool+".json"))
			if err != nil {
				t.Fatal(err)
			}
			r, aerr := answer(t, g.c, g.tool, statuses[g.tool], string(body))
			if aerr != nil {
				t.Fatalf("%s: %v", g.tool, aerr)
			}
			got += "\nanswer " + strconv.Itoa(statuses[g.tool]) + " " + data(t, r) + "\nnotes  " + notes(r) + "\n"
		}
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

		_, stored, err := model.ParseCallTree(tree)
		if err != nil {
			t.Fatal(err)
		}
		if err := tools(t, g.c)[g.tool].Check(stored, g.c); err != nil {
			t.Errorf("%s: the stored effect is refused: %v", g.name, err)
		}
	}
	for name := range tools(t, conn()) {
		if !seen[name] {
			t.Errorf("%s has no golden file", name)
		}
	}
}
