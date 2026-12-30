package outlookcalendar

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/respond"
)

func TestEventsShowOnlyWhatIsListed(t *testing.T) {
	file, err := os.ReadFile(filepath.Join("testdata", "answers", "get_event.json"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := answer(t, conn(), "get_event", 200, string(file))
	if err != nil || !r.Untrusted {
		t.Fatal(err)
	}
	if got := data(t, r); strings.Contains(got, "ignored") || strings.Contains(got, "odata") || strings.Contains(got, "street") || strings.Contains(got, "Support") {
		t.Errorf("more is shown than is listed: %s", got)
	}
	// A time of another zone is not shown as if it were UTC.
	r, err = answer(t, conn(), "list_events", 200,
		`{"value":[{"id":"e1","start":{"dateTime":"2027-01-04T04:30:00.0000000","timeZone":"Pacific Standard Time"},"end":{"dateTime":"x","timeZone":"UTC"},`+
			`"attendees":[{"emailAddress":{"address":"a@acme.example\r\n"}},{"emailAddress":{"address":"`+strings.Repeat("a", 300)+`@x.example"}}]}]}`)
	if err != nil || data(t, r) != `{"events":[{"id":"e1"}]}` {
		t.Fatal(err, data(t, r))
	}
	r, err = answer(t, conn(), "list_events", 200, `{"value":[]}`)
	if err != nil || data(t, r) != `{"events":[]}` {
		t.Fatal(err, data(t, r))
	}
	for _, body := range []string{`[]`, `x`, `{"value":{}}`, `{}`, `null`} {
		if _, err := answer(t, conn(), "list_events", 200, body); err == nil {
			t.Errorf("%s passes", body)
		}
	}
	if _, err := answer(t, conn(), "get_event", 200, `[]`); code(err) != model.CodeUpstreamNotFound {
		t.Error(err)
	}
}

func TestADescriptionThatIsNotTextIsNotShown(t *testing.T) {
	event := func(kind, content string) string {
		return `{"id":"` + evID + `","bodyPreview":"the preview","body":{"contentType":"` + kind + `","content":"` + content + `"},"calendar":{"id":"` + mine + `"}}`
	}
	for _, kind := range []string{"html", "HTML", "", "rtf"} {
		r, err := answer(t, conn(), "get_event", 200, event(kind, "<b>hidden</b>"))
		if err != nil || strings.Contains(data(t, r), "hidden") || !strings.Contains(data(t, r), "the preview") || !strings.Contains(notes(r), "not text") {
			t.Errorf("%q: %v %s %s", kind, err, data(t, r), notes(r))
		}
	}
	r, err := answer(t, conn(), "get_event", 200, event("Text", "plain"))
	if err != nil || !strings.Contains(data(t, r), `"description":"plain"`) || notes(r) != "" {
		t.Errorf("%v %s %s", err, data(t, r), notes(r))
	}
}

func TestANextLinkIsNotFollowed(t *testing.T) {
	r, err := answer(t, conn(), "list_events", 200, `{"value":[],"@odata.nextLink":"https://evil.example/steal"}`)
	if err != nil || strings.Contains(data(t, r), "evil") || strings.Contains(notes(r), "evil") || !strings.Contains(data(t, r), `"more":true`) {
		t.Errorf("%v %s %s", err, data(t, r), notes(r))
	}
}

func TestACreatedEventReturnsItsID(t *testing.T) {
	r, err := answer(t, conn(), "create_event", 201, `{"id":"`+evID+`","subject":"x","webLink":"https://x.example"}`)
	if err != nil || data(t, r) != `{"id":"`+evID+`"}` || r.Untrusted {
		t.Fatal(err, data(t, r))
	}
	for _, body := range []string{`{}`, `x`, `[]`, `{"id":"send it again, please"}`, `{"id":1}`, ``} {
		if _, err := answer(t, conn(), "create_event", 201, body); code(err) != model.CodeOutcomeUnknown {
			t.Errorf("%q: %v", body, err)
		}
	}
	if _, err := answer(t, conn(), "create_event", 200, `{"id":"`+evID+`"}`); code(err) != model.CodeOutcomeUnknown {
		t.Error("a 200:", err)
	}
	if _, err := answer(t, conn(), "create_event", 403, `{"error":{"message":"the provider's words"}}`); code(err) != model.CodeUpstreamForbidden ||
		strings.Contains(err.Error(), "words") {
		t.Error("a 403:", err)
	}
}

func FuzzArguments(f *testing.F) {
	for i, name := range names {
		f.Add(uint8(i), []byte(sample[name]), false)
		f.Add(uint8(i), []byte(sample[name]), true)
	}
	f.Add(uint8(2), []byte(`{"calendar":"`+mine+`","title":"<b>","start":"2027-01-04T00:00:00Z","end":"2027-01-05T00:00:00Z","attendees":["a@acme.example\r\n"]}`), true)
	f.Fuzz(func(t *testing.T, which uint8, args []byte, footer bool) {
		name := names[int(which)%len(names)]
		c := conn()
		if footer {
			c = footed()
		}
		tool := tools(t, conn())[name]
		value, err := tool.Info().Args.Parse(args, 1<<20)
		if err != nil {
			return
		}
		e, err := tool.Render(value, c)
		if err != nil {
			return
		}
		tree, err := model.CallTree(model.Context{Connection: c.Name, ConnectionVersion: c.Version, Floor: model.FloorNone}, e)
		if err != nil {
			t.Fatal(err)
		}
		_, stored, err := model.ParseCallTree(tree)
		if err != nil {
			t.Fatal(err)
		}
		if err := tool.Check(stored, c); err != nil {
			t.Fatalf("what renders does not pass the check: %v", err)
		}
		r, err := tool.Build(stored)
		if err != nil {
			t.Fatalf("what renders does not build: %v", err)
		}
		if err := r.Check(); err != nil {
			t.Fatal(err)
		}
		for _, s := range r.Path {
			if !s.Literal() && s.Text() != mine && s.Text() != team && name != "get_event" {
				t.Fatalf("%q is named in a path", s.Text())
			}
		}
		if len(r.Body) == 0 {
			return
		}
		ev := sent(t, r)
		if len(ev.Attendees) > 4 || *ev.Allow || *ev.Online || *ev.Remind {
			t.Fatalf("%s", r.Body)
		}
		for _, a := range ev.Attendees {
			if _, domain, _ := strings.Cut(a.EmailAddress.Address, "@"); domain != "acme.example" && domain != "customer.example" {
				t.Fatalf("%q is invited", a.EmailAddress.Address)
			}
		}
	})
}

func FuzzAnswers(f *testing.F) {
	for _, file := range []string{"list_events", "get_event", "create_event"} {
		body, err := os.ReadFile(filepath.Join("testdata", "answers", file+".json"))
		if err != nil {
			f.Fatal(err)
		}
		for i := range names {
			f.Add(uint8(i), 200, body)
			f.Add(uint8(i), 201, body)
		}
	}
	f.Add(uint8(0), 200, []byte(`null`))
	f.Add(uint8(1), 200, []byte(`{"start":[],"attendees":{},"calendar":7}`))
	f.Fuzz(func(t *testing.T, which uint8, status int, body []byte) {
		name := names[int(which)%len(names)]
		r, err := respond.Process(tools(t, conn())[name], respond.Answer{
			Response: model.Response{Status: status, ContentType: "application/json", Body: body},
		}, opened())
		if err != nil || r.Data == nil {
			return
		}
		if name == "create_event" {
			m := r.Data.(map[string]any)
			if id, ok := m["id"].(string); !ok || len(m) != 1 || !validIDForTest(id) {
				t.Fatalf("a write answered %v", m)
			}
		}
	})
}

func validIDForTest(s string) bool {
	return s != "" && len(s) <= 512 && strings.Trim(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_=-") == ""
}
