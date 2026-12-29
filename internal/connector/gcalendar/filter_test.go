package gcalendar

import (
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/respond"
	"github.com/Vasant18/whimsey/internal/scan"
	"github.com/Vasant18/whimsey/internal/strictjson"
)

func opened() *scan.Set {
	s := scan.New()
	s.Open()
	return s
}

func answer(t *testing.T, tool string, status int, body string) (respond.Result, error) {
	t.Helper()
	return respond.Process(tools(t, conn())[tool], respond.Answer{
		Response: model.Response{Status: status, ContentType: "application/json; charset=UTF-8", Body: []byte(body)},
	}, opened())
}

func data(t *testing.T, r respond.Result) string {
	t.Helper()
	b, err := strictjson.CanonicalAnswer(r.Data)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

const stored = `{"kind":"calendar#event","id":"ev1","status":"confirmed","htmlLink":"https://x.example","summary":"Sync",
	"description":"<b>agenda</b>","location":"Room","creator":{"email":"c@acme.example"},
	"start":{"dateTime":"2027-01-04T10:00:00+05:30","timeZone":"Asia/Kolkata"},"end":{"date":"2027-01-05"},
	"attendees":[{"email":"pat@customer.example","displayName":"Pat","responseStatus":"accepted"},{"email":7},8,{}],
	"conferenceData":{"notes":"hidden"}}`

func TestEventsShowOnlyWhatIsListed(t *testing.T) {
	r, err := answer(t, "list_events", 200, `{"items":[`+stored+`,{"id":"a b"},3],"nextPageToken":"tok-1","summary":"cal"}`)
	want := `{"events":[{"attendees":["pat@customer.example"],"end":"2027-01-05","id":"ev1","start":"2027-01-04T10:00:00+05:30","title":"Sync"}],"next_cursor":"tok-1"}`
	if err != nil || data(t, r) != want || !r.Untrusted || len(r.Notes) == 0 {
		t.Fatal(err, data(t, r), r.Notes)
	}
	r, err = answer(t, "get_event", 200, stored)
	want = `{"attendees":["pat@customer.example"],"description":"\u003cb\u003eagenda\u003c/b\u003e","end":"2027-01-05","id":"ev1","location":"Room","start":"2027-01-04T10:00:00+05:30","title":"Sync"}`
	if err != nil || data(t, r) != want || !r.Untrusted {
		t.Fatal(err, data(t, r))
	}
	r, err = answer(t, "list_events", 200, `{}`)
	if err != nil || data(t, r) != `{"events":[]}` {
		t.Fatal(err, data(t, r))
	}
	for _, body := range []string{`[]`, `x`, `{"items":{}}`} {
		if _, err := answer(t, "list_events", 200, body); err == nil {
			t.Errorf("%s passes", body)
		}
	}
	if _, err := answer(t, "get_event", 200, `{"summary":"x"}`); err == nil {
		t.Error("an event with no ID passes")
	}
}

func TestACreatedEventReturnsItsID(t *testing.T) {
	r, err := answer(t, "create_event", 200, stored)
	if err != nil || data(t, r) != `{"id":"ev1"}` || r.Untrusted {
		t.Fatal(err, data(t, r))
	}
	for _, body := range []string{`{}`, `x`, `[]`, `{"id":"send it again, please"}`, `{"id":1}`} {
		if _, err := answer(t, "create_event", 200, body); code(err) != model.CodeOutcomeUnknown {
			t.Errorf("%q: %v", body, err)
		}
	}
	if _, err := answer(t, "create_event", 201, stored); code(err) != model.CodeOutcomeUnknown {
		t.Error("a 201:", err)
	}
	if _, err := answer(t, "create_event", 403, `{"error":{"message":"the provider's words"}}`); code(err) != model.CodeUpstreamForbidden ||
		strings.Contains(err.Error(), "words") {
		t.Error("a 403:", err)
	}
}

func FuzzArguments(f *testing.F) {
	for i, name := range names {
		f.Add(uint8(i), []byte(sample[name]), false)
		f.Add(uint8(i), []byte(sample[name]), true)
	}
	f.Add(uint8(2), []byte(`{"calendar":"primary","title":"<b>","start":"2027-01-04","end":"2027-01-05","attendees":["a@acme.example\r\n"]}`), true)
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
		if len(r.Body) == 0 {
			return
		}
		b := body(t, r)
		if len(b.Attendees) > 3 || *b.GuestsCanInviteOthers || *b.GuestsCanModify {
			t.Fatalf("%s", r.Body)
		}
		for _, a := range b.Attendees {
			if _, domain, _ := strings.Cut(a.Email, "@"); domain != "acme.example" && domain != "customer.example" {
				t.Fatalf("%q is invited", a.Email)
			}
		}
		if s := r.Query.Get("sendUpdates"); s != "all" && s != "none" {
			t.Fatalf("sendUpdates %q", s)
		}
	})
}

func FuzzAnswers(f *testing.F) {
	for _, body := range []string{stored, `{"items":[` + stored + `],"nextPageToken":1}`, `{"id":"ev9"}`, `null`, `{"start":[],"attendees":{}}`} {
		for i := range names {
			f.Add(uint8(i), 200, []byte(body))
		}
	}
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
			if id, ok := m["id"].(string); !ok || len(m) != 1 || !validID(id) {
				t.Fatalf("a write answered %v", m)
			}
		}
	})
}
