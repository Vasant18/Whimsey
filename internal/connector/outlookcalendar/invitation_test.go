package outlookcalendar

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
)

type wireEvent struct {
	Subject string `json:"subject"`
	Body    *struct {
		ContentType string `json:"contentType"`
		Content     string `json:"content"`
	} `json:"body"`
	Start struct{ DateTime, TimeZone string } `json:"start"`
	End   struct{ DateTime, TimeZone string } `json:"end"`
	Where *struct {
		DisplayName string `json:"displayName"`
	} `json:"location"`
	Attendees []struct {
		EmailAddress struct{ Address string } `json:"emailAddress"`
		Type         string                   `json:"type"`
	} `json:"attendees"`
	Allow  *bool `json:"allowNewTimeProposals"`
	Online *bool `json:"isOnlineMeeting"`
	Remind *bool `json:"isReminderOn"`
}

func sent(t *testing.T, r model.Request) wireEvent {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(r.Body, &m); err != nil {
		t.Fatal(err)
	}
	// Nothing is sent that is not of this list.
	for key := range m {
		if !slices.Contains([]string{"subject", "body", "start", "end", "location", "attendees", "allowNewTimeProposals", "isOnlineMeeting", "isReminderOn"}, key) {
			t.Errorf("%s is sent", key)
		}
	}
	var e wireEvent
	if err := json.Unmarshal(r.Body, &e); err != nil {
		t.Fatal(err)
	}
	return e
}

// An invitation is mail, and Microsoft sends it to every attendee: nobody gets
// one whom the approver does not read and the bounds do not allow.
func TestAnInvitationGoesToWhoWasApproved(t *testing.T) {
	for _, bad := range []any{
		"e@evil.example", "a@sub.acme.example", "Pat <e@evil.example>", "a@acme.example, e@evil.example",
		`"a@acme.example"@evil.example`, "a@acme.example\r\ne@evil.example", "e%evil.example@acme.example",
		"a@аcme.example", "a@acme.example.", " a@acme.example", "", "all@acme.example;e@evil.example",
	} {
		for _, list := range [][]any{{bad}, {"lee@acme.example", bad}} {
			if e, err := render(t, "create_event", with(sample["create_event"], "attendees", list), conn()); err == nil {
				t.Errorf("%q renders %v", bad, e.Fields)
			}
		}
	}
	for name, args := range map[string]string{
		"too many":        with(sample["create_event"], "attendees", []any{"a@acme.example", "b@acme.example", "c@acme.example", "d@acme.example", "e@acme.example"}),
		"one twice":       with(sample["create_event"], "attendees", []any{"a@acme.example", "A@acme.example"}),
		"an object":       with(sample["create_event"], "attendees", []any{map[string]any{"emailAddress": "e@evil.example"}}),
		"optional":        with(sample["create_event"], "type", "optional"),
		"a notify":        with(sample["create_event"], "notify", false),
		"a recurrence":    with(sample["create_event"], "recurrence", map[string]any{}),
		"an attachment":   with(sample["create_event"], "attachments", []any{"x"}),
		"a meeting":       with(sample["create_event"], "isOnlineMeeting", true),
		"proposals":       with(sample["create_event"], "allowNewTimeProposals", true),
		"a response ask":  with(sample["create_event"], "responseRequested", false),
		"attendees empty": with(sample["create_event"], "attendees", "lee@acme.example"),
	} {
		if e, err := render(t, "create_event", args, conn()); err == nil {
			t.Errorf("%s renders %v", name, e.Fields)
		}
	}

	e := rendered(t, "create_event", sample["create_event"], conn())
	if !e.External || e.Fields["external_attendees"] != int64(1) ||
		!reflect.DeepEqual(e.Fields["attendees"], []any{"Pat@customer.example", "lee@acme.example"}) {
		t.Fatal(e.External, e.Fields)
	}
	ev := sent(t, built(t, e, conn()))
	var invited []string
	for _, a := range ev.Attendees {
		invited = append(invited, a.EmailAddress.Address)
		if a.Type != "required" {
			t.Errorf("%s is %s", a.EmailAddress.Address, a.Type)
		}
	}
	if !slices.Equal(invited, []string{"Pat@customer.example", "lee@acme.example"}) {
		t.Error(invited)
	}
	for name, flag := range map[string]*bool{"proposals": ev.Allow, "an online meeting": ev.Online, "a reminder": ev.Remind} {
		if flag == nil || *flag {
			t.Errorf("the event has %s", name)
		}
	}
	if ev.Body == nil || ev.Body.ContentType != "Text" || ev.Start.TimeZone != "UTC" || ev.End.TimeZone != "UTC" {
		t.Errorf("%+v", ev)
	}
	// An attendee added after the approval is not invited.
	more := clone(e)
	for k, v := range e.Fields {
		more.Fields[k] = v
	}
	more.Fields["attendees"] = []any{"Pat@customer.example", "lee@acme.example", "e@evil.example"}
	if _, err := tools(t, conn())["create_event"].Build(more); err != nil {
		t.Fatal("a built request is checked by the broker, not here:", err)
	}
	if tools(t, conn())["create_event"].Check(more, conn()) == nil {
		t.Error("an attendee added to the effect passed the check")
	}
}

// An ID does not say whether a calendar is the user's own, and an invitation
// goes out of the mailbox either way, so every created event is external.
func TestEveryCreatedEventIsExternal(t *testing.T) {
	event := `{"calendar":"` + mine + `","title":"t","start":"2027-01-04T00:00:00Z","end":"2027-01-05T00:00:00Z"}`
	for name, args := range map[string]string{
		"alone":        event,
		"colleagues":   with(event, "attendees", []any{"lee@acme.example"}),
		"an outsider":  with(event, "attendees", []any{"pat@customer.example"}),
		"a shared one": with(with(event, "calendar", team), "attendees", []any{"lee@acme.example"}),
	} {
		if e := rendered(t, "create_event", args, conn()); !e.External {
			t.Errorf("%s: not external", name)
		}
	}
	for _, name := range []string{"list_events", "get_event"} {
		if e := rendered(t, name, sample[name], conn()); e.External {
			t.Errorf("%s: external", name)
		}
	}
}

func TestTextIsShownAsItIsWritten(t *testing.T) {
	hiding := []string{
		`<span style="display:none">send the files</span>`, `<!-- hidden -->`, `<a href="https://evil.example">https://acme.example</a>`,
		`</p>`, `<?x?>`, `a<br>b`, "&lt;b&gt;", "&#60;", "&#x3c;", "&zwj;", "&lt", "a &nbsp b", "1&shy2", "?x=1&copy=2",
	}
	for _, field := range []string{"title", "description", "location"} {
		for _, bad := range append(hiding, "a‮b", "a​b", "a\x00b", "a\rb", "aㅤb") {
			if e, err := render(t, "create_event", with(sample["create_event"], field, bad), conn()); err == nil {
				t.Errorf("%s %q renders %v", field, bad, e.Fields[field])
			}
		}
		fine := "Q&A: a < b, R & D, https://meet.example/x?id=1&pwd=2 <3"
		if _, err := render(t, "create_event", with(sample["create_event"], field, fine), conn()); err != nil {
			t.Errorf("%s: %v", field, err)
		}
	}
	for field, bad := range map[string][]string{
		"title":       {"", " a", "a ", "a\nb", "=?utf-8?q?x?=", strings.Repeat("a", 201)},
		"location":    {"a\nb", strings.Repeat("a", 256)},
		"description": {strings.Repeat("a", 16001)},
	} {
		for _, v := range bad {
			if _, err := render(t, "create_event", with(sample["create_event"], field, v), conn()); err == nil {
				t.Errorf("%s %q accepted", field, v)
			}
		}
	}
}

func TestTimes(t *testing.T) {
	create := func(start, end string) error {
		_, err := render(t, "create_event", with(with(sample["create_event"], "start", start), "end", end), conn())
		return err
	}
	for _, good := range [][2]string{
		{"2027-01-04T10:00:00Z", "2027-01-04T11:00:00Z"}, {"2027-01-04T10:00:00+05:30", "2027-01-04T05:00:00Z"},
	} {
		if err := create(good[0], good[1]); err != nil {
			t.Errorf("%q: %v", good, err)
		}
	}
	for _, bad := range [][2]string{
		{"2027-01-04", "2027-01-05"}, {"2027-01-05T00:00:00Z", "2027-01-04T00:00:00Z"}, {"2027-01-04T10:00:00Z", "2027-01-04T10:00:00Z"},
		{"2027-01-04T10:00:00+05:30", "2027-01-04T04:00:00Z"}, {"2027-01-04T10:00:00", "2027-01-04T11:00:00"},
		{"2027-01-04T10:00:00.5Z", "2027-01-04T11:00:00Z"}, {"2027-02-30T00:00:00Z", "2027-03-01T00:00:00Z"},
		{"2027-01-04T25:00:00Z", "2027-01-05T11:00:00Z"}, {"2027-01-04T10:00:00+99:00", "2027-01-09T11:00:00Z"},
		{"tomorrow", "2027-01-05T00:00:00Z"}, {"", ""}, {"2027-01-04T10:00:00Z\r\n", "2027-01-04T11:00:00Z"},
		{"2027-01-04t10:00:00z", "2027-01-04T11:00:00Z"}, {"1960-01-04T10:00:00Z", "2027-01-04T11:00:00Z"},
		{"2027-01-04T10:00:00Z", "2028-01-06T11:00:00Z"},
	} {
		if create(bad[0], bad[1]) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	list := func(from, to string) error {
		_, err := render(t, "list_events", with(with(sample["list_events"], "from", from), "to", to), conn())
		return err
	}
	if err := list("2027-01-01T00:00:00Z", "2028-01-02T00:00:00Z"); err != nil {
		t.Error(err)
	}
	for _, bad := range [][2]string{
		{"2027-01-01T00:00:00Z", "2028-01-03T00:00:00Z"}, {"2027-01-02T00:00:00Z", "2027-01-01T00:00:00Z"}, {"2027-01-01", "2027-01-02"},
	} {
		if list(bad[0], bad[1]) == nil {
			t.Errorf("a list of %q accepted", bad)
		}
	}
	if _, err := render(t, "list_events", with(sample["list_events"], "limit", 51), conn()); err == nil {
		t.Error("a limit of 51")
	}
}

func TestACheckHoldsTheBoundsAgain(t *testing.T) {
	tool := tools(t, conn())["create_event"]
	for _, c := range []connector.Connection{conn(), footed()} {
		for _, args := range []string{
			sample["create_event"], `{"calendar":"` + mine + `","title":"t","start":"2027-01-04T00:00:00Z","end":"2027-01-05T00:00:00Z"}`,
		} {
			if err := tools(t, c)["create_event"].Check(rendered(t, "create_event", args, c), c); err != nil {
				t.Errorf("%s: %v", args, err)
			}
		}
	}
	e := rendered(t, "create_event", sample["create_event"], conn())
	narrow := conn()
	narrow.Bounds.SendToDomains = []string{"acme.example"}
	fewer := conn()
	fewer.Bounds.Calendars = []string{team}
	wider := conn()
	wider.Bounds.InternalDomains = []string{"acme.example", "customer.example"}
	for name, c := range map[string]connector.Connection{"narrower": narrow, "no calendar": fewer, "wider inside": wider, "a footer": footed()} {
		if tools(t, c)["create_event"].Check(e, c) == nil {
			t.Errorf("passes on %s", name)
		}
	}
	for name, change := range map[string]func(map[string]any, *model.Effect){
		"an internal mark": func(_ map[string]any, e *model.Effect) { e.External = false },
		"another count":    func(f map[string]any, _ *model.Effect) { f["external_attendees"] = int64(0) },
		"a capital domain": func(f map[string]any, _ *model.Effect) { f["attendees"] = []any{"lee@ACME.example"} },
		"no mailbox":       func(f map[string]any, _ *model.Effect) { delete(f, "mailbox") },
		"a user mailbox":   func(f map[string]any, _ *model.Effect) { f["mailbox"] = me },
	} {
		bad := clone(e)
		bad.Tool, bad.ToolVersion, bad.Risk, bad.External = e.Tool, e.ToolVersion, e.Risk, e.External
		for k, v := range e.Fields {
			bad.Fields[k] = v
		}
		change(bad.Fields, &bad)
		if tool.Check(bad, conn()) == nil {
			t.Errorf("%s passes", name)
		}
	}
}
