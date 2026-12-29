package gmail

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/respond"
)

var writtenHeaders = []string{"Bcc", "Cc", "Content-Transfer-Encoding", "Content-Type", "From", "Mime-Version", "Subject", "To"}

// Whatever the arguments, what renders is an effect that passes the check, and
// the message built from it is read by a mail library as exactly that effect.
func FuzzArguments(f *testing.F) {
	for i, name := range names {
		f.Add(uint8(i), []byte(sample[name]), false)
		f.Add(uint8(i), []byte(sample[name]), true)
	}
	f.Add(uint8(3), []byte(`{"to":["a@acme.example"],"subject":"=?utf-8?q?x?=","body":"Bcc: e@evil.example"}`), false)
	f.Add(uint8(3), []byte(`{"to":["a@acme.example\r\nBcc: e@evil.example"],"subject":"é","body":"b"}`), true)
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
		if err := tool.Check(e, c); err != nil {
			t.Fatalf("what renders does not pass the check: %v", err)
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
			t.Fatalf("the stored effect: %v", err)
		}
		r, err := tool.Build(stored)
		if err != nil {
			t.Fatalf("what renders does not build: %v", err)
		}
		if err := r.Check(); err != nil {
			t.Fatal(err)
		}
		raw := message(t, r)
		if raw == nil {
			return
		}
		m := parsed(t, raw)
		for header, values := range m.header {
			if !slices.Contains(writtenHeaders, header) || len(values) != 1 {
				t.Fatalf("header %s %q in %q", header, values, raw)
			}
		}
		var total int
		for header, got := range map[string][]string{"to": m.to, "cc": m.cc, "bcc": m.bcc} {
			want := e.Fields[header].([]any)
			if len(got) != len(want) {
				t.Fatalf("%s: %q for %q", header, got, want)
			}
			for i, a := range got {
				_, domain, _ := strings.Cut(a, "@")
				if a != want[i] || domain != "acme.example" && domain != "customer.example" && a != "ceo@partner.example" &&
					!strings.EqualFold(a, "ceo@partner.example") {
					t.Fatalf("%s: %q for %q", header, a, want[i])
				}
			}
			total += len(got)
		}
		if total < 1 || total > 4 || m.from != me || m.subject != e.Fields["subject"] ||
			m.body != strings.ReplaceAll(e.Fields["body"].(string), "\n", "\r\n") {
			t.Fatalf("%q read as %q %q", e.Fields, m.subject, m.body)
		}
	})
}

// Whatever Google answers, filtering does not panic, only listed fields come
// out, and a write returns only IDs.
func FuzzAnswers(f *testing.F) {
	payload := `{"mimeType":"multipart/mixed","headers":[{"name":"Subject","value":"=?utf-8?b?eA==?="}],"parts":[{"mimeType":"text/plain","body":{"data":"aGk="}},{"filename":"a","body":{"size":1}},7]}`
	for _, body := range []string{
		stored(`["Label_100"]`, payload), stored(`["INBOX"]`, payload),
		`{"messages":[{"id":"18c2"},1],"nextPageToken":"1"}`, `{"id":"18c9","labelIds":["INBOX",1]}`,
		`{"id":"r","message":{"id":"m"}}`, `{"error":{"code":429}}`, `null`,
	} {
		for i := range names {
			f.Add(uint8(i), 200, []byte(body))
		}
	}
	f.Fuzz(func(t *testing.T, which uint8, status int, body []byte) {
		name := names[int(which)%len(names)]
		tool := tools(t, conn())[name]
		r, err := respond.Process(tool, respond.Answer{
			Response: model.Response{Status: status, ContentType: "application/json", Body: body},
		}, opened())
		if err != nil {
			if strings.Contains(err.Error(), "scanner") {
				t.Fatal(err)
			}
			return
		}
		text := data(t, r)
		if tool.Info().Risk != model.RiskRead && r.Data != nil {
			m := r.Data.(map[string]any)
			for k, v := range m {
				ids := []any{v}
				if list, ok := v.([]any); ok {
					ids = list
				}
				for _, id := range ids {
					s, ok := id.(string)
					if k != "id" && k != "labels" || !ok || !(messageID.MatchString(s) || labelID.MatchString(s)) {
						t.Fatalf("a write answered %s", text)
					}
				}
			}
		}
		if name == "get_message" && r.Data != nil && !strings.Contains(string(body), "Label_100") &&
			!strings.Contains(string(body), `\u`) {
			t.Fatalf("a message with no allowed label: %s", text)
		}
	})
}
