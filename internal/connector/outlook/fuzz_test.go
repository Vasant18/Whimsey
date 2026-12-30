package outlook

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/respond"
)

func FuzzArguments(f *testing.F) {
	for i, name := range names {
		f.Add(uint8(i), []byte(sample[name]), false)
		f.Add(uint8(i), []byte(sample[name]), true)
	}
	f.Add(uint8(3), []byte(`{"to":["a@acme.example\r\nBcc: e@evil.example"],"subject":"=?utf-8?q?x?=","body":"<b>"}`), true)
	f.Add(uint8(0), []byte(`{"folder":"`+inbox+`","from":"a' or 'b","received_after":"2027-01-04"}`), false)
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
		if r.Path[0].Text() != "v1.0" || r.Path[1].Text() != "me" {
			t.Fatalf("the path is %v", r.Path)
		}
		for _, s := range r.Path[2:] {
			if !s.Literal() && s.Text() != inbox && s.Text() != handled && name != "get_message" {
				t.Fatalf("%q is named in a path", s.Text())
			}
		}
		if len(r.Body) == 0 {
			return
		}
		var sent wireMessage
		if name == "send_message" {
			var envelope struct {
				Message         wireMessage `json:"message"`
				SaveToSentItems bool        `json:"saveToSentItems"`
			}
			decoded(t, r, &envelope)
			sent = envelope.Message
		} else {
			decoded(t, r, &sent)
		}
		for _, a := range sent.addresses() {
			domain := a[strings.LastIndex(a, "@")+1:]
			if domain != "acme.example" && domain != "customer.example" && strings.ToLower(a) != "ceo@partner.example" {
				t.Fatalf("%q is sent to", a)
			}
		}
		if sent.Body.ContentType != "Text" {
			t.Fatalf("the body is %s", sent.Body.ContentType)
		}
	})
}

func graphID(s string) bool { return s != "" && len(s) <= 512 && strings.Trim(s, idChars) == "" }

const idChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_=-"

func FuzzAnswers(f *testing.F) {
	for _, file := range names {
		body, err := os.ReadFile(filepath.Join("testdata", "answers", file+".json"))
		if err != nil {
			f.Fatal(err)
		}
		for i := range names {
			f.Add(uint8(i), 200, body)
			f.Add(uint8(i), 201, body)
			f.Add(uint8(i), 202, body)
		}
	}
	f.Add(uint8(0), 200, []byte(`null`))
	f.Add(uint8(1), 200, []byte(`{"parentFolderId":7,"body":[],"toRecipients":{}}`))
	f.Fuzz(func(t *testing.T, which uint8, status int, body []byte) {
		name := names[int(which)%len(names)]
		r, err := respond.Process(tools(t, conn())[name], respond.Answer{
			Response: model.Response{Status: status, ContentType: "application/json", Body: body},
		}, opened())
		if err != nil || r.Data == nil {
			return
		}
		m, _ := r.Data.(map[string]any)
		switch name {
		case "create_draft":
			if id, ok := m["id"].(string); !ok || len(m) != 1 || !graphID(id) {
				t.Fatalf("a write answered %v", m)
			}
		case "send_message":
			if len(m) != 1 || m["accepted"] != true {
				t.Fatalf("a write answered %v", m)
			}
		}
	})
}
