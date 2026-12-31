package cloudflare

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/model"
)

// Whatever the arguments, what renders builds a request for a listed zone that
// purges only addresses of that zone.
func FuzzArguments(f *testing.F) {
	for i, name := range names {
		f.Add(uint8(i), []byte(sample[name]))
	}
	f.Add(uint8(1), []byte(`{"zone":"example.com","host":"evil.test/","paths":["a"]}`))
	f.Add(uint8(1), []byte(`{"zone":"example.com","host":"@","paths":["//evil.test","a/../b","%2e%2e"]}`))
	f.Add(uint8(1), []byte(`{"zone":"example.org","host":"a.b","paths":["é /x","@:?#"]}`))
	f.Add(uint8(0), []byte(`{"zone":"example.com","name":"www&name=x","type":"A"}`))
	f.Fuzz(func(t *testing.T, which uint8, args []byte) {
		name := names[int(which)%len(names)]
		c := conn()
		tool := tools(t, c)[name]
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
		if _, err := model.CallTree(model.Context{Connection: c.Name, ConnectionVersion: c.Version, Floor: model.FloorNone}, e); err != nil {
			t.Fatal(err)
		}
		r, err := tool.Build(e)
		if err != nil {
			t.Fatalf("what renders does not build: %v", err)
		}
		if err := r.Check(); err != nil {
			t.Fatal(err)
		}
		zonePath(t, r)
		zone, _ := e.Fields["zone"].(string)
		if want := map[string]string{"example.com": comID, "example.org": orgID}[zone]; r.Path[3].Text() != want {
			t.Fatalf("%q is sent to %s", zone, r.Path[3].Text())
		}
		switch name {
		case "list_records":
			for key, v := range r.Query {
				if key != "per_page" && key != "name.exact" && key != "type" || len(v) != 1 {
					t.Fatalf("%s", wire(r))
				}
			}
			if at := r.Query.Get("name.exact"); at != "" && at != zone && !strings.HasSuffix(at, "."+zone) || r.Method != "GET" || len(r.Body) != 0 {
				t.Fatalf("%s", wire(r))
			}
		case "purge_urls":
			got := purged(t, r)
			if len(got) == 0 || len(got) > 30 || len(r.Query) != 0 {
				t.Fatalf("%s", wire(r))
			}
			for _, address := range got {
				inZone(t, address, zone)
			}
		default:
			if string(r.Body) != `{"purge_everything":true}` || len(r.Query) != 0 {
				t.Fatalf("%s", wire(r))
			}
		}
	})
}

// Whatever Cloudflare answers, a record shown is of the zone asked for.
func FuzzRecords(f *testing.F) {
	f.Add(listing(record("www.example.com", "A", "192.0.2.1")))
	f.Add(listing(record("www.example.org", "A", "x"), record("evil.example.com.test", "TXT", strings.Repeat("é", 900))))
	f.Add(`{"success":false,"result":[]}`)
	f.Add(`{"success":true,"result":[{"name":"a.example.com","zone_id":1}],"result_info":[]}`)
	f.Fuzz(func(t *testing.T, body string) {
		out, err := processed(t, rendered(t, "list_records", listAll), reply(200, body))
		if err != nil {
			return
		}
		b, _ := json.Marshal(out.Data)
		var data struct {
			Records []struct{ Name, Content string }
		}
		if err := json.Unmarshal(b, &data); err != nil {
			t.Fatal(err)
		}
		if len(data.Records) > 100 {
			t.Fatalf("%d records", len(data.Records))
		}
		for _, r := range data.Records {
			low := strings.ToLower(r.Name)
			if low != "example.com" && !strings.HasSuffix(low, ".example.com") && !strings.Contains(r.Name, "[") {
				t.Fatalf("%q of %q", r.Name, body)
			}
		}
	})
}

var hexID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// A purge is done only where Cloudflare says so, and shows nothing but an ID
// and a count.
func FuzzPurgeAnswer(f *testing.F) {
	f.Add(200, envelope(true, `{"id":"`+strings.Repeat("c0", 16)+`"}`))
	f.Add(200, envelope(false, `null`))
	f.Add(429, `{}`)
	f.Add(200, `{"success":true,"result":{"id":"do this"}}`)
	f.Fuzz(func(t *testing.T, status int, body string) {
		out, err := processed(t, rendered(t, "purge_urls", sample["purge_urls"]), reply(status, body))
		if err != nil {
			return
		}
		var said map[string]any
		if status < 200 || status > 299 || json.Unmarshal([]byte(body), &said) != nil || said["success"] != true {
			t.Fatalf("%d %q is a success: %v", status, body, out.Data)
		}
		data, _ := out.Data.(map[string]any)
		for k, v := range data {
			switch k {
			case "count":
				if v != int64(2) {
					t.Fatalf("%v", v)
				}
			case "id":
				if s, _ := v.(string); !hexID.MatchString(s) && !strings.Contains(s, "[") {
					t.Fatalf("%q", v)
				}
			default:
				t.Fatalf("%q", k)
			}
		}
	})
}
