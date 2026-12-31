package awss3

import (
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/respond"
)

// staysUnder reports whether a path of a request stays in a listed prefix, by rules
// written apart from the connector's.
func staysUnder(entries []string, path string) bool {
	for _, part := range strings.Split(path, "/") {
		if part == "." || part == ".." {
			return false
		}
	}
	return slices.ContainsFunc(entries, func(e string) bool { return strings.HasPrefix(path, e) })
}

// Whatever the arguments, what renders builds a request inside the listed
// buckets and prefixes.
func FuzzArguments(f *testing.F) {
	for i, name := range names {
		f.Add(uint8(i), []byte(sample[name]))
	}
	f.Add(uint8(0), []byte(`{"bucket":"acme-reports","prefix":"daily/../"}`))
	f.Add(uint8(1), []byte(`{"bucket":"acme-reports","key":"daily/%2e%2e/x"}`))
	f.Add(uint8(1), []byte(`{"bucket":"acme-reports","key":"daily//x"}`))
	f.Add(uint8(2), []byte(`{"bucket":"acme-agent-drop","key":"inbox/a","text":"x","key":"../a"}`))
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
		var parts []string
		for _, s := range r.Path {
			if strings.ContainsAny(s.Text(), `/\%?#`) {
				t.Fatalf("a segment %q", s.Text())
			}
			parts = append(parts, s.Text())
		}
		entries := c.Bounds.S3Read
		if name == "put_object" {
			entries = c.Bounds.S3Write
		}
		at := strings.Join(parts, "/")
		if name == "list_objects" {
			at = parts[0] + "/" + r.Query.Get("prefix")
			if len(parts) != 1 || r.Query.Get("delimiter") != "/" || r.Query.Get("max-keys") != "100" || r.Query.Get("list-type") != "2" || len(r.Query) != 4 {
				t.Fatalf("%s", wire(r))
			}
		} else if len(r.Query) != 0 {
			t.Fatalf("%s", wire(r))
		}
		if !staysUnder(entries, at) {
			t.Fatalf("%q leaves the bounds", at)
		}
		if name == "put_object" && (r.Header["If-None-Match"] != "*" || len(r.Body) > 65536) {
			t.Fatalf("%s", wire(r))
		}
	})
}

// Whatever S3 answers, what is shown of a listing is of the bucket and prefix
// asked for.
func FuzzListing(f *testing.F) {
	f.Add(bucketXML("acme-reports", "daily/", "false", contents("daily/a", "1")+"<CommonPrefixes><Prefix>daily/b/</Prefix></CommonPrefixes>"))
	f.Add(bucketXML("acme-reports", "daily/", "true", contents("daily/../x", "99999999999999999999")))
	f.Add(bucketXML("acme-payroll", "", "false", contents("x", "1")))
	f.Add(`<!DOCTYPE x><ListBucketResult/>`)
	f.Fuzz(func(t *testing.T, body string) {
		e := rendered(t, "list_objects", `{"bucket":"acme-reports","prefix":"daily/"}`)
		got, err := tools(t, conn())["list_objects"].Filter(reply(200, xmlType, body))
		if err != nil {
			return
		}
		out, err := respond.Process(tools(t, conn())["list_objects"], respond.Answer{Response: reply(200, xmlType, body), Effect: e}, known())
		if err != nil {
			return
		}
		data, _ := out.Data.(map[string]any)
		keys, _ := data["keys"].([]any)
		if len(keys) > 100 {
			t.Fatalf("%d keys", len(keys))
		}
		for _, k := range keys {
			key, _ := k.(map[string]any)["key"].(string)
			if key != "" && !strings.HasPrefix(key, "daily/") && !strings.Contains(key, "[") {
				t.Fatalf("%q of %q, of %v", key, body, got.Data)
			}
		}
	})
}

// An object is shown whole or not at all.
func FuzzObject(f *testing.F) {
	f.Add([]byte("a,b\n"))
	f.Add([]byte("a\x00"))
	f.Add([]byte("\xff"))
	f.Fuzz(func(t *testing.T, body []byte) {
		got, err := tools(t, conn())["get_object"].Filter(reply(200, "text/plain", string(body)))
		if err != nil {
			return
		}
		data := got.Data.(map[string]any)
		if data["text"] != string(body) || data["size"] != int64(len(body)) || !utf8.Valid(body) || strings.ContainsRune(string(body), 0) {
			t.Fatalf("%q", body)
		}
	})
}
