package cloudflare

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/model"
)

// zonePath holds a request's path to one of the listed zones.
func zonePath(t testing.TB, r model.Request) {
	t.Helper()
	var parts []string
	for _, s := range r.Path {
		parts = append(parts, s.Text())
	}
	if len(parts) != 5 || parts[0] != "client" || parts[1] != "v4" || parts[2] != "zones" ||
		parts[3] != comID && parts[3] != orgID || parts[4] != "dns_records" && parts[4] != "purge_cache" {
		t.Fatalf("a path outside the listed zones: %s", wire(r))
	}
}

// purged are the addresses a request purges.
func purged(t testing.TB, r model.Request) []string {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(r.Body, &body); err != nil {
		t.Fatal(err)
	}
	if len(body) != 1 {
		t.Fatalf("%s", r.Body)
	}
	list, ok := body["files"].([]any)
	if !ok {
		t.Fatalf("%s", r.Body)
	}
	var out []string
	for _, x := range list {
		out = append(out, x.(string))
	}
	return out
}

// inZone holds an address to https, a host in the zone and no query.
func inZone(t testing.TB, address, zone string) {
	t.Helper()
	u, err := url.Parse(address)
	if err != nil {
		t.Fatalf("%q: %v", address, err)
	}
	if u.Scheme != "https" || u.User != nil || u.Port() != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" ||
		u.Host != zone && !strings.HasSuffix(u.Host, "."+zone) || !strings.HasPrefix(address, "https://"+u.Host+"/") ||
		strings.ContainsAny(address, ` \"<>?#`) {
		t.Fatalf("%q leaves %s", address, zone)
	}
	for _, part := range strings.Split(u.Path, "/") {
		if part == "." || part == ".." {
			t.Fatalf("%q climbs", address)
		}
	}
	if strings.Contains(strings.TrimPrefix(address, "https://"), "//") {
		t.Fatalf("%q has an empty segment", address)
	}
}

func TestOnlyListedZones(t *testing.T) {
	c := conn()
	for _, name := range names {
		for _, zone := range []any{
			"evil.test", "Example.com", "EXAMPLE.COM", "example.com.", ".example.com", " example.com", "example.com ",
			"example.co", "xample.com", "www.example.com", "com", comID, strings.Repeat("9", 32), "example%2ecom",
			"example.com/..", "example.com/dns_records", "exаmple.com", "example.com\x00", "", "example.com=" + comID, 7, []any{"example.com"},
		} {
			e, err := render(t, name, with(sample[name], "zone", zone), c)
			if err == nil {
				t.Errorf("%s: zone %q renders %v", name, zone, e.Fields)
			}
		}
		if _, err := render(t, name, with(sample[name], "zone", "evil.test"), c); code(err) != model.CodeBoundViolation {
			t.Errorf("%s: %v", name, err)
		}
		// An effect that names another zone is not run.
		e := rendered(t, name, sample[name])
		tool := tools(t, c)[name]
		for _, zone := range []any{"evil.test", comID, "", 7} {
			e.Fields["zone"] = zone
			if r, err := tool.Build(e); err == nil {
				t.Errorf("%s: %q builds %s", name, zone, wire(r))
			}
			if tool.Check(e, c) == nil {
				t.Errorf("%s: %q passes the check", name, zone)
			}
		}
		// Nor is one for a zone the connection no longer lists.
		e = rendered(t, name, sample[name])
		narrowed := conn()
		narrowed.Bounds.Zones = []string{"example.org=" + orgID}
		if err := tool.Check(e, narrowed); err == nil {
			t.Errorf("%s: a zone that is no longer listed passes", name)
		}
		zonePath(t, built(t, e))
	}
}

func TestPurgedAddressesStayInTheZone(t *testing.T) {
	c := conn()
	long := strings.Repeat("a", 63)
	for _, host := range []any{
		"evil.test/", "evil.test/x", "evil.test#", "evil.test?", "evil.test:443", "www@evil.test", "evil.test\\", "www..api", ".www",
		"www.", "-www", "www-", "WWW", "www%2eevil", "www evil", "www。evil", "www/", "/", "//evil.test", "*", "", "w_w", "_www",
		"@.", "www.@", "@www", ".", "..", long + "a", strings.Repeat(long+".", 4) + "a", "www\x00", "www\n", "wwẃ", 7, []any{"www"},
	} {
		if e, err := render(t, "purge_urls", with(sample["purge_urls"], "host", host), c); err == nil {
			t.Errorf("host %q renders %v", host, e.Fields)
		}
	}
	for _, path := range []any{
		"/a", "/", "//evil.test/a", "a//b", "a//", "..", "a/..", "a/../b", "../a", ".", "./a", "a/.", "a/./b", "%2e%2e/a", "a/%2E%2E",
		"a%2fb", "a%2f..%2fb", `a\b`, `..\a`, "a?x=1", "?", "a#x", "a\x00", "a\nb", "a\r\nHost: evil.test", "a\tb", "a\u202eb", "a\u200bb",
		strings.Repeat("a", 1025), 7, []any{"a"},
	} {
		args := with(sample["purge_urls"], "paths", []any{"ok", path})
		if e, err := render(t, "purge_urls", args, c); err == nil {
			t.Errorf("path %q renders %v", path, e.Fields)
		}
	}
	many := make([]any, 31)
	for i := range many {
		many[i] = "a"
	}
	for _, paths := range []any{[]any{}, many, "a", nil} {
		if e, err := render(t, "purge_urls", with(sample["purge_urls"], "paths", paths), c); err == nil {
			t.Errorf("paths %v renders %v", paths, e.Fields)
		}
	}
	if _, err := render(t, "purge_urls", with(sample["purge_urls"], "paths", many[:30]), c); err != nil {
		t.Errorf("30 paths: %v", err)
	}

	for _, x := range []struct{ host, path, want string }{
		{"@", "", "https://example.com/"},
		{"www", "", "https://www.example.com/"},
		{"api.eu", "a/b.css", "https://api.eu.example.com/a/b.css"},
		{"evil.test", "blog/", "https://evil.test.example.com/blog/"},
		{"www", "@evil.test", "https://www.example.com/@evil.test"},
		{"www", "https:/evil.test", "https://www.example.com/https:/evil.test"},
		{"www", "a..b/...", "https://www.example.com/a..b/..."},
		{"www", "a b", "https://www.example.com/a%20b"},
		{"www", "．．/x", "https://www.example.com/%EF%BC%8E%EF%BC%8E/x"},
		{long, long, "https://" + long + ".example.com/" + long},
	} {
		args := with(with(sample["purge_urls"], "host", x.host), "paths", []any{x.path})
		got := purged(t, built(t, rendered(t, "purge_urls", args)))
		if len(got) != 1 || got[0] != x.want {
			t.Errorf("%q %q: %q, want %q", x.host, x.path, got, x.want)
			continue
		}
		inZone(t, got[0], "example.com")
	}

	// The whole name is at most 253 characters, the zone's name in it.
	over := strings.Repeat(long+".", 3) + strings.Repeat("a", 50)
	for tool, args := range map[string]string{
		"purge_urls":   with(sample["purge_urls"], "host", over),
		"list_records": with(sample["list_records"], "name", over),
	} {
		if e, err := render(t, tool, args, c); code(err) != model.CodeBoundViolation {
			t.Errorf("%s: a name of %d characters renders %v: %v", tool, len(over)+len(".example.com"), e.Fields, err)
		}
	}

	// A stored effect is held to the same rules.
	tool := tools(t, c)["purge_urls"]
	for _, x := range []struct {
		host  any
		paths any
	}{
		{"evil.test/", []any{"a"}}, {"www", []any{"../a"}}, {"www", []any{"a?b"}}, {"www", []any{"a//b"}}, {"www", []any{}},
		{"www", []any{int64(1)}}, {"www", many}, {"www", "a"}, {7, []any{"a"}},
	} {
		e := rendered(t, "purge_urls", sample["purge_urls"])
		e.Fields["host"], e.Fields["paths"] = x.host, x.paths
		if r, err := tool.Build(e); err == nil {
			t.Errorf("%v %v builds %s", x.host, x.paths, wire(r))
		}
		if tool.Check(e, c) == nil {
			t.Errorf("%v %v passes the check", x.host, x.paths)
		}
	}
}

// The part before the zone's name in a listing is held to labels too.
func TestRecordNamesAreLabels(t *testing.T) {
	c := conn()
	for _, name := range []any{
		"www/", "www&per_page=5000", "www#", "WWW", "www.", ".www", "a..b", "www evil", "www%2e", "*", "*.www", "-a", "a-", "@.a",
		strings.Repeat("a", 64), strings.Repeat(strings.Repeat("a", 63)+".", 4) + "a", "a\x00", 7, "",
	} {
		if e, err := render(t, "list_records", with(sample["list_records"], "name", name), c); err == nil {
			t.Errorf("name %q renders %v", name, e.Fields)
		}
	}
	for name, want := range map[string]string{
		"@": "example.com", "www": "www.example.com", "_sip._tcp": "_sip._tcp.example.com",
		"www.example.com": "www.example.com.example.com",
	} {
		r := built(t, rendered(t, "list_records", with(sample["list_records"], "name", name)))
		if got := r.Query.Get("name.exact"); got != want {
			t.Errorf("name %q asks for %q, want %q", name, got, want)
		}
		if r.Query.Get("per_page") != "100" {
			t.Errorf("name %q: %s", name, wire(r))
		}
	}
	if r := built(t, rendered(t, "list_records", `{"zone":"example.com"}`)); r.Query.Encode() != "per_page=100" {
		t.Errorf("%s", wire(r))
	}
	for _, kind := range []string{"a", "ANY", "A,MX", "A&x=1", "SPF"} {
		if e, err := render(t, "list_records", with(sample["list_records"], "type", kind), c); err == nil {
			t.Errorf("type %q renders %v", kind, e.Fields)
		}
	}
}

// Nothing of the body of a purge but what the page names is ever sent.
func TestPurgeBodies(t *testing.T) {
	r := built(t, rendered(t, "purge_everything", sample["purge_everything"]))
	if string(r.Body) != `{"purge_everything":true}` || r.ReadOnly || r.Method != "POST" {
		t.Fatalf("%s", wire(r))
	}
	for _, extra := range []string{"files", "tags", "hosts", "prefixes", "purge_everything", "headers", "url"} {
		for _, name := range names {
			if _, err := render(t, name, with(sample[name], extra, []any{"x"}), conn()); err == nil {
				t.Errorf("%s takes the argument %q", name, extra)
			}
		}
	}
}
