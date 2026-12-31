package awss3

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
)

func TestAToolWithNoBoundOfItsKindIsNotOffered(t *testing.T) {
	c := conn()
	c.Bounds.S3Write = nil
	if got := slices.Sorted(maps.Keys(tools(t, c))); !slices.Equal(got, []string{"get_object", "list_objects"}) {
		t.Errorf("%v", got)
	}
	c = conn()
	c.Bounds.S3Read = nil
	if got := slices.Sorted(maps.Keys(tools(t, c))); !slices.Equal(got, []string{"put_object"}) {
		t.Errorf("%v", got)
	}
	info := tools(t, conn())
	for _, name := range names {
		i := info[name].Info()
		write := name == "put_object"
		if (i.Risk == model.RiskRead) == write || i.TrustedResult != write || i.Verified {
			t.Errorf("%s: %+v", name, i)
		}
	}
	if !rendered(t, "put_object", sample["put_object"]).External || rendered(t, "get_object", sample["get_object"]).External {
		t.Error("external")
	}
}

func TestAConnectionThatCannotBeEnforcedIsRefused(t *testing.T) {
	registry, err := connector.NewRegistry(New())
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*connector.Connection){
		"no bounds":        func(c *connector.Connection) { c.Bounds = connector.Bounds{} },
		"a log group":      func(c *connector.Connection) { c.Bounds.LogGroups = []string{"/x"} },
		"a repo":           func(c *connector.Connection) { c.Bounds.Repos = []string{"a/b"} },
		"a footer":         func(c *connector.Connection) { c.Bounds.Footer = true },
		"an app":           func(c *connector.Connection) { c.AppID = 1 },
		"a tenant":         func(c *connector.Connection) { c.Tenant = "00000000-0000-4000-8000-0000000000ab" },
		"a document":       func(c *connector.Connection) { c.Document = "api.json" },
		"auth":             func(c *connector.Connection) { c.Auth.Kind = "bearer" },
		"no region":        func(c *connector.Connection) { c.Region = "" },
		"a wildcard":       func(c *connector.Connection) { c.Bounds.S3Read = []string{"acme-reports/*/"} },
		"no slash":         func(c *connector.Connection) { c.Bounds.S3Read = []string{"acme-reports/daily"} },
		"a dotted bucket":  func(c *connector.Connection) { c.Bounds.S3Read = []string{"acme.reports/"} },
		"another provider": func(c *connector.Connection) { c.Connector = "awslogs" },
	} {
		c := conn()
		change(&c)
		if all, err := registry.Tools(c); err == nil && len(all) > 0 {
			t.Errorf("%s: accepted", name)
		}
		if _, err := New().Tools(c); err == nil {
			t.Errorf("%s: the connector accepted it", name)
		}
	}
}

// A key or prefix outside the bounds, or one that could be read as another, is
// refused before there is a request.
func TestObjectKeysStayInTheirPrefix(t *testing.T) {
	long := "daily/" + strings.Repeat("a", 1018)
	deep := "daily/" + strings.Repeat("a/", 18) + "a"
	bad := []string{
		"", "daily", "daily/", "daily-private/a", "weekly-old/a", "Daily/a", "other/a", "/daily/a", "daily//a", "daily/a/",
		"daily/../secret/a", "daily/..", "daily/./a", "daily/.", "../daily/a", "daily/%2e%2e/a", "daily/%2E%2E%2Fsecret",
		"daily%2Fa", "daily/a%2F..%2F..%2Fsecret", `daily\..\secret`, "daily/a?versionId=1", "daily/a#b", "daily/a b", "daily/a+b",
		"daily/a\n", "daily/a\x00", "daily/․․/a", "daily／a", "dаily/a", "daily/é", "daily/a;b", "daily/a:b", "daily/*", "daily/${x}",
		long + "a", deep + "/a",
	}
	for _, key := range bad {
		for _, tool := range []string{"get_object", "put_object"} {
			args := sample[tool]
			if tool == "put_object" {
				args = with(args, "key", strings.Replace(key, "daily", "inbox", 1))
			} else {
				args = with(args, "key", key)
			}
			if tool == "put_object" && (key == "weekly-old/a" || key == "other/a") {
				continue
			}
			if e, err := render(t, tool, args, conn()); err == nil {
				t.Errorf("%s: %q was rendered: %s", tool, key, wire(built(t, e)))
			}
		}
	}
	for _, key := range []string{long, deep, "daily/.x", "daily/..x", "daily/...", "daily/a=b._-", "weekly/a"} {
		e, err := render(t, "get_object", with(sample["get_object"], "key", key), conn())
		if err != nil {
			t.Errorf("%q: %v", key, err)
			continue
		}
		r := built(t, e)
		var path []string
		for _, s := range r.Path {
			path = append(path, s.Text())
		}
		if got := strings.Join(path, "/"); got != "acme-reports/"+key {
			t.Errorf("%q is asked for as %q", key, got)
		}
	}

	for _, prefix := range []string{
		"", "d", "daily", "daily-private/", "other/", "/daily/", "daily//", "daily/../", "daily/..", "daily/.", "daily/./x", "daily%2F",
		"daily/*", "daily/a b", "Daily/", long + "a", deep + "/a/",
	} {
		if e, err := render(t, "list_objects", with(sample["list_objects"], "prefix", prefix), conn()); err == nil {
			t.Errorf("list: %q was rendered: %s", prefix, wire(built(t, e)))
		}
	}
	for _, prefix := range []string{"daily/", "daily/2026-", "daily/a/b/", "daily/a/.h", "weekly/"} {
		if _, err := render(t, "list_objects", with(sample["list_objects"], "prefix", prefix), conn()); err != nil {
			t.Errorf("list: %q: %v", prefix, err)
		}
	}
	// The bucket is one that is listed for the tool.
	for tool, buckets := range map[string][]string{
		"list_objects": {"acme-agent-drop", "acme-payroll", "acme-reports-2", "ACME-REPORTS", "acme-reports/daily", "acme-reports.s3", "..", ""},
		"get_object":   {"acme-agent-drop", "acme-payroll", "acme-report", "..", ""},
		"put_object":   {"acme-reports", "acme-logs", "acme-payroll", ".."},
	} {
		for _, bucket := range buckets {
			if _, err := render(t, tool, with(sample[tool], "bucket", bucket), conn()); err == nil {
				t.Errorf("%s: the bucket %q was taken", tool, bucket)
			}
		}
	}
}

func TestWhatIsWrittenIsHeldToItsSizeAndSeen(t *testing.T) {
	put := func(text string) error {
		_, err := render(t, "put_object", with(sample["put_object"], "text", text), conn())
		return err
	}
	if err := put(strings.Repeat("a", 65536)); err != nil {
		t.Errorf("64 KiB: %v", err)
	}
	for name, text := range map[string]string{
		"a byte over":       strings.Repeat("a", 65537),
		"over in bytes":     strings.Repeat("é", 32769),
		"a zero byte":       "a\x00b",
		"an unseen mark":    "a‮b",
		"a zero width":      "a​b",
		"a carriage return": "a\rb",
	} {
		if err := put(text); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
}

// An effect that was not rendered here does not run and does not build.
func TestAChangedEffectIsRefused(t *testing.T) {
	for name, change := range map[string]struct {
		tool, key string
		value     any
	}{
		"another bucket":  {"get_object", "bucket", "acme-payroll"},
		"a write bucket":  {"put_object", "bucket", "acme-reports"},
		"a key outside":   {"get_object", "key", "secret/a"},
		"a climbing key":  {"put_object", "key", "inbox/../a"},
		"a wide prefix":   {"list_objects", "prefix", ""},
		"an extra field":  {"get_object", "versionId", "1"},
		"a wrong type":    {"get_object", "key", int64(1)},
		"a long text":     {"put_object", "text", strings.Repeat("a", 65537)},
		"a hidden letter": {"put_object", "text", "a​"},
	} {
		tool := tools(t, conn())[change.tool]
		e := rendered(t, change.tool, sample[change.tool])
		e.Fields = maps.Clone(e.Fields)
		e.Fields[change.key] = change.value
		if tool.Check(e, conn()) == nil {
			t.Errorf("%s: passes the check", name)
		}
		if _, err := tool.Build(e); err == nil {
			t.Errorf("%s: builds", name)
		}
	}
	for name, change := range map[string]func(*model.Effect){
		"another tool":    func(e *model.Effect) { e.Tool = "get_object" },
		"another risk":    func(e *model.Effect) { e.Risk = model.RiskRead },
		"another version": func(e *model.Effect) { e.ToolVersion = 2 },
		"not external":    func(e *model.Effect) { e.External = false },
		"a field gone":    func(e *model.Effect) { e.Fields = map[string]any{"bucket": e.Fields["bucket"]} },
	} {
		e := rendered(t, "put_object", sample["put_object"])
		change(&e)
		if tools(t, conn())["put_object"].Check(e, conn()) == nil {
			t.Errorf("%s: passes the check", name)
		}
	}
	// A bound taken from the connection ends an effect that was made with it.
	narrowed := conn()
	narrowed.Bounds.S3Read = []string{"acme-logs/"}
	if code(tools(t, conn())["get_object"].Check(rendered(t, "get_object", sample["get_object"]), narrowed)) != model.CodeBoundViolation {
		t.Error("an effect outlived its bound")
	}
}

func TestPutNeverReplaces(t *testing.T) {
	for _, args := range []string{sample["put_object"], `{"bucket":"acme-agent-drop","key":"inbox/a","text":""}`} {
		r := built(t, rendered(t, "put_object", args))
		if r.Method != "PUT" || r.Header["If-None-Match"] != "*" || r.Header["Content-Type"] != "text/plain; charset=utf-8" ||
			len(r.Header) != 2 || r.Query != nil || r.ReadOnly {
			t.Errorf("%s", wire(r))
		}
	}
	// No argument takes the header off or adds another.
	for _, extra := range []string{"if_match", "overwrite", "acl", "tagging", "storage_class", "content_type", "If-None-Match"} {
		if _, err := render(t, "put_object", with(sample["put_object"], extra, "x"), conn()); err == nil {
			t.Errorf("the argument %s is taken", extra)
		}
	}
}
