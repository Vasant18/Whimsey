package openapi

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
)

func TestConnectionsThatDoNotStart(t *testing.T) {
	op := func(change func(*connector.Operation)) func(*connector.Connection) {
		return func(c *connector.Connection) { change(&c.Operations[1]) }
	}
	auth := func(a connector.Auth) func(*connector.Connection) {
		return func(c *connector.Connection) { c.Auth = a }
	}
	base := func(u string) func(*connector.Connection) {
		return func(c *connector.Connection) { c.BaseURL = u }
	}
	for name, c := range map[string]struct {
		change func(*connector.Connection)
		want   string
	}{
		"no operations":    {func(c *connector.Connection) { c.Operations = nil }, "no operation"},
		"empty operations": {func(c *connector.Connection) { c.Operations = []connector.Operation{} }, "no operation"},
		"no document":      {func(c *connector.Connection) { c.Document = "" }, "document"},
		"document unread":  {func(c *connector.Connection) { c.DocumentData = nil }, "document"},
		"an app":           {func(c *connector.Connection) { c.AppID = 1 }, "app"},
		"an installation":  {func(c *connector.Connection) { c.InstallationID = 1 }, "app"},
		"a bound":          {func(c *connector.Connection) { c.Bounds.Channels = []string{"C0"} }, "channels"},
		"a footer":         {func(c *connector.Connection) { c.Bounds.Footer = true }, "footer"},

		"no base":       {base(""), "base_url"},
		"plain base":    {base("http://api.billing.example"), "base_url"},
		"base user":     {base("https://u@api.billing.example"), "base_url"},
		"base query":    {base("https://api.billing.example?x=1"), "base_url"},
		"empty query":   {base("https://api.billing.example?"), "base_url"},
		"base fragment": {base("https://api.billing.example#"), "base_url"},
		"base no host":  {base("https:///x"), "base_url"},

		"no auth":          {auth(connector.Auth{}), "auth"},
		"unknown auth":     {auth(connector.Auth{Kind: "query"}), "auth"},
		"nameless header":  {auth(connector.Auth{Kind: "header"}), "auth"},
		"host header":      {auth(connector.Auth{Kind: "header", Name: "Host"}), "auth"},
		"two headers":      {auth(connector.Auth{Kind: "header", Name: "X-A\r\nX-B"}), "auth"},
		"header and user":  {auth(connector.Auth{Kind: "header", Name: "X-Key", Username: "u"}), "auth"},
		"named bearer":     {auth(connector.Auth{Kind: "bearer", Name: "X-Key"}), "auth"},
		"basic no user":    {auth(connector.Auth{Kind: "basic"}), "auth"},
		"basic colon":      {auth(connector.Auth{Kind: "basic", Username: "a:b"}), "auth"},
		"basic with name":  {auth(connector.Auth{Kind: "basic", Username: "a", Name: "X"}), "auth"},
		"named client":     {auth(connector.Auth{Kind: "client-credentials", Name: "X"}), "auth"},
		"client with user": {auth(connector.Auth{Kind: "client-credentials", Username: "u"}), "auth"},

		"no fields":     {op(func(o *connector.Operation) { o.Fields = nil }), "fields"},
		"bad field":     {op(func(o *connector.Operation) { o.Fields = []string{"a..b"} }), "result field"},
		"bad tool name": {op(func(o *connector.Operation) { o.Tool = "Get Invoice" }), "tool name"},
		"tool twice":    {op(func(o *connector.Operation) { o.Tool = "list_invoices" }), "twice"},
		"lower risk":    {func(c *connector.Connection) { c.Operations[2].Risk = model.RiskWrite }, "only be raised"},
		"write to read": {func(c *connector.Connection) { c.Operations[3].Risk = model.RiskRead }, "only be raised"},
		"unknown risk":  {op(func(o *connector.Operation) { o.Risk = "safe" }), "read, write or irreversible"},
		"external read": {op(func(o *connector.Operation) { o.External = new(true) }), "external"},
		"internal read": {op(func(o *connector.Operation) { o.External = new(false) }), "external"},
		"hidden id":     {op(func(o *connector.Operation) { o.ID = "get\u200bInvoice" }), "no operation"},
		"unattended read": {func(c *connector.Connection) { c.Unattended = []string{"get_invoice"} },
			"not an irreversible"},
	} {
		k := conn()
		c.change(&k)
		if got := refused(t, k); !strings.Contains(got, c.want) {
			t.Errorf("%s: %s\nwant %q", name, got, c.want)
		}
	}
	for _, a := range []connector.Auth{{Kind: "bearer"}, {Kind: "basic", Username: "billing"}, {Kind: "client-credentials"}, {Kind: "header", Name: "Authorization"}} {
		c := conn()
		c.Auth = a
		tools(t, c)
	}
}

func TestOnlyAnOpenAPIConnectionIsTaken(t *testing.T) {
	c := conn()
	c.Connector = "slack"
	if _, err := New().Tools(c); err == nil {
		t.Error("another connector's connection starts")
	}
}

func TestRiskAndExternal(t *testing.T) {
	all := tools(t, conn())
	for name, want := range map[string]struct {
		risk     model.Risk
		external bool
	}{
		"list_invoices":  {model.RiskRead, false},
		"get_invoice":    {model.RiskRead, false},
		"delete_invoice": {model.RiskIrreversible, true},
		"create_refund":  {model.RiskWrite, true},
		"add_note":       {model.RiskWrite, false},
	} {
		info := all[name].Info()
		e := rendered(t, name, sample[name])
		if info.Risk != want.risk || e.Risk != want.risk || e.External != want.external || info.TrustedResult || info.Verified {
			t.Errorf("%s: %+v %+v", name, info, e)
		}
	}
	c := conn()
	c.Operations[1].Risk = model.RiskIrreversible
	e, err := render(t, c, c, "get_invoice", sample["get_invoice"])
	if err != nil || e.Risk != model.RiskIrreversible || !e.External {
		t.Errorf("a raised read: %+v %v", e, err)
	}
	for method, risk := range map[string]model.Risk{"get": "read", "head": "read", "post": "write", "put": "write", "patch": "write", "delete": "irreversible"} {
		k := single("/a", method, `{"operationId":"op"}`, "")
		if got := tools(t, k)["op"].Info().Risk; got != risk {
			t.Errorf("%s: %s", method, got)
		}
	}
}

// A GET that reads as a change starts only once the connection says what it is.
func TestAReadThatReadsAsAChange(t *testing.T) {
	get := func(path, id string, risk model.Risk) connector.Connection {
		var declared string
		if strings.Contains(path, "{") {
			declared = `,"parameters":[{"name":"remove","in":"path","required":true,"schema":{"type":"string"}}]`
		}
		c := single(path, "get", `{"operationId":"`+id+`"`+declared+`}`, "")
		c.Operations[0].ID, c.Operations[0].Risk = id, risk
		return c
	}
	for _, c := range []struct{ path, id string }{
		{"/users/delete", "op"}, {"/a/Cancel/b", "op"}, {"/a", "deleteUser"}, {"/a", "send_invoice"}, {"/a", "remove-all"},
		{"/a", "CreateToken"}, {"/revoke", "op"}, {"/a", "DELETE_USER"}, {"/a", "users.delete"}, {"/a", "invoiceCancel"},
		{"/users/delete-all", "op"},
	} {
		if got := refused(t, get(c.path, c.id, "")); !strings.Contains(got, `risk = "read"`) {
			t.Errorf("%v: %s", c, got)
		}
		for _, risk := range []model.Risk{model.RiskRead, model.RiskWrite, model.RiskIrreversible} {
			if got := tools(t, get(c.path, c.id, risk))["op"].Info().Risk; got != risk {
				t.Errorf("%v: %s", c, got)
			}
		}
	}
	for _, c := range []struct{ path, id string }{
		{"/users/deleted", "getDeletedUsers"}, {"/refunds", "getRefund"}, {"/a/cancellations", "listCancellations"},
		{"/a", "settings"}, {"/a", "address"}, {"/a/{remove}", "getRunStatus"}, {"/a/update", "getUpdate"},
	} {
		tools(t, get(c.path, c.id, ""))
	}
}

func limited(tool int, key string, l connector.Limit) connector.Connection {
	c := conn()
	c.Operations[tool].Limits = map[string]connector.Limit{key: l}
	return c
}

func TestLimitsOnlyTighten(t *testing.T) {
	accepts := func(c connector.Connection, name, args string) bool {
		_, err := render(t, c, c, name, args)
		return err == nil
	}
	refund := func(amount string) string { return `{"path":{"id":"a"},"body":{"amount_cents":` + amount + `}}` }
	note := func(text string) string {
		return `{"path":{"id":"a"},"body":{"amount_cents":1,"lines":[{"line":1,"note":"` + text + `"}]}}`
	}
	list := func(q string) string { return `{"query":` + q + `}` }

	for name, c := range map[string]struct {
		c        connector.Connection
		tool     string
		yes, not string
	}{
		"maximum":        {conn(), "create_refund", refund("5000"), refund("5001")},
		"looser maximum": {limited(0, "query.limit", connector.Limit{Maximum: new(int64(1000))}), "list_invoices", list(`{"limit":100}`), list(`{"limit":101}`)},
		"minimum":        {limited(3, "body.amount_cents", connector.Limit{Minimum: new(int64(10))}), "create_refund", refund("10"), refund("9")},
		"looser minimum": {limited(3, "body.amount_cents", connector.Limit{Minimum: new(int64(-9))}), "create_refund", refund("1"), refund("0")},
		"length":         {limited(0, "query.q", connector.Limit{MaxLength: new(3)}), "list_invoices", list(`{"q":"abc"}`), list(`{"q":"abcd"}`)},
		"looser length":  {limited(0, "query.q", connector.Limit{MaxLength: new(300)}), "list_invoices", list(`{"q":"a"}`), list(`{"q":"` + strings.Repeat("a", 81) + `"}`)},
		"pattern":        {limited(1, "path.id", connector.Limit{Pattern: new(`in_[0-9]+`)}), "get_invoice", `{"path":{"id":"in_7"}}`, `{"path":{"id":"xin_7"}}`},
		"enum":           {limited(0, "query.status", connector.Limit{Enum: []any{"open", "void"}}), "list_invoices", list(`{"status":"open"}`), list(`{"status":"paid"}`)},
		"enum adds none": {limited(0, "query.status", connector.Limit{Enum: []any{"open", "void"}}), "list_invoices", list(`{"status":"open"}`), list(`{"status":"void"}`)},
		"items":          {limited(0, "query.tag", connector.Limit{Enum: []any{"a"}}), "list_invoices", list(`{"tag":["a"]}`), list(`{"tag":["b"]}`)},
		"under a list":   {limited(3, "body.lines.note", connector.Limit{MaxLength: new(1)}), "create_refund", note("a"), note("ab")},
	} {
		if !accepts(c.c, c.tool, c.yes) || accepts(c.c, c.tool, c.not) {
			t.Errorf("%s", name)
		}
	}

	for name, c := range map[string]struct {
		c    connector.Connection
		want string
	}{
		"unknown field":   {limited(3, "body.amount", connector.Limit{Maximum: new(int64(1))}), "no such"},
		"unknown group":   {limited(3, "header.amount", connector.Limit{Maximum: new(int64(1))}), "no such"},
		"a group":         {limited(3, "body", connector.Limit{Maximum: new(int64(1))}), "no such"},
		"no group":        {limited(1, "query.id", connector.Limit{MaxLength: new(1)}), "no such"},
		"past a value":    {limited(3, "body.amount_cents.x", connector.Limit{Maximum: new(int64(1))}), "no such"},
		"wrong case":      {limited(3, "body.Amount_cents", connector.Limit{Maximum: new(int64(1))}), "no such"},
		"nothing set":     {limited(3, "body.amount_cents", connector.Limit{}), "sets nothing"},
		"length of a int": {limited(3, "body.amount_cents", connector.Limit{MaxLength: new(1)}), "maxLength"},
		"range of a text": {limited(3, "body.reason", connector.Limit{Maximum: new(int64(1))}), "maximum"},
		"crossed":         {limited(3, "body.amount_cents", connector.Limit{Maximum: new(int64(0))}), "minimum"},
		"negative length": {limited(3, "body.reason", connector.Limit{MaxLength: new(-1)}), "length"},
		"empty enum":      {limited(0, "query.status", connector.Limit{Enum: []any{}}), "enum"},
		"no enum left":    {limited(0, "query.status", connector.Limit{Enum: []any{"void"}}), "enum"},
		"enum kind":       {limited(0, "query.status", connector.Limit{Enum: []any{int64(1)}}), "enum"},
		"one of the kind": {limited(0, "query.status", connector.Limit{Enum: []any{"open", int64(1)}}), "another type"},
		"enum of a bool":  {limited(0, "query.open_only", connector.Limit{Enum: []any{true}}), "enum"},
		"bad pattern":     {limited(1, "path.id", connector.Limit{Pattern: new(`(`)}), "pattern"},
		"empty pattern":   {limited(1, "path.id", connector.Limit{Pattern: new("")}), "pattern"},
		"object":          {limited(3, "body.lines", connector.Limit{MaxLength: new(1)}), "maxLength"},
	} {
		if got := refused(t, c.c); !strings.Contains(got, c.want) || !strings.Contains(got, "limit") {
			t.Errorf("%s: %s\nwant %q", name, got, c.want)
		}
	}

	doubled := withBody(`{"type":"string","pattern":"a+"}`, "")
	doubled.Operations[0].Limits = map[string]connector.Limit{"body.p": {Pattern: new("a")}}
	if got := refused(t, doubled); !strings.Contains(got, "pattern") {
		t.Error(got)
	}
}

func TestContentAndResultFields(t *testing.T) {
	all := tools(t, conn())
	info := all["create_refund"].Info()
	if !slices.Equal(info.ContentKeys, []string{"body"}) || !slices.Equal(info.ResultFields, []string{"id", "status"}) {
		t.Errorf("%+v", info)
	}
	if got := all["list_invoices"].Info().ContentKeys; !slices.Equal(got, []string{"query"}) {
		t.Errorf("%q", got)
	}
	// What a caller changes in one answer is not told to the next.
	info.ResultFields[0], info.EffectKeys[0] = "customer", "x"
	if again := all["create_refund"].Info(); again.ResultFields[0] != "id" || again.EffectKeys[0] == "x" {
		t.Errorf("%+v", again)
	}
	note := all["delete_invoice"].Info().Description
	if note != "DELETE /v1/invoices/{id}: Delete a draft invoice.  It cannot be undone." {
		t.Errorf("%q", note)
	}
	long := tools(t, single("/a", "get", `{"operationId":"op","summary":"`+strings.Repeat("é", 400)+`"}`, ""))["op"].Info().Description
	if !strings.HasSuffix(long, " [cut]") || len([]rune(long)) != len("GET /a: ")+300+len(" [cut]") {
		t.Errorf("%d %q", len([]rune(long)), long)
	}
	// A token is replaced before the cut, which would leave a part of it.
	token := "ghp_" + strings.Repeat("a1B2c3D4e5", 4)
	for at := 300 - len(token); at <= 300; at++ {
		summary := strings.Repeat(".", at) + token + strings.Repeat(".", 40)
		got := tools(t, single("/a", "get", `{"operationId":"op","summary":"`+summary+`"}`, ""))["op"].Info().Description
		if strings.Contains(got, "ghp_a") {
			t.Fatalf("at %d: %q", at, got)
		}
	}
}
