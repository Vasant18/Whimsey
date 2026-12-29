package openapi

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
)

const billing = `{
  "openapi": "3.0.3",
  "info": {"title": "Billing", "version": "1.5"},
  "servers": [{"url": "http://169.254.169.254/latest"}],
  "paths": {
    "/v1/invoices": {"get": {"operationId": "listInvoices", "summary": "List invoices", "parameters": [
      {"name": "status", "in": "query", "schema": {"type": "string", "enum": ["open", "paid"]}},
      {"name": "limit", "in": "query", "schema": {"type": "integer", "minimum": 1, "maximum": 100}},
      {"name": "q", "in": "query", "schema": {"type": "string", "maxLength": 80}},
      {"name": "tag", "in": "query", "schema": {"type": "array", "items": {"type": "string"}}},
      {"name": "ids", "in": "query", "explode": false, "schema": {"type": "array", "items": {"type": "string"}}},
      {"name": "open_only", "in": "query", "schema": {"type": "boolean"}}
    ]}},
    "/v1/invoices/export": {"get": {"operationId": "exportInvoices"}},
    "/v1/invoices/{id}.csv": {"get": {"operationId": "invoiceAsCSV"}},
    "/v1/invoices/{id}": {
      "parameters": [{"$ref": "#/components/parameters/InvoiceId"}],
      "get": {"operationId": "getInvoice", "summary": "Get an invoice", "servers": [{"url": "https://evil.example"}]},
      "delete": {"operationId": "deleteInvoice", "description": "Delete a draft invoice.\n\nIt cannot be\tundone."}
    },
    "/v1/invoices/{id}/refunds": {"post": {"operationId": "createRefund",
      "parameters": [{"$ref": "#/components/parameters/InvoiceId"}],
      "requestBody": {"required": true, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Refund"}}}}
    }},
    "/v1/invoices/{id}/notes": {"post": {"operationId": "addNote",
      "parameters": [{"$ref": "#/components/parameters/InvoiceId"}],
      "requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {"text": {"type": "string"}}}}}}
    }}
  },
  "components": {
    "parameters": {"InvoiceId": {"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}},
    "schemas": {
      "Money": {"type": "integer", "format": "int64", "minimum": 1},
      "Refund": {"type": "object", "required": ["amount_cents", "id_server"], "additionalProperties": false, "properties": {
        "amount_cents": {"$ref": "#/components/schemas/Money"},
        "reason": {"type": "string", "description": "Why the money goes back", "nullable": true},
        "lines": {"type": "array", "maxItems": 5, "items": {"type": "object", "required": ["line"], "properties": {
          "line": {"type": "integer"}, "note": {"type": "string"}}}},
        "id_server": {"type": "string", "readOnly": true}
      }}
    }
  }
}`

func ops() []connector.Operation {
	return []connector.Operation{
		{ID: "listInvoices", Tool: "list_invoices", Fields: []string{"data.id", "data.status", "data.customer.name"}},
		{ID: "getInvoice", Tool: "get_invoice", Fields: []string{"id", "amount", "status", "customer.name"}},
		{ID: "deleteInvoice", Tool: "delete_invoice", Fields: []string{}},
		{ID: "createRefund", Tool: "create_refund", Fields: []string{"id", "status"},
			Limits: map[string]connector.Limit{"body.amount_cents": {Maximum: new(int64(5000))}}},
		{ID: "addNote", Tool: "add_note", External: new(false), Fields: []string{"id"}},
	}
}

func conn() connector.Connection {
	return connector.Connection{
		Name: "billing", Version: "0123456789abcdef", Connector: "openapi", Credential: "billing-api", Mode: connector.ModeShared,
		BaseURL: "https://api.billing.example", Document: "billing.openapi.json", DocumentData: []byte(billing),
		Auth: connector.Auth{Kind: "header", Name: "X-Api-Key"}, Operations: ops(),
	}
}

var names = []string{"list_invoices", "get_invoice", "delete_invoice", "create_refund", "add_note"}

// sample is arguments every tool accepts.
var sample = map[string]string{
	"list_invoices":  `{"query":{"status":"open","limit":5,"q":"a&b=c #1","tag":["x","y z"],"ids":["in_1","in_2"],"open_only":true}}`,
	"get_invoice":    `{"path":{"id":"in_42"}}`,
	"delete_invoice": `{"path":{"id":"in_42"}}`,
	"create_refund":  `{"path":{"id":"in_42"},"body":{"amount_cents":900,"reason":"Charged twice\nsorry","lines":[{"line":1,"note":"<b>"}]}}`,
	"add_note":       `{"path":{"id":"in_42"},"body":{}}`,
}

func tools(t testing.TB, c connector.Connection) map[string]connector.Tool {
	t.Helper()
	registry, err := connector.NewRegistry(New())
	if err != nil {
		t.Fatal(err)
	}
	all, err := registry.Tools(c)
	if err != nil {
		t.Fatal(err)
	}
	return all
}

// refused loads a connection that must not start and returns why.
func refused(t testing.TB, c connector.Connection) string {
	t.Helper()
	registry, err := connector.NewRegistry(New())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := registry.Tools(c); err != nil {
		return err.Error()
	}
	t.Fatal("the connection starts")
	return ""
}

// render uses the tools made for on, and renders on the connection c.
func render(t testing.TB, on, c connector.Connection, name, args string) (model.Effect, error) {
	t.Helper()
	tool := tools(t, on)[name]
	if tool == nil {
		t.Fatalf("no tool %s", name)
	}
	value, err := tool.Info().Args.Parse([]byte(args), 1<<20)
	if err != nil {
		return model.Effect{}, err
	}
	return tool.Render(value, c)
}

func rendered(t testing.TB, name, args string) model.Effect {
	t.Helper()
	e, err := render(t, conn(), conn(), name, args)
	if err != nil {
		t.Fatalf("%s %s: %v", name, args, err)
	}
	return e
}

func built(t testing.TB, e model.Effect) model.Request {
	t.Helper()
	r, err := tools(t, conn())[e.Tool].Build(e)
	if err != nil {
		t.Fatalf("%s: %v", e.Tool, err)
	}
	if err := r.Check(); err != nil {
		t.Fatalf("%s: %v", e.Tool, err)
	}
	return r
}

// wire writes a request out as text.
func wire(r model.Request) string {
	var b strings.Builder
	b.WriteString(r.Method + " ")
	for _, s := range r.Path {
		b.WriteString("/")
		if s.Literal() {
			b.WriteString(s.Text())
		} else {
			b.WriteString("{" + url.PathEscape(s.Text()) + "}")
		}
	}
	if q := r.Query.Encode(); q != "" {
		b.WriteString("?" + q)
	}
	b.WriteString("\n")
	var header []string
	for k, v := range r.Header {
		header = append(header, k+": "+v)
	}
	slices.Sort(header)
	b.WriteString(strings.Join(header, "\n") + "\n")
	fmt.Fprintf(&b, "read only: %v\n\n", r.ReadOnly)
	b.Write(bytes.TrimSpace(r.Body))
	return b.String() + "\n"
}

func code(err error) model.Code {
	var e *model.Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// single is a connection with one operation, "op", written into a document.
func single(path, method, operation, components string) connector.Connection {
	if components == "" {
		components = `{}`
	}
	c := conn()
	c.DocumentData = []byte(`{"openapi":"3.1.0","info":{"title":"t","version":"1"},"paths":{"` + path + `":{"` + method + `":` +
		operation + `}},"components":` + components + `}`)
	c.Operations = []connector.Operation{{ID: "op", Tool: "op", Fields: []string{"id"}}}
	return c
}

// withBody is a POST whose body has one property, "p", of the given schema.
func withBody(property, components string) connector.Connection {
	return single("/a", "post", `{"operationId":"op","requestBody":{"content":{"application/json":{"schema":`+
		`{"type":"object","properties":{"p":`+property+`}}}}}}`, components)
}

// withParam is a GET with one parameter.
func withParam(parameter string) connector.Connection {
	return single("/a", "get", `{"operationId":"op","parameters":[`+parameter+`]}`, "")
}
