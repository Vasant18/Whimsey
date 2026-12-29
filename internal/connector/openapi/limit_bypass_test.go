package openapi

import (
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
)

func TestALimitIsNotSteppedAroundByLeavingItOut(t *testing.T) {
	for name, c := range map[string]struct {
		c          connector.Connection
		tool, args string
	}{
		"query enum":    {limited(0, "query.status", connector.Limit{Enum: []any{"open"}}), "list_invoices", `{}`},
		"empty query":   {limited(0, "query.status", connector.Limit{Enum: []any{"open"}}), "list_invoices", `{"query":{"limit":1}}`},
		"query maximum": {limited(0, "query.limit", connector.Limit{Maximum: new(int64(5))}), "list_invoices", `{"query":{"q":"a"}}`},
		"body pattern":  {limited(3, "body.reason", connector.Limit{Pattern: new("dup")}), "create_refund", `{"path":{"id":"a"},"body":{"amount_cents":1}}`},
		"under a list":  {limited(3, "body.lines.note", connector.Limit{Pattern: new("x")}), "create_refund", `{"path":{"id":"a"},"body":{"amount_cents":1}}`},
		"an empty list": {limited(3, "body.lines.note", connector.Limit{Pattern: new("x")}), "create_refund", `{"path":{"id":"a"},"body":{"amount_cents":1,"lines":[]}}`},
	} {
		if e, err := render(t, c.c, c.c, c.tool, c.args); err == nil {
			t.Errorf("%s: left out, and sent: %v", name, e.Fields)
		}
	}
}
