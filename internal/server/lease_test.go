package server_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/testkit"
)

// lending is setup with one grant for the testkit's agent.
func lending(t *testing.T) *api {
	t.Helper()
	a := setup(t)
	c := &a.w.Links[0].Connection
	c.Version = "1123456789abcdef"
	c.Lease = &connector.Lease{Grants: []connector.Grant{{Name: "triage", Agents: []string{testkit.Agent}, MaxMinutes: 30,
		Repositories: []string{"acme/support"}, Permissions: map[string]string{"issues": "read"}}}}
	if err := a.w.Broker.SetConnections(a.w.Links); err != nil {
		t.Fatal(err)
	}
	return a
}

const leasePath = "/v1/connections/github/lease"
const leaseBody = `{"grant":"triage","minutes":10,"reason":"read the open issues"}`

func TestALeaseOverHTTP(t *testing.T) {
	a := lending(t)
	for name, c := range map[string]struct {
		got  answer
		want model.Code
	}{
		"no token":      {a.do("", "POST", leasePath, leaseBody), model.CodeUnauthenticated},
		"another agent": {a.do("other-agent", "POST", leasePath, leaseBody), model.CodeNotFound},
		"not strict":    {a.do(testkit.Agent, "POST", leasePath, `{"grant":"triage","grant":"x"}`), model.CodeBadRequest},
		"not an object": {a.do(testkit.Agent, "POST", leasePath, `[]`), model.CodeBadRequest},
		"a read":        {a.do(testkit.Agent, "GET", leasePath, ""), model.CodeNotFound},
		"a form": {a.do(testkit.Agent, "POST", leasePath, "", "Content-Type", "application/x-www-form-urlencoded"),
			model.CodeBadRequest},
	} {
		if c.got.code() != c.want {
			t.Errorf("%s: %d %s", name, c.got.status, c.got.body)
		}
	}
	held := a.do(testkit.Agent, "POST", leasePath, leaseBody)
	if held.status != 202 || held.text("status") != "pending_approval" {
		t.Fatal(held.status, held.body)
	}
	a.w.Plane.Approve(held.text("approval"))
	got := a.do(testkit.Agent, "POST", "/v1/calls/"+held.text("call_id")+"/resume", "")
	result, _ := got.tree["result"].(map[string]any)
	value, _ := result["token"].(string)
	if got.status != 200 || !a.w.GitHub.Works(value) || got.header.Get("Cache-Control") != "no-store" {
		t.Fatal(got.status, got.body)
	}
	for _, after := range []answer{
		a.do(testkit.Agent, "POST", "/v1/calls/"+held.text("call_id")+"/resume", ""),
		a.do(testkit.Agent, "GET", "/v1/calls/"+held.text("call_id"), ""),
		a.do(testkit.Agent, "POST", leasePath, leaseBody),
		a.do("other-agent", "GET", "/v1/calls/"+held.text("call_id"), ""),
	} {
		if strings.Contains(after.body, value[4:]) {
			t.Error("the value again: ", after.body)
		}
	}
	status := a.do(testkit.Agent, "GET", "/v1/calls/"+held.text("call_id"), "")
	if status.text("status") != "done" || status.text("lease_id") != held.text("call_id") {
		t.Error(status.body)
	}
}

func TestALeaseOverMCP(t *testing.T) {
	a := lending(t)
	names := func(who string) []string {
		var out []string
		tools, _ := a.rpc(who, "tools/list", nil).result()["tools"].([]any)
		for _, one := range tools {
			name, _ := one.(object)["name"].(string)
			out = append(out, name)
		}
		return out
	}
	if !slices.Contains(names(testkit.Agent), "whimsey.lease") || slices.Contains(names("other-agent"), "whimsey.lease") {
		t.Fatal("who is shown the lease tool: ", names(testkit.Agent), names("other-agent"))
	}
	args := object{"connection": "github", "grant": "triage", "minutes": 10, "reason": "read the open issues"}
	for name, change := range map[string]object{
		"no connection":   {"connection": nil},
		"a number for it": {"connection": 1},
		"too long":        {"minutes": 31},
		"an extra key":    {"permissions": object{"contents": "write"}},
	} {
		bad := object{}
		for k, v := range args {
			bad[k] = v
		}
		for k, v := range change {
			if v == nil {
				delete(bad, k)
			} else {
				bad[k] = v
			}
		}
		if got := a.tool(testkit.Agent, "whimsey.lease", bad); got.refused() != model.CodeBadRequest {
			t.Errorf("%s: %s", name, got.body)
		}
	}
	args["connection"] = "nowhere"
	if got := a.tool(testkit.Agent, "whimsey.lease", args); got.rpcCode() == 0 {
		t.Error(got.body)
	}
	// Not a tool of the connection, only of Whimsey.
	if got := a.tool(testkit.Agent, "github.lease", object{"grant": "triage", "minutes": 10, "reason": "x"}); got.rpcCode() == 0 {
		t.Error(got.body)
	}
	args["connection"] = "github"
	held := a.tool(testkit.Agent, "whimsey.lease", args)
	if held.structured("status") != "pending_approval" {
		t.Fatal(held.body)
	}
	a.w.Plane.Approve(held.structured("approval"))
	call := object{"call_id": held.structured("call_id")}
	got := a.tool(testkit.Agent, "whimsey.resume", call)
	done, _ := got.result()["structuredContent"].(object)
	result, _ := done["result"].(object)
	value, _ := result["token"].(string)
	if got.result()["isError"] != false || !a.w.GitHub.Works(value) {
		t.Fatal(got.body)
	}
	for _, after := range []answer{a.tool(testkit.Agent, "whimsey.resume", call), a.tool(testkit.Agent, "whimsey.wait", call),
		a.tool(testkit.Agent, "whimsey.lease", args)} {
		if strings.Contains(after.body, value[4:]) {
			t.Error("the value again: ", after.body)
		}
	}
}
