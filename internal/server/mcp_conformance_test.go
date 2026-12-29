//go:build unix

package server_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/testkit"
)

// The published schema of revision 2026-07-28, as testdata/mcp/SOURCE.txt says.
const publishedSum = "5f1f428cc8902fd3c3ecacf35dba3c1befe968a37767cc5e25d035764981f039"

type specification struct{ defs object }

func readSpecification(t *testing.T) specification {
	t.Helper()
	data, err := os.ReadFile("testdata/mcp/schema.json")
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != publishedSum {
		t.Fatal("the schema is not the published one")
	}
	var tree object
	if err := json.Unmarshal(data, &tree); err != nil {
		t.Fatal(err)
	}
	defs, _ := tree["$defs"].(object)
	return specification{defs}
}

// check holds a value to a schema. A keyword it does not know is a failure, so
// that nothing of the schema is passed over.
func (p specification) check(at string, schema object, v any) error {
	for keyword, rule := range schema {
		var err error
		switch keyword {
		case "description", "format", "$schema":
		case "$ref":
			name := strings.TrimPrefix(rule.(string), "#/$defs/")
			next, ok := p.defs[name].(object)
			if !ok {
				return fmt.Errorf("%s: no definition %s", at, name)
			}
			err = p.check(at, next, v)
		case "type":
			types, ok := rule.([]any)
			if !ok {
				types = []any{rule}
			}
			if !slices.ContainsFunc(types, func(t any) bool { return isA(t.(string), v) }) {
				err = fmt.Errorf("%s: not %v", at, rule)
			}
		case "const":
			if !reflect.DeepEqual(rule, v) {
				err = fmt.Errorf("%s: not %v", at, rule)
			}
		case "enum":
			if !slices.ContainsFunc(rule.([]any), func(x any) bool { return reflect.DeepEqual(x, v) }) {
				err = fmt.Errorf("%s: not one of %v", at, rule)
			}
		case "minimum":
			if n, ok := v.(float64); ok && n < rule.(float64) {
				err = fmt.Errorf("%s: under %v", at, rule)
			}
		case "maximum":
			if n, ok := v.(float64); ok && n > rule.(float64) {
				err = fmt.Errorf("%s: over %v", at, rule)
			}
		case "maxItems":
			if l, ok := v.([]any); ok && float64(len(l)) > rule.(float64) {
				err = fmt.Errorf("%s: too many items", at)
			}
		case "required":
			if m, ok := v.(object); ok {
				for _, name := range rule.([]any) {
					if _, ok := m[name.(string)]; !ok {
						return fmt.Errorf("%s: %s is missing", at, name)
					}
				}
			}
		case "items":
			l, _ := v.([]any)
			for i, x := range l {
				if err = p.check(fmt.Sprintf("%s[%d]", at, i), rule.(object), x); err != nil {
					break
				}
			}
		case "properties", "additionalProperties":
			m, _ := v.(object)
			named, _ := schema["properties"].(object)
			for name, x := range m {
				sub, listed := named[name].(object)
				if (keyword == "properties") != listed {
					continue
				}
				if keyword == "additionalProperties" {
					other, ok := rule.(object)
					if !ok {
						if rule == false {
							return fmt.Errorf("%s: %s is not allowed", at, name)
						}
						continue
					}
					sub = other
				}
				if err = p.check(at+"."+name, sub, x); err != nil {
					break
				}
			}
		case "anyOf":
			var failures []string
			for _, one := range rule.([]any) {
				e := p.check(at, one.(object), v)
				if e == nil {
					failures = nil
					break
				}
				failures = append(failures, e.Error())
			}
			if failures != nil {
				err = fmt.Errorf("%s: none of: %s", at, strings.Join(failures, "; "))
			}
		case "allOf":
			for _, one := range rule.([]any) {
				if err = p.check(at, one.(object), v); err != nil {
					break
				}
			}
		default:
			err = fmt.Errorf("%s: the schema uses %q, which is not checked", at, keyword)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func isA(kind string, v any) bool {
	switch t := v.(type) {
	case nil:
		return kind == "null"
	case bool:
		return kind == "boolean"
	case string:
		return kind == "string"
	case float64:
		return kind == "number" || kind == "integer" && t == math.Trunc(t)
	case []any:
		return kind == "array"
	case object:
		return kind == "object"
	}
	return false
}

func (p specification) is(t *testing.T, definition string, v any) {
	t.Helper()
	if err := p.check(definition, object{"$ref": "#/$defs/" + definition}, v); err != nil {
		t.Errorf("%v\n%s", err, encode(v))
	}
}

var specToolName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

func TestMCPConformsToThePublishedRevision(t *testing.T) {
	spec := readSpecification(t)
	// The check can fail.
	for _, wrong := range []object{
		{"resultType": "complete", "tools": []any{}, "cacheScope": "private"},
		{"resultType": "complete", "tools": []any{}, "cacheScope": "mine", "ttlMs": 0.0},
		{"resultType": "complete", "tools": []any{object{"name": "x"}}, "cacheScope": "private", "ttlMs": 0.0},
	} {
		if spec.check("x", object{"$ref": "#/$defs/ListToolsResult"}, wrong) == nil {
			t.Fatal("the check passes anything: ", encode(wrong))
		}
	}

	a := setup(t)
	published := func(file, requestDefinition string, change func(params object)) answer {
		t.Helper()
		data, err := os.ReadFile("testdata/mcp/" + file)
		if err != nil {
			t.Fatal(err)
		}
		var request object
		if err := json.Unmarshal(data, &request); err != nil {
			t.Fatal(err)
		}
		params := request["params"].(object)
		change(params)
		spec.is(t, requestDefinition, request)
		method := request["method"].(string)
		header := []string{"MCP-Protocol-Version", revision, "Mcp-Method", method}
		if name, ok := params["name"].(string); ok {
			header = append(header, "Mcp-Name", name)
		}
		got := a.do(testkit.Agent, "POST", "/mcp", encode(request), header...)
		if got.tree["id"] != request["id"] {
			t.Errorf("%s: the ID is %v", file, got.tree["id"])
		}
		return got
	}
	// complete holds what the revision asks of every result of this server.
	complete := func(got answer, response, result string) {
		t.Helper()
		if got.status != 200 || got.header.Get("Content-Type") != "application/json" {
			t.Error(got.status, got.body)
		}
		spec.is(t, response, got.tree)
		spec.is(t, result, got.result())
		meta, _ := got.result()["_meta"].(object)
		info, _ := meta["io.modelcontextprotocol/serverInfo"].(object)
		spec.is(t, "Implementation", info)
		if got.result()["resultType"] != "complete" || info["name"] != "whimsey" {
			t.Error(got.body)
		}
	}

	found := published("server-discover-request.json", "DiscoverRequest", func(object) {})
	complete(found, "DiscoverResultResponse", "DiscoverResult")

	listed := published("list-tools-request.json", "ListToolsRequest", func(object) {})
	complete(listed, "ListToolsResultResponse", "ListToolsResult")
	seen := map[string]bool{}
	tools, _ := listed.result()["tools"].([]any)
	for _, each := range tools {
		name, _ := each.(object)["name"].(string)
		if !specToolName.MatchString(name) || seen[name] {
			t.Error("tool name ", name)
		}
		seen[name] = true
	}
	if len(seen) < 3 {
		t.Fatal(listed.body)
	}

	// The published call names a tool that is not here: a protocol error.
	unknown := published("call-tool-request.json", "CallToolRequest", func(object) {})
	spec.is(t, "JSONRPCErrorResponse", unknown.tree)
	if unknown.rpcCode() != -32602 {
		t.Error(unknown.body)
	}
	read := published("call-tool-request.json", "CallToolRequest", func(p object) {
		p["name"], p["arguments"] = "github.get_issue", object{"repo": "acme/support", "number": 1}
	})
	complete(read, "CallToolResultResponse", "CallToolResult")
	refused := published("call-tool-request.json", "CallToolRequest", func(p object) {
		p["name"], p["arguments"] = "github.get_issue", object{"repo": "acme/secret", "number": 1}
	})
	complete(refused, "CallToolResultResponse", "CallToolResult")
	if refused.refused() != model.CodeBoundViolation {
		t.Error(refused.body)
	}
	held := a.tool(testkit.Agent, "github.comment_issue", comment("acme/docs", "Fixed."))
	complete(held, "CallToolResultResponse", "CallToolResult")
	call := object{"call_id": held.structured("call_id")}
	complete(a.tool(testkit.Agent, "whimsey.wait", call), "CallToolResultResponse", "CallToolResult")
	complete(a.tool(testkit.Agent, "whimsey.resume", call), "CallToolResultResponse", "CallToolResult")
	a.w.Plane.Approve(held.structured("approval"))
	complete(a.tool(testkit.Agent, "whimsey.resume", call), "CallToolResultResponse", "CallToolResult")

	// The errors of the transport, each with its status.
	body, header := request("tools/list", nil)
	mismatch := a.do(testkit.Agent, "POST", "/mcp", body, append(header, "Mcp-Method", "tools/list")...)
	spec.is(t, "HeaderMismatchError", mismatch.tree)
	version := a.do(testkit.Agent, "POST", "/mcp", strings.Replace(body, revision, "1900-01-01", 1),
		"MCP-Protocol-Version", "1900-01-01", "Mcp-Method", "tools/list")
	spec.is(t, "UnsupportedProtocolVersionError", version.tree)
	method := a.rpc(testkit.Agent, "resources/list", nil)
	origin := a.do(testkit.Agent, "POST", "/mcp", body, append(header, "Origin", "https://evil.example")...)
	unauthenticated := a.do("", "POST", "/mcp", body, header...)
	for status, got := range map[int]answer{400: mismatch, 404: method, 403: origin, 401: unauthenticated} {
		if got.status != status {
			t.Error(got.status, got.body)
		}
		spec.is(t, "JSONRPCErrorResponse", got.tree)
	}
	if version.status != 400 {
		t.Error(version.status)
	}
	if got := a.do(testkit.Agent, "GET", "/mcp", ""); got.status != 405 {
		t.Error(got.status)
	}
}
