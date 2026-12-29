package server

import (
	"encoding/base64"
	"net/http"
	"slices"
	"strings"

	"github.com/Vasant18/whimsey/internal/broker"
	"github.com/Vasant18/whimsey/internal/strictjson"
)

// The revisions of the Model Context Protocol that are served: the current one,
// where every request says its version, and the one before it, for clients that
// open with initialize.
const (
	mcpVersion    = "2026-07-28"
	legacyVersion = "2025-11-25"

	metaVersion      = "io.modelcontextprotocol/protocolVersion"
	metaCapabilities = "io.modelcontextprotocol/clientCapabilities"
)

const (
	codeParse          = -32700
	codeInvalidRequest = -32600
	codeNoMethod       = -32601
	codeBadParams      = -32602
	codeHeaderMismatch = -32020
	codeVersion        = -32022
	// Whimsey's own refusals, outside the range JSON-RPC reserves. The error
	// object of the HTTP API is in data.
	codeRefused = 1000
)

// message is one request or notification that was read whole.
type message struct {
	id           any // a string or an int64
	method       string
	params       map[string]any
	legacy       bool
	notification bool

	name string // of tools/call
	args map[string]any
}

type rpcError struct {
	status, code int
	message      string
	data         any
}

func invalid(why string) *rpcError {
	return &rpcError{status: http.StatusBadRequest, code: codeInvalidRequest, message: why}
}

func badParams(why string) *rpcError {
	return &rpcError{status: http.StatusBadRequest, code: codeBadParams, message: why}
}

func mismatch(why string) *rpcError {
	return &rpcError{status: http.StatusBadRequest, code: codeHeaderMismatch, message: "header mismatch: " + why}
}

func unsupported(requested string) *rpcError {
	return &rpcError{status: http.StatusBadRequest, code: codeVersion, message: "unsupported protocol version",
		data: map[string]any{"supported": []string{mcpVersion}, "requested": requested}}
}

// readRPC reads one message and holds it to its headers. With an error, the
// message has the ID if it could be read.
func readRPC(header http.Header, body []byte) (message, *rpcError) {
	var m message
	tree, err := strictjson.Decode(body, broker.MaxBody)
	if err != nil {
		return m, &rpcError{status: http.StatusBadRequest, code: codeParse, message: "the body is not strict JSON within the limit"}
	}
	object, ok := tree.(map[string]any)
	if !ok {
		return m, invalid("the body is one JSON-RPC message; batches are not taken")
	}
	id, identified := object["id"]
	switch id.(type) {
	case string, int64:
		m.id = id
	default:
		if identified {
			return m, invalid("an ID is a string or a whole number")
		}
	}
	for key := range object {
		if !slices.Contains([]string{"jsonrpc", "id", "method", "params"}, key) {
			return m, invalid("the message has a member a request does not have")
		}
	}
	method, _ := object["method"].(string)
	if object["jsonrpc"] != "2.0" || method == "" {
		return m, invalid("not a JSON-RPC 2.0 request")
	}
	m.method = method
	if params, present := object["params"]; present {
		if m.params, ok = params.(map[string]any); !ok {
			return m, invalid("params is an object")
		}
	}
	if !identified {
		// Nothing without an ID is ever run.
		if method != "notifications/initialized" && method != "notifications/cancelled" {
			return m, invalid("a request needs an ID")
		}
		m.notification = true
		return m, nil
	}
	if bad := m.era(header); bad != nil {
		return m, bad
	}
	return m, m.arguments()
}

// only is a header's value if it was sent once.
func only(header http.Header, name string) (string, bool) {
	values := header.Values(name)
	if len(values) != 1 {
		return "", false
	}
	return values[0], true
}

// headerName decodes the form a name takes when it cannot be sent as it is.
func headerName(value string) (string, bool) {
	inner, ok := strings.CutPrefix(value, "=?base64?")
	if !ok {
		return value, true
	}
	if inner, ok = strings.CutSuffix(inner, "?="); !ok {
		return value, true
	}
	data, err := base64.StdEncoding.Strict().DecodeString(inner)
	return string(data), err == nil
}

// agrees checks a header that repeats part of the body, where it must be there
// or happens to be.
func agrees(header http.Header, name, want string, needed bool) bool {
	if len(header.Values(name)) == 0 {
		return !needed
	}
	value, ok := only(header, name)
	if ok && name == "Mcp-Name" {
		value, ok = headerName(value)
	}
	return ok && value == want
}

// era tells which revision a request is of and checks what that revision asks
// of its headers and _meta.
func (m *message) era(header http.Header) *rpcError {
	meta := map[string]any{}
	if v, present := m.params["_meta"]; present {
		object, ok := v.(map[string]any)
		if !ok {
			return badParams("_meta is an object")
		}
		meta = object
	}
	claimed, versioned := meta[metaVersion]
	sent, one := only(header, "Mcp-Protocol-Version")
	m.legacy = !versioned && (m.method == "initialize" || one && sent == legacyVersion)
	name, named := m.params["name"].(string)
	call := m.method == "tools/call"
	if call && !named {
		return badParams("name is the name of a tool")
	}

	if m.legacy {
		if !agrees(header, "Mcp-Method", m.method, false) || !agrees(header, "Mcp-Name", name, false) {
			return mismatch("a header does not say what the body says")
		}
		return nil
	}
	if !one {
		return mismatch("MCP-Protocol-Version is sent once")
	}
	version, text := claimed.(string)
	switch {
	case !versioned && sent != mcpVersion:
		return unsupported(sent)
	case !text:
		return badParams("_meta names no protocol version")
	case sent != version:
		return mismatch("MCP-Protocol-Version is not the version in _meta")
	case !agrees(header, "Mcp-Method", m.method, true):
		return mismatch("Mcp-Method is not the method")
	case call && !agrees(header, "Mcp-Name", name, true):
		return mismatch("Mcp-Name is not the name of the tool")
	case (m.method == "tools/list" || m.method == "server/discover") && len(header.Values("Mcp-Name")) > 0:
		return mismatch("Mcp-Name is sent and the request has no name")
	case version != mcpVersion:
		return unsupported(version)
	}
	if _, ok := meta[metaCapabilities].(map[string]any); !ok {
		return badParams("_meta names no client capabilities")
	}
	return nil
}

// arguments checks the method and the params it takes.
func (m *message) arguments() *rpcError {
	known := map[string][]string{"tools/list": {"_meta", "cursor"}, "tools/call": {"_meta", "name", "arguments"}}
	if m.legacy {
		known["initialize"], known["ping"] = nil, []string{"_meta"}
		// A server without tasks runs an augmented request as a plain one.
		known["tools/call"] = append(known["tools/call"], "task")
	} else {
		known["server/discover"] = []string{"_meta"}
	}
	allowed, served := known[m.method]
	if !served {
		status := http.StatusNotFound
		if m.legacy {
			status = http.StatusOK
		}
		return &rpcError{status: status, code: codeNoMethod, message: "method not found"}
	}
	if m.method == "initialize" {
		if _, ok := m.params["protocolVersion"].(string); !ok {
			return badParams("initialize names a protocol version")
		}
		return nil
	}
	for key := range m.params {
		if !slices.Contains(allowed, key) {
			return badParams("params has a member this method does not take")
		}
	}
	if _, present := m.params["cursor"]; present {
		return badParams("the list has one page; there is no such cursor")
	}
	if m.method != "tools/call" {
		return nil
	}
	m.name, _ = m.params["name"].(string)
	m.args = map[string]any{}
	if v, present := m.params["arguments"]; present {
		args, ok := v.(map[string]any)
		if !ok {
			return badParams("arguments is an object")
		}
		m.args = args
	}
	return nil
}
