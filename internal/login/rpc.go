//go:build unix

package login

import (
	"encoding/base64"
	"encoding/json"
	"net/http"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/strictjson"
)

const (
	// MaxBody is the most of a request the helper takes: Whimsey's own limit.
	MaxBody = 256 << 10
	// maxWait is the longest Whimsey holds a whimsey.wait.
	maxWait = 60

	// The revisions of the protocol Whimsey serves, and the members of _meta
	// that say which one a message is of.
	currentVersion = "2026-07-28"
	legacyVersion  = "2025-11-25"
	metaVersion    = "io.modelcontextprotocol/protocolVersion"

	// codeRefused is the JSON-RPC code of a refusal that is Whimsey's own.
	codeRefused = 1000
	waitTool    = "whimsey.wait"
)

// rpcFailure is an error of the API as the answer to a request. The error
// object is that of api.md, under data.error, as Whimsey gives it on /mcp.
func rpcFailure(id any, e *model.Error) []byte {
	body := map[string]any{"code": e.Code, "message": e.Message, "id": model.NewErrorID()}
	if e.RetryAfterS > 0 {
		body["retry_after_s"] = e.RetryAfterS
	}
	out, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": id,
		"error": map[string]any{"code": codeRefused, "message": e.Message, "data": map[string]any{"error": body}},
	})
	return out
}

// message reads one JSON-RPC message only as far as the helper needs: its ID for
// an error it has to write, its method and name for the headers a client of
// standard input cannot send, and whether it is a long poll.
type message struct {
	ok      bool
	id      any
	hasID   bool
	method  string
	name    string
	version string
	// wait is the seconds of a whimsey.wait that is, or may be, a long poll.
	wait int
	long bool
}

func readMessage(body []byte) message {
	var m message
	tree, err := strictjson.Decode(body, MaxBody)
	if err != nil {
		// Whimsey reads it with the same reader and refuses it; the helper takes
		// the riskier reading and counts it as a long poll.
		return message{long: true, wait: maxWait}
	}
	object, isObject := tree.(map[string]any)
	if !isObject {
		return m
	}
	m.ok = true
	switch id := object["id"].(type) {
	case string, int64:
		m.id, m.hasID = id, true
	}
	if _, present := object["id"]; present {
		m.hasID = true
	}
	m.method, _ = object["method"].(string)
	params, _ := object["params"].(map[string]any)
	if meta, ok := params["_meta"].(map[string]any); ok {
		m.version, _ = meta[metaVersion].(string)
	}
	if m.method != "tools/call" {
		return m
	}
	m.name, _ = params["name"].(string)
	if m.name != waitTool {
		return m
	}
	if args, ok := params["arguments"].(map[string]any); ok {
		if seconds, present := args["seconds"]; present {
			n, isInt := seconds.(int64)
			switch {
			case isInt && n == 0:
			case isInt && n > 0:
				m.long, m.wait = true, int(min(n, maxWait))
			default:
				// A value that is not a whole number above zero is not understood, and is not trusted to be short.
				m.long, m.wait = true, maxWait
			}
		}
	}
	return m
}

// headers are what Whimsey needs with a message that came with none, from the
// message itself: standard input has no headers to carry. A message the helper
// cannot read gets none of these, and Whimsey refuses it.
func (m message) headers() http.Header {
	h := http.Header{}
	h.Set("Content-Type", "application/json")
	h.Set("Accept", "application/json")
	if !m.ok || m.method == "" {
		return h
	}
	h.Set("Mcp-Method", m.method)
	if m.method == "tools/call" && m.name != "" {
		h.Set("Mcp-Name", headerName(m.name))
	}
	switch {
	case m.version != "":
		h.Set("Mcp-Protocol-Version", m.version)
	case m.method != "initialize":
		h.Set("Mcp-Protocol-Version", legacyVersion)
	}
	return h
}

// headerName is a name in the form it may take in a header.
func headerName(name string) string {
	for i := 0; i < len(name); i++ {
		if name[i] < 0x20 || name[i] > 0x7e {
			return "=?base64?" + base64.StdEncoding.EncodeToString([]byte(name)) + "?="
		}
	}
	return name
}
