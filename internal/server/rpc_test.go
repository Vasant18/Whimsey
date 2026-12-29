//go:build unix

package server

import (
	"net/http"
	"slices"
	"strings"
	"testing"
)

func FuzzReadRPC(f *testing.F) {
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a.b","arguments":{},` +
		`"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`
	f.Add(call, mcpVersion, "tools/call", "a.b")
	f.Add("["+call+"]", mcpVersion, "tools/call", "a.b")
	f.Add(`{"jsonrpc":"2.0","method":"notifications/initialized"}`, legacyVersion, "", "")
	f.Add(`{"jsonrpc":"2.0","id":"x","method":"initialize","params":{"protocolVersion":"2025-11-25"}}`, "", "", "")
	f.Add(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, legacyVersion, "", "=?base64?eA==?=")
	f.Add(`{"jsonrpc":"2.0","id":null,"method":"ping","params":{"_meta":null}}`, legacyVersion, "ping", "=?base64??=")
	f.Fuzz(func(t *testing.T, body, version, method, name string) {
		header := http.Header{}
		for key, value := range map[string]string{"Mcp-Protocol-Version": version, "Mcp-Method": method, "Mcp-Name": name} {
			if value != "" {
				header.Set(key, value)
			}
		}
		m, bad := readRPC(header, []byte(body))
		switch m.id.(type) {
		case nil, string, int64:
		default:
			t.Fatalf("an ID of %T", m.id)
		}
		if bad != nil {
			if !slices.Contains([]int{200, 400, 404}, bad.status) ||
				!slices.Contains([]int{-32700, -32600, -32601, -32602, -32020, -32022}, bad.code) {
				t.Fatal(bad.status, bad.code)
			}
			// The words are Whimsey's own.
			if bad.message == "" || len(bad.message) > 120 || strings.ContainsFunc(bad.message, func(r rune) bool { return r < ' ' || r > '~' }) {
				t.Fatalf("%q", bad.message)
			}
			return
		}
		if strings.HasPrefix(strings.TrimSpace(body), "[") {
			t.Fatal("a batch was read")
		}
		if m.notification {
			if m.id != nil || !strings.HasPrefix(m.method, "notifications/") {
				t.Fatal("a notification that could run: ", m.method)
			}
			return
		}
		if m.id == nil || m.method == "" {
			t.Fatal("a request with no ID or method")
		}
		if !m.legacy && (version != mcpVersion || method != m.method) {
			t.Fatal("the headers do not agree")
		}
		if m.method == "tools/call" && m.args == nil {
			t.Fatal("no arguments")
		}
		if m.method == "tools/call" && !m.legacy && name != m.name && !strings.HasPrefix(name, "=?base64?") {
			t.Fatal("the name does not agree")
		}
	})
}
