package model

import (
	"strings"
	"testing"
)

func TestSegments(t *testing.T) {
	bad := []string{"", ".", "..", "a/b", `a\b`, "%2e%2e", "a%2Fb", "a\nb", "a\x00", "a\u202eb", "a\u2800b", "\xff", strings.Repeat("a", 1025)}
	for _, s := range bad {
		if Arg(s).Check() == nil {
			t.Errorf("value %q accepted", s)
		}
		if Lit(s).Check() == nil {
			t.Errorf("literal %q accepted", s)
		}
	}
	for _, s := range []string{"a b", "a?b#c", "...", "é"} {
		if err := Arg(s).Check(); err != nil {
			t.Errorf("value %q: %v", s, err)
		}
		if Lit(s).Check() == nil && s != "..." {
			t.Errorf("literal %q accepted", s)
		}
	}
	if (Segment{}).Check() == nil {
		t.Error("the zero segment passed")
	}
	if err := Lit("chat.postMessage").Check(); err != nil {
		t.Error(err)
	}
	if s := Arg("x"); s.Literal() || s.Text() != "x" || !Lit("x").Literal() {
		t.Error("accessors")
	}
}

func TestRequestCheck(t *testing.T) {
	good := func() Request {
		return Request{Method: "GET", Path: []Segment{Lit("repos"), Arg("acme")}, Header: map[string]string{"Accept": "application/json"}, ReadOnly: true}
	}
	if err := good().Check(); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*Request){
		"method":            func(r *Request) { r.Method = "CONNECT" },
		"lower case method": func(r *Request) { r.Method = "get" },
		"retried write":     func(r *Request) { r.Method = "POST" },
		"retried delete":    func(r *Request) { r.Method = "DELETE" },
		"no path":           func(r *Request) { r.Path = nil },
		"a root and a path": func(r *Request) { r.Root = true },
		"bad segment":       func(r *Request) { r.Path = append(r.Path, Arg("..")) },
		"header name":       func(r *Request) { r.Header["a b"] = "x" },
		"header injection":  func(r *Request) { r.Header["Accept"] = "a\r\nHost: x" },
		"header twice":      func(r *Request) { r.Header["accept"] = "x" },
		"long header":       func(r *Request) { r.Header["Accept"] = strings.Repeat("a", 1025) },
	}
	for name, change := range cases {
		r := good()
		change(&r)
		if r.Check() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestTheRootOfAProviderIsSaid(t *testing.T) {
	if err := (Request{Method: "POST", Root: true}).Check(); err != nil {
		t.Fatal(err)
	}
}
