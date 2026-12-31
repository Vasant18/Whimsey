package egress

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/vault"
)

const logsTarget = "Logs_20140328.FilterLogEvents"

// The two headers of AWS choose what a call does, so each takes one value and
// goes only on a signed request.
func TestTheHeadersOfAWSTakeOneValueOnASignedRequest(t *testing.T) {
	s := newStub(t, nil)
	with := func(name, value string) model.Request {
		return model.Request{Method: "PUT", Path: []model.Segment{model.Arg("b")}, Header: map[string]string{name: value}}
	}
	for name, value := range map[string]string{"If-None-Match": "*", "X-Amz-Target": logsTarget} {
		if _, err := sendSigned(t, New(Options{}), s, with(name, value), signing); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		all := s.requests()
		got := all[len(all)-1]
		if got.header.Get(name) != value || !strings.Contains(got.header.Get("Authorization"), strings.ToLower(name)) {
			t.Errorf("%s is not sent and signed: %v", name, got.header)
		}
	}
	before := len(s.requests())
	for name, value := range map[string]string{
		"If-None-Match": `"abc"`, "if-none-match": "", "IF-NONE-MATCH": "* ", "X-Amz-Target": "Logs_20140328.DeleteLogGroup",
		"x-amz-target": logsTarget + " ", "X-Amz-Acl": "public-read", "Range": "bytes=0-1", "X-Amz-Copy-Source": "a/b",
	} {
		reply, err := sendSigned(t, New(Options{}), s, with(name, value), signing)
		var e *Error
		if !errors.As(err, &e) || e.Sent || !errors.Is(err, ErrRefused) || len(reply.Body) != 0 {
			t.Errorf("%s: %q: %v", name, value, err)
		}
	}
	// With a bearer token neither goes at all.
	stored(t, []string{s.URL}, []string{"127.0.0.0/8"}, key(), func(cred vault.Credential) {
		for name, value := range map[string]string{"If-None-Match": "*", "X-Amz-Target": logsTarget} {
			_, err := New(Options{}).SendToken(context.Background(), "conn", s.target(), with(name, value), NewToken([]byte(key()), SealedBy(cred)))
			if !errors.Is(err, ErrRefused) {
				t.Errorf("%s on a bearer request: %v", name, err)
			}
		}
	})
	if n := len(s.requests()); n != before {
		t.Errorf("%d refused requests were sent", n-before)
	}
}

func TestACallToTheRootOfAProvider(t *testing.T) {
	s := newStub(t, nil)
	r := model.Request{Method: "POST", Root: true, Body: []byte("{}")}
	for base, want := range map[string]string{s.URL: "/", s.URL + "/gateway": "/gateway/"} {
		stored(t, []string{s.URL}, []string{"127.0.0.0/8"}, key(), func(cred vault.Credential) {
			how := signing
			how.Service = "logs"
			if _, err := New(Options{}).SendSigned(context.Background(), "conn", Target{BaseURL: base, RootCAs: s.ca}, r, signingToken(SealedBy(cred)), how); err != nil {
				t.Fatal(err)
			}
		})
		all := s.requests()
		got := all[len(all)-1]
		if got.path != want {
			t.Errorf("%s: the path %q", base, got.path)
		}
		how := signing
		how.Service = "logs"
		if signed := resign(t, got, how); got.header.Get("Authorization") != signed {
			t.Errorf("%s: the signature is not of what arrived", base)
		}
	}
}

func TestTheETagOfAnAnswerIsReadAsAPlainTagOrNotAtAll(t *testing.T) {
	var tag string
	s := newStub(t, func(w http.ResponseWriter, r *http.Request) { w.Header().Set("ETag", tag) })
	for sent, want := range map[string]string{
		`"9b2cf535f27731c974343645a3985328"`:   `"9b2cf535f27731c974343645a3985328"`,
		`"9b2cf535f27731c974343645a3985328-3"`: `"9b2cf535f27731c974343645a3985328-3"`,
		`W/"abc"`:                              "", `abc`: "", `"a b"`: "", `"<script>"`: "", `"` + strings.Repeat("a", 129) + `"`: "", ``: "",
		// What was signed with is taken out before the form is looked at.
		`"` + keyID() + `"`: "", `"` + session() + `"`: "",
	} {
		tag = sent
		reply, err := sendSigned(t, New(Options{}), s, get("x"), signing)
		if err != nil {
			t.Fatal(err)
		}
		if reply.ETag != want {
			t.Errorf("%q: %q, want %q", sent, reply.ETag, want)
		}
	}
}
