package egress

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/sigv4"
	"github.com/Vasant18/whimsey/internal/vault"
)

// Three parts built at run time.
func keyID() string    { return "ASIA" + strings.Repeat("Q7", 8) }
func secret() string   { return "secret/" + strings.Repeat("s9+", 11) }
func session() string  { return "session//" + strings.Repeat("t3+", 40) + "==" }
func parts() [3]string { return [3]string{keyID(), secret(), session()} }

var signing = Signing{Region: "eu-west-1", Service: "s3", At: time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)}

func signingToken(s Sealed) SigningToken {
	return NewSigningToken([]byte(keyID()), []byte(secret()), []byte(session()), s)
}

// sendSigned signs with a token sealed to the stub and to loopback.
func sendSigned(t testing.TB, c *Client, s *stub, r model.Request, how Signing) (reply Reply, err error) {
	t.Helper()
	stored(t, []string{s.URL}, []string{"127.0.0.0/8"}, key(), func(cred vault.Credential) {
		reply, err = c.SendSigned(context.Background(), "conn", s.target(), r, signingToken(SealedBy(cred)), how)
	})
	return reply, err
}

// resign signs what a stub received, as a provider would check it.
func resign(t testing.TB, got seen, how Signing) string {
	t.Helper()
	auth := got.header.Get("Authorization")
	_, rest, _ := strings.Cut(auth, "SignedHeaders=")
	names, _, _ := strings.Cut(rest, ",")
	header := map[string][]string{}
	for _, name := range strings.Split(names, ";") {
		switch name {
		case "host", "x-amz-date", "x-amz-security-token":
		default:
			header[name] = []string{got.header.Get(name)}
		}
	}
	query, err := url.ParseQuery(got.query)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := sigv4.Sign(sigv4.Request{Method: got.method, Host: got.host, Path: got.path, Query: query, Header: header, Body: []byte(got.body)},
		sigv4.Key{ID: keyID(), Secret: []byte(secret()), Token: []byte(session())},
		sigv4.Scope{Region: how.Region, Service: how.Service}, how.At)
	if err != nil {
		t.Fatal(err)
	}
	if signed.Query != got.query {
		t.Errorf("sent the query %q, signed %q", got.query, signed.Query)
	}
	return signed.Header["Authorization"]
}

func TestASignedRequestIsSignedAsItIsSent(t *testing.T) {
	s := newStub(t, nil)
	put := model.Request{Method: "PUT", Body: []byte("hello"), Header: map[string]string{"Content-Type": "text/plain; charset=utf-8"},
		Path:  []model.Segment{model.Arg("bucket"), model.Arg("a=b.txt")},
		Query: url.Values{"prefix": {"a b$c+d/e"}, "list-type": {"2"}}}
	logs := signing
	logs.Service = "logs"
	for _, c := range []struct {
		r    model.Request
		how  Signing
		path string
	}{
		{put, signing, "/bucket/a%3Db.txt"},
		{model.Request{Method: "POST", Body: []byte("{}"), Path: []model.Segment{model.Arg("a=b")}, Header: map[string]string{"Accept": "application/json"}}, logs, "/a%3Db"},
	} {
		if _, err := sendSigned(t, New(Options{}), s, c.r, c.how); err != nil {
			t.Fatal(err)
		}
		all := s.requests()
		got := all[len(all)-1]
		if got.path != c.path {
			t.Errorf("path %s", got.path)
		}
		if want := resign(t, got, c.how); got.header.Get("Authorization") != want {
			t.Errorf("%s: the signature is not of what arrived:\n got %s\nwant %s", c.how.Service, got.header.Get("Authorization"), want)
		}
		if got.header.Get("X-Amz-Security-Token") != session() || got.header.Get("X-Amz-Date") != "20260304T050607Z" {
			t.Errorf("%v", got.header)
		}
		if has := got.header.Get("X-Amz-Content-Sha256") != ""; has != (c.how.Service == "s3") {
			t.Errorf("%s: content hash %v", c.how.Service, has)
		}
		auth := got.header.Get("Authorization")
		for _, name := range []string{"host", "x-amz-date", "x-amz-security-token"} {
			if !strings.Contains(auth, name) {
				t.Errorf("%s is not signed: %s", name, auth)
			}
		}
		if strings.Contains(auth, secret()) || strings.Contains(fmt.Sprint(got.header), secret()) {
			t.Error("the secret key was sent")
		}
	}
}

func TestSigningKeepsTheSeal(t *testing.T) {
	sealed := newStub(t, nil)
	other := newStub(t, nil)
	stored(t, []string{sealed.URL}, []string{"127.0.0.0/8"}, key(), func(cred vault.Credential) {
		token := signingToken(SealedBy(cred))
		c := New(Options{})
		for name, base := range map[string]string{
			"another port":    other.URL,
			"another host":    "https://localhost:" + sealed.port(),
			"plain http":      "http://127.0.0.1:" + sealed.port(),
			"a user in front": "https://x@127.0.0.1:" + sealed.port(),
		} {
			reply, err := c.SendSigned(context.Background(), "conn", Target{BaseURL: base, RootCAs: other.ca}, get("x"), token, signing)
			var e *Error
			if !errors.As(err, &e) || e.Sent || !(errors.Is(err, ErrOrigin) || errors.Is(err, ErrRefused)) || len(reply.Body) != 0 {
				t.Errorf("%s: %v", name, err)
			}
		}
	})
	if n := len(other.requests()) + len(sealed.requests()); n != 0 {
		t.Errorf("%d requests", n)
	}
}

func TestASignedRequestFollowsNoRedirect(t *testing.T) {
	other := newStub(t, nil)
	s := newStub(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", other.URL+"/x")
		w.WriteHeader(http.StatusTemporaryRedirect)
	})
	if _, err := sendSigned(t, New(Options{}), s, get("x"), signing); !errors.Is(err, ErrRedirect) {
		t.Errorf("%v", err)
	}
	if len(other.requests()) != 0 {
		t.Error("followed")
	}
}

// S3 answers a bad signature with what it thinks was signed, in text and as
// bytes written in hexadecimal.
func TestAnEchoedSigningCredentialIsTakenOut(t *testing.T) {
	var echo string
	s := newStub(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		auth := r.Header.Get("Authorization")
		_, signature, _ := strings.Cut(auth, "Signature=")
		echo = signature
		token := r.Header.Get("X-Amz-Security-Token")
		inJSON, _ := json.Marshal(token)
		io.WriteString(w, "<Error><Code>SignatureDoesNotMatch</Code><AWSAccessKeyId>"+keyID()+"</AWSAccessKeyId>"+
			"<CanonicalRequest>x-amz-security-token:"+token+"</CanonicalRequest>"+
			"<CanonicalRequestBytes>"+fmt.Sprintf("% x", "x-amz-security-token:"+token+"\n")+"</CanonicalRequestBytes>"+
			"<S>"+fmt.Sprintf("% x", secret())+"</S><T>"+secret()+"</T><U>"+string(inJSON)+url.QueryEscape(token)+"</U>"+
			"<SignatureProvided>"+signature+"</SignatureProvided></Error>")
	})
	reply, err := sendSigned(t, New(Options{}), s, get("x"), signing)
	if err != nil {
		t.Fatal(err)
	}
	body := string(reply.Body)
	if !reply.Echoed || !strings.Contains(body, "<Code>SignatureDoesNotMatch</Code>") || echo == "" {
		t.Fatalf("%v %s", reply.Echoed, body)
	}
	for name, value := range map[string]string{
		"the key ID": keyID(), "the secret": secret(), "the session token": session(), "the signature": echo,
		"the secret in bytes": fmt.Sprintf("% x", secret()), "the token in bytes": fmt.Sprintf("% x", session()),
		"the token escaped": url.QueryEscape(session()),
	} {
		if strings.Contains(body, value) {
			t.Errorf("%s is still in the answer", name)
		}
	}
}

func TestASigningTokenNeedsItsThreeParts(t *testing.T) {
	s := newStub(t, nil)
	stored(t, []string{s.URL}, []string{"127.0.0.0/8"}, key(), func(cred vault.Credential) {
		sealed := SealedBy(cred)
		tokens := []SigningToken{{}, {sealed: sealed}}
		for i := range 3 {
			for _, bad := range []string{"", "short77"} {
				p := parts()
				p[i] = bad
				tokens = append(tokens, NewSigningToken([]byte(p[0]), []byte(p[1]), []byte(p[2]), sealed))
			}
		}
		for i, token := range tokens {
			if _, err := New(Options{}).SendSigned(context.Background(), "conn", s.target(), get("x"), token, signing); !errors.Is(err, ErrCredential) {
				t.Errorf("token %d: %v", i, err)
			}
		}
	})
	if len(s.requests()) != 0 {
		t.Error("sent")
	}
}

func TestWhatCannotBeSignedIsNotSent(t *testing.T) {
	s := newStub(t, nil)
	with := func(name, value string) model.Request {
		r := get("x")
		r.Header = map[string]string{name: value}
		return r
	}
	no := func(how func(*Signing)) Signing {
		h := signing
		how(&h)
		return h
	}
	for name, c := range map[string]struct {
		r   model.Request
		how Signing
	}{
		"no region":     {get("x"), no(func(h *Signing) { h.Region = "" })},
		"a region path": {get("x"), no(func(h *Signing) { h.Region = "a/b" })},
		"no service":    {get("x"), no(func(h *Signing) { h.Service = "" })},
		"no time":       {get("x"), no(func(h *Signing) { h.At = time.Time{} })},
		// A connector never writes what the signature writes.
		"its own authorisation": {with("Authorization", "AWS4-HMAC-SHA256 x"), signing},
		"its own session token": {with("X-Amz-Security-Token", "x"), signing},
		"its own date":          {with("X-Amz-Date", "20000101T000000Z"), signing},
		"its own host":          {with("Host", "evil.example"), signing},
		"a second line":         {with("Content-Type", "a\r\nX-Evil: 1"), signing},
		"a climbing path":       {get(".."), signing},
		// Each "$" is three bytes once signed, and one before.
		"a long query": {model.Request{Method: "GET", Path: get("x").Path, Query: url.Values{"q": {strings.Repeat("$", maxURL/2)}}}, signing},
	} {
		_, err := sendSigned(t, New(Options{}), s, c.r, c.how)
		if !errors.Is(err, ErrRefused) {
			t.Errorf("%s: %v", name, err)
			continue
		}
		for _, p := range parts() {
			if strings.Contains(err.Error(), p) {
				t.Errorf("%s: the error names the credential", name)
			}
		}
	}
	if len(s.requests()) != 0 {
		t.Errorf("%d requests", len(s.requests()))
	}
}

func TestASigningTokenCannotBePrinted(t *testing.T) {
	token := signingToken(Sealed{origins: []string{"https://a.example"}})
	holder := struct {
		T SigningToken
		p SigningToken
	}{token, token}
	var log strings.Builder
	slog.New(slog.NewTextHandler(&log, nil)).Info("x", "t", token, "h", holder)
	slog.New(slog.NewJSONHandler(&log, nil)).Info("x", "t", token, "h", holder)
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		fmt.Fprintf(&log, verb+" "+verb+" "+verb, token, &token, holder)
	}
	if _, err := json.Marshal(token); err == nil {
		t.Error("a signing token is serialised")
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%d"} {
		if got := fmt.Sprintf(verb, token); got != redacted {
			t.Errorf("%s prints %s", verb, got)
		}
	}
	for _, p := range parts() {
		for _, form := range []string{p, fmt.Sprintf("%x", p), fmt.Sprint([]byte(p))} {
			if strings.Contains(log.String(), form) {
				t.Fatal(log.String())
			}
		}
	}
}

func TestASigningTokenKeepsItsOwnCopy(t *testing.T) {
	id, sec, ses := []byte(keyID()), []byte(secret()), []byte(session())
	token := NewSigningToken(id, sec, ses, Sealed{})
	clear(id)
	clear(sec)
	clear(ses)
	k := token.open()
	if k.ID != keyID() || string(k.Secret) != secret() || string(k.Token) != session() {
		t.Error("the caller can change a token after it was made")
	}
}
