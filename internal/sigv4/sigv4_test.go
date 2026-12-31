package sigv4

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"testing"
	"time"
)

// The keys AWS prints in its examples. They open nothing.
var (
	docsKey  = Key{ID: "AKIA" + "IOSFODNN7EXAMPLE", Secret: []byte("wJalrXUtnFEMI" + "/K7MDENG/" + "bPxRfiCYEXAMPLEKEY")}
	suiteKey = Key{ID: "AKID" + "EXAMPLE", Secret: []byte("wJalrXUtnFEMI" + "/K7MDENG+" + "bPxRfiCYEXAMPLEKEY")}
)

var (
	docsTime  = time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)
	suiteTime = time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)
	docsScope = Scope{Region: "us-east-1", Service: "s3"}
	suite     = Scope{Region: "us-east-1", Service: "service"}
)

const docsHost = "examplebucket.s3.amazonaws.com"

// The worked examples of the Amazon S3 API Reference, "Signature Calculations
// for the Authorization Header: Transferring Payload in a Single Chunk".
var s3Examples = []struct {
	name      string
	request   Request
	signed    string
	signature string
}{
	{"get object", Request{Method: "GET", Host: docsHost, Path: "/test.txt",
		Header: map[string][]string{"Range": {"bytes=0-9"}}},
		"host;range;x-amz-content-sha256;x-amz-date",
		"f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"},
	{"put object", Request{Method: "PUT", Host: docsHost, Path: "/test%24file.text",
		Header: map[string][]string{"Date": {"Fri, 24 May 2013 00:00:00 GMT"}, "x-amz-storage-class": {"REDUCED_REDUNDANCY"}},
		Body:   []byte("Welcome to Amazon S3.")},
		"date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class",
		"98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"},
	{"get bucket lifecycle", Request{Method: "GET", Host: docsHost, Path: "/", Query: url.Values{"lifecycle": {""}}},
		"host;x-amz-content-sha256;x-amz-date",
		"fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543"},
	{"list objects", Request{Method: "GET", Host: docsHost, Path: "/", Query: url.Values{"max-keys": {"2"}, "prefix": {"J"}}},
		"host;x-amz-content-sha256;x-amz-date",
		"34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"},
}

type suiteCase struct {
	name, method, path string
	query              url.Values
	header             map[string][]string
	body, session      string
	signature          string
}

// The cases of AWS's signing test suite, tests/aws-signing-test-suite/v4 of
// awslabs/aws-c-auth at 24bae874, without those that turn normalisation off and
// the folded header, which is refused.
var suiteCases = []suiteCase{
	{name: "get-header-key-duplicate", method: "GET", path: "/", header: map[string][]string{"My-Header1": {"value2", "value2", "value1"}}, signature: "c9d5ea9f3f72853aea855b47ea873832890dbdd183b4468f858259531a5138ea"},
	{name: "get-header-value-order", method: "GET", path: "/", header: map[string][]string{"My-Header1": {"value4", "value1", "value3", "value2"}}, signature: "08c7e5a9acfcfeb3ab6b2185e75ce8b1deb5e634ec47601a50643f830c755c01"},
	{name: "get-header-value-trim", method: "GET", path: "/", header: map[string][]string{"My-Header1": {" value1"}, "My-Header2": {" \"a   b   c\""}}, signature: "acc3ed3afb60bb290fc8d2dd0098b9911fcaa05412b367055dee359757a9c736"},
	{name: "get-relative-normalized", method: "GET", path: "/example/..", signature: "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"},
	{name: "get-relative-relative-normalized", method: "GET", path: "/example1/example2/../..", signature: "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"},
	{name: "get-slash-dot-slash-normalized", method: "GET", path: "/./", signature: "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"},
	{name: "get-slash-normalized", method: "GET", path: "//", signature: "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"},
	{name: "get-slash-pointless-dot-normalized", method: "GET", path: "/./example", signature: "ef75d96142cf21edca26f06005da7988e4f8dc83a165a80865db7089db637ec5"},
	{name: "get-slashes-normalized", method: "GET", path: "//example//", signature: "9a624bd73a37c9a373b5312afbebe7a714a789de108f0bdfe846570885f57e84"},
	{name: "get-space-normalized", method: "GET", path: "/example space/", signature: "652487583200325589f1fba4c7e578f72c47cb61beeca81406b39ddec1366741"},
	{name: "get-unreserved", method: "GET", path: "/-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", signature: "07ef7494c76fa4850883e2b006601f940f8a34d404d0cfa977f52a65bbf5f24f"},
	{name: "get-utf8", method: "GET", path: "/ሴ", signature: "8318018e0b0f223aa2bbf98705b62bb787dc9c0e678f255a891fd03141be5d85"},
	{name: "get-vanilla-empty-query-key", method: "GET", path: "/", query: url.Values{"Param1": {"value1"}}, signature: "a67d582fa61cc504c4bae71f336f98b97f1ea3c7a6bfe1b6e45aec72011b9aeb"},
	{name: "get-vanilla-query-order-encoded", method: "GET", path: "/", query: url.Values{"Param-3": {"Value3"}, "Param": {"Value2"}, "ሴ": {"Value1"}}, signature: "371d3713e185cc334048618a97f809c9ffe339c62934c032af5a0e595648fcac"},
	{name: "get-vanilla-query-order-key-case", method: "GET", path: "/", query: url.Values{"Param2": {"value2"}, "Param1": {"value1"}}, signature: "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500"},
	{name: "get-vanilla-query-unreserved", method: "GET", path: "/", query: url.Values{"-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz": {"-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"}}, signature: "9c3e54bfcdf0b19771a7f523ee5669cdf59bc7cc0884027167c21bb143a40197"},
	{name: "get-vanilla-query", method: "GET", path: "/", signature: "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"},
	{name: "get-vanilla-utf8-query", method: "GET", path: "/", query: url.Values{"ሴ": {"bar"}}, signature: "2cdec8eed098649ff3a119c94853b13c643bcf08f8b0a1d91e12c9027818dd04"},
	{name: "get-vanilla-with-session-token", method: "GET", path: "/", session: "6e86291e8372ff2a2260956d9b8aae1d763fbf31" + "5fa00fa31553b73ebf194267", signature: "07ec1639c89043aa0e3e2de82b96708f198cceab042d4a97044c66dd9f74e7f8"},
	{name: "get-vanilla", method: "GET", path: "/", signature: "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"},
	{name: "post-header-key-case", method: "POST", path: "/", signature: "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b"},
	{name: "post-header-key-sort", method: "POST", path: "/", header: map[string][]string{"My-Header1": {"value1"}}, signature: "c5410059b04c1ee005303aed430f6e6645f61f4dc9e1461ec8f8916fdf18852c"},
	{name: "post-header-value-case", method: "POST", path: "/", header: map[string][]string{"My-Header1": {"VALUE1"}}, signature: "cdbc9802e29d2942e5e10b5bccfdd67c5f22c7c4e8ae67b53629efa58b974b7d"},
	{name: "post-sts-header-after", method: "POST", path: "/", signature: "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b"},
	{name: "post-sts-header-before", method: "POST", path: "/", session: "AQoDYXdzEPT//////////wEXAMPLEtc764bNrC9S" + "APBSM22wDOk4x4HIZ8j4FZTwdQWLWsKWHGBuFqwA" + "eMicRXmxfpSPfIeoIYRqTflfKD8YUuwthAx7mSEI" + "/qkPpKPi/kMcGdQrmGdeehM4IC1NtBmUpp2wUE8p" + "hUZampKsburEDy0KPkyQDYwT7WZ0wq5VSXDvp75Y" + "U9HFvlRd8Tx6q6fE8YQcHNVXAkiY9q6d+xo0rKwT" + "38xVqr7ZD0u0iPPkUL64lIZbqBAz+scqKmlzm8FD" + "rypNC9Yjc8fPOLn9FX9KSYvKTr4rvx3iSIlTJabI" + "Qwj2ICCR/oLxBA==", signature: "85d96828115b5dc0cfc3bd16ad9e210dd772bbebba041836c64533a82be05ead"},
	{name: "post-vanilla-empty-query-value", method: "POST", path: "/", query: url.Values{"Param1": {"value1"}}, signature: "28038455d6de14eafc1f9222cf5aa6f1a96197d7deb8263271d420d138af7f11"},
	{name: "post-vanilla-query", method: "POST", path: "/", query: url.Values{"Param1": {"value1"}}, signature: "28038455d6de14eafc1f9222cf5aa6f1a96197d7deb8263271d420d138af7f11"},
	{name: "post-vanilla", method: "POST", path: "/", signature: "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b"},
	{name: "post-x-www-form-urlencoded-parameters", method: "POST", path: "/", header: map[string][]string{"Content-Type": {"application/x-www-form-urlencoded; charset=utf-8"}, "Content-Length": {"13"}, "X-Amz-Content-Sha256": {"9095672bbd1f56dfc5b65f3e153adc8731a4a654192329106275f4c7b24d0b6e"}}, body: "Param1=value1", signature: "328d1b9eaadca9f5818ef05e8392801e091653bafec24fcab71e7344e7f51422"},
	{name: "post-x-www-form-urlencoded", method: "POST", path: "/", header: map[string][]string{"Content-Type": {"application/x-www-form-urlencoded"}, "Content-Length": {"13"}, "X-Amz-Content-Sha256": {"9095672bbd1f56dfc5b65f3e153adc8731a4a654192329106275f4c7b24d0b6e"}}, body: "Param1=value1", signature: "d3875051da38690788ef43de4db0d8f280229d82040bfac253562e56c3f20e0b"},
}

func TestSignatureVersion4Examples(t *testing.T) {
	for _, c := range s3Examples {
		got, err := Sign(c.request, docsKey, docsScope, docsTime)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		want := "AWS4-HMAC-SHA256 Credential=" + docsKey.ID + "/20130524/us-east-1/s3/aws4_request,SignedHeaders=" + c.signed + ",Signature=" + c.signature
		if got.Header["Authorization"] != want {
			t.Errorf("%s:\n got %s\nwant %s", c.name, got.Header["Authorization"], want)
		}
		if got.Signature != c.signature || got.Header["X-Amz-Date"] != "20130524T000000Z" || got.Header["X-Amz-Content-Sha256"] == "" {
			t.Errorf("%s: %v", c.name, got.Header)
		}
	}
	if len(suiteCases) < 28 {
		t.Fatalf("%d cases of the suite", len(suiteCases))
	}
	for _, c := range suiteCases {
		key := suiteKey
		key.Token = []byte(c.session)
		got, err := Sign(Request{Method: c.method, Host: "example.amazonaws.com", Path: c.path,
			Query: c.query, Header: c.header, Body: []byte(c.body)}, key, suite, suiteTime)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got.Signature != c.signature {
			t.Errorf("%s: signature %s, want %s", c.name, got.Signature, c.signature)
		}
		if got.Header["X-Amz-Security-Token"] != c.session {
			t.Errorf("%s: the session token is not the key's", c.name)
		}
	}
}

func base() Request {
	return Request{Method: "PUT", Host: "s3.eu-west-1.amazonaws.com", Path: "/bucket/daily/a.txt",
		Query: url.Values{"a": {"1"}}, Header: map[string][]string{"Content-Type": {"text/plain"}}, Body: []byte("body")}
}

func TestEveryPartOfARequestIsSigned(t *testing.T) {
	key := docsKey
	key.Token = []byte("session-token-value")
	sign := func(r Request, k Key, s Scope, at time.Time) string {
		t.Helper()
		got, err := Sign(r, k, s, at)
		if err != nil {
			t.Fatal(err)
		}
		return got.Signature
	}
	scope := Scope{"eu-west-1", "s3"}
	first := sign(base(), key, scope, docsTime)
	for name, change := range map[string]func(r *Request, k *Key, s *Scope, at *time.Time){
		"method": func(r *Request, _ *Key, _ *Scope, _ *time.Time) { r.Method = "GET" },
		"host":   func(r *Request, _ *Key, _ *Scope, _ *time.Time) { r.Host = "s3.eu-west-2.amazonaws.com" },
		"path":   func(r *Request, _ *Key, _ *Scope, _ *time.Time) { r.Path = "/bucket/daily/b.txt" },
		"query":  func(r *Request, _ *Key, _ *Scope, _ *time.Time) { r.Query = url.Values{"a": {"2"}} },
		"header": func(r *Request, _ *Key, _ *Scope, _ *time.Time) {
			r.Header = map[string][]string{"Content-Type": {"text/x"}}
		},
		"added":   func(r *Request, _ *Key, _ *Scope, _ *time.Time) { r.Header["If-None-Match"] = []string{"*"} },
		"body":    func(r *Request, _ *Key, _ *Scope, _ *time.Time) { r.Body = []byte("Body") },
		"token":   func(_ *Request, k *Key, _ *Scope, _ *time.Time) { k.Token = []byte("another-session-token") },
		"secret":  func(_ *Request, k *Key, _ *Scope, _ *time.Time) { k.Secret = suiteKey.Secret },
		"region":  func(_ *Request, _ *Key, s *Scope, _ *time.Time) { s.Region = "eu-west-2" },
		"service": func(_ *Request, _ *Key, s *Scope, _ *time.Time) { s.Service = "logs" },
		"time":    func(_ *Request, _ *Key, _ *Scope, at *time.Time) { *at = at.Add(time.Second) },
	} {
		r, k, s, at := base(), key, scope, docsTime
		change(&r, &k, &s, &at)
		if sign(r, k, s, at) == first {
			t.Errorf("a changed %s keeps the signature", name)
		}
	}
	if sign(base(), key, scope, docsTime.In(time.FixedZone("x", 3600))) != first {
		t.Error("the zone of the time changes the signature")
	}
	if string(key.Secret) != string(docsKey.Secret) {
		t.Error("signing changed the key")
	}
}

func TestTheSessionTokenIsSigned(t *testing.T) {
	key := docsKey
	key.Token = []byte("session-token-value")
	got, err := Sign(base(), key, Scope{"eu-west-1", "s3"}, docsTime)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got.Header["Authorization"], "x-amz-security-token") || got.Header["X-Amz-Security-Token"] != "session-token-value" {
		t.Errorf("%v", got.Header)
	}
}

// S3 takes the path as it is sent; every other service takes it encoded again.
func TestPathsAreEncodedByService(t *testing.T) {
	sign := func(service, path string) string {
		t.Helper()
		got, err := Sign(Request{Method: "GET", Host: "h.example", Path: path}, docsKey, Scope{"eu-west-1", service}, docsTime)
		if err != nil {
			t.Fatal(err)
		}
		return got.Signature
	}
	if canonicalPath("s3", "/a%20b//c/./d") != "/a%20b//c/./d" {
		t.Error("an S3 path is changed")
	}
	if got := canonicalPath("logs", "/a%20b//c/./d/"); got != "/a%2520b/c/d/" {
		t.Errorf("another service's path: %s", got)
	}
	if sign("s3", "/a//b") == sign("s3", "/a/b") {
		t.Error("an S3 path is normalised")
	}
}

func TestTheQueryIsSentAsItIsSigned(t *testing.T) {
	got, err := Sign(Request{Method: "GET", Host: "h.example", Path: "/",
		Query: url.Values{"prefix": {"a b+c/d=e&f$g*~"}, "list-type": {"2"}, "a": {"2", "1"}, "A-b": {""}, "a-": {"x"}, "é": {"y"}}},
		docsKey, docsScope, docsTime)
	if err != nil {
		t.Fatal(err)
	}
	const want = "%C3%A9=y&A-b=&a=1&a=2&a-=x&list-type=2&prefix=a%20b%2Bc%2Fd%3De%26f%24g%2A~"
	if got.Query != want {
		t.Errorf("%s", got.Query)
	}
}

func TestWhatCannotBeSignedIsRefused(t *testing.T) {
	const marker = "Zebra" + "Marker"
	good := func() (Request, Key, Scope, time.Time) {
		k := docsKey
		k.Token = []byte("session-token-value")
		return base(), k, Scope{"eu-west-1", "s3"}, docsTime
	}
	header := func(name, value string) func(*Request, *Key, *Scope, *time.Time) {
		return func(r *Request, _ *Key, _ *Scope, _ *time.Time) { r.Header[name] = []string{value} }
	}
	req := func(f func(*Request)) func(*Request, *Key, *Scope, *time.Time) {
		return func(r *Request, _ *Key, _ *Scope, _ *time.Time) { f(r) }
	}
	key := func(f func(*Key)) func(*Request, *Key, *Scope, *time.Time) {
		return func(_ *Request, k *Key, _ *Scope, _ *time.Time) { f(k) }
	}
	for name, change := range map[string]func(*Request, *Key, *Scope, *time.Time){
		"a line break in a value":     header("X-A", marker+"\r\nX-B: 1"),
		"a bare newline":              header("X-A", marker+"\n1"),
		"a folded value":              header("X-A", "v1\n  v2"),
		"a NUL":                       header("X-A", marker+"\x00"),
		"a value not ASCII":           header("X-A", marker+"é"),
		"a name with a colon":         header("X:A", marker),
		"a name with a space":         header("X A", marker),
		"a name with a line break":    header("X-A\r\n", marker),
		"an empty name":               header("", marker),
		"an authorisation of its own": header("authorization", marker),
		"a date of its own":           header("x-amz-date", marker),
		"a token of its own":          header("X-Amz-Security-Token", marker),
		"a host of its own":           header("HOST", marker),
		"a hash of another body":      header("X-Amz-Content-Sha256", "UNSIGNED-PAYLOAD"),
		"two spellings of one header": header("content-type", marker),
		"no method":                   req(func(r *Request) { r.Method = "" }),
		"a method of two words":       req(func(r *Request) { r.Method = "GET /" }),
		"no host":                     req(func(r *Request) { r.Host = "" }),
		"a host with a line break":    req(func(r *Request) { r.Host = "a.example\n" + marker }),
		"a host with a path":          req(func(r *Request) { r.Host = "a.example/" + marker }),
		"no path":                     req(func(r *Request) { r.Path = "" }),
		"a relative path":             req(func(r *Request) { r.Path = marker }),
		"a path with a query":         req(func(r *Request) { r.Path = "/a?" + marker }),
		"a path with a line break":    req(func(r *Request) { r.Path = "/a\n" + marker }),
		"an S3 path not encoded":      req(func(r *Request) { r.Path = "/a b" }),
		"an S3 path with a bad escape": req(func(r *Request) {
			r.Path = "/a%2"
		}),
		"an S3 path with a small escape": req(func(r *Request) { r.Path = "/a%2f" }),
		"no key ID":                      key(func(k *Key) { k.ID = "" }),
		"a key ID with a slash":          key(func(k *Key) { k.ID = "a/" + marker }),
		"a key ID with a line break":     key(func(k *Key) { k.ID = "a\r\n" + marker }),
		"no secret":                      key(func(k *Key) { k.Secret = nil }),
		"a token with a line break":      key(func(k *Key) { k.Token = []byte(marker + "\r\nX: 1") }),
		"a token with a space":           key(func(k *Key) { k.Token = []byte(marker + " x") }),
		"no region":                      func(_ *Request, _ *Key, s *Scope, _ *time.Time) { s.Region = "" },
		"a region with a slash":          func(_ *Request, _ *Key, s *Scope, _ *time.Time) { s.Region = "a/" + marker },
		"no service":                     func(_ *Request, _ *Key, s *Scope, _ *time.Time) { s.Service = "" },
		"a service with a comma":         func(_ *Request, _ *Key, s *Scope, _ *time.Time) { s.Service = "s3," + marker },
		"no time":                        func(_ *Request, _ *Key, _ *Scope, at *time.Time) { *at = time.Time{} },
	} {
		r, k, s, at := good()
		change(&r, &k, &s, &at)
		got, err := Sign(r, k, s, at)
		if err == nil {
			t.Errorf("%s: signed", name)
			continue
		}
		if strings.Contains(err.Error(), marker) || strings.Contains(err.Error(), string(docsKey.Secret)) {
			t.Errorf("%s: the error repeats what it was given: %v", name, err)
		}
		if got.Header != nil || got.Signature != "" || got.Query != "" {
			t.Errorf("%s: something is given back with the error", name)
		}
	}
}

// A service other than S3 takes any path and encodes it, so what would cut the
// request line short must be refused there too.
func TestAPathThatIsNotOneIsRefusedForEveryService(t *testing.T) {
	for _, path := range []string{"", "a", "/a?b=1", "/a#b", "/a\nb", "/a\rb", "/a\x00b", "/a\x7fb"} {
		if _, err := Sign(Request{Method: "GET", Host: "h.example", Path: path}, docsKey, Scope{"eu-west-1", "logs"}, docsTime); err == nil {
			t.Errorf("%q signed", path)
		}
	}
}

func TestAKeyIsNeverPrinted(t *testing.T) {
	k := docsKey
	k.Token = []byte("session-token-value")
	var out strings.Builder
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
		fmt.Fprintf(&out, verb+" "+verb+"\n", k, &k)
	}
	slog.New(slog.NewJSONHandler(&out, nil)).Info("k", "key", k)
	slog.New(slog.NewTextHandler(&out, nil)).Info("k", "key", &k)
	if _, err := json.Marshal(k); err == nil {
		t.Error("a key is serialised")
	}
	for _, secret := range []string{string(k.Secret), k.ID, "session-token-value", fmt.Sprintf("%x", k.Secret), fmt.Sprint(k.Secret)} {
		if strings.Contains(out.String(), secret) {
			t.Errorf("printed: %s", out.String())
		}
	}
}

func FuzzSign(f *testing.F) {
	f.Add("GET", "host.example", "/a%20b", "k", "v", "X-A", "value", "s3", []byte("body"), "token")
	f.Add("POST", "h", "/../..//x", "a b", "+&=", "content-type", "a   b", "logs", []byte{}, "")
	f.Fuzz(func(t *testing.T, method, host, path, qk, qv, name, value, service string, body []byte, token string) {
		key := docsKey
		key.Token = []byte(token)
		r := Request{Method: method, Host: host, Path: path, Query: url.Values{qk: {qv}},
			Header: map[string][]string{name: {value}}, Body: body}
		got, err := Sign(r, key, Scope{"eu-west-1", service}, docsTime)
		if err != nil {
			return
		}
		again, err := Sign(r, key, Scope{"eu-west-1", service}, docsTime)
		if err != nil || again.Signature != got.Signature || len(got.Signature) != 64 {
			t.Fatal("not the same twice")
		}
		for n, v := range got.Header {
			if strings.ContainsAny(n+v, "\r\n\x00") {
				t.Fatalf("a header that breaks a line: %q", n)
			}
		}
		if strings.ContainsAny(got.Query, " \r\n#?+") {
			t.Fatalf("a query that cannot be sent: %q", got.Query)
		}
		read, err := url.ParseQuery(got.Query)
		if err != nil || len(read[qk]) != 1 || read[qk][0] != qv {
			t.Fatalf("the query does not read back: %q", got.Query)
		}
	})
}
