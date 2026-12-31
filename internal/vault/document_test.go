//go:build unix

package vault

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"strings"
	"sync"
	"testing"
)

func doc(t testing.TB, fields map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func apiDoc(value string) []byte {
	b, _ := json.Marshal(map[string]string{"value": value})
	return b
}

var testRSA = sync.OnceValue(func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
})

func pemOf(kind string, der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
}

func rsaPEM() string { return pemOf("RSA "+"PRIVATE KEY", x509.MarshalPKCS1PrivateKey(testRSA())) }

func pkcs8(t testing.TB, key any) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pemOf("PRIVATE "+"KEY", der)
}

func goodDocuments(t testing.TB) map[Kind][]map[string]any {
	refresh := map[string]any{"client_id": "cid", "client_secret": filler("cs-", 4), "refresh_token": filler("rt-", 4),
		"token_url": "https://oauth2.example/token", "scopes": []string{"a.read", "https://scope.example/x"}}
	full := map[string]any{"revoke_url": "https://oauth2.example/revoke", "account": "support@acme.example"}
	for k, v := range refresh {
		full[k] = v
	}
	return map[Kind][]map[string]any{
		KindAPIKey:       {{"value": filler("k-", 4)}},
		KindAppKey:       {{"pem": rsaPEM()}, {"pem": pkcs8(t, testRSA())}},
		KindOAuthRefresh: {refresh, full},
		KindOAuthClient: {{"client_id": "cid", "client_secret": filler("cs-", 4), "token_url": "https://a.example/t"},
			{"client_id": "cid", "client_secret": filler("cs-", 4), "token_url": "https://a.example/t", "scopes": []string{}}},
		KindSigningKey:   {{"seed": b64(make([]byte, ed25519.SeedSize))}},
		KindAWSAccessKey: {{"access_key_id": awsKeyID(), "secret_access_key": awsSecret()}},
	}
}

// Built at run time, in the shapes AWS gives them.
func awsKeyID() string  { return "AKIA" + strings.Repeat("Q7", 8) }
func awsSecret() string { return strings.Repeat("s9/+", 10) }

func TestSecretDocuments(t *testing.T) {
	for kind, list := range goodDocuments(t) {
		for _, fields := range list {
			d, err := parseDocument(kind, doc(t, fields))
			if err != nil {
				t.Fatalf("%s: %v", kind, err)
			}
			if len(d.primary()) == 0 {
				t.Errorf("%s: no secret", kind)
			}
		}
	}
	// Escapes are read as JSON reads them.
	d, err := parseDocument(KindAPIKey, []byte(`{"value":"abcd\/fgh\"ij"}`))
	if err != nil || string(d.value) != `abcd/fgh"ij` {
		t.Errorf("escapes: %v", err)
	}
}

func TestSecretDocumentRefusals(t *testing.T) {
	marker := "Zebra" + "Marker"
	good := goodDocuments(t)
	with := func(kind Kind, key string, value any) []byte {
		fields := map[string]any{}
		for k, v := range good[kind][0] {
			fields[k] = v
		}
		if value == nil {
			delete(fields, key)
		} else {
			fields[key] = value
		}
		return doc(t, fields)
	}
	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	curve, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cases := map[string]struct {
		kind Kind
		data []byte
	}{
		"empty":               {KindAPIKey, nil},
		"not an object":       {KindAPIKey, []byte(`"` + marker + `"`)},
		"no value":            {KindAPIKey, []byte(`{}`)},
		"unknown key":         {KindAPIKey, []byte(`{"value":"` + marker + `","` + marker + `":"x"}`)},
		"case variant":        {KindAPIKey, []byte(`{"Value":"` + marker + `"}`)},
		"twice":               {KindAPIKey, []byte(`{"value":"` + marker + `","value":"` + marker + `"}`)},
		"trailing":            {KindAPIKey, append(apiDoc(marker+marker), '1')},
		"two documents":       {KindAPIKey, append(apiDoc(marker+marker), apiDoc(marker+marker)...)},
		"unfinished":          {KindAPIKey, []byte(`{"value":"` + marker)},
		"number":              {KindAPIKey, []byte(`{"value":12345678}`)},
		"null":                {KindAPIKey, []byte(`{"value":null}`)},
		"short":               {KindAPIKey, apiDoc("1234567")},
		"long":                {KindAPIKey, apiDoc(strings.Repeat("a", 8193))},
		"a return":            {KindAPIKey, apiDoc(marker + "\r\nX-Evil: 1")},
		"a newline at end":    {KindAPIKey, apiDoc(marker + "\n")},
		"a space at end":      {KindAPIKey, apiDoc(marker + " ")},
		"only spaces":         {KindAPIKey, apiDoc("          ")},
		"zero width":          {KindAPIKey, apiDoc(marker + "​")},
		"nul":                 {KindAPIKey, apiDoc(marker + "\x00")},
		"not utf-8":           {KindAPIKey, []byte("{\"value\":\"" + marker + "\xff\"}")},
		"too large":           {KindAPIKey, append(apiDoc(marker+marker), strings.Repeat(" ", maxDocument)...)},
		"api key as pem":      {KindAppKey, apiDoc(marker + marker)},
		"not a pem":           {KindAppKey, doc(t, map[string]any{"pem": marker})},
		"small rsa":           {KindAppKey, doc(t, map[string]any{"pem": pkcs8(t, small)})},
		"not rsa":             {KindAppKey, doc(t, map[string]any{"pem": pkcs8(t, curve)})},
		"data after pem":      {KindAppKey, doc(t, map[string]any{"pem": rsaPEM() + marker})},
		"two keys":            {KindAppKey, doc(t, map[string]any{"pem": rsaPEM() + rsaPEM()})},
		"data before pem":     {KindAppKey, doc(t, map[string]any{"pem": marker + "\n" + rsaPEM()})},
		"pem with headers":    {KindAppKey, doc(t, map[string]any{"pem": strings.Replace(rsaPEM(), "\n", "\nProc-Type: 4,ENCRYPTED\n\n", 1)})},
		"no refresh token":    {KindOAuthRefresh, with(KindOAuthRefresh, "refresh_token", nil)},
		"no scopes":           {KindOAuthRefresh, with(KindOAuthRefresh, "scopes", nil)},
		"no client id":        {KindOAuthRefresh, with(KindOAuthRefresh, "client_id", nil)},
		"empty secret":        {KindOAuthRefresh, with(KindOAuthRefresh, "client_secret", "")},
		"scopes a string":     {KindOAuthRefresh, with(KindOAuthRefresh, "scopes", "a")},
		"a scope a number":    {KindOAuthRefresh, with(KindOAuthRefresh, "scopes", []any{1})},
		"a scope with space":  {KindOAuthRefresh, with(KindOAuthRefresh, "scopes", []any{"a b"})},
		"too many scopes":     {KindOAuthRefresh, with(KindOAuthRefresh, "scopes", strings.Fields(strings.Repeat("s ", 65)))},
		"clear token url":     {KindOAuthRefresh, with(KindOAuthRefresh, "token_url", "http://oauth2.example/token")},
		"user in token url":   {KindOAuthRefresh, with(KindOAuthRefresh, "token_url", "https://a@oauth2.example/token")},
		"no host":             {KindOAuthRefresh, with(KindOAuthRefresh, "token_url", "https:///token")},
		"a fragment":          {KindOAuthRefresh, with(KindOAuthRefresh, "token_url", "https://a.example/t#x")},
		"a space in the url":  {KindOAuthRefresh, with(KindOAuthRefresh, "token_url", "https://a.example/ t")},
		"empty account":       {KindOAuthRefresh, with(KindOAuthRefresh, "account", "")},
		"account of a client": {KindOAuthClient, with(KindOAuthClient, "account", "a@acme.example")},
		"empty revoke url":    {KindOAuthRefresh, with(KindOAuthRefresh, "revoke_url", "")},
		"client with token":   {KindOAuthClient, with(KindOAuthClient, "refresh_token", marker)},
		"short seed":          {KindSigningKey, doc(t, map[string]any{"seed": b64(make([]byte, 31))})},
		"padded seed":         {KindSigningKey, doc(t, map[string]any{"seed": b64(make([]byte, 32)) + "="})},
		"unknown kind":        {Kind("password"), apiDoc(marker + marker)},
	}
	for name, c := range cases {
		_, err := parseDocument(c.kind, c.data)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if msg := err.Error(); strings.Contains(msg, "Zebra") || strings.Contains(msg, "PRIVATE") {
			t.Errorf("%s: the error shows the input: %s", name, msg)
		}
	}
}

func TestScopeLimitSaysTheCount(t *testing.T) {
	fields := goodDocuments(t)[KindOAuthRefresh][0]
	fields["scopes"] = strings.Fields(strings.Repeat("s ", 70))
	_, err := parseDocument(KindOAuthRefresh, doc(t, fields))
	if err == nil || !strings.Contains(err.Error(), "70 scopes, over the limit of 64") {
		t.Error(err)
	}
	fields["scopes"] = strings.Fields(strings.Repeat("s ", 64))
	if _, err := parseDocument(KindOAuthRefresh, doc(t, fields)); err != nil {
		t.Error(err)
	}
}

func TestDocumentWipe(t *testing.T) {
	d, err := parseDocument(KindOAuthRefresh, doc(t, goodDocuments(t)[KindOAuthRefresh][0]))
	if err != nil {
		t.Fatal(err)
	}
	held := [][]byte{d.clientSecret, d.refreshToken}
	d.wipe()
	for _, b := range held {
		if string(b) != string(make([]byte, len(b))) {
			t.Error("not overwritten")
		}
	}
}

func FuzzDocument(f *testing.F) {
	kinds := []Kind{KindAPIKey, KindAppKey, KindOAuthRefresh, KindOAuthClient, KindSigningKey, KindAWSAccessKey}
	for i, kind := range kinds {
		for _, fields := range goodDocuments(f)[kind] {
			f.Add(i, doc(f, fields))
		}
	}
	f.Add(2, []byte(`{"client_id":"c","client_secret":"cccccccc","refresh_token":"rrrrrrrr","token_url":"https://x.example/t","scopes":["a"],"body_format":"json"}`))
	f.Add(3, []byte(`{"client_id":"c","client_secret":"cccccccc","token_url":"https://x.example/t","scopes":["a"],"client_auth":"body"}`))
	f.Add(2, []byte(`{"client_id":"c","client_secret":"cccccccc","refresh_token":"rrrrrrrr","token_url":"https://x.example/t","scopes":["a"],"body_format":"xml"}`))
	f.Fuzz(func(t *testing.T, i int, data []byte) {
		kind := kinds[uint(i)%uint(len(kinds))]
		d, err := parseDocument(kind, data)
		if err != nil {
			return
		}
		var tree map[string]any
		if err := json.Unmarshal(data, &tree); err != nil {
			t.Fatalf("accepted what is not JSON: %q", data)
		}
		key := map[Kind]string{KindAPIKey: "value", KindAppKey: "pem", KindOAuthRefresh: "refresh_token",
			KindOAuthClient: "client_secret", KindSigningKey: "seed", KindAWSAccessKey: "secret_access_key"}[kind]
		if tree[key] != string(d.primary()) {
			t.Errorf("read another value than JSON does: %q", data)
		}
		if v, ok := tree["body_format"]; ok && kind == KindOAuthRefresh && (v != string(d.bodyFormat) || v != "form" && v != "json") {
			t.Errorf("body_format %v read as %q: %q", v, d.bodyFormat, data)
		}
		if v, ok := tree["client_auth"]; ok && kind == KindOAuthClient && (v != string(d.clientAuth) || v != "basic" && v != "body") {
			t.Errorf("client_auth %v read as %q: %q", v, d.clientAuth, data)
		}
		if has(tree, "body_format") && kind != KindOAuthRefresh || has(tree, "client_auth") && kind != KindOAuthClient {
			t.Errorf("a key of another kind was accepted: %q", data)
		}
	})
}

func has(tree map[string]any, key string) bool { _, ok := tree[key]; return ok }
