//go:build unix

package vault

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

// The keys a kind takes are those of the published schema.
func TestSecretsMatchTheSchema(t *testing.T) {
	data, err := os.ReadFile("../../docs/architecture/formats/secret.schema.json")
	must(t, err)
	var schema struct {
		Defs map[string]struct {
			Required   []string                   `json:"required"`
			Properties map[string]json.RawMessage `json:"properties"`
		} `json:"$defs"`
	}
	must(t, json.Unmarshal(data, &schema))
	candidates := map[string]bool{"scopes": true, "body_format": true, "client_auth": true, "audience": true, "grant": true}
	for _, def := range schema.Defs {
		for name := range def.Properties {
			candidates[name] = true
		}
	}
	for _, kind := range []Kind{KindAPIKey, KindAppKey, KindOAuthRefresh, KindOAuthClient, KindAWSAccessKey, KindSigningKey, KindHeldKey} {
		def, ok := schema.Defs[string(kind)]
		if !ok {
			t.Errorf("%s: no schema", kind)
			continue
		}
		var taken []string
		for name := range candidates {
			// scopes are read by their own code, and only for the two OAuth kinds.
			if name == "scopes" && (kind == KindOAuthRefresh || kind == KindOAuthClient) || (&document{kind: kind}).field(name) != nil {
				taken = append(taken, name)
			}
		}
		var listed []string
		for name := range def.Properties {
			listed = append(listed, name)
		}
		slices.Sort(taken)
		slices.Sort(listed)
		if !slices.Equal(taken, listed) {
			t.Errorf("%s: the code takes %v, the schema lists %v", kind, taken, listed)
		}
		want := slices.Clone(def.Required)
		got := slices.Clone(requiredFields[kind])
		slices.Sort(want)
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s: required %v, the schema says %v", kind, got, want)
		}
	}
}

func withKey(t testing.TB, kind Kind, key string, value any) map[string]any {
	t.Helper()
	fields := map[string]any{}
	for k, v := range goodDocuments(t)[kind][0] {
		fields[k] = v
	}
	if value != nil {
		fields[key] = value
	}
	return fields
}

// A credential says how its provider wants token requests made. It is sealed
// with the credential, and a credential that says nothing is read as it was.
func TestACredentialSaysHowItsProviderIsAsked(t *testing.T) {
	read := func(kind Kind, fields map[string]any) (Credential, error) {
		e := newEnv(t, SourceKeyFile)
		_, err := e.Add("c", kind, testOrigins, nil, doc(t, fields))
		if err != nil {
			return Credential{}, err
		}
		var got Credential
		must(t, e.Use("c", func(c Credential) error { got = c; return nil }))
		return got, nil
	}
	for _, c := range []struct {
		kind  Kind
		key   string
		value any
		field func(Credential) string
		want  string
	}{
		{KindOAuthRefresh, "body_format", nil, func(c Credential) string { return c.BodyFormat }, "form"},
		{KindOAuthRefresh, "body_format", "form", func(c Credential) string { return c.BodyFormat }, "form"},
		{KindOAuthRefresh, "body_format", "json", func(c Credential) string { return c.BodyFormat }, "json"},
		{KindOAuthClient, "client_auth", nil, func(c Credential) string { return c.ClientAuth }, "basic"},
		{KindOAuthClient, "client_auth", "basic", func(c Credential) string { return c.ClientAuth }, "basic"},
		{KindOAuthClient, "client_auth", "body", func(c Credential) string { return c.ClientAuth }, "body"},
	} {
		got, err := read(c.kind, withKey(t, c.kind, c.key, c.value))
		if err != nil || c.field(got) != c.want {
			t.Errorf("%s %s=%v: %q, %v; want %q", c.kind, c.key, c.value, c.field(got), err, c.want)
		}
	}
	// What is not one of the choices is refused, and the value is not quoted.
	marker := "Zebra" + "Marker"
	for name, c := range map[string]struct {
		kind  Kind
		key   string
		value any
	}{
		"another body format":         {KindOAuthRefresh, "body_format", "xml"},
		"an empty format":             {KindOAuthRefresh, "body_format", ""},
		"a format in capitals":        {KindOAuthRefresh, "body_format", "JSON"},
		"a format that is a number":   {KindOAuthRefresh, "body_format", 1},
		"a format with a marker":      {KindOAuthRefresh, "body_format", marker},
		"another client auth":         {KindOAuthClient, "client_auth", "header"},
		"an empty client auth":        {KindOAuthClient, "client_auth", ""},
		"a client auth with a marker": {KindOAuthClient, "client_auth", marker},
		"a body format on a client":   {KindOAuthClient, "body_format", "json"},
		"a client auth on a refresh":  {KindOAuthRefresh, "client_auth", "body"},
		"a body format on a key":      {KindAPIKey, "body_format", "json"},
		"a client auth on a key":      {KindAPIKey, "client_auth", "body"},
	} {
		_, err := read(c.kind, withKey(t, c.kind, c.key, c.value))
		if err == nil {
			t.Errorf("%s was accepted", name)
		} else if strings.Contains(err.Error(), marker) {
			t.Errorf("%s: the error quotes the value: %v", name, err)
		}
	}
}

// A refresh token that is replaced keeps the choice made when the credential
// was added, so the next request is made the way the provider wants it.
func TestTheFormOfARequestSurvivesAReplacedToken(t *testing.T) {
	e := newEnv(t, SourceKeyFile)
	fields := withKey(t, KindOAuthRefresh, "body_format", "json")
	info, err := e.Add("c", KindOAuthRefresh, testOrigins, nil, doc(t, fields))
	must(t, err)
	next, err := e.Replace("c", info.Version, []byte(filler("rt2-", 4)))
	must(t, err)
	var got Credential
	var token string
	must(t, e.Use("c", func(c Credential) error { got, token = c, string(c.RefreshToken.Reveal()); return nil }))
	if next.Version != info.Version+1 || got.BodyFormat != "json" || token != filler("rt2-", 4) {
		t.Errorf("version %d, format %q, token replaced %v", next.Version, got.BodyFormat, token == filler("rt2-", 4))
	}
	// The same, after the vault is closed and opened again.
	e.open()
	must(t, e.Vault.UnsealKeyFile(e.key))
	must(t, e.Use("c", func(c Credential) error { got = c; return nil }))
	if got.BodyFormat != "json" {
		t.Errorf("after a restart: %q", got.BodyFormat)
	}
}

// A credential sealed before these keys existed reads as it did.
func TestACredentialOfTheFirstReleaseReadsAsBefore(t *testing.T) {
	for kind, list := range goodDocuments(t) {
		for _, fields := range list {
			if _, ok := fields["body_format"]; ok {
				t.Fatal("the fixtures hold a new key")
			}
			d, err := parseDocument(kind, doc(t, fields))
			if err != nil {
				t.Errorf("%s: %v", kind, err)
				continue
			}
			if kind == KindOAuthRefresh && d.bodyFormat != nil || kind == KindOAuthClient && d.clientAuth != nil {
				t.Errorf("%s: a key was made up", kind)
			}
		}
	}
}
