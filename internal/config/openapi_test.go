package config

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
	"github.com/Vasant18/whimsey/internal/connector/github"
	"github.com/Vasant18/whimsey/internal/connector/openapi"
)

const apiDocument = `{"openapi":"3.0.3","info":{"title":"t","version":"1"},"paths":{"/v1/things":{
	"get":{"operationId":"list","parameters":[{"name":"kind","in":"query","schema":{"type":"string","enum":["a","b"]}}]}}}}`

const apiConnection = `schema = "whimsey.connection/1"
connector = "openapi"
credential = "things-api"
mode = "shared"
base_url = "https://api.things.example"
document = "things.openapi.json"
auth = { kind = "header", name = "X-Api-Key" }

[[operation]]
id = "list"
tool = "list_things"
fields = ["id"]
`

func apiRegistry(t *testing.T) *connector.Registry {
	t.Helper()
	r, err := connector.NewRegistry(github.New(), openapi.New())
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestChangedDocumentChangesTheVersion(t *testing.T) {
	dir := t.TempDir()
	version := func(document, file string) string {
		t.Helper()
		write(t, dir, "things.openapi.json", document, 0o644)
		link, err := ParseConnection("things", []byte(file), dir, apiRegistry(t))
		if err != nil {
			t.Fatal(err)
		}
		if string(link.Connection.DocumentData) != document {
			t.Fatal("the connector is not given the document")
		}
		return link.Connection.Version
	}
	first := version(apiDocument, apiConnection)
	if again := version(apiDocument, apiConnection); again != first {
		t.Errorf("%s then %s", first, again)
	}
	// Nothing the connection file says has changed.
	if other := version(strings.Replace(apiDocument, `"/v1/things"`, `"/v1/others"`, 1), apiConnection); other == first {
		t.Error("another path, the same version")
	}
	if other := version(apiDocument+" ", apiConnection); other == first {
		t.Error("another file, the same version")
	}
}

func TestAPIConnectionsThatDoNotLoad(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "things.openapi.json", apiDocument, 0o644)
	write(t, dir, "huge.json", apiDocument+strings.Repeat(" ", connector.MaxDocument), 0o644)
	with := func(old, new string) string { return strings.Replace(apiConnection, old, new, 1) }
	for name, c := range map[string]struct{ file, want string }{
		"no document there": {with("things.openapi.json", "gone.json"), "document"},
		"too large":         {with("things.openapi.json", "huge.json"), "huge.json: over the limit of 16777216"},
		"a directory":       {with("things.openapi.json", "."), "not a regular file"},
		"an upper host":     {with("api.things", "API.things"), "base_url"},
		"a dot segment":     {with(`example"`, `example/a/.."`), "base_url"},
		"fields not set":    {with(`fields = ["id"]`, ""), "fields is not set"},
		"an empty enum":     {apiConnection + `limits = { "query.kind" = { enum = [] } }`, "no value of the enum"},
		"an enum beside":    {apiConnection + `limits = { "query.kind" = { maxLength = 1, enum = [] } }`, "no value of the enum"},
		"an empty pattern":  {apiConnection + `limits = { "query.kind" = { pattern = "" } }`, "pattern"},
		"an empty limit":    {apiConnection + `limits = { "query.kind" = {} }`, "sets nothing"},
		"a limit in case":   {apiConnection + `limits = { "query.kind" = { MaxLength = 1 } }`, "unknown key"},
		"no operations":     {strings.Split(apiConnection, "[[operation]]")[0] + "operation = []\n", "no operation"},
		"for github": {"schema = \"whimsey.connection/1\"\nconnector = \"github\"\ncredential = \"a\"\nmode = \"shared\"\n" +
			"app_id = 1\ninstallation_id = 1\ndocument = \"gone.json\"\n[bounds]\nrepos = [\"a/b\"]\npermissions_max = { issues = \"read\" }\n", "takes no"},
	} {
		if _, err := ParseConnection("things", []byte(c.file), dir, apiRegistry(t)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	link, err := ParseConnection("things", []byte(strings.Replace(apiConnection, `fields = ["id"]`, `fields = []`, 1)), dir, apiRegistry(t))
	if err != nil || link.Connection.Operations[0].Fields == nil {
		t.Errorf("an empty list of fields: %v", err)
	}
}

func TestAConnectionFromAnotherHostOpensNoFileOutsideItsFolders(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "connections")
	write(t, dir, "things.openapi.json", apiDocument, 0o644)
	write(t, base, "things.openapi.json", apiDocument, 0o644)
	write(t, filepath.Dir(base), "elsewhere.json", apiDocument, 0o644)
	with := func(path string) string {
		return strings.Replace(apiConnection, "things.openapi.json", path, 1)
	}
	for name, path := range map[string]string{
		"in its folder":        "things.openapi.json",
		"in the folder above":  "../things.openapi.json",
		"a plain dot segment":  "./things.openapi.json",
		"an inner dot segment": "x/../things.openapi.json",
	} {
		if _, err := ParseConnectionWithin("things", []byte(with(path)), dir, base, apiRegistry(t)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, path := range map[string]string{
		"two folders up": "../../elsewhere.json",
		"an absolute":    filepath.Join(filepath.Dir(base), "elsewhere.json"),
	} {
		_, err := ParseConnectionWithin("things", []byte(with(path)), dir, base, apiRegistry(t))
		if err == nil || !strings.Contains(err.Error(), "outside its own folders") {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := ParseConnection("things", []byte(with(path)), dir, apiRegistry(t)); err != nil {
			t.Errorf("%s with no limit: %v", name, err)
		}
	}
}

func TestACertificateFileOfAnotherHostIsHeldToItsFolders(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "connections")
	pem := "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
	write(t, dir, "ca.pem", pem, 0o644)
	write(t, base, "ca.pem", pem, 0o644)
	write(t, filepath.Dir(base), "elsewhere.pem", pem, 0o644)
	with := func(path string) string { return `ca_file = "` + path + `"` + "\n" + gh }
	for name, path := range map[string]string{"in its folder": "ca.pem", "in the folder above": "../ca.pem"} {
		link, err := ParseConnectionWithin("github", []byte(with(path)), dir, base, registry(t))
		if err != nil || string(link.CA) != pem {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, path := range map[string]string{"two folders up": "../../elsewhere.pem", "an absolute": filepath.Join(filepath.Dir(base), "elsewhere.pem")} {
		_, err := ParseConnectionWithin("github", []byte(with(path)), dir, base, registry(t))
		if err == nil || !strings.Contains(err.Error(), "ca_file: it names a file outside its own folders") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
