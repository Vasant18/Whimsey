package signin

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"
)

const (
	loginHost = "https://login.microsoftonline.com"
	graphHost = "https://graph.microsoft.com"
)

// What Whimsey's Outlook tools use, and nothing wider.
var microsoftScopes = []string{"Mail.Read", "Mail.ReadWrite", "Mail.Send", "Calendars.Read", "Calendars.ReadWrite"}

var tenantID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// MicrosoftScopes returns the permissions named, which are asked for as they are.
func MicrosoftScopes(names []string) ([]string, error) {
	if len(names) == 0 {
		return nil, errors.New("say which permissions to ask for with --scope: " + strings.Join(microsoftScopes, ", "))
	}
	var out []string
	for _, n := range names {
		if !slices.Contains(microsoftScopes, n) || slices.Contains(out, n) {
			return nil, errors.New("--scope is each at most once of: " + strings.Join(microsoftScopes, ", "))
		}
		out = append(out, n)
	}
	return out, nil
}

// ReadMicrosoftApp reads the registration of an application in one tenant: a
// JSON object with its client_id and client_secret, and the addresses of the
// login service (authority) and of Graph (graph) if they are not Microsoft's.
// The tenant is named and is never "common" or "organizations".
func ReadMicrosoftApp(data []byte, tenant string) (App, error) {
	bad := errors.New(`the client file is a JSON object with "client_id" and "client_secret", and optionally "authority" and "graph"`)
	if !tenantID.MatchString(tenant) {
		return App{}, errors.New("--tenant is the directory ID, a UUID in lower case")
	}
	var file struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
		Authority    string `json:"authority"`
		Graph        string `json:"graph"`
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&file) != nil || file.ClientID == "" || file.ClientSecret == "" {
		return App{}, bad
	}
	if _, err := d.Token(); err != io.EOF {
		return App{}, bad
	}
	authority, graph := file.Authority, file.Graph
	if authority == "" {
		authority = loginHost
	}
	if graph == "" {
		graph = graphHost
	}
	if !endpoint(authority) || !endpoint(graph) || strings.HasSuffix(authority, "/") || strings.HasSuffix(graph, "/") {
		return App{}, bad
	}
	base := authority + "/" + tenant + "/oauth2/v2.0/"
	return App{
		ClientID: file.ClientID, ClientSecret: []byte(file.ClientSecret), AuthURL: base + "authorize", TokenURL: base + "token",
		Microsoft: true, GraphURL: graph, Tenant: tenant,
	}, nil
}
