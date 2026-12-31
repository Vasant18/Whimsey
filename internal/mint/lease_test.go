package mint

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"slices"
	"strings"
	"testing"
)

var (
	grantRepos  = []string{"acme/support", "acme/docs"}
	grantRights = map[string]string{"contents": "write", "issues": "read"}
)

const (
	whole = `{"token":"abcdefgh","expires_at":"2027-06-01T00:00:00Z","repository_selection":"selected",` +
		`"permissions":{"contents":"write","issues":"read","metadata":"read"},` +
		`"repositories":[{"full_name":"Acme/Docs"},{"full_name":"acme/support"}]}`
)

func TestAnAnswerNoWiderThanTheGrantIsTaken(t *testing.T) {
	for name, c := range map[string]struct {
		old, new string
		taken    bool
	}{
		"as asked":             {"", "", true},
		"less than asked":      {`"contents":"write"`, `"contents":"read"`, true},
		"without metadata":     {`,"metadata":"read"`, ``, true},
		"a level above":        {`"issues":"read"`, `"issues":"write"`, false},
		"admin":                {`"issues":"read"`, `"issues":"admin"`, false},
		"a permission more":    {`"issues":"read"`, `"issues":"read","actions":"read"`, false},
		"metadata written":     {`"metadata":"read"`, `"metadata":"write"`, false},
		"no level":             {`"issues":"read"`, `"issues":1`, false},
		"one repository less":  {`{"full_name":"Acme/Docs"},`, ``, false},
		"one repository more":  {`"repositories":[`, `"repositories":[{"full_name":"acme/other"},`, false},
		"one named twice":      {`"Acme/Docs"`, `"acme/support"`, false},
		"all":                  {`"selected"`, `"all"`, false},
		"a key in two cases":   {`"token":`, `"Permissions":{},"token":`, false},
		"a key twice":          {`"token":`, `"permissions":{},"token":`, false},
		"a permission twice":   {`"issues":"read"`, `"issues":"read","issues":"write"`, false},
		"single files":         {`"issues":"read"`, `"issues":"read","single_file":"write"`, false},
		"no expiry":            {`"expires_at"`, `"expires"`, false},
		"a name in no list":    {`"repositories":[{"full_name":"Acme/Docs"},{"full_name":"acme/support"}]`, `"repositories":null`, false},
		"a name of no full":    {`{"full_name":"acme/support"}`, `{"name":"support"}`, false},
		"an owner of its own":  {`"acme/support"`, `"evil/support"`, false},
		"an empty permissions": {`"permissions":{"contents":"write","issues":"read","metadata":"read"}`, `"permissions":{}`, false},
	} {
		data := strings.Replace(whole, c.old, c.new, 1)
		if c.old != "" && data == whole {
			t.Fatal(name, ": the change changed nothing")
		}
		if _, err := checkLease([]byte(data), grantRepos, grantRights); (err == nil) != c.taken {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func FuzzLeaseAnswer(f *testing.F) {
	f.Add([]byte(whole))
	f.Add([]byte(`{"repositories":[{}],"permissions":[],"repository_selection":1}`))
	f.Add([]byte(`[]`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if token, err := leaseToken(data); err == nil && !printable(token) {
			t.Fatalf("%q: token %q", data, token)
		}
		if _, err := checkLease(data, grantRepos, grantRights); err != nil {
			return
		}
		// Whatever is accepted gives no more than the grant.
		o, err := parseObject(data)
		if err != nil {
			t.Fatal(err)
		}
		may, err := parseObject(o["permissions"])
		if err != nil || len(may) == 0 {
			t.Fatalf("%q: accepted with no permissions", data)
		}
		for name := range may {
			level, _, _ := may.text(name)
			most := grantRights[name]
			if name == "metadata" {
				most = "read"
			}
			if most == "" || string(level) != most && !(string(level) == "read" && most == "write") {
				t.Fatalf("%q gives %s %s", data, name, level)
			}
		}
		var list []jsontext.Value
		if err := jsonv2.Unmarshal(o["repositories"], &list); err != nil || len(list) != len(grantRepos) {
			t.Fatalf("%q: not the repositories", data)
		}
		var named []string
		for _, item := range list {
			one, err := parseObject(item)
			if err != nil {
				t.Fatal(err)
			}
			name, _, _ := one.text("full_name")
			named = append(named, strings.ToLower(string(name)))
		}
		slices.Sort(named)
		if !slices.Equal(named, []string{"acme/docs", "acme/support"}) {
			t.Fatalf("%q: for %v", data, named)
		}
	})
}
