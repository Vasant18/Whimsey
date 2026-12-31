package vault

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestOnlyALongTermAccessKeyIsSealed(t *testing.T) {
	marker := "Zebra" + "Marker"
	doc := func(id, secret string) []byte {
		return []byte(fmt.Sprintf(`{"access_key_id":%q,"secret_access_key":%q}`, id, secret))
	}
	for name, data := range map[string][]byte{
		"no key ID":            []byte(`{"secret_access_key":"` + awsSecret() + `"}`),
		"no secret":            []byte(`{"access_key_id":"` + awsKeyID() + `"}`),
		"a session token":      []byte(`{"access_key_id":"` + awsKeyID() + `","secret_access_key":"` + awsSecret() + `","session_token":"` + marker + `"}`),
		"a temporary key":      doc("ASIA"+strings.Repeat("Q7", 8), awsSecret()),
		"a short key ID":       doc("AKIAQ7", awsSecret()),
		"a long key ID":        doc("AKIA"+strings.Repeat("Q", 125), awsSecret()),
		"a lower-case key ID":  doc("AKIA"+strings.Repeat("q7", 8), awsSecret()),
		"a key ID and a slash": doc(awsKeyID()+"/x", awsSecret()),
		"the two swapped":      doc(awsSecret(), awsKeyID()),
		"a short secret":       doc(awsKeyID(), strings.Repeat("s", 31)),
		"a long secret":        doc(awsKeyID(), strings.Repeat("s", 129)),
		"a secret with a line": doc(awsKeyID(), awsSecret()+"\n"+marker),
		"a secret with space":  doc(awsKeyID(), awsSecret()+" "+marker),
	} {
		d, err := parseDocument(KindAWSAccessKey, data)
		if err == nil {
			t.Errorf("%s: sealed", name)
			continue
		}
		if d != nil {
			d.wipe()
		}
		for _, secret := range []string{marker, awsSecret(), awsKeyID()} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("%s: the error repeats what was read: %v", name, err)
			}
		}
	}
}

func TestTheSchemaHoldsTheAccessKeyPatterns(t *testing.T) {
	data, err := os.ReadFile("../../docs/architecture/formats/secret.schema.json")
	must(t, err)
	var schema struct {
		Defs map[string]struct {
			Properties map[string]struct {
				Pattern string `json:"pattern"`
			} `json:"properties"`
		} `json:"$defs"`
	}
	must(t, json.Unmarshal(data, &schema))
	fields := schema.Defs[string(KindAWSAccessKey)].Properties
	if fields["access_key_id"].Pattern != longTermKeyID.String() || fields["secret_access_key"].Pattern != secretAccessKey.String() {
		t.Errorf("the schema says %v", fields)
	}
}

func TestAnAccessKeyIsSealedUsedAndWatched(t *testing.T) {
	v := newEnv(t, SourceKeyFile)
	origins := []string{"https://sts.eu-west-1.amazonaws.com", "https://s3.eu-west-1.amazonaws.com"}
	data := []byte(`{"access_key_id":"` + awsKeyID() + `","secret_access_key":"` + awsSecret() + `"}`)
	info, err := v.Add("aws-support", KindAWSAccessKey, origins, nil, data)
	must(t, err)
	if info.Kind != KindAWSAccessKey {
		t.Fatal(info.Kind)
	}
	// Both halves are looked for in every answer and record, at once and after a
	// restart.
	watched := func() {
		t.Helper()
		for _, part := range []string{awsKeyID(), awsSecret()} {
			hits, err := v.Known().Find("x " + part + " y")
			must(t, err)
			if len(hits) == 0 {
				t.Error("a half of the key is not watched for")
			}
		}
	}
	watched()
	v.open()
	must(t, v.unseal())
	watched()
	var kept Secret
	var printed strings.Builder
	must(t, v.Use("aws-support", func(c Credential) error {
		if string(c.AccessKeyID.Reveal()) != awsKeyID() || string(c.SecretAccessKey.Reveal()) != awsSecret() {
			return errors.New("not what was sealed")
		}
		if c.Value.Len() != 0 || c.ClientSecret.Len() != 0 {
			return errors.New("fields of another kind are set")
		}
		fmt.Fprintf(&printed, "%v %+v %#v", c, c, c)
		kept = c.SecretAccessKey
		return nil
	}))
	if strings.Contains(printed.String(), awsSecret()) || strings.Contains(printed.String(), awsKeyID()) {
		t.Error("a credential prints its key")
	}
	if kept.Len() != 0 {
		t.Error("the secret is not wiped after its use")
	}
}
