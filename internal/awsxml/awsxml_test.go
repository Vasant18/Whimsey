package awsxml

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

const session = `<?xml version="1.0" encoding="UTF-8"?>
<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleResult>
    <Credentials>
      <AccessKeyId>ID-value</AccessKeyId>
      <SecretAccessKey>a/b+c&amp;d</SecretAccessKey>
      <Expiration>2011-07-15T23:28:33.359Z</Expiration>
    </Credentials>
  </AssumeRoleResult>
  <ResponseMetadata><RequestId>r-1</RequestId></ResponseMetadata>
</AssumeRoleResponse>
`

const listing = `<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">` +
	`<Name>b</Name><Prefix></Prefix><IsTruncated>false</IsTruncated>` +
	`<Contents><Key>a.txt</Key><Size>1</Size></Contents>` +
	`<Contents><Key> b &lt;c&gt;.txt </Key><Size>2</Size></Contents>` +
	`</ListBucketResult>`

func parse(t testing.TB, doc string) *Element {
	t.Helper()
	e, err := Parse([]byte(doc))
	if err != nil {
		t.Fatalf("%v: %s", err, doc)
	}
	return e
}

func TestAnAnswerIsRead(t *testing.T) {
	root := parse(t, session)
	if root.Name() != "AssumeRoleResponse" {
		t.Fatal(root.Name())
	}
	creds, err := root.Child("AssumeRoleResult")
	if err == nil {
		creds, err = creds.Child("Credentials")
	}
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"AccessKeyId": "ID-value", "SecretAccessKey": "a/b+c&d", "Expiration": "2011-07-15T23:28:33.359Z"} {
		got, err := creds.Text(name)
		if err != nil || string(got) != want {
			t.Errorf("%s: %q %v", name, got, err)
		}
	}
	root = parse(t, listing)
	list := root.All("Contents")
	if len(list) != 2 || len(root.All("CommonPrefixes")) != 0 {
		t.Fatalf("%d", len(list))
	}
	// Text is as sent: a key may start or end with a space.
	if got, err := list[1].Text("Key"); err != nil || string(got) != " b <c>.txt " {
		t.Errorf("%q %v", got, err)
	}
	if got, err := root.Text("Prefix"); err != nil || len(got) != 0 {
		t.Errorf("%q %v", got, err)
	}
	// An answer holds no reference to the bytes it was read from.
	data := []byte("<a><b>value</b></a>")
	e := parse(t, string(data))
	clear(data)
	if got, _ := e.Text("b"); string(got) != "value" {
		t.Errorf("%q", got)
	}
}

func TestOneOfEachElementThatIsUsed(t *testing.T) {
	root := parse(t, `<a><b>1</b><b>2</b><c><d/></c></a>`)
	if _, err := root.Text("b"); !errors.Is(err, ErrRepeated) {
		t.Errorf("%v", err)
	}
	if _, err := root.Child("b"); !errors.Is(err, ErrRepeated) {
		t.Errorf("%v", err)
	}
	if _, err := root.Text("missing"); !errors.Is(err, ErrMissing) {
		t.Errorf("%v", err)
	}
	if _, err := root.Child("missing"); !errors.Is(err, ErrMissing) {
		t.Errorf("%v", err)
	}
	// An element with children has no text to give.
	if _, err := root.Text("c"); !errors.Is(err, ErrShape) {
		t.Errorf("%v", err)
	}
	// Names are matched exactly.
	if _, err := root.Child("C"); !errors.Is(err, ErrMissing) {
		t.Errorf("%v", err)
	}
}

func TestHostileXMLIsRefused(t *testing.T) {
	const marker = "Zebra" + "Marker"
	deep := func(n int) string { return strings.Repeat("<a>", n) + strings.Repeat("</a>", n) }
	many := func(n int) string { return "<a>" + strings.Repeat("<b/>", n-1) + "</a>" }
	sized := func(n int) string { return "<a>" + strings.Repeat("x", n-len("<a></a>")) + "</a>" }
	for name, c := range map[string]struct {
		doc  string
		want error
	}{
		"a document type":        {`<!DOCTYPE a [<!ENTITY x "` + marker + `">]><a>&x;</a>`, ErrDirective},
		"a bare document type":   {`<!DOCTYPE a><a/>`, ErrDirective},
		"an external entity":     {`<!DOCTYPE a SYSTEM "file:///etc/hosts"><a/>`, ErrDirective},
		"a directive inside":     {`<a><!ENTITY x "y"></a>`, ErrDirective},
		"a directive after":      {`<a/><!DOCTYPE a>`, ErrDirective},
		"an unknown entity":      {`<a>&` + marker + `;</a>`, ErrSyntax},
		"a stylesheet":           {`<?xml-stylesheet href="` + marker + `"?><a/>`, ErrDirective},
		"a second declaration":   {`<?xml version="1.0"?><?xml version="1.0"?><a/>`, ErrDirective},
		"a late declaration":     {`<a><?xml version="1.0"?></a>`, ErrDirective},
		"a comment":              {`<a>1<!-- ` + marker + ` -->2</a>`, ErrDirective},
		"too deep":               {deep(MaxDepth + 1), ErrDeep},
		"far too deep":           {deep(100_000), ErrDeep},
		"too many elements":      {many(MaxElements + 1), ErrMany},
		"too large":              {sized(MaxBytes + 1), ErrLarge},
		"another encoding":       {`<?xml version="1.0" encoding="ISO-8859-1"?><a/>`, ErrSyntax},
		"not UTF-8":              {"<a>\xff</a>", ErrSyntax},
		"UTF-16":                 {"\xfe\xff\x00<\x00a\x00/\x00>", ErrSyntax},
		"a NUL":                  {"<a>\x00</a>", ErrSyntax},
		"a character reference":  {"<a>&#0;</a>", ErrSyntax},
		"not closed":             {"<a><b></b>", ErrSyntax},
		"closed wrong":           {"<a><b></a></b>", ErrSyntax},
		"cut short":              {"<a><b>" + marker, ErrSyntax},
		"nothing":                {"", ErrSyntax},
		"no element":             {"   \n", ErrSyntax},
		"not XML":                {`{"a":"` + marker + `"}`, ErrShape},
		"two roots":              {"<a/><b/>", ErrShape},
		"text after":             {"<a/>" + marker, ErrShape},
		"text before":            {marker + "<a/>", ErrShape},
		"mixed content":          {"<a>" + marker + "<b/></a>", ErrShape},
		"mixed content after":    {"<a><b/>" + marker + "</a>", ErrShape},
		"another namespace":      {`<a xmlns="urn:one"><b xmlns="urn:two">1</b></a>`, ErrShape},
		"a prefix of another":    {`<a xmlns:x="urn:x"><x:b>1</x:b></a>`, ErrShape},
		"a prefix never bound":   {`<a><x:b>1</x:b></a>`, ErrShape},
		"an attribute":           {`<a id="` + marker + `"/>`, ErrShape},
		"a repeated declaration": {`<a xmlns="u" xmlns="v"/>`, ErrShape},
	} {
		e, err := Parse([]byte(c.doc))
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
			continue
		}
		if e != nil {
			t.Errorf("%s: something is given back", name)
		}
		if strings.Contains(err.Error(), marker) {
			t.Errorf("%s: the error repeats the answer: %v", name, err)
		}
	}
	// An element that is used is there once.
	if _, err := parse(t, "<a><b>1</b><b>2</b></a>").Text("b"); !errors.Is(err, ErrRepeated) {
		t.Errorf("a repeated element: %v", err)
	}
	// The limits themselves are read.
	for _, doc := range []string{deep(MaxDepth), many(MaxElements), sized(MaxBytes)} {
		if _, err := Parse([]byte(doc)); err != nil {
			t.Errorf("at the limit: %v", err)
		}
	}
	// A limit says what it is.
	for err, limit := range map[error]int{ErrDeep: MaxDepth, ErrMany: MaxElements, ErrLarge: MaxBytes} {
		if !strings.Contains(err.Error(), fmt.Sprint(limit)) {
			t.Errorf("%v does not name %d", err, limit)
		}
	}
}

func TestAnAnswerIsNeverPrinted(t *testing.T) {
	root := parse(t, session)
	creds, _ := root.Child("AssumeRoleResult")
	creds, _ = creds.Child("Credentials")
	leaf, _ := creds.Child("SecretAccessKey")
	var out strings.Builder
	for _, v := range []any{root, *root, creds, leaf, *leaf, creds.All("SecretAccessKey")} {
		fmt.Fprintf(&out, "%v %+v %#v %s\n", v, v, v, v)
	}
	slog.New(slog.NewJSONHandler(&out, nil)).Info("x", "e", root)
	slog.New(slog.NewTextHandler(&out, nil)).Info("x", "e", *leaf)
	for _, secret := range []string{"a/b+c", fmt.Sprint([]byte("a/b+c")), "ID-value"} {
		if strings.Contains(out.String(), secret) {
			t.Fatalf("printed: %s", out.String())
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(session))
	f.Add([]byte(listing))
	f.Add([]byte(`<!DOCTYPE a [<!ENTITY x "y">]><a>&x;</a>`))
	f.Add([]byte(`<a xmlns="u"><b xmlns:x="v">&lt;<![CDATA[<c/>]]></b></a>`))
	f.Fuzz(func(t *testing.T, data []byte) {
		e, err := Parse(data)
		if (e == nil) == (err == nil) {
			t.Fatal("neither or both")
		}
		if e == nil {
			return
		}
		if bytes.Contains(data, []byte("<!DOCTYPE")) && !bytes.Contains(data, []byte("<![CDATA[")) {
			t.Fatalf("a document type is taken: %q", data)
		}
		var walk func(e *Element, depth int) int
		walk = func(e *Element, depth int) int {
			if depth > MaxDepth || e.name == "" || len(e.children) > 0 && len(e.text) > 0 {
				t.Fatalf("a tree outside its limits: %q", data)
			}
			n := 1
			for _, c := range e.children {
				n += walk(c, depth+1)
			}
			return n
		}
		if walk(e, 1) > MaxElements {
			t.Fatal("too many elements")
		}
	})
}
