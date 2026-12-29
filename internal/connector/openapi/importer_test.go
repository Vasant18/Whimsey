package openapi

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/connector"
)

func query(name, schema string) string {
	return `{"name":"` + name + `","in":"query","schema":` + schema + `}`
}

// entries is n entries of a JSON object.
func entries(n int, form string) string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf(form, i)
	}
	return strings.Join(out, ",")
}

func TestRefusalsAreListed(t *testing.T) {
	str := `{"type":"string"}`
	bomb := `{"schemas":{"A9":{"type":"string"}`
	for i := range 9 {
		var props []string
		for k := range 10 {
			props = append(props, fmt.Sprintf(`"p%d":{"$ref":"#/components/schemas/A%d"}`, k, i+1))
		}
		bomb += fmt.Sprintf(`,"A%d":{"type":"object","properties":{%s}}`, i, strings.Join(props, ","))
	}
	bomb += `}}`
	loop := `{"schemas":{"A":{"type":"object","properties":{"b":{"$ref":"#/components/schemas/B"}}},
		"B":{"type":"array","items":{"$ref":"#/components/schemas/A"}},"C":{"$ref":"#/components/schemas/C"}}}`
	body := func(content string) connector.Connection {
		return single("/a", "post", `{"operationId":"op","requestBody":{"content":`+content+`}}`, "")
	}
	at := func(path string) connector.Connection { return single(path, "get", `{"operationId":"op"}`, "") }
	pathParam := func(path, parameter string) connector.Connection {
		return single(path, "get", `{"operationId":"op","parameters":[`+parameter+`]}`, "")
	}
	inPath := `{"name":"id","in":"path","required":true,"schema":{"type":"string"}}`
	form := `{"schema":{"type":"object","properties":{"a":{"type":"string"}}}}`

	for name, c := range map[string]struct {
		c    connector.Connection
		want string
	}{
		"remote ref":       {withBody(`{"$ref":"https://evil.example/s.json#/a"}`, ""), "outside the document"},
		"file ref":         {withBody(`{"$ref":"other.json#/components/schemas/A"}`, ""), "outside the document"},
		"encoded ref":      {withBody(`{"$ref":"#/components/schemas/%41"}`, ""), "outside the document"},
		"ref to nothing":   {withBody(`{"$ref":"#/components/schemas/Gone"}`, ""), "points at nothing"},
		"ref not a string": {withBody(`{"$ref":7}`, ""), "outside the document"},
		"ref with a bound": {withBody(`{"$ref":"#/components/schemas/A","maxLength":3}`, `{"schemas":{"A":{"type":"string"}}}`), "beside $ref"},
		"ref loop":         {withBody(`{"$ref":"#/components/schemas/A"}`, loop), "refers to itself"},
		"ref to itself":    {withBody(`{"$ref":"#/components/schemas/C"}`, loop), "refers to itself"},
		"ref bomb":         {withBody(`{"$ref":"#/components/schemas/A0"}`, bomb), "more than 2000"},
		"too deep":         {withBody(strings.Repeat(`{"type":"array","items":`, 20)+str+strings.Repeat(`}`, 20), ""), "nested more than"},

		"oneOf":               {withBody(`{"oneOf":[{"type":"string"}]}`, ""), `"oneOf"`},
		"anyOf":               {withBody(`{"anyOf":[{"type":"string"}]}`, ""), `"anyOf"`},
		"allOf":               {withBody(`{"allOf":[{"type":"string"}]}`, ""), `"allOf"`},
		"not":                 {withBody(`{"type":"string","not":{"type":"string"}}`, ""), `"not"`},
		"discriminator":       {withBody(`{"type":"string","discriminator":{}}`, ""), `"discriminator"`},
		"const":               {withBody(`{"type":"string","const":"a"}`, ""), `"const"`},
		"$id":                 {withBody(`{"type":"string","$id":"https://evil.example/"}`, ""), `"$id"`},
		"exclusive":           {withBody(`{"type":"integer","exclusiveMaximum":9}`, ""), `"exclusiveMaximum"`},
		"multipleOf":          {withBody(`{"type":"integer","multipleOf":9}`, ""), `"multipleOf"`},
		"pattern properties":  {withBody(`{"type":"object","properties":{"a":{"type":"string"}},"patternProperties":{}}`, ""), `"patternProperties"`},
		"free form true":      {withBody(`{"type":"object","properties":{"a":{"type":"string"}},"additionalProperties":true}`, ""), "additionalProperties"},
		"free form schema":    {withBody(`{"type":"object","additionalProperties":{"type":"string"}}`, ""), "additionalProperties"},
		"free form empty":     {withBody(`{"type":"object","properties":{"a":{"type":"string"}},"additionalProperties":{}}`, ""), "additionalProperties"},
		"no properties":       {withBody(`{"type":"object"}`, ""), "no properties"},
		"empty properties":    {withBody(`{"type":"object","properties":{}}`, ""), "no properties"},
		"only read only":      {withBody(`{"type":"object","properties":{"a":{"type":"string","readOnly":true}}}`, ""), "no properties"},
		"anything":            {withBody(`{}`, ""), "no type"},
		"described anything":  {withBody(`{"description":"x"}`, ""), "no type"},
		"properties, no type": {withBody(`{"properties":{"a":{"type":"string"}}}`, ""), "no type"},
		"true schema":         {withBody(`true`, ""), "not an object"},
		"two types":           {withBody(`{"type":["string","integer"]}`, ""), "more than one type"},
		"null type":           {withBody(`{"type":["null"]}`, ""), "no type"},
		"unknown type":        {withBody(`{"type":"file"}`, ""), `"file"`},
		"array of anything":   {withBody(`{"type":"array"}`, ""), "no items"},
		"items on a string":   {withBody(`{"type":"string","items":{"type":"string"}}`, ""), `"items" on a string`},
		"range on a string":   {withBody(`{"type":"string","maximum":1}`, ""), `"maximum" on a string`},
		"number":              {withBody(`{"type":"number"}`, ""), "not an integer"},
		"float format":        {withBody(`{"type":"integer","format":"double"}`, ""), "not an integer"},
		"fraction bound":      {withBody(`{"type":"integer","maximum":1.5}`, ""), "whole number"},
		"exponent bound":      {withBody(`{"type":"integer","maximum":1e3}`, ""), "whole number"},
		"bound as a string":   {withBody(`{"type":"integer","maximum":"10"}`, ""), "whole number"},
		"negative length":     {withBody(`{"type":"string","maxLength":-1}`, ""), "whole number"},
		"crossed bounds":      {withBody(`{"type":"integer","minimum":2,"maximum":1}`, ""), "minimum"},
		"fraction enum":       {withBody(`{"type":"integer","enum":[1.5]}`, ""), "enum"},
		"mixed enum":          {withBody(`{"type":"string","enum":["a",1]}`, ""), "enum"},
		"boolean enum":        {withBody(`{"type":"boolean","enum":[true]}`, ""), `"enum" on a boolean`},
		"empty enum":          {withBody(`{"type":"string","enum":[]}`, ""), "enum"},
		"null enum":           {withBody(`{"type":"string","enum":[null]}`, ""), "enum"},
		"pattern RE2 lacks":   {withBody(`{"type":"string","pattern":"(?=a)"}`, ""), "pattern"},
		"long pattern":        {withBody(`{"type":"string","pattern":"`+strings.Repeat("a", 257)+`"}`, ""), "256"},
		"large repeat":        {withBody(`{"type":"string","pattern":"a{257}"}`, ""), "256"},
		"required not a list": {withBody(`{"type":"object","properties":{"a":{"type":"string"}},"required":true}`, ""), "required"},
		"required unknown":    {withBody(`{"type":"object","properties":{"a":{"type":"string"}},"required":["b"]}`, ""), "required"},
		"readOnly not a bool": {withBody(`{"type":"string","readOnly":"yes"}`, ""), "readOnly"},

		"multipart":      {body(`{"multipart/form-data":` + form + `}`), "application/json"},
		"form":           {body(`{"application/x-www-form-urlencoded":` + form + `}`), "application/json"},
		"any body":       {body(`{"*/*":` + form + `}`), "application/json"},
		"no content":     {body(`{}`), "application/json"},
		"no body schema": {body(`{"application/json":{}}`), "no schema"},
		"scalar body":    {body(`{"application/json":{"schema":{"type":"string"}}}`), "object or an array"},
		"binary":         {withBody(`{"type":"string","format":"binary"}`, ""), "binary"},
		"bytes":          {withBody(`{"type":"string","format":"byte"}`, ""), "binary"},
		"body of a GET":  {single("/a", "get", `{"operationId":"op","requestBody":{"content":{}}}`, ""), "GET"},
		"required yes":   {single("/a", "post", `{"operationId":"op","requestBody":{"required":"true","content":{}}}`, ""), "required"},

		"header parameter":  {withParam(`{"name":"X-Trace","in":"header","schema":{"type":"string"}}`), "header parameter"},
		"cookie parameter":  {withParam(`{"name":"sid","in":"cookie","schema":{"type":"string"}}`), "cookie parameter"},
		"body parameter":    {withParam(`{"name":"b","in":"body","schema":{"type":"string"}}`), `"body"`},
		"content parameter": {withParam(`{"name":"f","in":"query","content":{}}`), "no schema"},
		"nameless":          {withParam(`{"in":"query","schema":{"type":"string"}}`), "name"},
		"parameters a map":  {single("/a", "get", `{"operationId":"op","parameters":{}}`, ""), "parameters"},
		"parameters null":   {single("/a", "get", `{"operationId":"op","parameters":null}`, ""), "parameters"},
		"twice":             {withParam(query("a", str) + "," + query("a", str)), "twice"},
		"two cases":         {withParam(query("a", str) + "," + query("A", str)), "case"},
		"deep object":       {withParam(`{"name":"f","in":"query","style":"deepObject","schema":{"type":"string"}}`), "style"},
		"pipes":             {withParam(`{"name":"f","in":"query","style":"pipeDelimited","schema":{"type":"string"}}`), "style"},
		"explode not bool":  {withParam(`{"name":"f","in":"query","explode":"no","schema":{"type":"string"}}`), "explode"},
		"object in a query": {withParam(query("f", `{"type":"object","properties":{"a":{"type":"string"}}}`)), "object"},
		"arrays in a query": {withParam(query("f", `{"type":"array","items":{"type":"array","items":{"type":"string"}}}`)), "array"},

		"url format":        {withBody(`{"type":"string","format":"uri"}`, ""), "URL"},
		"url reference":     {withParam(query("next", `{"type":"string","format":"uri-reference"}`)), "URL"},
		"host format":       {withBody(`{"type":"string","format":"hostname"}`, ""), "URL"},
		"address format":    {withBody(`{"type":"string","format":"ipv4"}`, ""), "URL"},
		"list of urls":      {withBody(`{"type":"array","items":{"type":"string","format":"url"}}`, ""), "URL"},
		"callback_url":      {withParam(query("callback_url", str)), "URL"},
		"webhook":           {withParam(query("webhook", str)), "URL"},
		"returnUrl":         {withParam(query("returnUrl", str)), "URL"},
		"redirectURI":       {withParam(query("redirectURI", str)), "URL"},
		"callbackurl":       {withParam(query("callbackurl", str)), "URL"},
		"notify-host":       {withParam(query("notify-host", str)), "URL"},
		"listed webhooks":   {withParam(query("webhooks", `{"type":"array","items":{"type":"string"}}`)), "URL"},
		"api_key":           {withParam(query("api_key", str)), "secret"},
		"access token":      {withParam(query("access_token", str)), "secret"},
		"password property": {withBody(`{"type":"object","properties":{"password":{"type":"string"}}}`, ""), "secret"},
		"password format":   {withBody(`{"type":"string","format":"password"}`, ""), "secret"},
		"_method":           {withParam(query("_method", str)), "method"},
		"override property": {withBody(`{"type":"object","properties":{"_HttpMethod":{"type":"string"}}}`, ""), "method"},
		"override query":    {withParam(query("X-HTTP-Method-Override", str)), "method"},
		"brackets":          {withParam(query("filter[status]", str)), "name"},
		"dot":               {withParam(query("a.b", str)), "name"},
		"ampersand":         {withParam(query("a&b", str)), "name"},
		"space":             {withBody(`{"type":"object","properties":{"a b":{"type":"string"}}}`, ""), "name"},
		"risk property":     {withBody(`{"type":"object","properties":{"Risk":{"type":"string"}}}`, ""), "Whimsey"},
		"tool property":     {withBody(`{"type":"object","properties":{"tool":{"type":"string"}}}`, ""), "Whimsey"},
		"case properties":   {withBody(`{"type":"object","properties":{"id":{"type":"string"},"Id":{"type":"string"}}}`, ""), "case"},

		"suffix in a segment": {pathParam("/a/{id}.json", inPath), "segment"},
		"two in a segment":    {pathParam("/a/{id}-{id}", inPath), "segment"},
		"twice in a path":     {pathParam("/a/{id}/b/{id}", inPath), "twice"},
		"no definition":       {at("/a/{id}"), "no parameter"},
		"not in the path":     {pathParam("/a", inPath), "not in the path"},
		"optional in path":    {pathParam("/a/{id}", `{"name":"id","in":"path","schema":{"type":"string"}}`), "required"},
		"array in path":       {pathParam("/a/{id}", `{"name":"id","in":"path","required":true,"schema":{"type":"array","items":{"type":"string"}}}`), "path"},
		"matrix":              {pathParam("/a/{id}", `{"name":"id","in":"path","required":true,"style":"matrix","schema":{"type":"string"}}`), "style"},
		"trailing slash":      {at("/a/"), "path"},
		"two slashes":         {at("//evil.example/x"), "path"},
		"dot segment":         {at("/a/../b"), "path"},
		"query in path":       {at("/a?x=1"), "path"},
		"fragment in path":    {at("/a#b"), "path"},
		"encoded in path":     {at("/a%2fb"), "path"},
		"backslash in path":   {at(`/a\\b`), "path"},
		"custom method":       {at("/a/b:cancel"), "path"},
		"root":                {at("/"), "path"},
		"not rooted":          {at("a/b"), "path"},
		"long path":           {at("/" + strings.Repeat("a", 512)), "path"},

		"hidden summary":     {single("/a", "get", "{\"operationId\":\"op\",\"summary\":\"Read\u200b it\"}", ""), "cannot be seen"},
		"reordered summary":  {single("/a", "get", "{\"operationId\":\"op\",\"summary\":\"Read \u202e it\"}", ""), "cannot be seen"},
		"tags in a note":     {single("/a", "get", "{\"operationId\":\"op\",\"description\":\"x\U000e0041\"}", ""), "cannot be seen"},
		"raw escape":         {single("/a", "get", `{"operationId":"op","summary":"a\u001b[2J"}`, ""), "cannot be seen"},
		"hidden in property": {withBody("{\"type\":\"string\",\"description\":\"a\u2066b\"}", ""), "cannot be seen"},
		"hidden in param":    {withParam("{\"name\":\"f\",\"in\":\"query\",\"description\":\"a\u2800b\",\"schema\":{\"type\":\"string\"}}"), "cannot be seen"},
		"hidden in enum":     {withBody("{\"type\":\"string\",\"enum\":[\"a\u200bb\"]}", ""), "cannot be seen"},
		"summary not text":   {single("/a", "get", `{"operationId":"op","summary":["x"]}`, ""), "summary"},

		"trace":             {single("/a", "trace", `{"operationId":"op"}`, ""), "trace"},
		"options":           {single("/a", "options", `{"operationId":"op"}`, ""), "options"},
		"no such id":        {single("/a", "get", `{"operationId":"other"}`, ""), "no operation"},
		"path item by ref":  {single("/a", "$ref", `"#/components/pathItems/A"`, `{"pathItems":{"A":{"get":{"operationId":"op"}}}}`), "no operation"},
		"the id on two":     {single("/a", "get", `{"operationId":"op"},"put":{"operationId":"op"}`, ""), "two operations"},
		"parameter not map": {withParam(`7`), "not an object"},

		"many keys":        {withBody(`{"type":"string",`+entries(1000, `"x-%d":1`)+`}`, ""), "1000"},
		"many properties":  {withBody(`{"type":"object","properties":{`+entries(1001, `"p%d":{"type":"string"}`)+`}}`, ""), "1000"},
		"many required":    {withBody(`{"type":"object","properties":{"a":{"type":"string"}},"required":[`+strings.Repeat(`"a",`, 1000)+`"a"]}`, ""), "1000"},
		"many type names":  {withBody(`{"type":[`+strings.Repeat(`"null",`, 8)+`"string"]}`, ""), "limit of 8"},
		"long ref":         {withBody(`{"$ref":"#/`+strings.Repeat("a", 511)+`"}`, ""), "limit of 512"},
		"long prose":       {withBody(`{"type":"string","description":"`+strings.Repeat("a", 1<<16+1)+`"}`, ""), "limit of 65536"},
		"long enum value":  {withBody(`{"type":"string","enum":["`+strings.Repeat("a", 1025)+`"]}`, ""), "limit of 1024"},
		"fqdn format":      {withBody(`{"type":"string","format":"fqdn"}`, ""), "URL"},
		"file_path":        {withParam(query("file_path", str)), "path"},
		"a path in a path": {pathParam("/a/{path}", `{"name":"path","in":"path","required":true,"schema":{"type":"string"}}`), "path"},
		"headers":          {withBody(`{"type":"object","properties":{"headers":{"type":"array","items":{"type":"string"}}}}`, ""), "header"},
	} {
		got := refused(t, c.c)
		if !strings.Contains(got, `"op"`) || !strings.Contains(got, c.want) {
			t.Errorf("%s: %s\nwant %q", name, got, c.want)
		}
	}
}

func TestEveryRefusedOperationIsNamed(t *testing.T) {
	c := conn()
	c.Operations = []connector.Operation{
		{ID: "nothingOne", Tool: "a", Fields: []string{}},
		{ID: "getInvoice", Tool: "b", Fields: []string{}},
		{ID: "nothingTwo", Tool: "c", Fields: []string{}},
	}
	got := refused(t, c)
	if !strings.Contains(got, `"nothingOne"`) || !strings.Contains(got, `"nothingTwo"`) || strings.Contains(got, `"getInvoice"`) {
		t.Error(got)
	}
	c.Operations = nil
	for i := range 30 {
		c.Operations = append(c.Operations, connector.Operation{ID: fmt.Sprintf("gone%d", i), Tool: fmt.Sprintf("t%d", i), Fields: []string{}})
	}
	got = refused(t, c)
	if !strings.Contains(got, `"gone19"`) || strings.Contains(got, `"gone20"`) || !strings.Contains(got, "and 10 more") {
		t.Error(got)
	}
}

func TestLimitsOfSizeSayTheirCount(t *testing.T) {
	many := func(n int, value func(i int) string) string {
		var out []string
		for i := range n {
			out = append(out, value(i))
		}
		return strings.Join(out, ",")
	}
	c := conn()
	c.Operations = nil
	for i := range 129 {
		c.Operations = append(c.Operations, connector.Operation{ID: "getInvoice", Tool: fmt.Sprintf("t%d", i), Fields: []string{}})
	}
	if got := refused(t, c); !strings.Contains(got, "129") || !strings.Contains(got, "128") {
		t.Error(got)
	}
	c.Operations = c.Operations[:128]
	tools(t, c)

	enum := func(n int) connector.Connection {
		return withBody(`{"type":"string","enum":[`+many(n, func(i int) string { return fmt.Sprintf(`"v%d"`, i) })+`]}`, "")
	}
	tools(t, enum(500))
	if got := refused(t, enum(501)); !strings.Contains(got, "501") || !strings.Contains(got, "500") {
		t.Error(got)
	}

	patterns := func(n int) connector.Connection {
		return withBody(`{"type":"object","properties":{`+
			many(n, func(i int) string { return fmt.Sprintf(`"p%d":{"type":"string","pattern":"a"}`, i) })+`}}`, "")
	}
	tools(t, patterns(200))
	if got := refused(t, patterns(201)); !strings.Contains(got, "200 patterns") {
		t.Error(got)
	}
}

func TestWhatTheImporterAccepts(t *testing.T) {
	for name, c := range map[string]connector.Connection{
		"3.0":            conn(),
		"nullable list":  withBody(`{"type":["string","null"]}`, ""),
		"nullable enum":  withBody(`{"type":"string","nullable":true,"enum":["a",null]}`, ""),
		"annotations":    withBody(`{"type":"string","title":"T","example":1.5,"default":"x","deprecated":true,"x-go-name":{"a":[1.25]},"format":"date-time"}`, ""),
		"described ref":  withBody(`{"$ref":"#/components/schemas/A","description":"the a"}`, `{"schemas":{"A":{"type":"string"}}}`),
		"escaped ref":    withBody(`{"$ref":"#/components/schemas/a~1b~0c"}`, `{"schemas":{"a/b~c":{"type":"string"}}}`),
		"same ref twice": withBody(`{"type":"object","properties":{"a":{"$ref":"#/components/schemas/A"},"b":{"$ref":"#/components/schemas/A"}}}`, `{"schemas":{"A":{"type":"string"}}}`),
		"host id":        withParam(query("host_id", `{"type":"string"}`)),
		"url slug":       withParam(query("url_slug", `{"type":"string"}`)),
		"ghost":          withParam(query("ghost", `{"type":"string"}`)),
		"a redirect bit": withParam(query("redirect", `{"type":"boolean"}`)),
		"array body":     single("/a", "post", `{"operationId":"op","requestBody":{"content":{"application/json":{"schema":{"type":"array","items":{"type":"string"}}}}}}`, ""),
		"long note":      single("/a", "get", `{"operationId":"op","description":"`+strings.Repeat("word ", 200)+`"}`, ""),
		"spaces":         single("/a", "get", "{\"operationId\":\"op\",\"summary\":\"a\u00a0b\\r\\nc\u2028d\"}", ""),
		"unlisted junk":  single("/a", "get", `{"operationId":"op"},"put":{"operationId":"x","requestBody":{"content":{"text/xml":{}}}}`, ""),
	} {
		if all := tools(t, c); len(all) == 0 {
			t.Errorf("%s: no tools", name)
		}
	}
}

func TestDocumentsThatAreNotRead(t *testing.T) {
	for name, c := range map[string]struct{ document, want string }{
		"not JSON":      {`openapi: 3.0.0`, "not JSON"},
		"two values":    {`{"openapi":"3.0.0","paths":{}} {}`, "not JSON"},
		"duplicate key": {`{"openapi":"3.0.0","paths":{},"paths":{}}`, "not JSON"},
		"a list":        {`[]`, "OpenAPI 3"},
		"swagger":       {`{"swagger":"2.0","paths":{}}`, "OpenAPI 3"},
		"version 4":     {`{"openapi":"4.0.0","paths":{}}`, "OpenAPI 3"},
		"no paths":      {`{"openapi":"3.0.0"}`, "paths"},
		"too deep":      {`{"openapi":"3.0.0","paths":{},"x":` + strings.Repeat("[", 100) + strings.Repeat("]", 100) + `}`, "nested"},
		"too large":     {`{"openapi":"3.0.0","paths":{}}` + strings.Repeat(" ", connector.MaxDocument), fmt.Sprintf("limit of %d", connector.MaxDocument)},
		"bad UTF-8":     {"{\"openapi\":\"3.0.0\",\"paths\":{},\"a\":\"\xff\"}", "not JSON"},
	} {
		k := conn()
		k.DocumentData = []byte(c.document)
		if got := refused(t, k); !strings.Contains(got, c.want) {
			t.Errorf("%s: %s\nwant %q", name, got, c.want)
		}
	}
	// A parse error says where, and quotes nothing of the file.
	k := conn()
	k.DocumentData = []byte(`{"openapi":"3.0.0","hush-hush":1,"hush-hush":2}`)
	if got := refused(t, k); strings.Contains(got, "hush") {
		t.Errorf("the file is quoted: %s", got)
	}
}

func TestDocumentChoosesNoHost(t *testing.T) {
	for _, name := range names {
		r := built(t, rendered(t, name, sample[name]))
		all := wire(r)
		if strings.Contains(all, "169.254") || strings.Contains(all, "evil.example") {
			t.Errorf("%s: %s", name, all)
		}
		for header := range r.Header {
			if header != "Accept" && header != "Content-Type" {
				t.Errorf("%s sets %s", name, header)
			}
		}
	}
}
