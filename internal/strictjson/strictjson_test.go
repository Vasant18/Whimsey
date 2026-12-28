package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"
)

const limit = 1 << 20

// reference is AgentShield's canonical form: decode with numbers kept as text,
// then encode with encoding/json.
func reference(t testing.TB, data []byte) []byte {
	t.Helper()
	var v any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("reference decode %q: %v", data, err)
	}
	out, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func reasonOf(err error) Reason {
	var e *Error
	if errors.As(err, &e) {
		return e.Reason
	}
	return ""
}

func nested(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }

func TestDecodeRefuses(t *testing.T) {
	cases := []struct {
		name, in string
		want     Reason
	}{
		{"empty", ``, ReasonSyntax},
		{"duplicate key", `{"a":1,"a":2}`, ReasonDuplicateKey},
		{"duplicate by escape", `{"a":1,"\u0061":2}`, ReasonDuplicateKey},
		{"duplicate nested", `{"x":[{"a":1,"a":1}]}`, ReasonDuplicateKey},
		{"case variant", `{"to":[],"To":[]}`, ReasonCaseVariantKey},
		{"case variant kelvin", "{\"k\":1,\"\u212a\":2}", ReasonCaseVariantKey},
		{"case variant long s", "{\"s\":1,\"\u017f\":2}", ReasonCaseVariantKey},
		{"invalid utf8", "{\"a\":\"\xff\"}", ReasonUTF8},
		{"invalid utf8 key", "{\"\xc3\":1}", ReasonUTF8},
		{"lone surrogate", `"\ud800"`, ReasonSyntax},
		{"byte order mark", "\ufeff{}", ReasonSyntax},
		{"fraction", `{"a":1.0}`, ReasonNumber},
		{"exponent", `1e3`, ReasonNumber},
		{"capital exponent", `1E3`, ReasonNumber},
		{"minus zero", `-0`, ReasonNumber},
		{"over int64", `9223372036854775808`, ReasonNumber},
		{"under int64", `-9223372036854775809`, ReasonNumber},
		{"leading zero", `01`, ReasonTrailing},
		{"second value", `{} {}`, ReasonTrailing},
		{"trailing garbage", `{"a":1}x`, ReasonTrailing},
		{"trailing comma", `[1,]`, ReasonSyntax},
		{"unfinished", `{"a":`, ReasonSyntax},
		{"unfinished list", `[1`, ReasonSyntax},
		{"comment", `{/*x*/}`, ReasonSyntax},
		{"raw control", "\"a\x01\"", ReasonSyntax},
		{"too deep", nested(MaxDepth + 1), ReasonDepth},
		{"too deep objects", strings.Repeat(`{"a":`, MaxDepth+1) + "1" + strings.Repeat("}", MaxDepth+1), ReasonDepth},
		{"very deep", nested(100000), ReasonDepth},
	}
	for _, c := range cases {
		v, err := Decode([]byte(c.in), limit)
		if err == nil {
			t.Errorf("%s: accepted as %#v", c.name, v)
			continue
		}
		if got := reasonOf(err); got != c.want {
			t.Errorf("%s: reason %q, want %q (%v)", c.name, got, c.want, err)
		}
		if v != nil {
			t.Errorf("%s: a refusal returned a value", c.name)
		}
	}
}

func TestDecodeAccepts(t *testing.T) {
	got, err := Decode([]byte(` {"b":[true,false,null,"\u00e9",-12,9223372036854775807,-9223372036854775808],"a":{}} `), limit)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"a": map[string]any{},
		"b": []any{true, false, nil, "\u00e9", int64(-12), int64(math.MaxInt64), int64(math.MinInt64)},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %#v", got)
	}
	if _, err := Decode([]byte(nested(MaxDepth)), limit); err != nil {
		t.Fatalf("%d levels: %v", MaxDepth, err)
	}
}

func TestSizeLimitSaysTheCount(t *testing.T) {
	_, err := Decode([]byte(`"abcdefgh"`), 9)
	if reasonOf(err) != ReasonSize || !strings.Contains(err.Error(), "10 bytes") || !strings.Contains(err.Error(), "limit of 9") {
		t.Fatalf("got %v", err)
	}
	if _, err := Decode([]byte(`"abcdefgh"`), 10); err != nil {
		t.Fatal(err)
	}
}

func TestErrorsCarryNoInput(t *testing.T) {
	marker := "zz" + strings.Repeat("Q", 20)
	inputs := []string{
		`{"` + marker + `":1,"` + marker + `":2}`,
		`{"` + marker + `":1.5}`,
		`{"a":"` + marker + `"} ` + marker,
		`{"a":` + marker + `}`,
		"\"" + marker + "\xff\"",
	}
	for _, in := range inputs {
		_, err := Decode([]byte(in), limit)
		if err == nil || strings.Contains(err.Error(), marker[:6]) {
			t.Errorf("%q: %v", in, err)
		}
	}
	var s struct {
		A int `json:"a"`
	}
	for _, in := range []string{`{"` + marker + `":1}`, `{"a":"` + marker + `"}`} {
		err := Unmarshal([]byte(in), limit, &s)
		if err == nil || strings.Contains(err.Error(), marker[:6]) {
			t.Errorf("Unmarshal %q: %v", in, err)
		}
	}
}

func TestCanonicalGolden(t *testing.T) {
	cases := []struct {
		in   any
		want string
	}{
		{map[string]any{"b": int64(2), "a": int64(-1), "B_": true}, `{"B_":true,"a":-1,"b":2}`},
		{[]any{"<>&\u2028\u2029"}, `["\u003c\u003e\u0026\u2028\u2029"]`},
		{"q\"\\\n\r\t\b\f\x00\x7f\u00e9", "\"q\\\"\\\\\\n\\r\\t\\b\\f\\u0000\x7f\u00e9\""},
		// Keys sort by bytes, not by UTF-16 code units.
		{map[string]any{"\U0001F600": int64(1), "\ufb33": int64(2)}, "{\"\ufb33\":2,\"\U0001F600\":1}"},
		{map[string]any{}, `{}`},
		{[]any{}, `[]`},
		{nil, `null`},
	}
	for _, c := range cases {
		got, err := Canonical(c.in)
		if err != nil {
			t.Errorf("%#v: %v", c.in, err)
			continue
		}
		if string(got) != c.want {
			t.Errorf("%#v: got %s want %s", c.in, got, c.want)
		}
	}
}

func TestCanonicalRefuses(t *testing.T) {
	deep := any("x")
	for range MaxDepth + 1 {
		deep = []any{deep}
	}
	cycle := map[string]any{}
	cycle["a"] = cycle
	cases := map[string]any{
		"float":           1.5,
		"float32":         float32(1),
		"int":             1,
		"uint64":          uint64(1),
		"json.Number":     json.Number("1.5"),
		"raw message":     json.RawMessage(`{}`),
		"string slice":    []string{"a"},
		"bytes":           []byte("a"),
		"struct":          struct{}{},
		"nested float":    map[string]any{"a": []any{1.0}},
		"nil list":        map[string]any{"a": []any(nil)},
		"nil map":         []any{map[string]any(nil)},
		"bad utf8":        "\xff",
		"bad utf8 key":    map[string]any{"\xff": true},
		"case variant":    map[string]any{"a": true, "A": true},
		"too deep":        deep,
		"contains itself": cycle,
	}
	for name, v := range cases {
		if out, err := Canonical(v); err == nil {
			t.Errorf("%s: wrote %s", name, out)
		}
	}
}

func TestHash(t *testing.T) {
	const want = "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
	if got := Hash([]byte(`{}`)); got != want {
		t.Fatalf("got %s", got)
	}
}

func randomString(r *rand.Rand) string {
	pool := []rune{'a', 'B', 'k', 's', '0', ' ', '"', '\\', '/', '<', '>', '&', '\n', '\r', '\t', '\b', '\f', 0, 0x1b, 0x7f,
		0xe9, 0x200b, 0x2028, 0x2029, 0x202e, 0xfb33, 0xfffd, 0x1F600, 0xfe0f}
	var b strings.Builder
	for range r.IntN(12) {
		b.WriteRune(pool[r.IntN(len(pool))])
	}
	return b.String()
}

func randomTree(r *rand.Rand, depth int) any {
	n := 7
	if depth > 4 {
		n = 5
	}
	switch r.IntN(n) {
	case 0:
		return nil
	case 1:
		return r.IntN(2) == 0
	case 2:
		return int64(r.Uint64())
	case 3:
		return int64(r.IntN(100) - 50)
	case 4:
		return randomString(r)
	case 5:
		l := []any{}
		for range r.IntN(5) {
			l = append(l, randomTree(r, depth+1))
		}
		return l
	}
	m := map[string]any{}
	seen := map[string]bool{}
	for range r.IntN(5) {
		k := randomString(r)
		if !seen[fold(k)] {
			seen[fold(k)] = true
			m[k] = randomTree(r, depth+1)
		}
	}
	return m
}

func TestCanonicalProperties(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for i := range 3000 {
		tree := randomTree(r, 0)
		out, err := Canonical(tree)
		if err != nil {
			t.Fatalf("%d: %v", i, err)
		}
		back, err := Decode(out, limit)
		if err != nil {
			t.Fatalf("%d: canonical bytes are refused: %v: %s", i, err, out)
		}
		if !reflect.DeepEqual(back, tree) {
			t.Fatalf("%d: %#v came back as %#v", i, tree, back)
		}
		if ref := reference(t, out); !bytes.Equal(ref, out) {
			t.Fatalf("%d: not what AgentShield writes: %s / %s", i, out, ref)
		}
		// The same tree written another way has the same canonical bytes.
		var spaced bytes.Buffer
		enc := json.NewEncoder(&spaced)
		enc.SetEscapeHTML(false)
		enc.SetIndent(" ", "\t")
		if err := enc.Encode(tree); err != nil {
			t.Fatal(err)
		}
		again, err := Decode(spaced.Bytes(), limit)
		if err != nil {
			t.Fatalf("%d: %v", i, err)
		}
		out2, _ := Canonical(again)
		if !bytes.Equal(out, out2) {
			t.Fatalf("%d: %s / %s", i, out, out2)
		}
	}
}

func TestUnmarshal(t *testing.T) {
	type inner struct {
		N int64 `json:"n"`
	}
	type doc struct {
		Schema string  `json:"schema"`
		Items  []inner `json:"items"`
	}
	var d doc
	if err := Unmarshal([]byte(`{"schema":"x/1","items":[{"n":9007199254740993}]}`), limit, &d); err != nil {
		t.Fatal(err)
	}
	if d.Schema != "x/1" || len(d.Items) != 1 || d.Items[0].N != 9007199254740993 {
		t.Fatalf("got %+v", d)
	}
	cases := map[string]Reason{
		`{"schema":"x/1","extra":1}`:       ReasonUnknownKey,
		`{"Schema":"x/1"}`:                 ReasonUnknownKey,
		`{"items":[{"N":1}]}`:              ReasonUnknownKey,
		`{"schema":"x/1","schema":"x/2"}`:  ReasonDuplicateKey,
		`{"schema":null}`:                  ReasonNull,
		`{"items":[null]}`:                 ReasonNull,
		`null`:                             ReasonNull,
		`{"schema":1}`:                     ReasonType,
		`{"items":{}}`:                     ReasonType,
		`{"items":[{"n":"1"}]}`:            ReasonType,
		`{"items":[{"n":1.5}]}`:            ReasonNumber,
		`{"schema":"x/1"}{"schema":"x/1"}`: ReasonTrailing,
	}
	for in, want := range cases {
		var d doc
		if err := Unmarshal([]byte(in), limit, &d); reasonOf(err) != want {
			t.Errorf("%s: %v, want %s", in, err, want)
		}
	}
}

func FuzzDecode(f *testing.F) {
	for _, s := range []string{`{}`, `[1,-2,"a <>",true,null,{"k":{}}]`, `{"a":1,"A":2}`, `-0`, `1e9`, `"😀"`, nested(70), `{"a":1}x`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		v, err := Decode(data, limit)
		var s struct {
			A []any          `json:"a"`
			B map[string]any `json:"b"`
		}
		uerr := Unmarshal(data, limit, &s)
		if err != nil {
			if uerr == nil {
				t.Fatalf("Unmarshal accepted what Decode refused: %q", data)
			}
			return
		}
		out, err := Canonical(v)
		if err != nil {
			t.Fatalf("decoded but not canonical: %v: %q", err, data)
		}
		if ref := reference(t, data); !bytes.Equal(ref, out) {
			t.Fatalf("differs from AgentShield: %q: %s / %s", data, out, ref)
		}
		back, err := Decode(out, len(out))
		if err != nil || !reflect.DeepEqual(back, v) {
			t.Fatalf("round trip of %q: %v", data, err)
		}
	})
}
