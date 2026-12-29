package strictjson

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestAnAnswersNumbersKeepTheirText(t *testing.T) {
	long := "1." + strings.Repeat("3", MaxNumber-2)
	for _, text := range []string{
		"1.5", "0.10", "-0", "-0.0", "1e3", "1E+2", "2.5e-7", "0e0", "1e400", "1e-400", "1e+000400",
		"9223372036854775808", "-9223372036854775809", "123456789012345678901234567890", long, strings.Repeat("9", MaxNumber),
	} {
		v, err := DecodeAnswer([]byte(`{"a":[`+text+`]}`), 1<<20)
		want := map[string]any{"a": []any{Number(text)}}
		if err != nil || !reflect.DeepEqual(v, want) {
			t.Errorf("%s: %#v %v", text, v, err)
			continue
		}
		for _, write := range []func(any) ([]byte, error){CanonicalAnswer, func(v any) ([]byte, error) { return json.Marshal(v) }} {
			out, err := write(v)
			if err != nil || string(out) != `{"a":[`+text+`]}` {
				t.Errorf("%s is written %s %v", text, out, err)
			}
		}
		// Nothing that is hashed, approved or sealed takes one.
		if _, err := Canonical(v); err == nil {
			t.Errorf("%s: canonical", text)
		}
		if _, err := Decode([]byte(text), 1<<20); err == nil {
			t.Errorf("%s: decoded strictly", text)
		}
	}
	for _, text := range []string{"0", "-7", "9223372036854775807", "-9223372036854775808"} {
		v, err := DecodeAnswer([]byte(text), 100)
		if _, ok := v.(int64); err != nil || !ok {
			t.Errorf("%s: %#v %v", text, v, err)
		}
	}
}

func TestANumberOverTheLimitsIsNotKept(t *testing.T) {
	for _, text := range []string{
		"1e401", "1e-401", "1.5E+999", "1e99999999999999999999", "1e" + strings.Repeat("9", 5000),
		strings.Repeat("9", MaxNumber+1), "1." + strings.Repeat("0", 100000), "-" + strings.Repeat("9", MaxNumber),
	} {
		v, err := DecodeAnswer([]byte(`[`+text+`]`), 1<<20)
		if err != nil || !reflect.DeepEqual(v, []any{Overlong{text}}) {
			t.Errorf("%.40s: %.80v %v", text, v, err)
		}
		for _, write := range []func(any) ([]byte, error){Canonical, CanonicalAnswer} {
			if _, err := write(v); err == nil {
				t.Errorf("%.40s is written", text)
			}
		}
	}
}

func TestAnAnswerIsStillReadStrictly(t *testing.T) {
	for _, in := range []string{
		"01", "1.", ".5", "+1", "1e", "NaN", "Infinity", "-", "0x10", "1_000", `{"a":1.5,"a":2}`, `{"a":1,"A":2}`, "1.5 2",
		strings.Repeat("[", MaxDepth+1) + strings.Repeat("]", MaxDepth+1), "\"\xff\"",
	} {
		if v, err := DecodeAnswer([]byte(in), 1<<20); err == nil {
			t.Errorf("%q: %#v", in, v)
		}
	}
	if _, err := DecodeAnswer([]byte("1.25"), 3); err == nil {
		t.Error("over the size limit")
	}
}

func TestOnlyANumberIsWrittenAsOne(t *testing.T) {
	for _, n := range []Number{"", "x", `1,"a":2`, "1 ", " 1", "01", "1.", "1e401", Number(strings.Repeat("9", MaxNumber+1)), "1\n"} {
		if out, err := CanonicalAnswer([]any{n}); err == nil {
			t.Errorf("%q is written %s", n, out)
		}
		if out, err := json.Marshal(n); err == nil {
			t.Errorf("%q marshals to %s", n, out)
		}
	}
}

// Whatever is read is written back with every number as it was.
func FuzzDecodeAnswer(f *testing.F) {
	for _, s := range []string{`{"a":1.5,"b":[-0,1e400,1e401,123456789012345678901]}`, `1E-0`, `[0.0000000000000000000000000001]`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		v, err := DecodeAnswer(data, 1<<16)
		if err != nil {
			return
		}
		out, err := CanonicalAnswer(v)
		if err != nil {
			return
		}
		again, err := DecodeAnswer(out, 1<<20)
		if err != nil || !reflect.DeepEqual(again, v) {
			t.Fatalf("%q: %s %v", data, out, err)
		}
		if strict, err := Decode(data, 1<<16); err == nil && !reflect.DeepEqual(strict, v) {
			t.Fatalf("%q is read two ways", data)
		}
	})
}
