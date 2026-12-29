package respond

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/scan"
)

// Digits only, and longer than a 64-bit integer. Built from parts.
var pin = "31415926535" + "89793238462" + "6433832795"

func knowsDigits(t testing.TB) *scan.Set {
	t.Helper()
	s := scan.New()
	s.Open()
	if err := s.Add("pin", []byte(pin)); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestNumbersAreShownAsWritten(t *testing.T) {
	const in = `{"a":[1.50,-0,-0.0,1E+2,2.5e-7,18446744073709551616,7],"b":{"c":0.1000000000000000000001},"z":3.5}`
	r, err := Process(reads("a", "b.c"), answer(200, in), known(t))
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"a":[1.50,-0,-0.0,1E+2,2.5e-7,18446744073709551616,7],"b":{"c":0.1000000000000000000001}}`
	text, err := r.Text()
	if err != nil || text != opening+"\n"+want+"\n"+closing || r.Redactions != 0 || len(r.Notes) != 0 {
		t.Errorf("%q %+v %v", text, r, err)
	}
}

func TestANumberOverTheLimitsIsLeftOutAndCounted(t *testing.T) {
	in := `{"a":[1,1e999999999,` + strings.Repeat("7", 100000) + `],"b":{"c":1e401},"z":1e999}`
	r, err := Process(reads("a", "b.c"), answer(200, in), known(t))
	if err != nil {
		t.Fatal(err)
	}
	if text, err := r.Text(); err != nil || !strings.Contains(text, "\n"+`{"a":[1],"b":{}}`+"\n") {
		t.Errorf("%q %v", text, err)
	}
	if !noted(r, "3 numbers over 64 characters or an exponent of 400") {
		t.Errorf("%q", r.Notes)
	}
}

func TestASecretThatReadsAsANumberIsNotShown(t *testing.T) {
	for _, number := range []string{pin, "-" + pin, "0." + pin, pin + ".0", pin + "e1", "7" + pin + "7", pin[:16] + "." + pin[16:]} {
		r, err := Process(reads("a"), answer(200, `{"a":`+number+`}`), knowsDigits(t))
		if err != nil {
			t.Errorf("%s: %v", number, err)
			continue
		}
		text, _ := r.Text()
		if strings.Contains(text, pin[:12]) || strings.Contains(text, pin[16:]) || r.Redactions != 1 || len(r.Leaks) == 0 {
			t.Errorf("%s: %q %+v", number, text, r)
		}
	}
}

func TestASecretCutIntoNumbersIsRefused(t *testing.T) {
	a, b, c := pin[:11], pin[11:22], pin[22:]
	for name, in := range map[string]string{
		"integers":            `{"a":[` + a + `,` + b + `,` + c + `]}`,
		"big and small":       `{"a":[` + pin[:25] + `,` + pin[25:] + `]}`,
		"number and string":   `{"a":` + a + `,"b":{"c":"` + b + c + `"}}`,
		"a fraction after":    `{"a":[` + a + `,` + b + c + `.5]}`,
		"a sign before":       `{"a":[-` + a + `,` + b + c + `]}`,
		"an exponent at last": `{"a":[` + a + `,` + b + `,` + c + `e2]}`,
		"written as decimals": `{"a":[` + a + `.0,` + b + `.0,` + c + `.0]}`,
		"all after the point": `{"a":[0.` + a + `,0.` + b + `,0.` + c + `]}`,
		"all negative":        `{"a":[-` + a + `,-` + b + `,-` + c + `]}`,
		"in an overlong one":  `{"a":[` + a + `,` + b + c + strings.Repeat("0", 60) + `]}`,
	} {
		r, err := Process(reads("a", "b.c"), answer(200, in), knowsDigits(t))
		if code(err) != model.CodeUpstreamError || r.Data != nil || !slices.ContainsFunc(r.Leaks, func(l Leak) bool { return l.Entry == "pin" }) {
			t.Errorf("%s: %+v %v", name, r, err)
		}
	}
}

func TestASecretCutIntoNumbersOfOneFieldIsRefused(t *testing.T) {
	record := func(part string) string { return `{"a":` + part + `.5,"b":{"c":"x"}}` }
	in := `[` + record(pin[:11]) + `,` + record(pin[11:22]) + `,` + record(pin[22:]) + `]`
	r, err := Process(reads("a", "b.c"), answer(200, in), knowsDigits(t))
	if code(err) != model.CodeUpstreamError || r.Data != nil {
		t.Errorf("%+v %v", r, err)
	}
}

func TestAZeroBetweenDecimalsStillCounts(t *testing.T) {
	first, last := "27182818284", "45904523536"
	set := scan.New()
	set.Open()
	if err := set.Add("pin", []byte(first+"0"+last)); err != nil {
		t.Fatal(err)
	}
	for _, zero := range []string{"0", "0.0", "-0", "-0.00", "0e5"} {
		r, err := Process(reads("a"), answer(200, `{"a":[`+first+`.0,`+zero+`,`+last+`.0]}`), set)
		if code(err) != model.CodeUpstreamError || r.Data != nil {
			t.Errorf("%s: %+v %v", zero, r, err)
		}
	}
}

func holding(t *testing.T, secret string) *scan.Set {
	t.Helper()
	set := scan.New()
	set.Open()
	if err := set.Add("pin", []byte(secret)); err != nil {
		t.Fatal(err)
	}
	return set
}

// Neither half is long enough to be found as it stands.
func TestAPointDoesNotHideASecret(t *testing.T) {
	first, last := "161803398", "874989484"
	r, err := Process(reads("a"), answer(200, `{"a":`+first+`.`+last+`}`), holding(t, first+last))
	if text, _ := r.Text(); err != nil || r.Redactions != 1 || strings.Contains(text, last) {
		t.Errorf("%q %+v %v", text, r, err)
	}
}

func TestASecretWithASignOrAPointCutIntoNumbersIsRefused(t *testing.T) {
	for _, c := range [][2]string{{"17320508075", "-68877293527"}, {"14142135623.7", "3095048801688"}} {
		r, err := Process(reads("a"), answer(200, `{"a":[`+c[0]+`,`+c[1]+`]}`), holding(t, c[0]+c[1]))
		if code(err) != model.CodeUpstreamError || r.Data != nil {
			t.Errorf("%q: %+v %v", c, r, err)
		}
	}
}

func TestNumbersOverTheCapAreCut(t *testing.T) {
	with := reads("a")
	with.info.MaxResult = 400
	r, err := Process(with, answer(200, `{"a":[`+strings.Repeat("1.25,", 500)+`1.25]}`), known(t))
	if err != nil || !r.Truncated {
		t.Fatal(r, err)
	}
	if text, err := r.Text(); err != nil || len(text) > 400+len(opening)+len(closing)+2 || !strings.Contains(text, "[1.25,1.25,") {
		t.Errorf("%d %q %v", len(text), text, err)
	}
}
