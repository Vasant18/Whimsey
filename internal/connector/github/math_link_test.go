package github

import "testing"

func TestALinkOfMathThatDrawsNothingIsRefused(t *testing.T) {
	for _, body := range []string{
		"[${}$](https://a.example)", "[$~$](https://a.example)", "[$$ {} $$](https://a.example)",
		"see [ ${{}}$ ](https://a.example)", "[$`{}`$](https://a.example)", "[$^{}$ $_{}$](https://a.example)",
	} {
		if checkMarkup(body) == nil {
			t.Errorf("%q was accepted", body)
		}
	}
	for _, body := range []string{"costs [$5](https://a.example)", "[$HOME](https://a.example)", "a[${n}]"} {
		if err := checkMarkup(body); err != nil {
			t.Errorf("%q: %v", body, err)
		}
	}
}
