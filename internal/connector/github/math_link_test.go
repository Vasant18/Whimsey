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

// Emphasis and strikethrough around what draws nothing draw nothing too.
func TestBlankMathDressedUpIsStillALinkWithoutText(t *testing.T) {
	texts := []string{
		"**${}$**", "_${}$_", "~~${}$~~", "*${}$*", "__${}$__", "***${}$***", "~~**_${}$_**~~", "**~~${}$~~**",
		"_**${}$** ~~${~}$~~_", "** ${}$ **", "**\n> ${}$\n**", "~~$$ {} $$~~", "**$`{}`$**", "*~${^{}}$~*", "**\\\n${}$**",
		"${}$**${}$**", "**$${}$$**",
	}
	for _, text := range texts {
		for _, body := range []string{"[" + text + "](https://a.example)", "see [" + text + "][label]", "> [" + text + "](https://a.example)",
			"[ok](https://a.example) [" + text + "](https://a.example)", "[[" + text + "](https://a.example)"} {
			if checkMarkup(body) == nil {
				t.Errorf("%q was accepted", body)
			}
		}
	}
	for _, body := range []string{
		"[**bold**](https://a.example)", "[_a_ ~~b~~](https://a.example)", "[__init__](https://a.example)",
		"[**$x$**](https://a.example)", "[$5 *off*](https://a.example)", "**${}$** and [docs](https://a.example)",
		"[a [b] c](https://a.example)",
	} {
		if err := checkMarkup(body); err != nil {
			t.Errorf("%q: %v", body, err)
		}
	}
}
