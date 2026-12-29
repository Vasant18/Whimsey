package decisions

import "testing"

func FuzzAllows(f *testing.F) {
	f.Add([]byte(`{"records":[{"seq":1,"prev":"0","time_ms":1,"kind":"decision","body":"{}","hash":"x"}]}`))
	f.Add([]byte(`{}{"records":null}`))
	f.Fuzz(func(t *testing.T, export []byte) {
		if allows, err := Allows(export, "whimsey"); err != nil && allows != nil {
			t.Fatal("counts beside an error")
		}
	})
}
