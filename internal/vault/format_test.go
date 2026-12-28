//go:build unix

package vault

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
)

const hex32 = "0123456789abcdef0123456789abcdef"

var b64 = strictURL.EncodeToString

func goodEntry() string {
	return `{"schema":"whimsey.entry/1","id":"` + hex32 + `","name":"github","kind":"api-key","version":1,"state":"current",` +
		`"created_ms":1,"origins":["https://api.github.com"],"allow_private":[],"fingerprint":"0a1f",` +
		`"key":{"nonce":"` + b64(make([]byte, 12)) + `","ciphertext":"` + b64(make([]byte, 48)) + `"},` +
		`"secret":{"nonce":"` + b64(make([]byte, 12)) + `","ciphertext":"` + b64(make([]byte, 40)) + `"}}`
}

func goodHeader(key string) string {
	return `{"schema":"whimsey.vault/1","vault_id":"` + hex32 + `","created_ms":1,"generation":1,"check":"` +
		strings.Repeat("ab", 32) + `","key":` + key + `}`
}

var goodKeys = map[Source]string{
	SourcePassphrase: `{"source":"passphrase","salt":"` + b64(make([]byte, 16)) + `","iterations":600000}`,
	SourceShamir:     `{"source":"shamir","set":"00112233aabbccdd","threshold":2,"shares":3}`,
	SourceKeyFile:    `{"source":"keyfile"}`,
}

func TestHeaderIsReadExactly(t *testing.T) {
	for source, key := range goodKeys {
		h, err := parseHeader([]byte(goodHeader(key)))
		if err != nil || h.Key.Source != source {
			t.Fatalf("%s: %v", source, err)
		}
	}
	good := goodHeader(goodKeys[SourcePassphrase])
	change := func(old, new string) string {
		if !strings.Contains(good, old) {
			t.Fatalf("no %q to change", old)
		}
		return strings.Replace(good, old, new, 1)
	}
	bad := map[string]string{
		"another schema": change("whimsey.vault/1", "whimsey.vault/2"), "unknown key": change(`"created_ms":1`, `"created_ms":1,"x":1`),
		"missing created": change(`"created_ms":1,`, ""), "case variant": change(`"check"`, `"Check"`),
		"duplicate": change(`"generation":1`, `"generation":1,"generation":2`), "generation 0": change(`"generation":1`, `"generation":0`),
		"huge generation": change(`"generation":1`, `"generation":3000000000`), "short id": change(hex32, hex32[:30]),
		"short check": change(strings.Repeat("ab", 32), "ab"), "null": change(`"created_ms":1`, `"created_ms":null`),
		"few iterations": change("600000", "209999"), "no iterations": change(`,"iterations":600000`, ""),
		"many iterations": change("600000", "10000001"), "short salt": change(b64(make([]byte, 16)), b64(make([]byte, 8))),
		"unknown source": change(`"passphrase"`, `"kms"`), "shamir field": change(`"iterations":600000`, `"iterations":600000,"threshold":0`),
		"keyfile with salt": goodHeader(`{"source":"keyfile","salt":""}`),
		"threshold 1":       goodHeader(`{"source":"shamir","set":"00112233aabbccdd","threshold":1,"shares":3}`),
		"more than shares":  goodHeader(`{"source":"shamir","set":"00112233aabbccdd","threshold":4,"shares":3}`),
		"256 shares":        goodHeader(`{"source":"shamir","set":"00112233aabbccdd","threshold":2,"shares":256}`),
		"no set":            goodHeader(`{"source":"shamir","threshold":2,"shares":3}`),
		"trailing":          good + "{}", "list": "[" + good + "]", "empty": "",
		"too big": good + strings.Repeat(" ", maxHeader),
	}
	for name, text := range bad {
		if _, err := parseHeader([]byte(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestEntryIsReadExactly(t *testing.T) {
	good := goodEntry()
	if _, err := parseEntry([]byte(good)); err != nil {
		t.Fatal(err)
	}
	change := func(old, new string) string {
		if !strings.Contains(good, old) {
			t.Fatalf("no %q to change", old)
		}
		return strings.Replace(good, old, new, 1)
	}
	origins := func(list string) string { return change(`["https://api.github.com"]`, list) }
	private := func(list string) string { return change(`"allow_private":[]`, `"allow_private":`+list) }
	bad := map[string]string{
		"another schema": change("whimsey.entry/1", "whimsey.entry/2"), "unknown key": change(`"state"`, `"x":1,"state"`),
		"no allow_private": change(`"allow_private":[],`, ""), "no origins": change(`"origins":["https://api.github.com"],`, ""),
		"null origins": origins("null"), "empty origins": origins("[]"), "bad name": change(`"github"`, `"Git Hub"`),
		"name with a return": change(`"github"`, `"git\rhub"`), "unknown kind": change("api-key", "password"),
		"version 0": change(`"version":1`, `"version":0`), "huge version": change(`"version":1`, `"version":3000000000`),
		"unknown state": change(`"current"`, `"deleted"`), "short id": change(hex32, hex32[:31]),
		"long fingerprint": change("0a1f", "0a1f0"), "short nonce": change(b64(make([]byte, 12))+`","ciphertext":"`+b64(make([]byte, 48)), b64(make([]byte, 11))+`","ciphertext":"`+b64(make([]byte, 48))),
		"short data key": change(b64(make([]byte, 48)), b64(make([]byte, 47))), "empty secret": change(b64(make([]byte, 40)), b64(make([]byte, 16))),
		"huge secret": change(b64(make([]byte, 40)), b64(make([]byte, maxDocument+17))), "bad base64": change(b64(make([]byte, 40)), "!!!!"),
		"a path":             origins(`["https://api.github.com/x"]`),
		"a slash":            origins(`["https://api.github.com/"]`),
		"a user":             origins(`["https://a@api.github.com"]`),
		"a query":            origins(`["https://api.github.com?x=1"]`),
		"a fragment":         origins(`["https://api.github.com#x"]`),
		"no scheme":          origins(`["api.github.com"]`),
		"ftp":                origins(`["ftp://api.github.com"]`),
		"upper case host":    origins(`["https://API.github.com"]`),
		"trailing dot":       origins(`["https://api.github.com."]`),
		"a space":            origins(`["https://api.github.com "]`),
		"not ascii":          origins(`["https://apі.github.com"]`),
		"port 0":             origins(`["https://api.github.com:0"]`),
		"port too high":      origins(`["https://api.github.com:65536"]`),
		"bad ipv6":           origins(`["https://[::zz]"]`),
		"empty origin":       origins(`[""]`),
		"same origin twice":  origins(`["https://a.example","https://a.example"]`),
		"nine origins":       origins(`["https://a.example","https://b.example","https://c.example","https://d.example","https://e.example","https://f.example","https://g.example","https://h.example","https://i.example"]`),
		"not a prefix":       private(`["10.0.0.1"]`),
		"host bits":          private(`["10.0.0.1/8"]`),
		"everything":         private(`["0.0.0.0/0"]`),
		"everything six":     private(`["::/0"]`),
		"mapped":             private(`["::ffff:10.0.0.0/104"]`),
		"other spelling":     private(`["FD00::/8"]`),
		"same prefix twice":  private(`["10.0.0.0/8","10.0.0.0/8"]`),
		"nine prefixes":      private(`["10.0.0.0/8","10.1.0.0/16","10.2.0.0/16","10.3.0.0/16","10.4.0.0/16","10.5.0.0/16","10.6.0.0/16","10.7.0.0/16","10.8.0.0/16"]`),
		"signing key sent":   change("api-key", "signing-key"),
		"trailing":           good + "x",
		"too big":            good + strings.Repeat(" ", maxEntry),
		"private is missing": change(`"allow_private":[]`, `"allow_private":null`),
	}
	for name, text := range bad {
		if _, err := parseEntry([]byte(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, text := range map[string]string{
		"ipv6": origins(`["https://[fd00::1]:8443"]`), "port": origins(`["http://127.0.0.1:65535"]`),
		"private": private(`["10.0.0.0/8","fd00::/8"]`),
	} {
		if _, err := parseEntry([]byte(text)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestFileNames(t *testing.T) {
	id, v, ok := parseEntryName(entryName(hex32, 12))
	if !ok || id != hex32 || v != 12 {
		t.Fatal("round trip")
	}
	for _, name := range []string{hex32 + ".json", hex32 + ".0.json", hex32 + ".01.json", hex32 + ".2147483648.json",
		hex32 + ".1.json.bak", "x" + hex32 + ".1.json", strings.ToUpper(hex32) + ".1.json", ".DS_Store", ""} {
		if _, _, ok := parseEntryName(name); ok {
			t.Errorf("%q read as an entry", name)
		}
	}
	for _, n := range []int64{1, 7, maxVersion} {
		if got, ok := parseGenerationName(generationName(n)); !ok || got != n {
			t.Errorf("generation %d", n)
		}
	}
	for _, name := range []string{"entries", "entries.", "entries.0", "entries.01", "entries.-1", "entries.2147483648", "entries.1x", "Entries.1"} {
		if _, ok := parseGenerationName(name); ok {
			t.Errorf("%q read as a generation", name)
		}
	}
}

func FuzzHeader(f *testing.F) {
	for _, key := range goodKeys {
		f.Add([]byte(goodHeader(key)))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		h, err := parseHeader(data)
		if err != nil {
			return
		}
		if h.Generation < 1 || h.Key.Source == SourcePassphrase && h.Key.Iterations < minIterations {
			t.Errorf("accepted %q", data)
		}
		again, err := parseHeader(h.encode())
		if err != nil || *again != *h {
			t.Errorf("not stable: %v", err)
		}
	})
}

func FuzzEntry(f *testing.F) {
	f.Add([]byte(goodEntry()))
	f.Fuzz(func(t *testing.T, data []byte) {
		e, err := parseEntry(data)
		if err != nil {
			return
		}
		if e.Kind != KindSigningKey && len(e.Origins) == 0 {
			t.Errorf("a credential with nowhere to go: %q", data)
		}
		again, err := parseEntry(e.encode())
		if err != nil || fmt.Sprint(*again) != fmt.Sprint(*e) {
			t.Errorf("not stable: %v", err)
		}
	})
}

func FuzzFileNames(f *testing.F) {
	f.Add(entryName(hex32, 3))
	f.Add(generationName(9))
	f.Fuzz(func(t *testing.T, name string) {
		if id, v, ok := parseEntryName(name); ok && entryName(id, v) != name {
			t.Errorf("%q is read as %s %s", name, id, strconv.FormatInt(v, 10))
		}
		if n, ok := parseGenerationName(name); ok && generationName(n) != name {
			t.Errorf("%q is read as generation %d", name, n)
		}
	})
}
