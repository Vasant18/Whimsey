//go:build unix

package chain

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func testKey(fill byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{fill}, ed25519.SeedSize))
}

func public(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }

func goodRecord() Record {
	r := Record{Seq: 1, Prev: zeroHash, TimeMs: 1_700_000_000_000, Kind: KindVaultInit, Body: `{"source":"keyfile"}`}
	r.Hash = r.sum()
	return r
}

func goodCheckpoint() Checkpoint {
	return newCheckpoint(1, goodRecord().Hash, 1_700_000_000_001, public(testKey(1)),
		ed25519.Sign(testKey(1), checkpointMessage(1, goodRecord().Hash, 1_700_000_000_001)))
}

// The hash is written out here as formats.md gives it, so the code cannot
// change it without a test noticing.
func TestRecordHashAsDocumented(t *testing.T) {
	r := goodRecord()
	want := hashHex([]byte("whimsey record v1\x001\n" + zeroHash + "\n1700000000000\nvault.init\n" + `{"source":"keyfile"}`))
	if r.Hash != want {
		t.Fatalf("hash %s, documented %s", r.Hash, want)
	}
	message := checkpointMessage(7, r.Hash, 5)
	if string(message) != "whimsey checkpoint v1\x007\n"+r.Hash+"\n5" {
		t.Fatalf("checkpoint message %q", message)
	}
}

func TestRecordLineHasOneReading(t *testing.T) {
	r := goodRecord()
	line := r.encode()
	got, err := parseRecord(line)
	must(t, err)
	if got != r {
		t.Fatalf("got %+v", got)
	}
	s := string(line)
	for name, bad := range map[string]string{
		"empty":          "",
		"not an object":  `[]`,
		"space":          " " + s,
		"trailing space": s + " ",
		"carriage":       s + "\r",
		"unknown key":    strings.Replace(s, `{`, `{"x":1,`, 1),
		"missing body":   strings.Replace(s, `"body":"{\"source\":\"keyfile\"}",`, "", 1),
		"missing kind":   strings.Replace(s, `"kind":"vault.init",`, "", 1),
		"repeated key":   strings.Replace(s, `{`, `{"seq":1,`, 1),
		"case variant":   strings.Replace(s, `"seq"`, `"Seq"`, 1),
		"null":           strings.Replace(s, `"seq":1`, `"seq":null`, 1),
		"fraction":       strings.Replace(s, `"seq":1`, `"seq":1.0`, 1),
		"reordered":      `{"prev":"` + r.Prev + `",` + strings.Replace(s[1:], `"prev":"`+r.Prev+`",`, "", 1),
		"other escape":   strings.Replace(s, `vault.init`, `vault\u002einit`, 1),
		"two values":     s + s,
		"missing sig":    strings.Replace(s, `,"sig":""`, "", 1),
		"short sig":      strings.Replace(s, `"sig":""`, `"sig":"AAAA"`, 1),
		"too long":       `{"body":"` + strings.Repeat("a", maxLine) + `"}`,
	} {
		if _, err := parseRecord([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, change := range map[string]func(*Record){
		"seq zero":             func(r *Record) { r.Seq = 0 },
		"seq negative":         func(r *Record) { r.Seq = -1 },
		"short prev":           func(r *Record) { r.Prev = "00" },
		"capital prev":         func(r *Record) { r.Prev = strings.Repeat("A", 64) },
		"kind not listed":      func(r *Record) { r.Kind = "call.other" },
		"empty kind":           func(r *Record) { r.Kind = "" },
		"empty body":           func(r *Record) { r.Body = "" },
		"body not an object":   func(r *Record) { r.Body = `[]` },
		"body null":            func(r *Record) { r.Body = `null` },
		"body not canonical":   func(r *Record) { r.Body = `{ "source":"keyfile"}` },
		"body keys unsorted":   func(r *Record) { r.Body = `{"b":1,"a":1}` },
		"body repeats a key":   func(r *Record) { r.Body = `{"a":1,"a":1}` },
		"body with a fraction": func(r *Record) { r.Body = `{"a":1.5}` },
		"body too large":       func(r *Record) { r.Body = `{"a":"` + strings.Repeat("a", maxBody) + `"}` },
		"wrong hash":           func(r *Record) { r.Hash = zeroHash },
		"an unsigned cred":     func(r *Record) { r.Kind = KindCredRevoke },
		"an unsigned close":    func(r *Record) { r.Kind, r.Body = KindLogClose, "{}" },
	} {
		r := goodRecord()
		change(&r)
		if name != "wrong hash" {
			r.Hash = r.sum()
		}
		if _, err := parseRecord(r.encode()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCheckpointLineHasOneReading(t *testing.T) {
	c := goodCheckpoint()
	line := c.encode()
	got, err := parseCheckpoint(line)
	must(t, err)
	if got != c || !c.signedBy(public(testKey(1))) {
		t.Fatalf("got %+v", got)
	}
	s := string(line)
	for name, bad := range map[string]string{
		"empty":       "",
		"space":       s + " ",
		"unknown key": strings.Replace(s, `{`, `{"x":1,`, 1),
		"missing kid": strings.Replace(s, `"kid":"`+c.Kid+`",`, "", 1),
		"other major": strings.Replace(s, "whimsey.checkpoint/1", "whimsey.checkpoint/2", 1),
		"no schema":   strings.Replace(s, `"schema":"whimsey.checkpoint/1",`, "", 1),
		"seq zero":    strings.Replace(s, `"seq":1`, `"seq":0`, 1),
		"short head":  strings.Replace(s, c.Head, c.Head[:62], 1),
		"short kid":   strings.Replace(s, c.Kid, c.Kid[:14], 1),
		"padded sig":  strings.Replace(s, c.Signature, c.Signature+"==", 1),
		"short sig":   strings.Replace(s, c.Signature, c.Signature[:84], 1),
		// A base64 reader skips line breaks, so the text itself is compared.
		"broken sig":      strings.Replace(s, c.Signature, c.Signature[:40]+`\n`+c.Signature[40:], 1),
		"spare bits":      strings.Replace(s, c.Signature, c.Signature[:85]+otherTail(c.Signature[85]), 1),
		"record instead":  string(goodRecord().encode()),
		"two checkpoints": s + s,
	} {
		if _, err := parseCheckpoint([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, change := range map[string]func(*Checkpoint){
		"seq": func(c *Checkpoint) { c.Seq++ }, "head": func(c *Checkpoint) { c.Head = zeroHash },
		"time": func(c *Checkpoint) { c.TimeMs++ }, "kid": func(c *Checkpoint) { c.Kid = keyID(public(testKey(2))) },
		"signature": func(c *Checkpoint) { c.Signature = encodeKey(make([]byte, 64)) },
	} {
		changed := c
		change(&changed)
		if changed.signedBy(public(testKey(1))) {
			t.Errorf("%s: still signed", name)
		}
	}
	if c.signedBy(public(testKey(2))) || c.signedBy(nil) {
		t.Error("signed by another key")
	}
}

// otherTail is another last character that decodes to the same bytes.
func otherTail(last byte) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	return string(alphabet[strings.IndexByte(alphabet, last)^1])
}

func TestKeyText(t *testing.T) {
	key := public(testKey(1))
	text := FormatPublicKey(key)
	for _, good := range []string{text, text + "\n"} {
		got, err := ParsePublicKey(good)
		if err != nil || !got.Equal(key) {
			t.Errorf("%q: %v", good, err)
		}
	}
	for _, bad := range []string{"", "\n", text[:42], text + "A", text + "=", " " + text, text + "\r\n", text + "\n\n",
		text[:20] + "\n" + text[20:]} {
		if _, err := ParsePublicKey(bad); err == nil {
			t.Errorf("%q: accepted", bad)
		}
	}
}

func TestKeysFileHasOneReading(t *testing.T) {
	keys := []ed25519.PublicKey{public(testKey(1)), public(testKey(2))}
	data := encodeKeys(keys)
	got, err := parseKeys(data)
	must(t, err)
	if len(got) != 2 || !got[0].Equal(keys[0]) || !got[1].Equal(keys[1]) {
		t.Fatal("not read back")
	}
	s := string(data)
	for name, bad := range map[string]string{
		"empty":       "",
		"no keys":     `{"schema":"whimsey.keys/1","keys":[]}`,
		"keys absent": `{"schema":"whimsey.keys/1"}`,
		"other major": strings.Replace(s, "whimsey.keys/1", "whimsey.keys/2", 1),
		"wrong kid":   strings.Replace(s, keyID(keys[0]), keyID(keys[1]), 1),
		"newline":     s + "\n",
		"unknown key": strings.Replace(s, `{`, `{"x":1,`, 1),
		"repeated":    string(encodeKeys([]ed25519.PublicKey{keys[0], keys[0]})),
	} {
		if _, err := parseKeys([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The schemas are the contract: the kinds and the field names match them.
func TestFormatsMatchTheSchemas(t *testing.T) {
	type schema struct {
		Required   []string
		Properties map[string]struct{ Enum []string }
	}
	for file, value := range map[string]any{"record": Record{}, "checkpoint": Checkpoint{}, "keys": keysFile{}} {
		data, err := os.ReadFile("../../docs/architecture/formats/" + file + ".schema.json")
		must(t, err)
		var s schema
		must(t, json.Unmarshal(data, &s))
		var fields, listed []string
		for f := range reflect.TypeOf(value).Fields() {
			fields = append(fields, f.Tag.Get("json"))
		}
		for name := range s.Properties {
			listed = append(listed, name)
		}
		slices.Sort(fields)
		slices.Sort(listed)
		slices.Sort(s.Required)
		if !slices.Equal(fields, listed) || !slices.Equal(fields, s.Required) {
			t.Errorf("%s: fields %v, schema %v, required %v", file, fields, listed, s.Required)
		}
		if file == "record" {
			var known []string
			for k := range kinds {
				known = append(known, string(k))
			}
			enum := slices.Clone(s.Properties["kind"].Enum)
			slices.Sort(known)
			slices.Sort(enum)
			if !slices.Equal(known, enum) {
				t.Errorf("kinds %v, schema %v", known, enum)
			}
		}
	}
}

func FuzzRecordLine(f *testing.F) {
	f.Add(goodRecord().encode())
	f.Add([]byte(`{"seq":1,"prev":"","time_ms":0,"kind":"log.key","body":"{}","hash":""}`))
	f.Fuzz(func(t *testing.T, line []byte) {
		r, err := parseRecord(line)
		if err != nil {
			return
		}
		if !bytes.Equal(r.encode(), line) || r.Hash != r.sum() || !kinds[r.Kind] || r.Seq < 1 {
			t.Fatalf("accepted %q", line)
		}
	})
}

func FuzzCheckpointLine(f *testing.F) {
	f.Add(goodCheckpoint().encode())
	f.Fuzz(func(t *testing.T, line []byte) {
		c, err := parseCheckpoint(line)
		if err != nil {
			return
		}
		if !bytes.Equal(c.encode(), line) || c.Seq < 1 {
			t.Fatalf("accepted %q", line)
		}
		c.signedBy(public(testKey(1)))
	})
}

func FuzzKeysFile(f *testing.F) {
	f.Add(encodeKeys([]ed25519.PublicKey{public(testKey(1))}))
	f.Fuzz(func(t *testing.T, data []byte) {
		if keys, err := parseKeys(data); err == nil && (len(keys) == 0 || !bytes.Equal(encodeKeys(keys), data)) {
			t.Fatalf("accepted %q", data)
		}
	})
}
