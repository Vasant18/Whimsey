package mint

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The answers of token endpoints are read here. They are hostile: every error
// text is written here and quotes nothing.

const (
	minToken = 8
	maxToken = 16 << 10
)

// grant is an access token and how long it says it lasts; 0 if it does not say.
type grant struct {
	access   []byte
	lifetime time.Duration
}

type object map[string]jsontext.Value

// parseObject reads one JSON object with no key twice. A key that differs from
// a known one only in case is refused, so that no reading of it is skipped.
func parseObject(data []byte, known ...string) (object, error) {
	var o object
	// The default options refuse duplicate keys and invalid UTF-8.
	if err := jsonv2.Unmarshal(data, &o); err != nil || o == nil {
		return nil, errors.New("not a JSON object with each key once")
	}
	for key := range o {
		if slices.ContainsFunc(known, func(k string) bool { return k != key && strings.EqualFold(k, key) }) {
			o.wipe()
			return nil, errors.New("a key is spelled another way")
		}
	}
	return o, nil
}

func (o object) wipe() {
	for _, v := range o {
		clear(v)
	}
}

// text reads a string. ok is false for a value of any other kind.
func (o object) text(key string) (value []byte, present, ok bool) {
	raw, present := o[key]
	if !present || raw.Kind() != '"' {
		return nil, present, false
	}
	value, err := jsontext.AppendUnquote(make([]byte, 0, len(raw)), raw)
	return value, true, err == nil
}

// token reads a string that can go in a header as it is.
func (o object) token(key string) ([]byte, error) {
	v, _, ok := o.text(key)
	if !ok || len(v) < minToken || len(v) > maxToken || slices.ContainsFunc(v, func(c byte) bool { return c <= ' ' || c > '~' }) {
		clear(v)
		return nil, errors.New(key + " is missing or is not a token")
	}
	return v, nil
}

func (o object) grant() (grant, error) {
	var g grant
	kind, _, ok := o.text("token_type")
	if !ok || !strings.EqualFold(string(kind), "bearer") {
		return g, errors.New("token_type is not bearer")
	}
	if raw, present := o["expires_in"]; present {
		seconds, err := strconv.ParseInt(string(raw), 10, 64)
		if err != nil || seconds <= 0 {
			return g, errors.New("expires_in is not a number of seconds")
		}
		g.lifetime = time.Duration(min(seconds, int64(maxHold/time.Second))) * time.Second
	}
	var err error
	g.access, err = o.token("access_token")
	return g, err
}

func parseGrant(data []byte) (grant, error) {
	o, err := parseObject(data, "access_token", "token_type", "expires_in")
	if err != nil {
		return grant{}, err
	}
	defer o.wipe()
	return o.grant()
}

// oauthError is the error code of a refusal, or "" if it cannot be read.
func oauthError(data []byte) string {
	o, err := parseObject(data, "error")
	if err != nil {
		return ""
	}
	defer o.wipe()
	code, _, ok := o.text("error")
	if !ok {
		return ""
	}
	return string(code)
}

// parseInstallation reads GitHub's answer and holds it to what was asked: one
// repository, and no permission beyond the ones named. An answer that does not
// say is not used.
func parseInstallation(data []byte, repo string, asked map[string]string) ([]byte, time.Time, error) {
	fail := func(what string) ([]byte, time.Time, error) { return nil, time.Time{}, errors.New(what) }
	o, err := parseObject(data, "token", "expires_at", "permissions", "repository_selection", "repositories")
	if err != nil {
		return fail(err.Error())
	}
	defer o.wipe()
	selection, _, ok := o.text("repository_selection")
	if !ok || string(selection) != "selected" {
		return fail("it is not for selected repositories")
	}
	var list []jsontext.Value
	if err := jsonv2.Unmarshal(o["repositories"], &list); err != nil || len(list) != 1 {
		return fail("it does not name one repository")
	}
	one, err := parseObject(list[0], "full_name")
	if err != nil {
		return fail(err.Error())
	}
	if name, _, ok := one.text("full_name"); !ok || !strings.EqualFold(string(name), repo) {
		return fail("it is for another repository")
	}
	granted, err := parseObject(o["permissions"])
	if err != nil || len(granted) == 0 {
		return fail("it does not say what it may do")
	}
	for name := range granted {
		level, _, ok := granted.text(name)
		most := asked[name]
		if name == "metadata" {
			most = "read" // GitHub adds it to every token
		}
		if !ok || most == "" || string(level) != most && (string(level) != "read" || most != "write") {
			return fail("it may do more than was asked")
		}
	}
	when, _, ok := o.text("expires_at")
	expires, err := time.Parse(time.RFC3339, string(when))
	if !ok || err != nil {
		return fail("it has no expiry")
	}
	value, err := o.token("token")
	if err != nil {
		return fail(err.Error())
	}
	return value, expires, nil
}
