package gmail

import (
	"encoding/base64"
	"strings"
	"unicode/utf8"
)

const (
	lineLength = 76
	// A subject no longer than this is written as it is, on one line.
	plainSubject = 67
	// Bytes of one encoded word, which keeps its line within lineLength.
	wordBytes = 39
)

// mail is one message as the effect has it. Every value was checked: none holds
// a line break but the body.
type letter struct {
	from          string
	to, cc, bcc   []string
	subject, body string
}

// raw is the message as the Gmail API takes it. The headers are the ones
// written here and no others; the text is plain and in base64, so that no line
// of it can be read as anything else.
func raw(m letter) string {
	var b strings.Builder
	header := func(name, value string) { b.WriteString(name + ": " + value + "\r\n") }
	header("From", m.from)
	for _, l := range []struct {
		name      string
		addresses []string
	}{{"To", m.to}, {"Cc", m.cc}, {"Bcc", m.bcc}} {
		if len(l.addresses) > 0 {
			header(l.name, strings.Join(l.addresses, ",\r\n "))
		}
	}
	header("Subject", encodeSubject(m.subject))
	header("MIME-Version", "1.0")
	header("Content-Type", "text/plain; charset=utf-8")
	header("Content-Transfer-Encoding", "base64")
	b.WriteString("\r\n")
	text := base64.StdEncoding.EncodeToString([]byte(strings.ReplaceAll(m.body, "\n", "\r\n")))
	for len(text) > lineLength {
		b.WriteString(text[:lineLength] + "\r\n")
		text = text[lineLength:]
	}
	b.WriteString(text + "\r\n")
	return base64.URLEncoding.EncodeToString([]byte(b.String()))
}

// encodeSubject writes a subject that is long or not ASCII as RFC 2047 encoded
// words, cut between characters.
func encodeSubject(s string) string {
	if len(s) <= plainSubject && !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r > '~' }) {
		return s
	}
	var words []string
	for len(s) > 0 {
		n := min(len(s), wordBytes)
		for n < len(s) && !utf8.RuneStart(s[n]) {
			n--
		}
		words = append(words, "=?utf-8?b?"+base64.StdEncoding.EncodeToString([]byte(s[:n]))+"?=")
		s = s[n:]
	}
	return strings.Join(words, "\r\n ")
}
