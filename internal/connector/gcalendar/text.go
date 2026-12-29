package gcalendar

import (
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/Vasant18/whimsey/internal/connector"
)

// Google Calendar may read a description as HTML, so text that HTML would show
// as something else is refused: a tag, a comment or a character reference,
// those that need no ";" included.
var markup = regexp.MustCompile(`<[A-Za-z!/?]|&(#|[A-Za-z][A-Za-z0-9]*;|(AElig|AMP|Aacute|Acirc|Agrave|Aring|Atilde|Auml|COPY|Ccedil|` +
	`ETH|Eacute|Ecirc|Egrave|Euml|GT|Iacute|Icirc|Igrave|Iuml|LT|Ntilde|Oacute|Ocirc|Ograve|Oslash|Otilde|Ouml|QUOT|REG|THORN|` +
	`Uacute|Ucirc|Ugrave|Uuml|Yacute|aacute|acirc|acute|aelig|agrave|amp|aring|atilde|auml|brvbar|ccedil|cedil|cent|copy|curren|` +
	`deg|divide|eacute|ecirc|egrave|eth|euml|frac12|frac14|frac34|gt|iacute|icirc|iexcl|igrave|iquest|iuml|laquo|lt|macr|micro|` +
	`middot|nbsp|not|ntilde|oacute|ocirc|ograve|ordf|ordm|oslash|otilde|ouml|para|plusmn|pound|quot|raquo|reg|sect|shy|sup1|` +
	`sup2|sup3|szlig|thorn|times|uacute|ucirc|ugrave|uml|uuml|yacute|yen|yuml))`)

var errMarkup = errors.New(`text holds HTML, which a calendar would not show as written; write "<" and "&" with a space after them`)

// plain checks text that may run over lines, and line text of one line.
func plain(s string) error {
	if err := connector.CheckText(s); err != nil {
		return err
	}
	if markup.MatchString(s) {
		return errMarkup
	}
	return nil
}

func line(s string) error {
	if err := connector.CheckLine(s); err != nil {
		return err
	}
	return plain(s)
}

func title(s string) error {
	if s == "" || strings.TrimSpace(s) != s {
		return errors.New("the title is empty, or has space at an end")
	}
	// It becomes the subject of the invitation's mail.
	if strings.Contains(s, "=?") {
		return errors.New(`the title cannot hold "=?", which mail programs decode`)
	}
	return line(s)
}

var (
	dateTime = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(Z|[+-](0[0-9]|1[0-4]):[0-5][0-9])$`)
	date     = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
)

// moment reads a date, or a time of day with its offset from UTC.
func moment(s string) (at time.Time, allDay, ok bool) {
	layout := time.RFC3339
	switch {
	case date.MatchString(s):
		layout, allDay = time.DateOnly, true
	case !dateTime.MatchString(s):
		return time.Time{}, false, false
	}
	at, err := time.Parse(layout, s)
	return at, allDay, err == nil
}
