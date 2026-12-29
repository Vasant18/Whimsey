package github

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// A body is refused if a reader of GitHub could see less than the approver did.
// The rules hold inside code too: telling code from text as GitHub does is where
// a hidden part would get through.
var (
	// Raw HTML, comments, declarations and autolinks all start this way.
	tag = regexp.MustCompile(`<[A-Za-z!/?]`)
	// "&#8203;" is read as letters and shown as nothing.
	entity   = regexp.MustCompile(`&(#[0-9]+|#[xX][0-9a-fA-F]+|[A-Za-z][A-Za-z0-9]*);`)
	footnote = regexp.MustCompile(`^\[\^[^\]\s\x00]+\]:`)
	// Math of braces, ~ ^ or _ alone draws nothing.
	blankMath = regexp.MustCompile(`\$[\s\p{Zs}>{}~^_\x60$]*\$`)
	// Link text that shows as this shows nothing: blank space, quote markers and
	// the marks of emphasis and strikethrough around it.
	unseen = regexp.MustCompile(`^([\s\p{Zs}>*_~]|\\\n)*$`)

	// An address that runs from "](" straight to ")" leaves no room for a title,
	// which a reader sees only by pointing at the link.
	address = regexp.MustCompile(`^[^\s\p{Zs}()<>\\]*\)`)

	// What may stand before the start of a block: quote and list markers.
	container = regexp.MustCompile(`^([ \t>]|[-+*][ \t]|[0-9]{1,9}[.)][ \t])*`)
	infoWord  = regexp.MustCompile(`^[A-Za-z0-9+#._-]{0,32}$`)
	delimiter = regexp.MustCompile(`^\|?[ \t]*:?-+:?[ \t]*(\|[ \t]*:?-+:?[ \t]*)*\|?[ \t]*$`)
	// In math these hide, move or comment out what follows.
	command = regexp.MustCompile(`[\\%]`)

	visibleEntities = []string{"&amp;", "&lt;", "&gt;", "&quot;", "&apos;"}
	// GitHub draws these, and their source is not shown.
	drawn = []string{"math", "mermaid", "geojson", "topojson", "stl"}
)

func checkMarkup(s string) error {
	switch {
	case tag.MatchString(s):
		return errors.New("a body holds no HTML, comment or <link>; write a space after a < that is not one")
	case images(s):
		return errors.New("a body holds no image")
	case emptyLinks(s):
		return errors.New("a body holds no link without text")
	case !bare(s):
		return errors.New("after ]( comes an address with no space, ( ) < > or \\ in it, then ): a link has no title")
	case slices.ContainsFunc(entity.FindAllString(s, -1), func(e string) bool { return !slices.Contains(visibleEntities, e) }):
		return errors.New("a body holds no character reference but &amp; &lt; &gt; &quot; &apos;")
	case math(s):
		return errors.New("a body holds no math with \\ or % in it, which also means two $ around one")
	}
	return blocks(s)
}

// images finds the only image that works in a body without a link definition.
func images(s string) bool {
	_, after, found := strings.Cut(s, "![")
	return found && strings.Contains(after, "](")
}

// emptyLinks reports a link whose text shows as nothing, so that only its
// address is left. Text that holds another bracket shows it.
func emptyLinks(s string) bool {
	open := -1
	for i := range len(s) {
		switch {
		case s[i] == '[':
			open = i
		case s[i] == ']' && open >= 0:
			if i+1 < len(s) && (s[i+1] == '(' || s[i+1] == '[') && unseen.MatchString(blankMath.ReplaceAllString(s[open+1:i], "")) {
				return true
			}
			open = -1
		}
	}
	return false
}

// bare reports whether every link is its text and its address alone.
func bare(s string) bool {
	for i, after := range strings.Split(s, "](") {
		if i > 0 && !address.MatchString(after) {
			return false
		}
	}
	return true
}

// blank is a line that ends a paragraph or a table. A space of another width
// does not.
func blank(line string) bool { return strings.Trim(line, " \t") == "" }

// math looks at each paragraph for a command or comment between two dollars.
func math(s string) bool {
	// A block between $$ may hold blank lines, so then nothing is set apart.
	whole := strings.Contains(s, "$$")
	var paragraph strings.Builder
	found := func() bool {
		p := paragraph.String()
		paragraph.Reset()
		first, last := strings.IndexByte(p, '$'), strings.LastIndexByte(p, '$')
		return first < last && command.MatchString(p[first:last])
	}
	for line := range strings.SplitSeq(s, "\n") {
		if blank(line) && !whole {
			if found() {
				return true
			}
			continue
		}
		paragraph.WriteString(line + "\n")
	}
	return found()
}

// blocks refuses link definitions, which are not shown at all, fences that say
// more than a language, and table rows with cells that are dropped.
func blocks(s string) error {
	columns := 0
	for at, rest := 0, s; ; {
		line, after, more := strings.Cut(rest, "\n")
		marks := container.FindString(line)
		text := line[len(marks):]
		if definition(rest[len(marks):]) {
			return errors.New("a body holds no link definition or footnote")
		}
		if !fence(text) {
			return errors.New("a code fence is followed by at most one word, the language, and not one that is drawn")
		}
		switch quoted := strings.TrimLeft(line, " \t>"); {
		case blank(quoted):
			columns = 0
		case columns > 0 && cells(quoted) > columns:
			return fmt.Errorf("line %d of the body has more cells than its table, and they would not be shown", at+1)
		}
		// The line under a table's header says how many columns it has.
		row := strings.TrimLeft(line, " \t>")
		if delimiter.MatchString(row) && strings.ContainsAny(row, "|:") && (columns == 0 || cells(row) < columns) {
			columns = cells(row)
		}
		if !more {
			return nil
		}
		at, rest = at+1, after
	}
}

// definition reports "[label]:" at the start of a block. A label may go over
// several lines.
func definition(s string) bool {
	// a footnote's label ends at the first ']', whatever else it holds
	if footnote.MatchString(s) {
		return true
	}
	if !strings.HasPrefix(s, "[") {
		return false
	}
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '[':
			return false
		case ']':
			return strings.HasPrefix(s[i+1:], ":")
		}
	}
	return false
}

// fence reports whether a line that may open a code block says only what is
// shown.
func fence(line string) bool {
	var mark byte
	if strings.HasPrefix(line, "```") {
		mark = '`'
	} else if strings.HasPrefix(line, "~~~") {
		mark = '~'
	} else {
		return true
	}
	info := strings.TrimLeft(line, string(mark))
	// With a backtick after it, three backticks are code within a line.
	if mark == '`' && strings.Contains(info, "`") {
		return true
	}
	info = strings.TrimSpace(info)
	return infoWord.MatchString(info) && !slices.ContainsFunc(drawn, func(d string) bool { return strings.EqualFold(d, info) })
}

// cells counts the cells of a table row: a pipe divides unless escaped.
func cells(row string) int {
	row = strings.Trim(row, " \t")
	n, slashes, trailing := 1, 0, false
	for i := range len(row) {
		divides := row[i] == '|' && slashes%2 == 0
		if divides && i > 0 {
			n++
		}
		trailing = divides && i == len(row)-1 && i > 0
		if row[i] == '\\' {
			slashes++
		} else {
			slashes = 0
		}
	}
	if trailing {
		n--
	}
	return n
}
