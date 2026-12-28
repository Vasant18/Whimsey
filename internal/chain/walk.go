//go:build unix

package chain

import (
	"bufio"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
)

// maxTail is how many records may be without a checkpoint. The writer signs
// before it would pass it, so more than this means checkpoints were removed.
const maxTail = 100

// lines reads whole lines. After the end it can be asked again, for a file that
// is still being written.
type lines struct {
	r     *bufio.Reader
	buf   []byte
	read  int64 // bytes of the whole lines returned
	whole bool
}

func newLines(r io.Reader) *lines { return &lines{r: bufio.NewReaderSize(r, 64<<10)} }

// next returns a line without its newline, good until the next call. ok is false
// at the present end.
func (l *lines) next() (line []byte, ok bool, err error) {
	if l.whole {
		l.buf, l.whole = l.buf[:0], false
	}
	for {
		chunk, err := l.r.ReadSlice('\n')
		l.buf = append(l.buf, chunk...)
		switch {
		case len(l.buf) > maxLine+1:
			return nil, false, fmt.Errorf("a line is over the limit of %d bytes", maxLine)
		case err == nil:
			l.whole, l.read = true, l.read+int64(len(l.buf))
			return l.buf[:len(l.buf)-1], true, nil
		case errors.Is(err, io.EOF):
			return nil, false, nil
		case !errors.Is(err, bufio.ErrBufferFull):
			return nil, false, err
		}
	}
}

// torn reports a last line with no newline.
func (l *lines) torn() bool { return !l.whole && len(l.buf) > 0 }

// epoch is a key and the first record it signs for.
type epoch struct {
	from int64
	key  ed25519.PublicKey
}

// Span is a run of records that nothing shows the broker wrote: they were not
// signed, and were on disk with no checkpoint when a server started, or still
// have none.
type Span struct {
	From, To int64
	// AfterClose is a run that follows a clean shutdown.
	AfterClose bool
}

// unsigned is a record that no checkpoint has been matched to yet.
type unsigned struct {
	hash       string
	signed     bool // carries its own signature
	named      bool // by a log.recovery record
	recovery   bool // is one
	afterClose bool // unsigned, and the last signed record before it was a log.close
}

// recovery is the body of a log.recovery record.
type recovery struct {
	From int64 `json:"from"`
	To   int64 `json:"to"`
}

// walker reads the records once, in order, matching each checkpoint as the
// record it signs goes by.
type walker struct {
	records, checkpoints *lines
	signedBytes          int64 // of checkpoints there were before the records were read

	epochs   []epoch
	seq      int64
	head     string
	open     []unsigned // the records after the last checkpoint matched
	exempt   int64      // log.recovery records among them, which do not count
	closedAt int64      // the last signed record, if it is a log.close
	unproven []Span
	versions map[string]int64 // of the credentials
	next     *Checkpoint      // read and not yet matched
	last     Checkpoint       // the last one matched
	count    int64

	anchorSeq  int64
	anchorHash string
	each       func(Record) error
}

func damaged(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrDamaged}, args...)...)
}

func (w *walker) keyAt(seq int64) ed25519.PublicKey {
	for i := len(w.epochs) - 1; ; i-- {
		if i == 0 || w.epochs[i].from <= seq {
			return w.epochs[i].key
		}
	}
}

func (w *walker) keys() []ed25519.PublicKey {
	var keys []ed25519.PublicKey
	for _, e := range w.epochs {
		keys = append(keys, e.key)
	}
	return keys
}

// changeKey takes a log.key record.
func (w *walker) changeKey(r Record) error {
	body, err := decode[keyChange]([]byte(r.Body))
	if err != nil {
		return err
	}
	old, next, err := body.check(r.Seq, r.Prev, r.TimeMs)
	if err != nil {
		return err
	}
	if !old.Equal(w.epochs[len(w.epochs)-1].key) {
		return errors.New("a key change from a key that was not in use")
	}
	if holdsKey(w.keys(), next) {
		return errors.New("a key change to a key already used")
	}
	w.epochs = append(w.epochs, epoch{r.Seq, next})
	return nil
}

func (w *walker) take(line []byte) (Record, error) {
	r, err := parseRecord(line)
	switch {
	case err != nil:
		return r, err
	case r.Seq != w.seq+1:
		return r, fmt.Errorf("it is numbered %d", r.Seq)
	case r.Prev != w.head:
		return r, errors.New("it does not follow the record before it")
	case r.Kind == KindLogKey:
		if err := w.changeKey(r); err != nil {
			return r, err
		}
	}
	record := unsigned{hash: r.Hash, signed: r.Sig != ""}
	switch {
	case record.signed && !r.signedBy(w.keyAt(r.Seq)):
		return r, errors.New("its signature is not by the key in use")
	case !record.signed:
		// A checkpoint past the close shows that a server has run since.
		record.afterClose = w.closedAt > 0 && w.closedAt >= w.last.Seq
	case r.Kind == KindLogClose:
		w.closedAt = r.Seq
	default:
		w.closedAt = 0
	}
	tree, err := bodyTree(r.Body)
	if err != nil {
		return r, err
	}
	name, version, ok, err := credential(r.Kind, tree)
	if err != nil {
		return r, err
	}
	if ok {
		apply(w.versions, r.Kind, name, version)
	}
	switch r.Kind {
	case KindLogClose:
		if r.Body != "{}" {
			return r, errors.New("a close record with something in it")
		}
	case KindLogRecovery:
		if err := w.name(r); err != nil {
			return r, err
		}
		record.recovery = true
		w.exempt++
	}
	w.open = append(w.open, record)
	w.seq, w.head = r.Seq, r.Hash
	if r.Seq == w.anchorSeq {
		w.anchorHash = r.Hash
	}
	return r, nil
}

// name takes a log.recovery record: the unsigned records in its range stay
// unproven whatever is signed after them.
func (w *walker) name(r Record) error {
	body, err := decode[recovery]([]byte(r.Body))
	if err != nil {
		return err
	}
	if body.From <= w.last.Seq || body.To < body.From || body.To > w.seq {
		return errors.New("a recovery record that names records it cannot")
	}
	for seq := body.From; seq <= body.To; seq++ {
		if record := &w.open[seq-w.last.Seq-1]; !record.signed && !record.named {
			record.named = true
			w.doubt(seq, record.afterClose)
		}
	}
	return nil
}

func (w *walker) doubt(seq int64, afterClose bool) {
	if n := len(w.unproven); n > 0 && w.unproven[n-1].To == seq-1 && w.unproven[n-1].AfterClose == afterClose {
		w.unproven[n-1].To = seq
		return
	}
	w.unproven = append(w.unproven, Span{seq, seq, afterClose})
}

// match takes every checkpoint of a record already read.
func (w *walker) match() error {
	for {
		if w.next == nil {
			line, ok, err := w.checkpoints.next()
			if err == nil && !ok {
				return nil
			}
			var c Checkpoint
			if err == nil {
				c, err = parseCheckpoint(line)
			}
			if err != nil {
				return damaged("checkpoint %d: %w", w.count+1, err)
			}
			w.next = &c
		}
		c := *w.next
		switch {
		case c.Seq <= w.last.Seq:
			return damaged("checkpoint %d: it signs record %d, at or before the one signed ahead of it", w.count+1, c.Seq)
		case c.Seq > w.seq:
			return nil
		}
		n := c.Seq - w.last.Seq
		var recoveries int64
		for _, record := range w.open[:n] {
			if record.recovery {
				recoveries++
			}
		}
		switch {
		case n-recoveries > maxTail:
			return damaged("checkpoint %d: it comes more than %d records after the one before", w.count+1, maxTail)
		case c.Head != w.open[n-1].hash:
			return damaged("record %d is not the one its checkpoint signs", c.Seq)
		case !c.signedBy(w.keyAt(c.Seq)):
			return damaged("checkpoint %d: it is not signed by the key in use at record %d", w.count+1, c.Seq)
		}
		w.open, w.exempt = w.open[n:], w.exempt-recoveries
		w.last, w.next, w.count = c, nil, w.count+1
	}
}

func (w *walker) walk() error {
	w.head, w.versions = zeroHash, map[string]int64{}
	for {
		line, ok, err := w.records.next()
		if err == nil && !ok {
			break
		}
		var r Record
		if err == nil {
			r, err = w.take(line)
		}
		if err != nil {
			return damaged("record %d: %w", w.seq+1, err)
		}
		if err := w.match(); err != nil {
			return err
		}
		if int64(len(w.open))-w.exempt > maxTail {
			return damaged("more than %d records after record %d have no checkpoint", maxTail, w.last.Seq)
		}
		if w.each != nil {
			if err := w.each(r); err != nil {
				return err
			}
		}
	}
	if w.seq == 0 {
		return damaged("there are no records")
	}
	if err := w.match(); err != nil {
		return err
	}
	// One written while the records were being read may be ahead of them.
	if w.next != nil && w.checkpoints.read <= w.signedBytes {
		return damaged("records are missing: a checkpoint signs record %d, and there are %d", w.next.Seq, w.seq)
	}
	if w.count == 0 {
		return damaged("no checkpoint signs any record")
	}
	return nil
}
