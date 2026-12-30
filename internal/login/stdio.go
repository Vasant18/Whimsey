//go:build unix

package login

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"

	"github.com/Vasant18/whimsey/internal/model"
	"github.com/Vasant18/whimsey/internal/safeout"
)

// Stdio serves standard input and output: one JSON-RPC message a line in, one
// answer a line out. It opens no port. It ends when input closes or ctx ends.
func (h *Helper) Stdio(ctx context.Context, in io.Reader, out io.Writer) error {
	if err := h.begin("stdio", ""); err != nil {
		return exit(ExitFailed, errors.New("the journal cannot be written"))
	}
	lines := make(chan []byte)
	reading := make(chan struct{})
	go func() {
		defer close(lines)
		r := bufio.NewReaderSize(in, 64<<10)
		for {
			line, err := readLine(r)
			if line != nil {
				select {
				case lines <- line:
				case <-reading:
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()

	var written sync.Mutex
	write := func(line []byte) {
		written.Lock()
		defer written.Unlock()
		out.Write(append(line, '\n'))
	}
	var wg sync.WaitGroup
	// Lines are read only as fast as they are answered, so a client that sends
	// and does not read cannot make the helper hold them all.
	pending := make(chan struct{}, 2*maxRequests)
	reason := "stdin_closed"
loop:
	for {
		select {
		case line, ok := <-lines:
			if !ok {
				break loop
			}
			if len(line) == 0 {
				continue
			}
			select {
			case pending <- struct{}{}:
			case <-ctx.Done():
				reason = "signal"
				break loop
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-pending }()
				h.line(ctx, line, write)
			}()
		case <-ctx.Done():
			reason = "signal"
			break loop
		}
	}
	close(reading)
	wg.Wait()
	h.end(reason)
	return nil
}

var tooLong = []byte(nil)

// readLine reads one line of at most MaxBody bytes, without its line break. A
// line that is longer is read to its end and answered as too large; the empty
// non-nil slice stands for it. A line with no content is returned as an empty
// slice, and the end of input as nil with an error.
func readLine(r *bufio.Reader) ([]byte, error) {
	var line []byte
	over := false
	for {
		part, err := r.ReadSlice('\n')
		if !over {
			if len(line)+len(part) > MaxBody+2 {
				over = true
				line = nil
			} else {
				line = append(line, part...)
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil && len(line) == 0 && !over {
			return nil, err
		}
		line = bytes.TrimSuffix(line, []byte("\n"))
		line = bytes.TrimSuffix(line, []byte("\r"))
		over = over || len(line) > MaxBody
		if over {
			return tooLargeLine, err
		}
		if line == nil {
			line = []byte{}
		}
		return line, err
	}
}

// tooLargeLine is what readLine returns for a line over the limit.
var tooLargeLine = []byte("\x00too large")

func (h *Helper) line(ctx context.Context, line []byte, write func([]byte)) {
	if bytes.Equal(line, tooLargeLine) {
		h.journal.refuse("too_large")
		write(rpcFailure(nil, &model.Error{Code: model.CodeTooLarge, Message: "a line is over 262144 bytes"}))
		return
	}
	msg := readMessage(line)
	fail := func(e *model.Error) { write(rpcFailure(msg.id, e)) }
	release, ok := h.take(h.slots)
	if !ok {
		h.journal.refuse("busy")
		fail(&model.Error{Code: model.CodeBusy, Message: "too many requests at once", RetryAfterS: 1})
		return
	}
	defer release()
	if msg.long {
		longRelease, ok := h.take(h.longs)
		if !ok {
			h.journal.refuse("busy")
			fail(&model.Error{Code: model.CodeBusy, Message: "too many long waits at once", RetryAfterS: 1})
			return
		}
		defer longRelease()
	}
	resp, err := h.forward(ctx, line, msg.headers(), msg.wait)
	if err != nil {
		fail(err)
		return
	}
	if len(resp.Body) == 0 {
		// A notification has no answer; a request that got none is an error.
		if msg.hasID {
			fail(&model.Error{Code: model.CodeUpstreamError, Message: "Whimsey answered with no body"})
		}
		return
	}
	var one bytes.Buffer
	if json.Compact(&one, resp.Body) != nil {
		fail(&model.Error{Code: model.CodeUpstreamError, Message: "Whimsey's answer is not one JSON value"})
		return
	}
	write(safeout.JSON(one.Bytes()))
}
