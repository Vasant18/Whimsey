//go:build unix

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"unicode/utf8"

	"github.com/Vasant18/whimsey/internal/sys"
	"github.com/Vasant18/whimsey/internal/vault"
)

const maxSecret = 64 << 10

var errInterrupted = errors.New("interrupted")

// readLine reads one line a byte at a time, so that no more of a secret is left
// in a buffer.
func readLine(f *os.File) ([]byte, error) {
	line := make([]byte, 0, maxSecret)
	var b [1]byte
	for {
		n, err := f.Read(b[:])
		if n == 1 {
			if b[0] == '\n' {
				return bytes.TrimSuffix(line, []byte{'\r'}), nil
			}
			if len(line) == maxSecret {
				return nil, errors.New("the line is too long")
			}
			line = append(line, b[0])
		}
		if errors.Is(err, io.EOF) && len(line) > 0 {
			return line, nil
		}
		if err != nil {
			return nil, errors.New("nothing was read")
		}
	}
}

// ask reads a line a person types, without showing it.
func (c *cli) ask(prompt string) ([]byte, error) {
	// Caught before echo goes off, so that no stop leaves the terminal silent.
	ctx, stop := until(c.ctx)
	defer stop()
	restore, _ := sys.HideEcho(c.stdin.Fd())
	defer restore()
	fmt.Fprintf(c.err, "%s: ", prompt)
	defer fmt.Fprintln(c.err)
	type read struct {
		line []byte
		err  error
	}
	done := make(chan read, 1)
	go func() {
		line, err := readLine(c.stdin)
		done <- read{line, err}
	}()
	select {
	case r := <-done:
		return r.line, r.err
	case <-ctx.Done():
		return nil, errInterrupted
	}
}

// secretLine is a passphrase or a share, typed or piped.
func (c *cli) secretLine(prompt string) ([]byte, error) {
	if sys.IsTerminal(c.stdin.Fd()) {
		return c.ask(prompt)
	}
	return readLine(c.stdin)
}

// secretValue is a secret from a file or from standard input, never from an
// argument. The newline an editor or echo adds is not part of it.
func (c *cli) secretValue(file, prompt string) ([]byte, error) {
	var data []byte
	var err error
	switch {
	case file != "":
		data, err = readBounded(file)
	case sys.IsTerminal(c.stdin.Fd()):
		data, err = c.ask(prompt)
	default:
		data, err = io.ReadAll(io.LimitReader(c.stdin, maxSecret+1))
	}
	if err != nil {
		return nil, err
	}
	if len(data) > maxSecret {
		return nil, fmt.Errorf("the secret is over %d bytes", maxSecret)
	}
	return bytes.TrimRight(data, "\r\n"), nil
}

func readBounded(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxSecret+1))
}

// quoted writes {"key":"value"} without making a string of the value.
func quoted(key string, value []byte) ([]byte, error) {
	if !utf8.Valid(value) {
		return nil, errors.New("the secret is not text")
	}
	out := append(make([]byte, 0, 2*len(value)+len(key)+8), '{', '"')
	out = append(append(out, key...), '"', ':', '"')
	for _, b := range value {
		switch {
		case b == '"' || b == '\\':
			out = append(out, '\\', b)
		case b == '\n':
			out = append(out, '\\', 'n')
		case b == '\r':
			out = append(out, '\\', 'r')
		case b == '\t':
			out = append(out, '\\', 't')
		case b < 0x20:
			return nil, errors.New("the secret holds a control character")
		default:
			out = append(out, b)
		}
	}
	return append(out, '"', '}'), nil
}

// document is the sealed form of what was read, by kind.
func document(kind vault.Kind, secret []byte) ([]byte, error) {
	switch kind {
	case vault.KindAPIKey:
		return quoted("value", secret)
	case vault.KindAppKey:
		return quoted("pem", append(bytes.Clone(secret), '\n'))
	case vault.KindOAuthClient:
		// The document itself: client_id, client_secret, token_url, scopes.
		return bytes.Clone(secret), nil
	case vault.KindAWSAccessKey:
		// The document itself: access_key_id and secret_access_key.
		return bytes.Clone(secret), nil
	}
	return nil, errors.New("the kind is api-key, app-key, oauth-client or aws-access-key")
}

// newPassphrase reads a passphrase being chosen, twice from a person.
func (c *cli) newPassphrase() ([]byte, error) {
	first, err := c.secretLine("New passphrase")
	if err != nil || !sys.IsTerminal(c.stdin.Fd()) {
		return first, err
	}
	second, err := c.ask("The same again")
	if err != nil {
		return nil, err
	}
	defer clear(second)
	if !bytes.Equal(first, second) {
		clear(first)
		return nil, errors.New("the two are not the same")
	}
	return first, nil
}
