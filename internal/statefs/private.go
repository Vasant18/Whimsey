//go:build unix

package statefs

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

var (
	// ErrLink is a path whose last part is a link.
	ErrLink = errors.New("a link, not a file")
	// ErrNotRegular is a directory, a pipe, a device or a socket.
	ErrNotRegular = errors.New("not a regular file")
	// ErrTooBig is a file longer than the room given for it.
	ErrTooBig = errors.New("longer than it may be")
)

// ReadPrivateFileInto reads a whole file into dst and returns how many bytes it
// held. The file is a regular file of this user, with no access for anyone else
// and no second name; its last part is not a link. A file longer than dst is
// refused. Nothing is allocated for the content, so the caller decides where it
// sits.
func ReadPrivateFileInto(path string, dst []byte) (int, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return 0, err
	}
	switch {
	case before.Mode()&os.ModeSymlink != 0:
		return 0, fmt.Errorf("%s: %w", path, ErrLink)
	case !before.Mode().IsRegular():
		return 0, fmt.Errorf("%s: %w", path, ErrNotRegular)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if !os.SameFile(before, after) {
		return 0, fmt.Errorf("%s: %w", path, ErrNotPrivate)
	}
	if err := private(after, 0); err != nil {
		return 0, fmt.Errorf("%s: %w", path, err)
	}
	n, err := io.ReadFull(f, dst)
	switch {
	case err == nil:
		// The buffer is full: one more byte means the file is longer.
		var extra [1]byte
		if m, _ := f.Read(extra[:]); m > 0 {
			return 0, fmt.Errorf("%s: %w", path, ErrTooBig)
		}
		return n, nil
	case errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF):
		return n, nil
	}
	return 0, err
}

// WritePrivateNew makes a new file of mode 0600 and writes data to it, making
// its directory, mode 0700, if it is absent. It never replaces a file or follows
// a link at the path: an existing one is an error that satisfies os.ErrExist.
func WritePrivateNew(path string, data []byte) error {
	path = filepath.Clean(path)
	if err := os.MkdirAll(filepath.Dir(path), dirMode); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, fileMode)
	if err != nil {
		return err
	}
	if err := f.Chmod(fileMode); err == nil {
		_, err = f.Write(data)
		if err == nil {
			err = f.Sync()
		}
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(path)
		return err
	}
	return syncPath(filepath.Dir(path))
}
