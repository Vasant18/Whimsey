//go:build unix

// Package statefs keeps Whimsey's files. Directories and files are private to
// the process's user, a link or a shared file is refused, and a write is either
// wholly there or not at all.
package statefs

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

var (
	// ErrNotPrivate is a link, a shared file or a file of the wrong kind.
	ErrNotPrivate = errors.New("not a private file of this user")
	ErrName       = errors.New("not a file name")
	ErrLocked     = errors.New("the data directory is in use by another process")
)

const (
	dirMode    = 0o700
	fileMode   = 0o600
	lockName   = "lock"
	tempPrefix = ".tmp-"
)

// Tests replace these: the running user, and the moment between looking at a
// name and opening it.
var (
	euid   = os.Geteuid
	looked = func() {}
)

// Dir is an open private directory. Names given to it are single file names, so
// nothing reaches outside it.
type Dir struct{ root *os.Root }

// Open opens an existing private directory.
func Open(path string) (*Dir, error) {
	// A trailing slash would follow a link at the last part.
	path = filepath.Clean(path)
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if err := private(before, fs.ModeDir); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	return opened(root, before)
}

// Create is Open, making the directory and its parents first. An existing
// directory is checked and never changed.
func Create(path string) (*Dir, error) {
	path = filepath.Clean(path)
	if err := os.MkdirAll(filepath.Dir(path), dirMode); err != nil {
		return nil, err
	}
	switch err := os.Mkdir(path, dirMode); {
	case err == nil:
		// The umask may have taken bits away.
		if err := os.Chmod(path, dirMode); err != nil {
			return nil, err
		}
		if err := syncPath(filepath.Dir(path)); err != nil {
			return nil, err
		}
	case !errors.Is(err, fs.ErrExist):
		return nil, err
	}
	return Open(path)
}

// opened checks that the directory now held is the one that was looked at.
func opened(root *os.Root, before fs.FileInfo) (*Dir, error) {
	after, err := root.Stat(".")
	if err == nil && !os.SameFile(before, after) {
		err = ErrNotPrivate
	}
	if err != nil {
		root.Close()
		return nil, err
	}
	return &Dir{root}, nil
}

func private(info fs.FileInfo, kind fs.FileMode) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	switch {
	case !ok || info.Mode().Type() != kind:
		return ErrNotPrivate
	case info.Mode()&0o077 != 0 || kind == 0 && info.Mode()&(fs.ModeSetuid|fs.ModeSetgid) != 0:
		return fmt.Errorf("others have access: %w", ErrNotPrivate)
	case int(st.Uid) != euid():
		return fmt.Errorf("owned by another user: %w", ErrNotPrivate)
	case kind == 0 && st.Nlink > 1:
		return fmt.Errorf("has a second name: %w", ErrNotPrivate)
	}
	return nil
}

func checkName(name string) error {
	if name == "" || len(name) > 200 || name[0] == '.' || strings.ContainsAny(name, "/\x00") {
		return ErrName
	}
	return nil
}

func (d *Dir) Close() error { return d.root.Close() }

// Sub opens a directory inside this one, making it if needed.
func (d *Dir) Sub(name string) (*Dir, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	switch err := d.root.Mkdir(name, dirMode); {
	case err == nil:
		if err := d.root.Chmod(name, dirMode); err != nil {
			return nil, err
		}
		if err := d.sync(); err != nil {
			return nil, err
		}
	case !errors.Is(err, fs.ErrExist):
		return nil, err
	}
	before, err := d.root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if err := private(before, fs.ModeDir); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	looked()
	root, err := d.root.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	return opened(root, before)
}

// open opens a regular private file, never following a link and never waiting
// on a pipe. With O_CREATE it makes the file if it is absent.
func (d *Dir) open(name string, flag int) (*os.File, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	before, err := d.root.Lstat(name)
	created := errors.Is(err, fs.ErrNotExist) && flag&os.O_CREATE != 0
	how := flag | syscall.O_NONBLOCK
	switch {
	case created:
		how |= os.O_EXCL
	case err != nil:
		return nil, err
	default:
		if err := private(before, 0); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		how &^= os.O_CREATE
	}
	looked()
	f, err := d.root.OpenFile(name, how, fileMode)
	if created && errors.Is(err, fs.ErrExist) {
		return d.open(name, flag) // another caller made it first
	}
	if err != nil {
		return nil, err
	}
	// The file may have been swapped since it was looked at.
	after, err := f.Stat()
	if err == nil && created {
		if err = f.Chmod(fileMode); err == nil {
			err = d.sync()
		}
	} else if err == nil {
		if err = private(after, 0); err == nil && !os.SameFile(before, after) {
			err = ErrNotPrivate
		}
	}
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return f, nil
}

// OpenRead opens a file for reading.
func (d *Dir) OpenRead(name string) (*os.File, error) { return d.open(name, os.O_RDONLY) }

// ReadFile reads a whole file of at most maxBytes.
func (d *Dir) ReadFile(name string, maxBytes int) ([]byte, error) {
	f, err := d.OpenRead(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(maxBytes)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxBytes {
		return nil, fmt.Errorf("%s: %d bytes, over the limit of %d", name, max(info.Size(), int64(len(data))), maxBytes)
	}
	return data, nil
}

// WriteFile replaces a file: temporary file, fsync, rename, directory fsync.
func (d *Dir) WriteFile(name string, data []byte) (err error) {
	if err := checkName(name); err != nil {
		return err
	}
	switch info, err := d.root.Lstat(name); {
	case err == nil:
		if err := private(info, 0); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	case !errors.Is(err, fs.ErrNotExist):
		return err
	}
	var random [8]byte
	rand.Read(random[:]) // never fails: crypto/rand panics instead
	temp := fmt.Sprintf("%s%x", tempPrefix, random)
	f, err := d.root.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, fileMode)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			f.Close()
			d.root.Remove(temp)
		}
	}()
	if err := f.Chmod(fileMode); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := d.root.Rename(temp, name); err != nil {
		return err
	}
	return d.sync()
}

// Remove deletes a file.
func (d *Dir) Remove(name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	if err := d.root.Remove(name); err != nil {
		return err
	}
	return d.sync()
}

func (d *Dir) entries() ([]string, error) {
	f, err := d.root.Open(".")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	names, err := f.Readdirnames(-1)
	slices.Sort(names)
	return names, err
}

// Names lists everything in the directory except leftover temporary files.
// What does not belong there is listed too, so that opening it fails loudly
// instead of being passed over.
func (d *Dir) Names() ([]string, error) {
	names, err := d.entries()
	return slices.DeleteFunc(names, func(n string) bool {
		return strings.HasPrefix(n, tempPrefix)
	}), err
}

// RemoveTemporary deletes what an interrupted write left behind. Call it only
// while holding the lock.
func (d *Dir) RemoveTemporary() (int, error) {
	names, err := d.entries()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, name := range names {
		if strings.HasPrefix(name, tempPrefix) {
			if err := d.root.Remove(name); err != nil {
				return n, err
			}
			n++
		}
	}
	return n, d.sync()
}

func (d *Dir) sync() error {
	f, err := d.root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}

func syncPath(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}

// Log is a file that only grows, except to cut a torn tail.
type Log struct{ f *os.File }

// Append opens a log, making it if needed.
func (d *Dir) Append(name string) (*Log, error) {
	f, err := d.open(name, os.O_WRONLY|os.O_APPEND|os.O_CREATE)
	if err != nil {
		return nil, err
	}
	return &Log{f}, nil
}

// Append writes data and returns only when it is on disk.
func (l *Log) Append(data []byte) error {
	if _, err := l.f.Write(data); err != nil {
		return err
	}
	return l.f.Sync()
}

// Truncate cuts the log back to size.
func (l *Log) Truncate(size int64) error {
	info, err := l.f.Stat()
	if err != nil {
		return err
	}
	if size < 0 || size > info.Size() {
		return fmt.Errorf("cannot cut a log of %d bytes to %d", info.Size(), size)
	}
	if err := l.f.Truncate(size); err != nil {
		return err
	}
	return l.f.Sync()
}

func (l *Log) Close() error { return l.f.Close() }

// Lock allows one process per data directory. It ends when closed or when the
// process does.
type Lock struct{ f *os.File }

// Lock takes the directory's lock without waiting.
func (d *Dir) Lock() (*Lock, error) {
	f, err := d.open(lockName, os.O_RDWR|os.O_CREATE)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrLocked
		}
		return nil, err
	}
	return &Lock{f}, nil
}

func (l *Lock) Close() error { return l.f.Close() }
