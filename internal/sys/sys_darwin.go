package sys

import (
	"errors"
	"syscall"
	"unsafe"
)

const (
	echo      = syscall.ECHO
	canonical = syscall.ICANON

	solLocal      = 0 // SOL_LOCAL
	localPeerCred = 1 // LOCAL_PEERCRED
)

func ioctl(fd, request uintptr, t *syscall.Termios) bool {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, request, uintptr(unsafe.Pointer(t)))
	return errno == 0
}

func terminal(fd uintptr) (syscall.Termios, bool) {
	var t syscall.Termios
	ok := ioctl(fd, syscall.TIOCGETA, &t)
	return t, ok
}

func setTerminal(fd uintptr, t syscall.Termios) bool { return ioctl(fd, syscall.TIOCSETA, &t) }

// xucred is the struct the kernel fills in.
type xucred struct {
	version uint32
	uid     uint32
	groups  int16
	group   [16]uint32
}

// PeerUID is the user at the other end of a unix socket.
func PeerUID(fd uintptr) (uint32, error) {
	var c xucred
	size := uint32(unsafe.Sizeof(c))
	_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, solLocal, localPeerCred,
		uintptr(unsafe.Pointer(&c)), uintptr(unsafe.Pointer(&size)), 0)
	if errno != 0 {
		return 0, errno
	}
	if c.version != 0 || size < 8 {
		return 0, errors.New("sys: the peer's credentials are not in a known form")
	}
	return c.uid, nil
}
