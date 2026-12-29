package sys

import (
	"syscall"
	"unsafe"
)

const (
	echo      = syscall.ECHO
	canonical = syscall.ICANON
)

func ioctl(fd, request uintptr, t *syscall.Termios) bool {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, request, uintptr(unsafe.Pointer(t)))
	return errno == 0
}

func terminal(fd uintptr) (syscall.Termios, bool) {
	var t syscall.Termios
	ok := ioctl(fd, syscall.TCGETS, &t)
	return t, ok
}

func setTerminal(fd uintptr, t syscall.Termios) bool { return ioctl(fd, syscall.TCSETS, &t) }

// PeerUID is the user at the other end of a unix socket.
func PeerUID(fd uintptr) (uint32, error) {
	c, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	if err != nil {
		return 0, err
	}
	return c.Uid, nil
}
