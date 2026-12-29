//go:build unix

package sys

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestPeerUIDIsTheCallers(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "wsys")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	l, err := net.Listen("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	client, err := net.Dial("unix", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	raw, err := server.(*net.UnixConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var uid uint32
	var failed error
	if err := raw.Control(func(fd uintptr) { uid, failed = PeerUID(fd) }); err != nil || failed != nil {
		t.Fatal(err, failed)
	}
	if int(uid) != os.Geteuid() {
		t.Fatalf("uid %d", uid)
	}
}

func TestAPipeIsNotATerminal(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if _, ok := HideEcho(r.Fd()); ok || IsTerminal(r.Fd()) {
		t.Fatal("a pipe was taken for a terminal")
	}
}
