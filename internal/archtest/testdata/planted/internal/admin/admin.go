package admin

import (
	"net"
)

func Serve() {
	net.Listen("unix", "x")
	net.Dial("unix", "x")
}
