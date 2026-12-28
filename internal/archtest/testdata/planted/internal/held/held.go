package held

import (
	"os"
	"os/exec"
	"syscall"
)

var Connect, Bind = syscall.Connect, syscall.Bind

var C = exec.Command
var S = os.StartProcess
