//go:build !windows

package platform

import (
	"os/signal"
	"syscall"
)

// IgnoreSIGPIPE prevents a disconnected JSON consumer from terminating a
// supervisor or CLI process before PostgreSQL cleanup runs.
func IgnoreSIGPIPE() { signal.Ignore(syscall.SIGPIPE) }
