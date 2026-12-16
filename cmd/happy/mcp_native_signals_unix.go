//go:build unix

package main

import (
	"os"
	"syscall"
)

func mcpStdioSignals() []os.Signal {
	return []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGTSTP}
}
