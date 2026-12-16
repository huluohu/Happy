//go:build !unix

package main

import (
	"os"
	"syscall"
)

func mcpStdioSignals() []os.Signal {
	// Windows notifies Interrupt for Ctrl-C/Break and SIGTERM for console close.
	return []os.Signal{os.Interrupt, syscall.SIGTERM}
}
