//go:build !linux

package core

import "os"

func lockMCPProtectedRoot(_ *os.Root) (*os.File, error) {
	return nil, fail("mcp_protected_native_unsupported")
}
