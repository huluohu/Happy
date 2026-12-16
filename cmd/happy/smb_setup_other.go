//go:build !linux

package main

import (
	"fmt"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/server"
)

func configureNativeSMBSetup(*server.Server, *core.Gateway, string, string, string, string) (func(), error) {
	return nil, fmt.Errorf("smb_setup_unavailable")
}
