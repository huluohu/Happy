//go:build linux

package main

import (
	"fmt"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/server"
)

func configureNativeSMBSetup(h *server.Server, g *core.Gateway, path, pin, mediaPin, data, port string) (func(), error) {
	m, err := core.OpenNativeSMBSetup(g, path, pin, mediaPin, data, port)
	if err != nil {
		return nil, err
	}
	if !h.ConfigureNativeSMBSetup(m) {
		m.Close()
		return nil, fmt.Errorf("smb_setup_unavailable")
	}
	return m.Close, nil
}
