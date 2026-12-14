//go:build !linux

package server

import "happy.local/happy/internal/core"

func installedDSMReadback(*core.Gateway) *dsmReadback { return nil }
