//go:build linux

package server

import "happy.local/happy/internal/core"

func installedDSMReadback(g *core.Gateway) *dsmReadback {
	if source := g.InstalledDSMReadback(); source != nil {
		return &dsmReadback{eligible: source.Eligible, review: source.Review}
	}
	return nil
}
