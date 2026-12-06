//go:build !linux

package main

import (
	"context"
	"errors"
)

type frpPeerReporter struct{}

func openFRPPeerReporter(frpPeer) (*frpPeerReporter, error) {
	return nil, errors.New("frp_peer_platform_unavailable")
}
func (*frpPeerReporter) close()                  {}
func (*frpPeerReporter) status(string)           {}
func (*frpPeerReporter) observe(context.Context) {}
