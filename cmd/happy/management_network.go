package main

import (
	"errors"
	"happy.local/happy/internal/core"
	"happy.local/happy/internal/dockermanager"
	"happy.local/happy/internal/localai"
	"net"
	"net/netip"
)

type managementPolicy struct {
	localAI          *localai.Runner
	dockerManager    *dockermanager.Manager
	oidcCredentials  *core.OIDCCredentials
	address, network string
	privateBlocked   bool
	// setupMediaRoot is the user-files directory the first owner's setup
	// enrolls; empty when the deployment mounts none.
	setupMediaRoot string
}

// Check actual socket endpoints before HTTP parses attacker-controlled headers.
// Both local destination and source must belong to the trusted management net.
// Paired loopback is retained solely for local health/readiness and native use.
func managementNetworkAdmission(raw string) (func(net.Addr, net.Addr) bool, error) {
	p, ok := core.PrivateNetworkPrefix(raw)
	if !ok {
		return nil, errors.New("invalid_container_management_network")
	}
	return func(local, remote net.Addr) bool {
		if local == nil || remote == nil {
			return false
		}
		l, e := netip.ParseAddrPort(local.String())
		if e != nil {
			return false
		}
		r, e := netip.ParseAddrPort(remote.String())
		if e != nil {
			return false
		}
		loop := netip.MustParseAddr("127.0.0.1")
		return l.Addr() == loop && r.Addr() == loop || p.Contains(l.Addr()) && p.Contains(r.Addr())
	}, nil
}

type managementListener struct {
	net.Listener
	allow func(net.Addr, net.Addr) bool
}

func (l *managementListener) Accept() (net.Conn, error) {
	for {
		c, e := l.Listener.Accept()
		if e != nil {
			return nil, e
		}
		if l.allow(c.LocalAddr(), c.RemoteAddr()) {
			return c, nil
		}
		c.Close()
	}
}
