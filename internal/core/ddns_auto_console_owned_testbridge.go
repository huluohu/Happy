//go:build happy_owned_tls_test

package core

import (
	"context"
	"sync/atomic"
	"time"

	"happy.local/happy/internal/publicipdiscovery"
)

type ddnsConsoleOwnedAddress struct{ address string }

func (a ddnsConsoleOwnedAddress) Read(_ context.Context, f publicipdiscovery.Family) (publicipdiscovery.Observation, error) {
	return publicipdiscovery.Observation{Family: f, Address: a.address}, nil
}

// ConfigureOwnedDDNSConsoleWitnessForTest is excluded from production builds.
// It advances the injected clock to the approved time when the native timer
// fires in this otherwise exact loopback server/browser integration test.
func ConfigureOwnedDDNSConsoleWitnessForTest(g *Gateway) {
	g.mu.Lock()
	defer g.mu.Unlock()
	var advance atomic.Int64
	base := g.now
	g.now = func() time.Time { return base().Add(time.Duration(advance.Load())) }
	g.autoDNSConsoleTestSource = ddnsConsoleOwnedAddress{"8.8.8.8"}
	g.autoDNSConsoleTestTimer = func(wait time.Duration, run func()) *time.Timer {
		return time.AfterFunc(10*time.Millisecond, func() { advance.Add(int64(wait)); run() })
	}
}
