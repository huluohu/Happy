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
	var schedules atomic.Uint32
	base := g.now
	g.now = func() time.Time { return base().Add(time.Duration(advance.Load())) }
	g.autoDNSConsoleTestSource = ddnsConsoleOwnedAddress{"8.8.8.8"}
	g.autoDNSConsoleTestTimer = func(wait time.Duration, run func()) *time.Timer {
		delay := 10 * time.Millisecond
		// The first browser schedule is deliberately left queued so it can
		// exercise the real Cancel action without timing dependence.
		if schedules.Add(1) == 1 {
			delay = time.Minute
		}
		return time.AfterFunc(delay, func() { advance.Add(int64(wait)); run() })
	}
}
