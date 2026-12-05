package core

import (
	"context"
	"testing"
	"time"
)

// Catches retaining the server's legacy 30-second deadline, changing transport
// selection for TLS/pools, truncating streams or replaying either request. These
// are ordinary tests in the existing Go gate, never hidden by an environment
// flag. At most two fixture groups run, with one upload and one download
// concurrently in each group. No fixture uses a full in-memory 32 MiB body.
func TestHTTPTransferLongMatrix(t *testing.T) {
	slots := make(chan struct{}, 2)
	for _, tc := range transferWireCases() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			slots <- struct{}{}
			// Registered before fixture cleanups, so the slot remains owned
			// until sockets, gateway workers and temporary state are closed.
			t.Cleanup(func() { <-slots })
			f := newTransferWireFixture(t, tc, transferPolicyFixture(), transferWireBytes, transferWireSpan)
			ctx, cancel := context.WithTimeout(f.ctx, 70*time.Second)
			defer cancel()
			results := make(chan transferWireExchange, 2)
			go func() { results <- f.exchange(ctx, true, false) }()
			go func() { results <- f.exchange(ctx, false, false) }()
			// Collect both bounded exchanges before reporting either failure, so a
			// failed direction never strands the other goroutine during cleanup.
			first, second := <-results, <-results
			assertTransferWireComplete(t, f, first, 35*time.Second)
			assertTransferWireComplete(t, f, second, 35*time.Second)
			if f.uploads.Load() != 1 || f.downloads.Load() != 1 {
				t.Fatalf("request replay: uploads=%d downloads=%d", f.uploads.Load(), f.downloads.Load())
			}
			if f.probeLeak.Load() {
				t.Fatal("health probe inherited business data")
			}
		})
	}
}
