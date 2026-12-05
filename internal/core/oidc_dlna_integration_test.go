package core

import (
	"context"
	"encoding/json"
	"testing"
)

func TestOIDCDLNACombinedPersistencePreservesBothAuthorities(t *testing.T) {
	for _, first := range []string{"oidc", "dlna"} {
		t.Run(first, func(t *testing.T) {
			g, p, store := fileLiveGateway(t)
			_, provider := coreOIDCFixture(t, g)
			selection := dlnaOwnedFixture(t, g, p, store)
			start := func() {
				plan, e := g.PreviewDLNA(context.Background(), p, dlnaDraft(t, selection))
				if e != nil {
					t.Fatal(e)
				}
				if _, e = g.ExecuteDLNA(p, plan.ID, plan.Digest, "combined-dlna"); e != nil {
					t.Fatal(e)
				}
				dlnaWait(t, g, p, "owned-media", "listening")
			}
			if first == "oidc" {
				approveCoreOIDC(t, g, p, provider)
				start()
			} else {
				start()
				approveCoreOIDC(t, g, p, provider)
			}
			g.mu.Lock()
			raw, e := json.Marshal(g.state)
			g.mu.Unlock()
			if e != nil {
				t.Fatal(e)
			}
			decoded, e := localDecodeState(raw)
			if e != nil {
				t.Fatal(e)
			}
			if decoded.Schema != 24 || decoded.OIDC == nil || decoded.DLNA == nil || decoded.PrivateFiles == nil {
				t.Fatal("combined private state lost feature")
			}
			if got := inspectRecoveryState(raw); got.Format != "enrolled" {
				t.Fatal("combined recovery rejected")
			}
		})
	}
}
