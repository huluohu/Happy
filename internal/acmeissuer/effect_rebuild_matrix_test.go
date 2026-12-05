package acmeissuer

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
)

func TestEffectRebuildEveryDurableCheckpointACKLoss(t *testing.T) {
	for _, phase := range []string{"account-intent", "account-observed", "order-intent", "order-observed", "challenge-intent", "challenge-observed", "finalize-intent", "issued"} {
		t.Run(phase, func(t *testing.T) {
			b := NewBroker()
			f := fixture(t, b)
			o := options(t, f, b, &allowAuthority{}, &memoryJournal{})
			o.EffectGate = &ownedEffectGate{}
			c, e := New(o)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			r := independentRequest(t, "independent-matrix")
			origin := originForRequest(t, o, r)
			origin.TransportCertificates = [][]byte{f.server.Certificate().Raw}
			origin.IssuerCertificates = [][]byte{f.root.Raw}
			tr, _ := json.Marshal(origin.TransportCertificates)
			ir, _ := json.Marshal(origin.IssuerCertificates)
			origin.TransportTrust = recoveryHash(tr)
			origin.IssuerTrust = recoveryHash(ir)
			s := &ownedHistoryDisk{mu: &sync.Mutex{}, dir: t.TempDir(), failAfterPhase: phase}
			out, e := c.IssueRecorded(context.Background(), r, origin, s, approveRecoveryOrigin{})
			if !errors.Is(e, ErrUnknown) || len(out.Chain) != 0 || out.Fingerprint != "" {
				t.Fatalf("lost ACK published or lost uncertainty: %v", e)
			}
			raw, e := s.Load(context.Background(), r.ID)
			if e != nil {
				t.Fatal(e)
			}
			var h RecoveryHistory
			if json.Unmarshal(raw, &h) != nil || validateRecoveryHistory(h) != nil || len(h.Steps) == 0 || h.Steps[len(h.Steps)-1].Phase != phase {
				t.Fatalf("durable uncertain prefix changed: %s", raw)
			}
			f.mu.Lock()
			posts := f.posts
			f.mu.Unlock()
			r.ID = "independent-replacement"
			out, e = c.Issue(context.Background(), r)
			if e == nil || len(out.Chain) != 0 {
				t.Fatal("ordinary replacement escaped fence")
			}
			origin.Intent.ID = r.ID
			out, e = c.IssueRecorded(context.Background(), r, origin, &ownedHistoryDisk{mu: &sync.Mutex{}, dir: t.TempDir()}, approveRecoveryOrigin{})
			if e == nil || len(out.Chain) != 0 {
				t.Fatal("recorded replacement escaped fence")
			}
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.posts != posts || (phase == "account-intent" && posts != 0) {
				t.Fatalf("unexpected replacement traffic: %d -> %d", posts, f.posts)
			}
		})
	}
}
