package acmeissuer

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
)

// Reconstruction regression: a checkpoint may commit before returning an error,
// even before the first POST. That uncertainty must fence unrecorded replacement.
func TestRebuildPrePOSTCheckpointACKLossFencesIssuer(t *testing.T) {
	b := NewBroker()
	f := fixture(t, b)
	o := options(t, f, b, &allowAuthority{}, &memoryJournal{})
	c, e := New(o)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	r := independentRequest(t, "rebuild-checkpoint")
	origin := originForRequest(t, o, r)
	origin.TransportCertificates = [][]byte{f.server.Certificate().Raw}
	origin.IssuerCertificates = [][]byte{f.root.Raw}
	tr, _ := json.Marshal(origin.TransportCertificates)
	ir, _ := json.Marshal(origin.IssuerCertificates)
	origin.TransportTrust, origin.IssuerTrust = recoveryHash(tr), recoveryHash(ir)
	store := &ownedHistoryDisk{mu: &sync.Mutex{}, dir: t.TempDir(), failAfterPhase: "account-intent"}
	result, e := c.IssueRecorded(context.Background(), r, origin, store, approveRecoveryOrigin{})
	if !errors.Is(e, ErrUnknown) || len(result.Chain) != 0 {
		t.Errorf("uncertain pre-POST checkpoint: %v", e)
	}
	r.ID = "rebuild-replacement"
	result, e = c.Issue(context.Background(), r)
	if e == nil || len(result.Chain) != 0 {
		t.Error("replacement bypassed uncertainty fence")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.posts != 0 {
		t.Errorf("POSTs after uncertainty: %d", f.posts)
	}
}
