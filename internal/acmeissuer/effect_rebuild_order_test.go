package acmeissuer

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
)

// The native ledger contract requires intent before the first history CAS and
// authenticated issued history before an issued journal record. This owned disk
// fixture enforces both independently; the actual Vault composition is separate.
type effectOrderedJournal struct {
	memoryJournal
	disk     *ownedHistoryDisk
	terminal bool
}

func (j *effectOrderedJournal) Save(ctx context.Context, r Record) error {
	if j.terminal && r.Phase == "issued" {
		raw, e := j.disk.Load(ctx, r.ID)
		var h RecoveryHistory
		if e != nil || json.Unmarshal(raw, &h) != nil || len(h.Steps) == 0 || h.Steps[len(h.Steps)-1].Phase != "issued" {
			return ErrDenied
		}
	}
	return j.memoryJournal.Save(ctx, r)
}

type effectOrderedStore struct {
	*ownedHistoryDisk
	journal *effectOrderedJournal
	initial bool
}

func (s effectOrderedStore) CompareAndSwap(ctx context.Context, id, old string, next []byte) error {
	if s.initial {
		s.journal.mu.Lock()
		ok := len(s.journal.records) > 0 && s.journal.records[0].Phase == "intent"
		s.journal.mu.Unlock()
		if !ok {
			return ErrDenied
		}
	}
	return s.ownedHistoryDisk.CompareAndSwap(ctx, id, old, next)
}
func TestEffectRebuildNativeTwoLedgerOrder(t *testing.T) {
	for _, phase := range []string{"initial", "terminal"} {
		t.Run(phase, func(t *testing.T) {
			b := NewBroker()
			f := fixture(t, b)
			disk := &ownedHistoryDisk{mu: &sync.Mutex{}, dir: t.TempDir()}
			j := &effectOrderedJournal{disk: disk, terminal: phase == "terminal"}
			o := options(t, f, b, &allowAuthority{}, &j.memoryJournal)
			o.Journal = j
			o.EffectGate = &ownedEffectGate{}
			c, e := New(o)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			r := independentRequest(t, "ordered-native")
			origin := originForRequest(t, o, r)
			origin.TransportCertificates = [][]byte{f.server.Certificate().Raw}
			origin.IssuerCertificates = [][]byte{f.root.Raw}
			tr, _ := json.Marshal(origin.TransportCertificates)
			ir, _ := json.Marshal(origin.IssuerCertificates)
			origin.TransportTrust, origin.IssuerTrust = recoveryHash(tr), recoveryHash(ir)
			out, e := c.IssueRecorded(context.Background(), r, origin, effectOrderedStore{disk, j, phase == "initial"}, approveRecoveryOrigin{})
			if e != nil || len(out.Chain) != 2 {
				t.Fatalf("actual recorded protocol violates %s native ledger order: %v", phase, e)
			}
		})
	}
}
