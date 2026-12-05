package acmeissuer

import (
	"context"
	"errors"
	"sync"
	"testing"
)

// This is a compatibility observation of the old unrecorded entry point, not a
// recommendation to use it as a durable two-ledger recovery path.
func TestRecoveryLegacyUnrecordedInitialJournalErrorSemanticsUnchanged(t *testing.T) {
	b := NewBroker()
	f := fixture(t, b)
	j := &independentDurableAckLostJournal{disk: &ownedHistoryDisk{mu: &sync.Mutex{}, dir: t.TempDir()}}
	o := options(t, f, b, &allowAuthority{}, &memoryJournal{})
	o.Journal = j
	c, e := New(o)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	r := Request{ID: "legacy-initial", Binding: Binding{Owner: "owner", Session: "s", Revision: 1}, Names: []string{"owned.test"}, LeafKey: key(t)}
	if _, e = c.Issue(context.Background(), r); !errors.Is(e, ErrDenied) {
		t.Fatal("legacy initial error changed", e)
	}
	rows, e := j.Load(context.Background())
	if e != nil || len(rows) != 1 || rows[0].Phase != "intent" {
		t.Fatal("not actual persisted ACK loss", e)
	}
	r.ID = "legacy-next"
	out, e := c.Issue(context.Background(), r)
	if e != nil || len(out.Chain) != 2 {
		t.Fatal("legacy state behavior changed", e)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.posts != 8 {
		t.Fatal("unexpected legacy wire count", f.posts)
	}
}
