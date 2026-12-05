package core

import (
	"context"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The second Err call is the existing acquire check after begin and after
// acquiring vault.mu. It returns the REAL current parent error after the barrier:
// cancellation must stay rejected by acquire; Close/Revoke leave parent live.
// This is an existing-interface barrier, not a production hook or a sleep race.
type ledgerReadBarrierContext struct {
	context.Context
	calls    atomic.Int32
	captured chan struct{}
	release  chan struct{}
}

func (c *ledgerReadBarrierContext) Err() error {
	if c.calls.Add(1) == 2 {
		close(c.captured)
		<-c.release
	}
	return c.Context.Err()
}

func TestIndependentACMEIssueLedgerReadLifecyclePublication(t *testing.T) {
	for _, op := range []string{"open", "journal", "history", "result"} {
		for _, stop := range []string{"unchanged", "cancel", "close", "revoke"} {
			t.Run(op+"/"+stop, func(t *testing.T) {
				f := nativeIssueFixture(t)
				l, e := OpenACMEIssueLedger(context.Background(), f.s)
				if e != nil {
					t.Fatal(e)
				}
				if e = l.ClaimFresh(context.Background(), f.o); e != nil {
					t.Fatal(e)
				}
				issueLedgerAdvance(t, l, f.o)
				r := issueJournalRecord(f.o, "issued")
				r.OrderURL = "https://issuer.test:18443/order/1"
				r.Fingerprint = f.result.Fingerprint
				if e = l.Journal().Save(context.Background(), r); e != nil {
					t.Fatal(e)
				}
				if e = l.CommitResult(context.Background(), f.result); e != nil {
					t.Fatal(e)
				}
				parent, cancel := context.WithCancel(context.Background())
				defer cancel()
				ctx := &ledgerReadBarrierContext{Context: parent, captured: make(chan struct{}), release: make(chan struct{})}
				var once sync.Once
				release := func() { once.Do(func() { close(ctx.release) }) }
				defer release()
				type outcome struct {
					present bool
					err     error
				}
				done := make(chan outcome, 1)
				go func() {
					var out outcome
					switch op {
					case "open":
						v, err := OpenACMEIssueLedger(ctx, f.s)
						out = outcome{v != nil, err}
					case "journal":
						v, err := l.Journal().Load(ctx)
						out = outcome{len(v) != 0, err}
					case "history":
						v, err := l.HistoryStore().Load(ctx, f.o.Intent.ID)
						out = outcome{len(v) != 0, err}
					case "result":
						v, err := l.Result(ctx)
						out = outcome{len(v.Chain) != 0, err}
					}
					done <- out
				}()
				select {
				case <-ctx.captured:
				case <-time.After(3 * time.Second):
					t.Fatal("existing acquire snapshot barrier not reached")
				}
				stopped := make(chan error, 1)
				switch stop {
				case "cancel":
					cancel()
				case "close", "revoke":
					go func() {
						if stop == "revoke" {
							stopped <- f.v.Revoke()
						} else {
							f.v.Close()
							stopped <- nil
						}
					}()
					deadline := time.After(3 * time.Second)
					for {
						f.v.life.Lock()
						closed := f.v.closed
						f.v.life.Unlock()
						if closed {
							break
						}
						select {
						case <-deadline:
							t.Fatal("real lifecycle did not publish stop")
						default:
							runtime.Gosched()
						}
					}
				}
				release()
				var out outcome
				select {
				case out = <-done:
				case <-time.After(3 * time.Second):
					t.Fatal("read did not join")
				}
				if stop == "unchanged" {
					if out.err != nil || !out.present {
						t.Fatal("healthy real persisted read rejected", out.err, out.present)
					}
				} else if out.err == nil || out.present {
					t.Errorf("read returned a late snapshot/capability after %s publication: err=%v present=%v", stop, out.err, out.present)
				}
				if stop == "close" || stop == "revoke" {
					select {
					case err := <-stopped:
						if err != nil {
							t.Fatal("real lifecycle failed", err)
						}
					case <-time.After(3 * time.Second):
						t.Fatal("real lifecycle did not join admitted reader")
					}
				}
			})
		}
	}
}
