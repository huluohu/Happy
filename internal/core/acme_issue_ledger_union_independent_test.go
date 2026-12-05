package core

import (
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func completedLedgerReviewFixture(t *testing.T) (issueLedgerFixture, *ACMEIssueLedger) {
	t.Helper()
	f := nativeIssueFixture(t)
	ctx := context.Background()
	l, e := OpenACMEIssueLedger(ctx, f.s)
	if e != nil {
		t.Fatal(e)
	}
	if e = l.ClaimFresh(ctx, f.o); e != nil {
		t.Fatal(e)
	}
	issueLedgerAdvance(t, l, f.o)
	r := issueJournalRecord(f.o, "issued")
	r.OrderURL = "https://issuer.test:18443/order/1"
	r.Fingerprint = f.result.Fingerprint
	if e = l.Journal().Save(ctx, r); e != nil {
		t.Fatal(e)
	}
	if e = l.CommitResult(ctx, f.result); e != nil {
		t.Fatal(e)
	}
	return f, l
}
func ledgerReviewDiskHeads(t *testing.T, path string) map[string][32]byte {
	t.Helper()
	out := map[string][32]byte{}
	for _, n := range []string{"vault.json", "vault.journal", "recovery.json", "recovery.journal"} {
		raw, e := os.ReadFile(filepath.Join(path, n))
		if e != nil {
			t.Fatal(e)
		}
		out[n] = sha256.Sum256(raw)
	}
	return out
}
func TestIndependentACMEIssueLedgerDescribeCompositionAndRestartGate(t *testing.T) {
	f, l := completedLedgerReviewFixture(t)
	ctx := context.Background()
	var account, leaf ACMEVaultRef
	f.v.mu.Lock()
	p, e := f.v.decrypt()
	if e == nil {
		for _, item := range p.Items {
			if item.Ref.ID == f.o.AccountRef {
				account = item.Ref
			}
			if item.Ref.ID == f.o.LeafRef {
				leaf = item.Ref
			}
		}
	}
	clearACMEPayload(&p)
	f.v.mu.Unlock()
	if e != nil || account.ID == "" || leaf.ID == "" {
		t.Fatal("actual native refs unavailable", e)
	}
	before := ledgerReviewDiskHeads(t, f.path)
	d, e := f.v.DescribeRefs(ctx, f.b, f.o.Owner.Installation, account, []ACMEVaultRef{leaf})
	if e != nil || d.LockState != "enrolled" {
		t.Fatal("live ledger broke enrolled public description", e, d.LockState)
	}
	if !reflect.DeepEqual(before, ledgerReviewDiskHeads(t, f.path)) {
		t.Fatal("description mutated actual ledger/key files")
	}
	actual, e := l.Result(ctx)
	if e != nil || !reflect.DeepEqual(actual, f.result) {
		t.Fatal("description invalidated actual durable result", e)
	}
	f.v.Close()
	v, e := OpenACMEVault(f.path, f.master, f.b)
	if e != nil {
		t.Fatal(e)
	}
	defer v.Close()
	s, e := v.RecoveryStore(f.b, f.o.Owner.Installation)
	if e != nil {
		t.Fatal(e)
	}
	reopened, e := OpenACMEIssueLedger(ctx, s)
	if e != nil {
		t.Fatal(e)
	}
	baseline := ledgerReviewDiskHeads(t, f.path)
	again, e := v.DescribeRefs(ctx, f.b, f.o.Owner.Installation, account, []ACMEVaultRef{leaf})
	if e != nil || again.LockState != "restart_locked" || again.KeySnapshotRevision != d.KeySnapshotRevision || !reflect.DeepEqual(again.Account, d.Account) || !reflect.DeepEqual(again.Leaves, d.Leaves) {
		t.Fatal("reopen lost immutable public refs or restart lock", e, again.LockState)
	}
	actual, e = reopened.Result(ctx)
	if e != nil || !reflect.DeepEqual(actual, f.result) {
		t.Fatal("authenticated result did not survive actual Describe/reopen", e)
	}
	if e = reopened.ClaimFresh(ctx, f.o); e == nil {
		t.Error("description unlocked fresh claim")
	}
	if e = s.CompareAndSwap(ctx, "restart-denied", acmeVaultHash(nil), []byte("x")); e == nil {
		t.Error("description unlocked native storage writing")
	}
	if signer, err := v.Lease(f.b, account); err == nil || signer != nil {
		t.Error("description unlocked generic signing")
	}
	if v.recoverySeals != 0 || !reflect.DeepEqual(baseline, ledgerReviewDiskHeads(t, f.path)) {
		t.Fatal("read-only restart changed files or performed Seal", v.recoverySeals)
	}
}

// The third check is the current acquire life guard's Context.Err call. It has
// already sampled a live lifecycle state. A stop published while this call is
// held must therefore be rejected by the later read-exit guard, not just by a
// recheck at mutex admission. Err always returns the REAL current parent.Err.
type ledgerAfterAdmissionContext struct {
	context.Context
	calls            atomic.Int32
	entered, release chan struct{}
}

func (c *ledgerAfterAdmissionContext) Err() error {
	if c.calls.Add(1) == 3 {
		close(c.entered)
		<-c.release
	}
	return c.Context.Err()
}
func TestIndependentACMEIssueLedgerReadExitGuardAfterLiveAdmission(t *testing.T) {
	for _, op := range []string{"open", "journal", "history", "result"} {
		for _, stop := range []string{"unchanged", "close", "revoke"} {
			t.Run(op+"/"+stop, func(t *testing.T) {
				f, l := completedLedgerReviewFixture(t)
				ctx := &ledgerAfterAdmissionContext{Context: context.Background(), entered: make(chan struct{}), release: make(chan struct{})}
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
						r, e := OpenACMEIssueLedger(ctx, f.s)
						out = outcome{r != nil, e}
					case "journal":
						r, e := l.Journal().Load(ctx)
						out = outcome{len(r) != 0, e}
					case "history":
						r, e := l.HistoryStore().Load(ctx, f.o.Intent.ID)
						out = outcome{len(r) != 0, e}
					case "result":
						r, e := l.Result(ctx)
						out = outcome{len(r.Chain) != 0, e}
					}
					done <- out
				}()
				select {
				case <-ctx.entered:
				case <-time.After(3 * time.Second):
					t.Fatal("existing post-life admission check not reached")
				}
				stopped := make(chan error, 1)
				if stop != "unchanged" {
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
							t.Fatal("stop publication not reached")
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
					t.Fatal("reader did not complete")
				}
				if stop == "unchanged" {
					if out.err != nil || !out.present || ctx.calls.Load() < 4 {
						t.Fatal("healthy read-exit control failed", out.err, out.present, ctx.calls.Load())
					}
				} else {
					if out.err == nil || out.present {
						t.Error("final read guard returned data after stop published past live admission", out.err, out.present)
					}
					select {
					case err := <-stopped:
						if err != nil {
							t.Fatal("lifecycle failed", err)
						}
					case <-time.After(3 * time.Second):
						t.Fatal("lifecycle did not join reader")
					}
				}
				if ctx.Context.Err() != nil {
					t.Fatal("lifecycle fixture accidentally canceled parent")
				}
			})
		}
	}
}
