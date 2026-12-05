package core

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func ledgerReviewRead(l *ACMEIssueLedger, op, id string) (bool, error) {
	switch op {
	case "journal":
		r, e := l.Journal().Load(context.Background())
		return len(r) != 0, e
	case "history":
		r, e := l.HistoryStore().Load(context.Background(), id)
		return len(r) != 0, e
	default:
		r, e := l.Result(context.Background())
		return len(r.Chain) != 0, e
	}
}
func ledgerReviewFenced(v *ACMEVault) bool { v.life.Lock(); defer v.life.Unlock(); return v.fenced }

func TestIndependentACMEIssueLedgerReadConflictClassification(t *testing.T) {
	for _, op := range []string{"journal", "history", "result"} {
		t.Run("unclaimed-"+op, func(t *testing.T) {
			f := nativeIssueFixture(t)
			ctx := context.Background()
			l, e := OpenACMEIssueLedger(ctx, f.s)
			if e != nil {
				t.Fatal(e)
			}
			before := append([]byte(nil), f.v.recoveryRaw...)
			present, e := ledgerReviewRead(l, op, f.o.Intent.ID)
			if e == nil || present {
				t.Error("unclaimed read returned data or success", e, present)
			}
			if ledgerReviewFenced(f.v) {
				t.Error("known empty unclaimed read fenced whole vault")
			}
			if string(before) != string(f.v.recoveryRaw) {
				t.Error("unclaimed read wrote native snapshot")
			}
			if e = l.ClaimFresh(ctx, f.o); e != nil {
				t.Error("read-only misuse destroyed later legitimate claim", e)
			}
		})
	}
	for _, op := range []string{"journal", "history", "result", "unseen-ledger"} {
		t.Run("stale-"+op, func(t *testing.T) {
			f := nativeIssueFixture(t)
			ctx := context.Background()
			owner, e := OpenACMEIssueLedger(ctx, f.s)
			if e != nil {
				t.Fatal(e)
			}
			var reader *ACMEIssueLedger
			if op == "unseen-ledger" {
				reader, e = OpenACMEIssueLedger(ctx, f.s)
				if e != nil {
					t.Fatal(e)
				}
			}
			if e = owner.ClaimFresh(ctx, f.o); e != nil {
				t.Fatal(e)
			}
			if reader == nil {
				reader, e = OpenACMEIssueLedger(ctx, f.s)
				if e != nil {
					t.Fatal(e)
				}
			}
			oldPin := reader.data.head
			if e = owner.Journal().Save(ctx, issueJournalRecord(f.o, "intent")); e != nil {
				t.Fatal(e)
			}
			readOp := op
			if readOp == "unseen-ledger" {
				readOp = "journal"
			}
			present, e := ledgerReviewRead(reader, readOp, f.o.Intent.ID)
			if e == nil || present {
				t.Error("stale reader returned current snapshot instead of refusing", e, present)
			}
			if reader.data.head != oldPin {
				t.Error("stale reader implicitly rebased")
			}
			if ledgerReviewFenced(f.v) {
				t.Error("stale read fenced legitimate acknowledged writer")
			}
			rows, e := owner.Journal().Load(ctx)
			if e != nil || len(rows) != 1 || rows[0].Phase != "intent" {
				t.Error("stale reader invalidated owner's real journal", e)
			}
			if e = owner.Journal().Save(ctx, issueJournalRecord(f.o, "failed")); e != nil {
				t.Error("stale read destroyed owner's legitimate progression", e)
			}
		})
	}
	for _, mode := range []string{"bound-ledger-loss", "invalid-closed-ledger", "bad-native-journal"} {
		t.Run(mode, func(t *testing.T) {
			f := nativeIssueFixture(t)
			ctx := context.Background()
			owner, e := OpenACMEIssueLedger(ctx, f.s)
			if e != nil {
				t.Fatal(e)
			}
			if e = owner.ClaimFresh(ctx, f.o); e != nil {
				t.Fatal(e)
			}
			reader, e := OpenACMEIssueLedger(ctx, f.s)
			if e != nil {
				t.Fatal(e)
			}
			switch mode {
			case "bound-ledger-loss":
				// Privileged owned fault fixture only. No public deletion API is introduced.
				f.v.mu.Lock()
				p, rev, err := f.v.recoveryRead()
				if err == nil {
					delete(p.Branches, acmeIssueLedgerBranch)
					var raw []byte
					raw, err = f.v.recoveryEncrypt(p, rev+1)
					if err == nil {
						err = f.v.recoveryCommit(raw)
					}
				}
				clearACMERecovery(&p)
				f.v.mu.Unlock()
				if err != nil {
					t.Fatal("owned authenticated missing-ledger fault failed", err)
				}
			case "invalid-closed-ledger":
				raw, e := f.s.Load(ctx, acmeIssueLedgerBranch)
				if e != nil {
					t.Fatal(e)
				}
				if e = f.s.CompareAndSwap(ctx, acmeIssueLedgerBranch, acmeVaultHash(raw), []byte(`{}`)); e != nil {
					t.Fatal(e)
				}
			case "bad-native-journal":
				if e = os.WriteFile(filepath.Join(f.path, "recovery.journal"), []byte("owned invalid native MAC"), 0600); e != nil {
					t.Fatal(e)
				}
			}
			present, e := ledgerReviewRead(reader, "journal", f.o.Intent.ID)
			if e == nil || present || !ledgerReviewFenced(f.v) {
				t.Error("unknown/corrupt current state downgraded to harmless stale", e, present, ledgerReviewFenced(f.v))
			}
			if e = f.s.CompareAndSwap(ctx, "unrelated-new-plan", acmeVaultHash(nil), []byte("x")); e == nil {
				t.Error("corrupt namespace did not fence native capability")
			}
		})
	}
}
