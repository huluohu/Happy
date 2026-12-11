package native

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path"
	"syscall"
	"testing"
	"time"
)

func TestReviewBackupRejectsDirectorySubstitution(t *testing.T) {
	c, f, inv := backupFixture(t)
	if e := f.Mkdir(path.Join(c.paths.Data, "empty"), 0700, c.owner); e != nil {
		t.Fatal(e)
	}
	inv, e := c.InventoryData()
	if e != nil {
		t.Fatal(e)
	}
	var receipt InstallationReceipt
	if e = readRecord(c, "receipt.json", &receipt); e != nil {
		t.Fatal(e)
	}
	tx := Transaction{Format: "happy-transaction-v1", ID: "review-backup", Operation: "upgrade", Owner: c.owner, OldRelease: receipt.Release, NewRelease: receipt.Release, SelectedRelease: receipt.Release, OldUnitSHA256: receipt.UnitSHA256, NewUnitSHA256: receipt.UnitSHA256, Phase: "stopped", GateState: "blocked", Attempts: []Attempt{}}
	putTest(t, f, path.Join(c.paths.Control, "transaction.json"), mustJSON(tx), 0600)
	r, e := c.Backup(tx.ID, inv)
	if e != nil {
		t.Fatal(e)
	}
	if e = c.VerifyBackup(r, inv); e != nil {
		t.Fatal("valid backup", e)
	}
	name := path.Join(c.paths.Control, "backups", tx.ID, "data/empty")
	real, _ := f.resolve(name)
	if e = os.Remove(real); e != nil {
		t.Fatal(e)
	}
	putTest(t, f, name, nil, 0600)
	if e = c.VerifyBackup(r, inv); e == nil {
		t.Fatal("directory replaced by file was accepted")
	}
}

func TestReviewBackupChecksSmallRegularMemberLengthAndDigest(t *testing.T) {
	c, f, _ := backupFixture(t)
	const member = "reviewed-member.txt"
	original := []byte("abc")
	putTest(t, f, path.Join(c.paths.Data, member), original, 0600)
	inv, err := c.InventoryData()
	if err != nil {
		t.Fatal(err)
	}
	var installation InstallationReceipt
	if err = readRecord(c, "receipt.json", &installation); err != nil {
		t.Fatal(err)
	}
	tx := Transaction{Format: "happy-transaction-v1", ID: "review-member", Operation: "upgrade", Owner: c.owner, OldRelease: installation.Release, NewRelease: installation.Release, SelectedRelease: installation.Release, OldUnitSHA256: installation.UnitSHA256, NewUnitSHA256: installation.UnitSHA256, Phase: "stopped", GateState: "blocked", Attempts: []Attempt{}}
	putTest(t, f, path.Join(c.paths.Control, "transaction.json"), mustJSON(tx), 0600)
	receipt, err := c.Backup(tx.ID, inv)
	if err != nil {
		t.Fatal(err)
	}
	if err = c.VerifyBackup(receipt, inv); err != nil {
		t.Fatalf("original bytes: %v", err)
	}
	dst, err := f.resolve(path.Join(c.paths.Control, "backups", tx.ID, "data", member))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		body string
	}{
		{"same length, different digest", "xyz"},
		{"different length, matching original prefix", "abc!"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(dst, []byte(tc.body), 0600); err != nil {
				t.Fatal(err)
			}
			if err := c.VerifyBackup(receipt, inv); err == nil || err.Error() != "backup_member_changed" {
				t.Fatalf("wrong verification result: %v", err)
			}
		})
	}
	if err = os.WriteFile(dst, original, 0600); err != nil {
		t.Fatal(err)
	}
	if err = c.VerifyBackup(receipt, inv); err != nil {
		t.Fatalf("restored fixture bytes: %v", err)
	}
}

func TestReviewDiagnosePendingNotAssessed(t *testing.T) {
	h, b := transitionFixture(t)
	h.fail = ManagerReload
	out, e := Upgrade(context.Background(), h, nextBundle(t, b.Manifest))
	if e == nil {
		t.Fatal("fault missed")
	}
	h.fail = ""
	h.events = nil
	h.fs.events = nil
	got, e := Diagnose(context.Background(), h)
	if e != nil || got.Code != "not_assessed" || got.Status != "transaction_pending" || got.TransactionID != out.TransactionID || len(got.AllowedActions) == 0 {
		t.Fatal(got, e)
	}
}

func TestReviewUpgradeUnresolvedOutcome(t *testing.T) {
	h, b := transitionFixture(t)
	h.unresolved = 1
	out, e := Upgrade(context.Background(), h, nextBundle(t, b.Manifest))
	if e == nil || out.Code != "upgrade_unresolved_jobs" || out.TransactionID == "" || !errors.Is(e, ErrChangesApplied) {
		t.Fatal(out, e)
	}
	contract := out
	contract.TransactionID = "review-unresolved"
	raw, _ := json.Marshal(contract)
	want, re := os.ReadFile("testdata/upgrade-unresolved-outcome.json")
	if re != nil || !bytes.Equal(raw, bytes.TrimSpace(want)) {
		t.Fatal("controller CLI contract drift", string(raw), re)
	}
	if pendingTx(t, h).CandidateMayHaveRun {
		t.Fatal("candidate executed")
	}
	for _, a := range h.actions {
		if a == ManagerStart {
			t.Fatal("started candidate")
		}
	}
}

func TestReviewReconcileInitialCancellation(t *testing.T) {
	for _, mode := range []string{"complete", "missing-manifest", "incomplete-ownership"} {
		t.Run(mode, func(t *testing.T) {
			base, _, b := installHost(t)
			f := emptyInstallationFS(t)
			h0 := &initialTransitionHost{&transitionHost{taskHost: base, fs: f, fail: ManagerReload}}
			if mode == "incomplete-ownership" {
				f.mutate = func(event string) {
					if event == "mkdir:"+ProductionPaths().Data {
						f.fail = "mkdir"
						f.failPath = ProductionPaths().Data
					}
				}
			}
			out, e := Install(context.Background(), h0, InstallRequest{Bundle: b, ServiceUser: "happy"})
			if e == nil {
				t.Fatal("fault missed")
			}
			h := &retainedHost{h0.transitionHost}
			h.fail = ""
			f.fail = ""
			f.mutate = nil
			if mode == "missing-manifest" {
				p, _ := f.resolve(path.Join(bundleRelease(b).Directory, "manifest.json"))
				if e = os.Remove(p); e != nil {
					t.Fatal(e)
				}
			}
			got, e := Reconcile(context.Background(), h, out.TransactionID)
			if e != nil {
				t.Fatal(got, e)
			}
			found := false
			for _, a := range got.AllowedActions {
				if a == FinishUninstall {
					found = true
				}
			}
			if found != (mode == "complete") {
				t.Fatal("wrong cancellation eligibility", got)
			}
		})
	}
}

func TestReviewReleaseProgramModeOnlyAtRoot(t *testing.T) {
	for _, root := range []string{"r1-abc", ".stage-123"} {
		for _, name := range []string{"happy", "happy-native", "docs/happy", "docs/happy-native", "README.md"} {
			want := uint32(0644)
			if name == "happy" || name == "happy-native" {
				want = 0755
			}
			if got := releaseObjectMode(ProductionPaths().Releases, path.Join(ProductionPaths().Releases, root, name), "file"); got != want {
				t.Errorf("%s: mode %o want %o", name, got, want)
			}
		}
	}
}

func TestReviewBackupPartialWriteENOSPC(t *testing.T) {
	h, b := transitionFixture(t)
	before, e := inventory(h.fs, ProductionPaths().Data, goodOwner())
	if e != nil {
		t.Fatal(e)
	}
	h.fs.writeFailurePath = "/data/state.json"
	h.fs.writeRemaining = 7
	out, e := Upgrade(context.Background(), h, nextBundle(t, b.Manifest))
	if !errors.Is(e, syscall.ENOSPC) {
		t.Fatal("mid-copy ENOSPC not returned", out, e)
	}
	tx := pendingTx(t, h)
	if tx.CandidateMayHaveRun || tx.SelectedRelease != tx.OldRelease || tx.BackupReceipt != "" {
		t.Fatal("candidate selected on incomplete backup", tx)
	}
	if _, e = h.fs.Stat(path.Join(ProductionPaths().Control, "backups", tx.ID, "verified.json")); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("verified receipt published", e)
	}
	partial, e := readBounded(h.fs, path.Join(ProductionPaths().Control, "backups", tx.ID, "data/state.json"), 1024)
	if e != nil || len(partial) != 7 {
		t.Fatal("partial evidence not retained", len(partial), e)
	}
	after, e := inventory(h.fs, ProductionPaths().Data, goodOwner())
	if e != nil || !sameInventory(before, after) {
		t.Fatal("source changed", e)
	}
	for _, a := range h.actions {
		if a == ManagerStart {
			t.Fatal("candidate started")
		}
	}
}

func TestReviewReadinessPollsTransientAbsence(t *testing.T) {
	for _, kind := range []string{"listener", "health"} {
		t.Run(kind, func(t *testing.T) {
			calls, probes, pauses := 0, 0, 0
			observe := func(context.Context) (ProcessTuple, error) {
				calls++
				v := goodTuple()
				if kind == "listener" && calls <= 2 {
					v.ListenAddress = ""
					v.ListenSocketInode = 0
					v.OwnedByMainPID = false
					return v, errReadinessPending
				}
				return v, nil
			}
			probe := func(context.Context) error {
				probes++
				if kind == "health" && probes <= 2 {
					return errReadinessPending
				}
				return nil
			}
			got, e := observeReadiness(context.Background(), testRelease(), goodOwner(), observe, probe, func(context.Context, time.Duration) error { pauses++; return nil })
			if e != nil || !got.Ready || pauses < 2 || probes < 2 {
				t.Fatal(got, e, calls, probes, pauses)
			}
		})
	}
}

func TestReviewReadinessDeadlineAndUnsafeEvidence(t *testing.T) {
	for _, mode := range []string{"deadline", "foreign", "malformed", "identity-change", "probe-error"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
			defer cancel()
			calls, pauses := 0, 0
			got, e := observeReadiness(ctx, testRelease(), goodOwner(), func(context.Context) (ProcessTuple, error) {
				calls++
				v := goodTuple()
				switch mode {
				case "deadline":
					v.ListenAddress = ""
					v.ListenSocketInode = 0
					v.OwnedByMainPID = false
					return v, errReadinessPending
				case "foreign":
					v.OwnedByMainPID = false
				case "malformed":
					return v, errors.New("proc_tcp_invalid")
				case "identity-change":
					if calls > 2 {
						v.StartTime++
					}
				}
				return v, nil
			}, func(context.Context) error {
				if mode == "probe-error" {
					return errors.New("executable changed")
				}
				return nil
			}, func(ctx context.Context, _ time.Duration) error {
				pauses++
				if mode == "deadline" {
					<-ctx.Done()
					return ctx.Err()
				}
				return nil
			})
			if e == nil || got.Ready {
				t.Fatal("unsafe readiness accepted", got)
			}
			if mode == "deadline" && (!errors.Is(e, context.DeadlineExceeded) || pauses != 1) {
				t.Fatal("did not poll to deadline", e, pauses)
			}
			if (mode == "foreign" || mode == "malformed" || mode == "probe-error") && pauses != 0 {
				t.Fatal("unsafe evidence retried")
			}
		})
	}
}

func TestReviewUpgradeRetrySameAbortedCandidate(t *testing.T) {
	for _, fault := range []string{"unit-write", "reload", "receipt", "restart-old"} {
		t.Run(fault, func(t *testing.T) {
			h, old := transitionFixture(t)
			next := nextBundle(t, old.Manifest)
			switch fault {
			case "unit-write":
				h.fs.fail = "rename"
				h.fs.failPath = ProductionPaths().Unit
			case "receipt":
				h.fs.fail = "rename"
				h.fs.failPath = "receipt.json"
			default:
				h.fail = ManagerReload
			}
			first, e := Upgrade(context.Background(), h, next)
			if e == nil {
				t.Fatal("fault missed")
			}
			h.fs.fail = ""
			h.fail = ""
			if got, e := Settle(context.Background(), h, SettleRequest{TransactionID: first.TransactionID, Action: RestoreOldSelection}); e != nil || got.Status != "aborted_before_candidate" {
				t.Fatal(got, e)
			}
			if fault == "restart-old" {
				if _, e = Start(context.Background(), h, false); e != nil {
					t.Fatal(e)
				}
			}
			root, e := h.fs.Stat(bundleRelease(next).Directory)
			if e != nil {
				t.Fatal(e)
			}
			got, e := Upgrade(context.Background(), h, next)
			if e != nil || (got.Status != "installed_stopped" && got.Status != "running_management_ready") {
				t.Fatal("identical retry failed", got, e)
			}
			after, e := h.fs.Stat(bundleRelease(next).Directory)
			if e != nil || root != after {
				t.Fatal("candidate recreated", e)
			}
			if _, e = h.fs.Stat(path.Join(ProductionPaths().Control, "transactions", first.TransactionID+".json")); e != nil {
				t.Fatal("original provenance lost", e)
			}
		})
	}
}

type reviewPollingHost struct {
	*transitionHost
	mode         string
	observations int
}

func (h *reviewPollingHost) HealthAndOwnership(ctx context.Context, r Release, o Owner) (ProcessHealth, error) {
	if h.mode == "deadline" {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 10*time.Millisecond)
		defer cancel()
	}
	return observeReadiness(ctx, r, o, func(context.Context) (ProcessTuple, error) {
		h.observations++
		v := goodTuple()
		v.ExeSHA256 = r.BinarySHA256
		if h.mode == "foreign" {
			v.OwnedByMainPID = false
			return v, nil
		}
		if h.mode == "deadline" || h.observations < 3 {
			v.ListenAddress = ""
			v.ListenSocketInode = 0
			v.OwnedByMainPID = false
			return v, errReadinessPending
		}
		return v, nil
	}, func(context.Context) error { return nil }, func(ctx context.Context, _ time.Duration) error {
		if h.mode == "deadline" {
			<-ctx.Done()
			return ctx.Err()
		}
		return nil
	})
}
func TestReviewStartupPollsWithoutRepeatedStart(t *testing.T) {
	for _, mode := range []string{"delayed", "deadline", "foreign"} {
		t.Run(mode, func(t *testing.T) {
			base, _ := transitionFixture(t)
			h := &reviewPollingHost{transitionHost: base, mode: mode}
			out, e := Start(context.Background(), h, false)
			starts, stops := 0, 0
			for _, a := range h.actions {
				if a == ManagerStart {
					starts++
				}
				if a == ManagerStop {
					stops++
				}
			}
			if starts != 1 {
				t.Fatal("repeated start", h.actions)
			}
			if mode == "delayed" {
				if e != nil || !out.ManagementReady || stops != 0 {
					t.Fatal(out, e, h.actions)
				}
			} else {
				if e == nil || out.StopStatus != "verified_stopped" || stops != 1 || !pendingTx(t, base).CandidateMayHaveRun {
					t.Fatal("cleanup or possible-run lost", out, e, h.actions)
				}
			}
		})
	}
}
