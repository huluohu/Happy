package native

import (
	"context"
	"errors"
	"os"
	"path"
	"slices"
	"testing"
)

func TestReconcileRestoreRequiresCurrentStoppedObservation(t *testing.T) {
	ctx := context.Background()
	h, old := transitionFixture(t)
	if _, err := Start(ctx, h, true); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Manager(ctx, ManagerStop); err != nil {
		t.Fatal(err)
	}
	up, err := Upgrade(ctx, h, nextBundle(t, old.Manifest))
	if err != nil || up.Status != "boot_restore_pending" {
		t.Fatal(up, err)
	}
	req := SettleRequest{TransactionID: up.TransactionID, Action: RestoreOldSelection}
	check := func(want bool) {
		t.Helper()
		h.actions, h.events, h.fs.events = nil, nil, nil
		rec, err := Reconcile(ctx, h, req.TransactionID)
		if err != nil || rec.ManagementReady || rec.BootEnabled || len(h.actions) != 0 ||
			slices.Contains(rec.AllowedActions, RestoreOldSelection) != want {
			t.Fatalf("reconcile offered rollback without the matching live stop evidence: %+v %v", rec, err)
		}
	}
	h.snap.Unit.Job = "42"
	check(false)
	h.snap.Unit.Job = ""
	check(true)
}

// A manual re-selection can publish the old unit before its reload result
// arrives. The installation receipt still describes the new selection.
func TestReconcileRestoreWithInterruptedReceipt(t *testing.T) {
	for _, mode := range []string{"reload-lost", "crossed-unit", "wrong-owner", "missing", "malformed", "missing-backup"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			h, old := transitionFixture(t)
			if _, err := Start(ctx, h, true); err != nil {
				t.Fatal(err)
			}
			if _, err := h.Manager(ctx, ManagerStop); err != nil {
				t.Fatal(err)
			}
			up, err := Upgrade(ctx, h, nextBundle(t, old.Manifest))
			if err != nil || up.Status != "boot_restore_pending" {
				t.Fatal(up, err)
			}
			req := SettleRequest{TransactionID: up.TransactionID, Action: RestoreOldSelection}
			h.fail, h.unknown = ManagerReload, true
			if _, err = Settle(ctx, h, req); !errors.Is(err, ErrOutcomeUnknown) {
				t.Fatal("missed lost reload", err)
			}
			h.fail, h.unknown = "", false
			tx := pendingTx(t, h)
			if tx.Phase != "restore_selection_intent" || tx.SelectedRelease != tx.OldRelease || tx.CandidateMayHaveRun || publicGate(t, h).State != "blocked" {
				t.Fatal("wrong interrupted state")
			}
			p := path.Join(h.fs.root, ProductionPaths().Control, "receipt.json")
			raw, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			var r InstallationReceipt
			if err = decodeClosed(raw, transactionLimit, &r); err != nil || r.Release != tx.NewRelease || r.UnitSHA256 != tx.NewUnitSHA256 {
				t.Fatal("expected previous receipt", err)
			}
			switch mode {
			case "crossed-unit":
				r.UnitSHA256 = tx.OldUnitSHA256
				err = os.WriteFile(p, mustJSON(r), 0600)
			case "wrong-owner":
				r.InstallID = "different-install"
				err = os.WriteFile(p, mustJSON(r), 0600)
			case "missing":
				err = os.Remove(p)
			case "malformed":
				err = os.WriteFile(p, []byte("{"), 0600)
			case "missing-backup":
				err = os.Remove(path.Join(h.fs.root, ProductionPaths().Control, tx.BackupReceipt))
			}
			if err != nil {
				t.Fatal(err)
			}
			h.actions = nil
			rec, err := Reconcile(ctx, h, tx.ID)
			if len(h.actions) != 0 || rec.ManagementReady || rec.BootEnabled {
				t.Fatal("reconcile changed or endorsed the service")
			}
			if mode != "reload-lost" {
				if err == nil || len(rec.AllowedActions) != 0 {
					t.Fatal("advice with unbound evidence", rec, err)
				}
				if _, err = Settle(ctx, h, req); err == nil || len(h.actions) != 0 {
					t.Fatal("restored with unbound evidence")
				}
				return
			}
			if err != nil || !slices.Equal(rec.AllowedActions, []SettlementAction{RestoreOldSelection}) {
				t.Fatal("wrong recovery actions", rec, err)
			}
			got, err := Settle(ctx, h, req)
			if err != nil || got.Status != "aborted_before_candidate" || got.ManagementReady || got.BootEnabled || !slices.Equal(h.actions, []ManagerAction{ManagerReload}) {
				t.Fatal("stopped old selection not recovered", got, err, h.actions)
			}
		})
	}
}

func TestRestoreOldSelectionRechecksStoppedTreeAfterReload(t *testing.T) {
	for _, mode := range []string{"unchanged", "changed", "unreadable"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			h, old := transitionFixture(t)
			if _, err := Start(ctx, h, true); err != nil {
				t.Fatal(err)
			}
			if _, err := h.Manager(ctx, ManagerStop); err != nil {
				t.Fatal(err)
			}
			up, err := Upgrade(ctx, h, nextBundle(t, old.Manifest))
			if err != nil || up.Status != "boot_restore_pending" {
				t.Fatal(up, err)
			}
			record := path.Join(h.fs.root, ProductionPaths().Control, "receipt.json")
			earlierReceipt, err := os.ReadFile(record)
			if err != nil {
				t.Fatal(err)
			}
			state := path.Join(ProductionPaths().Data, "state.json")
			config := path.Join(h.fs.root, state)
			changed := []byte(`{"synthetic":"replacement from separate maintenance"}`)
			h.actions = nil
			h.onAction = func(a ManagerAction) {
				if a != ManagerReload {
					t.Fatalf("unexpected rollback manager action: %s", a)
				}
				switch mode {
				case "changed":
					if err := os.WriteFile(config, changed, 0600); err != nil {
						t.Fatal(err)
					}
				case "unreadable":
					h.fs.fail, h.fs.failPath = "open", state
				}
			}
			got, err := Settle(ctx, h, SettleRequest{TransactionID: up.TransactionID, Action: RestoreOldSelection})
			if got.ManagementReady || got.BootEnabled || !slices.Equal(h.actions, []ManagerAction{ManagerReload}) {
				t.Fatal("rollback started or enabled the service", got, err, h.actions)
			}
			finalReceipt, readErr := os.ReadFile(record)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if mode == "unchanged" {
				if err != nil || got.Status != "aborted_before_candidate" || sameRaw(finalReceipt, earlierReceipt) ||
					publicGate(t, h).State != "selected" {
					t.Fatal("could not confirm the unchanged stopped rollback", got, err)
				}
				return
			}
			want := "restore_stopped_inventory_" + mode
			if mode == "unreadable" {
				want = "restore_stopped_inventory_unverified"
			}
			if err == nil || !errors.Is(err, ErrChangesApplied) || got.Code != want || got.Status != "settle_partial" ||
				!sameRaw(finalReceipt, earlierReceipt) || publicGate(t, h).State != "blocked" {
				t.Fatal("reported a completed rollback without the final stopped tree", got, err)
			}
			tx := pendingTx(t, h)
			unit, readErr := os.ReadFile(path.Join(h.fs.root, ProductionPaths().Unit))
			if readErr != nil || digest(unit) != tx.OldUnitSHA256 || tx.Phase != "restore_selection_intent" ||
				tx.CandidateMayHaveRun || tx.TerminalStatus != "" {
				t.Fatal("expected old unit bytes but unfinished, blocked settlement", tx, readErr)
			}
			if mode == "changed" {
				after, readErr := os.ReadFile(config)
				if readErr != nil || !sameRaw(after, changed) {
					t.Fatal("rollback overwrote maintained configuration", readErr)
				}
			}
		})
	}
}
