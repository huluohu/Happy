package native

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path"
	"reflect"
	"testing"
)

func TestUpgradeRechecksStoppedInventoryAfterReload(t *testing.T) {
	for _, change := range []string{"unchanged", "different-content", "unreadable-inventory"} {
		t.Run(change, func(t *testing.T) {
			ctx := context.Background()
			h, previous := transitionFixture(t)
			paths := ProductionPaths()
			filename := path.Join(paths.Data, "local-settings.json")
			putTest(t, h.fs, filename, []byte(`{"value":"old"}`), 0600)
			if out, err := Start(ctx, h, true); err != nil || !out.ManagementReady {
				t.Fatal(out, err)
			}
			h.actions = nil
			local, err := h.fs.resolve(filename)
			if err != nil {
				t.Fatal(err)
			}
			receiptPath, err := h.fs.resolve(path.Join(paths.Control, "receipt.json"))
			if err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(receiptPath)
			if err != nil {
				t.Fatal(err)
			}
			reloaded := false
			h.onAction = func(action ManagerAction) {
				if action != ManagerReload {
					return
				}
				reloaded = true
				if change == "different-content" {
					if err := os.WriteFile(local, []byte(`{"value":"new"}`), 0600); err != nil {
						t.Fatal(err)
					}
				}
				if change == "unreadable-inventory" {
					if err := os.Chmod(local, 0644); err != nil {
						t.Fatal(err)
					}
				}
			}
			out, err := Upgrade(ctx, h, nextBundle(t, previous.Manifest))
			if !reloaded {
				t.Fatalf("did not reach reload: %+v %v", out, err)
			}
			if change == "unchanged" {
				if err != nil || !out.ManagementReady || !out.BootEnabled {
					t.Fatal(out, err)
				}
				return
			}

			want := "upgrade_stopped_inventory_changed"
			if change == "unreadable-inventory" {
				want = "upgrade_stopped_inventory_unverified"
			}
			if !errors.Is(err, ErrChangesApplied) || out.Status != "upgrade_partial" || out.Code != want ||
				out.ManagementReady || out.BootEnabled || out.TransactionID == "" ||
				!reflect.DeepEqual(h.actions, []ManagerAction{ManagerDisable, ManagerStop, ManagerReload}) {
				t.Fatalf("unproved stopped application inventory accepted: %+v %v %v", out, err, h.actions)
			}
			tx := pendingTx(t, h)
			if tx.Phase != "selection_intent" || tx.SelectedRelease != releaseIdentity(bundleRelease(previous)) ||
				tx.CandidateMayHaveRun || tx.BackupReceipt == "" || publicGate(t, h).State != "blocked" {
				t.Fatalf("lost stopped selection or backup: %+v", tx)
			}
			backup, err := h.fs.resolve(path.Join(paths.Control, tx.BackupReceipt))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(backup); err != nil {
				t.Fatalf("lost verified backup: %v", err)
			}
			after, err := os.ReadFile(receiptPath)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("refusal published a different selection receipt", err)
			}
		})
	}
}
