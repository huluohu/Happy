//go:build linux

package native

import (
	"errors"
	"strings"
	"testing"
)

func TestManagerReloadVerifiesStagedUpgradeBeforePublishingSelection(t *testing.T) {
	old := ReleaseIdentity{ID: "old"}
	next := ReleaseIdentity{ID: "new"}
	tx := Transaction{ID: strings.Repeat("a", 32), Operation: "upgrade", Phase: "selection_intent",
		SelectedRelease: old, OldRelease: old, NewRelease: next, GateState: "blocked",
		OldUnitSHA256: strings.Repeat("1", 64), NewUnitSHA256: strings.Repeat("2", 64),
		BackupReceipt:          "backups/" + strings.Repeat("a", 32) + "/verified.json",
		StoppedInventorySHA256: strings.Repeat("3", 64)}
	gate := activationFor(tx, strings.Repeat("b", 32), "fixture-boot", "blocked")
	verify := func(got ReleaseIdentity) (Release, error) {
		if got != next {
			return Release{}, errors.New("reload compared the newly loaded unit with the predecessor")
		}
		return Release{ID: got.ID}, nil
	}
	check := func(r Release) error {
		if r.ID != next.ID {
			return errors.New("manager checked the wrong loaded definition")
		}
		return nil
	}
	diskCheck := func(r Release, sum string) error {
		if r.ID != next.ID || sum != tx.NewUnitSHA256 {
			return errors.New("reload checked the wrong staged unit")
		}
		return nil
	}
	if err := verifyManagerReloadSelection(tx, gate, gate.InstallID, verify, diskCheck, check); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name   string
		mutate func(*Transaction, *Activation)
	}{
		{"prematurely-selected", func(t *Transaction, _ *Activation) { t.SelectedRelease = t.NewRelease }},
		{"already-dispatched", func(t *Transaction, _ *Activation) { t.CandidateMayHaveRun = true }},
		{"not-blocked", func(_ *Transaction, a *Activation) { a.State = "selected" }},
		{"wrong-prior-unit", func(_ *Transaction, a *Activation) { a.UnitSHA256 = tx.NewUnitSHA256 }},
		{"unverified-backup", func(t *Transaction, _ *Activation) { t.BackupReceipt = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed, changedGate := tx, gate
			tc.mutate(&changed, &changedGate)
			releaseRead := func(ReleaseIdentity) (Release, error) {
				t.Fatal("invalid selection reached release verification")
				return Release{}, nil
			}
			if err := verifyManagerReloadSelection(changed, changedGate, gate.InstallID, releaseRead, diskCheck, check); err == nil {
				t.Fatal("invalid selection accepted")
			}
		})
	}
	diskErr := errors.New("staged unit bytes changed")
	badDisk := func(Release, string) error { return diskErr }
	neverLoaded := func(Release) error { t.Fatal("unverified staged unit reached loaded-definition check"); return nil }
	if err := verifyManagerReloadSelection(tx, gate, gate.InstallID, verify, badDisk, neverLoaded); !errors.Is(err, diskErr) {
		t.Fatalf("changed staged unit: %v", err)
	}

	tx.Phase = "restore_selection_intent"
	if err := verifyManagerReloadSelection(tx, gate, gate.InstallID, func(i ReleaseIdentity) (Release, error) {
		if i != old {
			t.Fatal("restore must read old release")
		}
		return Release{ID: i.ID}, nil
	}, func(Release, string) error { t.Fatal("restore used new-unit check"); return nil }, func(r Release) error {
		if r.ID != old.ID {
			t.Fatal("restore must check old definition")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
