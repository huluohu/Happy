package native

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path"
	"slices"
	"testing"
)

func TestForwardRecoveryChecksOriginalBackupWithoutOverwritingFailedCandidateState(t *testing.T) {
	ctx := context.Background()
	h, _, next, original := forwardTransitionFixture(t)
	data := path.Join(h.fs.root, ProductionPaths().Data, "state.json")
	failed := []byte(`{"synthetic":"written during the unconfirmed candidate start"}`)
	h.onAction = func(a ManagerAction) {
		if a == ManagerStart {
			if err := os.WriteFile(data, failed, 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	h.fail, h.unknown = ManagerStart, true
	out, err := Upgrade(ctx, h, next)
	if !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatalf("candidate start must be unconfirmed: %+v %v", out, err)
	}
	h.fail, h.unknown, h.onAction, h.actions = "", false, nil, nil
	check, err := CheckForwardUpgradeBackup(ctx, h, out.TransactionID)
	if err != nil || check.Status != "verified_application_backup" ||
		check.TransactionID != out.TransactionID || check.ManagementReady || len(check.AllowedActions) != 0 || len(h.actions) != 0 {
		t.Fatalf("operator backup verification must report without granting a restore: %+v %v", check, err)
	}
	h.snap.Unit.UnitFileState = "enabled"
	badCheck, err := CheckForwardUpgradeBackup(ctx, h, out.TransactionID)
	if err == nil || badCheck.Status != "refused" || len(badCheck.AllowedActions) != 0 || len(h.actions) != 0 {
		t.Fatalf("backup check must not override current boot intent: %+v %v", badCheck, err)
	}
	h.snap.Unit.UnitFileState = "disabled"
	opened, err := h.OpenOwned(ctx, ProductionPaths(), goodOwner(), ExistingInstall)
	if err != nil {
		t.Fatal(err)
	}
	c := opened.(*ownedCustody)
	defer c.Close()
	tx := pendingTx(t, h.transitionHost)
	if !tx.CandidateMayHaveRun {
		t.Fatal("missing durably recorded possible candidate execution")
	}
	if _, _, err = readForwardUpgradeBackup(ctx, c, tx); err == nil {
		t.Fatal("backup verified without the stopped state lock")
	}
	lease, _, err := lockStopped(ctx, h, c)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Close()
	got, inv, err := readForwardUpgradeBackup(ctx, c, tx)
	if err != nil || got.ID != tx.ID || inv.SHA256 != tx.StoppedInventorySHA256 {
		t.Fatalf("original backup not verified over changed live state: %#v %v", got, err)
	}
	row := slices.IndexFunc(inv.Entries, func(e TreeEntry) bool { return e.Name == "state.json" })
	if row < 0 || inv.Entries[row].SHA256 != digest(original) || inv.Entries[row].SHA256 == digest(failed) {
		t.Fatal("readback incorrectly used the failed candidate state as an original")
	}
	if b, e := os.ReadFile(data); e != nil || !bytes.Equal(b, failed) || len(h.actions) != 0 {
		t.Fatalf("read-only inspection changed candidate data or manager: %v %v", e, h.actions)
	}
	h.fs.writeFailurePath = "/upgrade-recovery/"
	h.fs.writeRemaining = 3
	if _, e := stageForwardRecoveryApplication(ctx, c, tx); !errors.Is(e, ErrChangesApplied) {
		t.Fatalf("interrupted stage must report a partial attempt: %v", e)
	}
	h.fs.writeFailurePath = ""
	staged, err := stageForwardRecoveryApplication(ctx, c, tx)
	if err != nil || staged.TransactionID != tx.ID || staged.BackupInventorySHA256 != tx.StoppedInventorySHA256 ||
		!hashPattern.MatchString(staged.StagedInventorySHA256) || len(h.actions) != 0 {
		t.Fatalf("failed to stage untouched application data: %+v %v", staged, err)
	}
	stagedRoot := path.Join(h.fs.root, ProductionPaths().Control, "upgrade-recovery", tx.ID)
	copyBytes, err := os.ReadFile(path.Join(stagedRoot, "application", "state.json"))
	if err != nil || !bytes.Equal(copyBytes, original) {
		t.Fatalf("detached staging did not retain original backup bytes: %v", err)
	}
	metadata, err := os.ReadFile(path.Join(stagedRoot, "verified.json"))
	if err != nil || !bytes.Equal(metadata, mustJSON(staged)) {
		t.Fatalf("staging did not retain its completed immutable receipt: %v", err)
	}
	if receipt, e := verifyForwardRecoveryStage(ctx, c, tx); e != nil || receipt != staged {
		t.Fatalf("cannot independently reverify the detached stage: %+v %v", receipt, e)
	}
	if same, e := stageForwardRecoveryApplication(ctx, c, tx); e != nil || same != staged {
		t.Fatalf("repeat must reverify a completed stage, without overwriting it: %+v %v", same, e)
	}
	if err := os.WriteFile(path.Join(stagedRoot, "application", "state.json"), bytes.Repeat([]byte("y"), len(original)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, e := verifyForwardRecoveryStage(ctx, c, tx); e == nil {
		t.Fatal("changed detached copy should no longer be verified")
	}
	if b, e := os.ReadFile(data); e != nil || !bytes.Equal(b, failed) || len(h.actions) != 0 {
		t.Fatalf("detached stage replaced current data or contacted manager: %v %v", e, h.actions)
	}
	wrong := tx
	wrong.StoppedInventorySHA256 = digest(failed)
	if _, _, e := readForwardUpgradeBackup(ctx, c, wrong); e == nil {
		t.Fatal("unrecorded transaction bindings accepted")
	}
	stored := path.Join(h.fs.root, ProductionPaths().Control, "backups", tx.ID, "data", "state.json")
	if err = os.WriteFile(stored, bytes.Repeat([]byte("x"), len(original)), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, e := readForwardUpgradeBackup(ctx, c, tx); e == nil || len(h.actions) != 0 {
		t.Fatal("a backup with a changed member was verified")
	}
	if b, e := os.ReadFile(data); e != nil || !bytes.Equal(b, failed) {
		t.Fatalf("refused backup changed candidate data: %v", e)
	}
}

func TestForwardRebootAdvisesVerifiedBackupRecoveryWithoutStarting(t *testing.T) {
	ctx := context.Background()
	h, _, next, _ := forwardTransitionFixture(t)
	h.fail, h.unknown = ManagerStart, true
	out, err := Upgrade(ctx, h, next)
	if !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatalf("expected an unconfirmed candidate start: %+v %v", out, err)
	}
	h.fail, h.unknown, h.actions, h.events = "", false, nil, nil
	h.snap.BootID = "new-boot-with-stopped-upgrade"
	tx := pendingTx(t, h.transitionHost)
	if !tx.CandidateMayHaveRun || tx.Phase != "start_intent" {
		t.Fatalf("wrong pre-restore transaction: %+v", tx)
	}
	base := path.Join(h.fs.root, ProductionPaths().Control)
	host := &forwardHandoffActionHost{forwardRecoveryFixtureHost: h}
	reader, err := host.ReadOwned(ctx, ProductionPaths(), goodOwner())
	if err != nil {
		t.Fatal(err)
	}
	pins := []string{"transaction.json", "activation.json", "receipt.json", tx.BackupReceipt}
	snapshot := func() []string {
		var rows []string
		for _, name := range pins {
			raw, e := reader.ReadRecord(name)
			if e != nil {
				t.Fatal(e)
			}
			rows = append(rows, digest(raw))
		}
		return rows
	}
	before := snapshot()
	advice, err := Reconcile(ctx, host, tx.ID)
	if err != nil || !slices.Contains(advice.AllowedActions, RestoreVerifiedApplication) ||
		slices.Contains(advice.AllowedActions, RestoreOldSelection) || advice.ManagementReady ||
		len(h.actions) != 0 || len(h.events) != 0 || !slices.Equal(before, snapshot()) {
		t.Fatalf("stopped post-reboot review did not offer the guarded backup path read-only: %+v %v %v", advice, err, h.events)
	}
	for _, state := range []string{"enabled", "masked"} {
		h.snap.Unit.UnitFileState = state
		advice, err := Reconcile(ctx, host, tx.ID)
		if slices.Contains(advice.AllowedActions, RestoreVerifiedApplication) || len(h.actions) != 0 {
			t.Fatalf("offered forward restore under %s: %+v %v", state, advice, err)
		}
	}
	h.snap.Unit.UnitFileState = "disabled"
	receiptPath := path.Join(base, tx.BackupReceipt)
	if err = os.Remove(receiptPath); err != nil {
		t.Fatal(err)
	}
	if advice, err := Reconcile(ctx, host, tx.ID); slices.Contains(advice.AllowedActions, RestoreVerifiedApplication) {
		t.Fatalf("offered forward restore without its bound receipt: %+v %v", advice, err)
	}
}
