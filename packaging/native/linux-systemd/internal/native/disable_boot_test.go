package native

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

func enabledStopped(t *testing.T) *transitionHost {
	t.Helper()
	h, _ := transitionFixture(t)
	if _, err := Start(context.Background(), h, true); err != nil {
		t.Fatal(err)
	}
	if out, err := Stop(context.Background(), h); err != nil || !out.BootEnabled {
		t.Fatal(out, err)
	}
	h.actions = nil
	return h
}

func TestDisableAtBootThenColdBackup(t *testing.T) {
	h := enabledStopped(t)
	ctx := context.Background()
	if _, err := BackupApp(ctx, h); err == nil {
		t.Fatal("cold backup accepted enabled service")
	}
	h.onAction = func(action ManagerAction) {
		tx := pendingTx(t, h)
		gate := publicGate(t, h)
		if action != ManagerDisable || tx.Operation != "stop" || terminalAction(tx) != LeaveStopped || !tx.DesiredBoot || gate.TransactionID != tx.ID || gate.State != "blocked" {
			t.Fatal("manager called without disabled gate and intent", action, gate, tx)
		}
	}
	out, err := DisableAtBoot(ctx, h)
	if err != nil || out.Status != "installed_stopped" || out.BootEnabled == nil || *out.BootEnabled || out.ManagementReady || !validID(out.TransactionID) || publicGate(t, h).State != "selected" {
		t.Fatal(out, err)
	}
	assertDisableBootJSON(t, out, "false")
	if len(h.actions) != 1 || h.actions[0] != ManagerDisable {
		t.Fatal(h.actions)
	}
	if settled, err := Settle(ctx, h, SettleRequest{TransactionID: out.TransactionID, Action: LeaveStopped}); err != nil || settled.Status != "installed_stopped" {
		t.Fatal(settled, err)
	}
	if again, err := DisableAtBoot(ctx, h); err != nil || again.TransactionID != "" || again.BootEnabled == nil || *again.BootEnabled || len(h.actions) != 1 {
		t.Fatal(again, err)
	}
	if backup, err := BackupApp(ctx, h); err != nil || backup.Status != "verified" {
		t.Fatal(backup, err)
	}
	h.onAction = nil
	if started, err := Start(ctx, h, false); err != nil || started.BootEnabled || !started.ManagementReady {
		t.Fatal(started, err)
	}
}

func TestDisableAtBootNoopAndRefusal(t *testing.T) {
	ctx := context.Background()
	h, _ := transitionFixture(t)
	initial := publicGate(t, h)
	if out, err := DisableAtBoot(ctx, h); err != nil || out.TransactionID != "" || out.BootEnabled == nil || *out.BootEnabled || publicGate(t, h) != initial || len(h.actions) != 0 {
		t.Fatal(out, err)
	}
	if _, err := Start(ctx, h, true); err != nil {
		t.Fatal(err)
	}
	before := publicGate(t, h)
	h.actions = nil
	if _, err := DisableAtBoot(ctx, h); err == nil || publicGate(t, h) != before || len(h.actions) != 0 {
		t.Fatal("stopped running service")
	}
	if _, err := Stop(ctx, h); err != nil {
		t.Fatal(err)
	}
	h.actions = nil
	for _, change := range []func(){
		func() { h.snap.Unit.Job = "pending" },
		func() { h.snap.CgroupEmpty = false },
		func() { h.snap.Account.UID++ },
		func() { h.snap.Unit.DropInPaths = []string{"/foreign"} },
		func() { h.snap.Unit.UnitFileState = "disabled" },
	} {
		saved := h.snap
		change()
		if _, err := DisableAtBoot(ctx, h); err == nil || publicGate(t, h) != before || len(h.actions) != 0 {
			t.Fatal("accepted drift")
		}
		h.snap = saved
	}
}

func TestDisableAtBootLostReceiptAndExplicitSettlement(t *testing.T) {
	h := enabledStopped(t)
	h.fail, h.unknown = ManagerDisable, true
	h.onAction = func(ManagerAction) { h.snap.Unit.UnitFileState = "disabled" }
	ctx := context.Background()
	out, err := DisableAtBoot(ctx, h)
	if !errors.Is(err, ErrOutcomeUnknown) || out.Status != "disable-at-boot_unknown" || out.TransactionID != pendingTx(t, h).ID || publicGate(t, h).State != "blocked" {
		t.Fatal(out, err)
	}
	assertDisableBootJSON(t, out, "")
	if _, err = DisableAtBoot(ctx, h); err == nil || len(h.actions) != 1 {
		t.Fatal("unsettled attempt replayed")
	}
	h.fail = ""
	settled, err := Settle(ctx, h, SettleRequest{TransactionID: out.TransactionID, Action: LeaveStopped})
	if err != nil || settled.Status != "installed_stopped" || len(h.actions) != 1 || settled.BootEnabled {
		t.Fatal(settled, err)
	}
}

func TestDisableAtBootDriftDuringDisable(t *testing.T) {
	h := enabledStopped(t)
	h.onAction = func(ManagerAction) { h.snap.BootID = "boot-changed" }
	out, err := DisableAtBoot(context.Background(), h)
	if err == nil || out.Status == "installed_stopped" || out.TransactionID != pendingTx(t, h).ID || publicGate(t, h).State != "blocked" || len(h.actions) != 1 {
		t.Fatal(out, err)
	}
}

func TestDisableAtBootUnknownIntentDoesNotCallManager(t *testing.T) {
	h := enabledStopped(t)
	fs := h.fs
	fs.mutate = func(event string) {
		if event == "rename:"+ProductionPaths().Control+"/transaction.json" {
			fs.mutate = nil
			fs.fail = "dirsync"
			fs.failPath = ProductionPaths().Control
		}
	}
	out, err := DisableAtBoot(context.Background(), h)
	assertDisableBootJSON(t, out, "true")
	if !errors.Is(err, ErrOutcomeUnknown) || !validID(out.TransactionID) || pendingTx(t, h).ID != out.TransactionID || len(h.actions) != 0 || publicGate(t, h).State != "ready" {
		t.Fatal(out, err, h.actions)
	}
}

func assertDisableBootJSON(t *testing.T, out DisableBootResult, want string) {
	t.Helper()
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || string(fields["bootEnabled"]) != want || string(fields["transactionID"]) != string(mustJSON(out.TransactionID)) {
		t.Fatal("misleading boot receipt", string(raw), err)
	}
}
