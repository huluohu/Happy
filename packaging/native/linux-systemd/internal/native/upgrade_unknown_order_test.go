package native

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path"
	"reflect"
	"strings"
	"testing"
)

// This is a controller boundary fixture, not a real systemd upgrade or a newly
// approved successor artifact. Synthetic bundles and the pinned safe projection
// remain confined to the existing temporary fake filesystem and manager.
type nativeUpgradeUnknownOrderHost struct {
	*transitionHost
	t            *testing.T
	input        []byte
	old          ReleaseIdentity
	calls, early int
}

func (h *nativeUpgradeUnknownOrderHost) InspectAsService(_ context.Context, r Release, o Owner) (Inspection, error) {
	h.t.Helper()
	if len(h.actions) == 0 {
		h.early++
		if releaseIdentity(r) != h.old || o != goodOwner() {
			h.t.Fatal("wrong pre-stop inspector")
		}
		return ParseInspection(h.input)
	}
	h.calls++
	h.events = append(h.events, "inspect:"+r.ID)
	if h.calls != 1 || releaseIdentity(r) != h.old || o != goodOwner() {
		h.t.Fatalf("wrong inspector, count, or release: count=%d id=%q", h.calls, r.ID)
	}
	if !reflect.DeepEqual(h.actions, []ManagerAction{ManagerDisable, ManagerStop}) ||
		h.snap.Unit.UnitFileState != "disabled" || validateStoppedObservation(h.snap) != nil {
		h.t.Fatalf("cold inspector called before verified stop: %v %+v", h.actions, h.snap.Unit)
	}
	tx := pendingTx(h.t, h.transitionHost)
	if tx.Phase != "stopped" || tx.StoppedInventorySHA256 == "" || tx.BackupReceipt != "" ||
		tx.OldRelease != h.old || tx.SelectedRelease != h.old || tx.CandidateMayHaveRun {
		h.t.Fatalf("cold custody or selection changed before old inspection: %+v", tx)
	}
	return ParseInspection(h.input)
}

func TestNativeUpgradeRunningUnknownReceiptDistinguishesPreflightFromColdRefusal(t *testing.T) {
	ctx := context.Background()
	h, previous := transitionFixture(t)
	next := nextBundle(t, previous.Manifest)
	paths := ProductionPaths()
	if out, err := Start(ctx, h, true); err != nil || !out.ManagementReady || !out.BootEnabled || h.snap.Unit.MainPID == 0 {
		t.Fatalf("fixture failed to enter running-enabled: %+v %v", out, err)
	}
	old := releaseIdentity(bundleRelease(previous))
	raw, err := os.ReadFile("testdata/inspection-historical-unknown.json")
	if err != nil {
		t.Fatal(err)
	}
	adap := &nativeUpgradeUnknownOrderHost{transitionHost: h, t: t, input: raw, old: old}

	bytesAt := func(name string, limit int64) []byte {
		t.Helper()
		raw, err := readBounded(h.fs, name, limit)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	inv := func() TreeInventory {
		t.Helper()
		x, err := inventory(h.fs, paths.Data, goodOwner())
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	before := inv()
	beforeManager := h.snap.Unit
	receiptPath := path.Join(paths.Control, "receipt.json")
	oldReceipt := bytesAt(receiptPath, 64<<10)
	oldUnit := bytesAt(paths.Unit, 64<<10)
	oldGate := bytesAt(paths.Activation, 16<<10)
	txPath := path.Join(paths.Control, "transaction.json")
	newDir := bundleRelease(next).Directory
	absent := func(name string) {
		t.Helper()
		if _, err := h.fs.Stat(name); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected change at %s: %v", name, err)
		}
	}
	absent(txPath)
	absent(newDir)
	h.events, h.actions, h.fs.events = nil, nil, nil

	out, err := Preflight(ctx, adap, "upgrade", InstallRequest{Bundle: next, ServiceUser: goodOwner().Name})
	if err != nil || out.Status != "preflight_passed" || out.Code != "cold_inspection_still_required" || out.TransactionID != "" {
		t.Fatalf("relation preflight misreported readiness: %+v %v", out, err)
	}
	if adap.calls != 0 || adap.early != 1 || len(h.actions) != 0 || !reflect.DeepEqual(h.events, []string{"health:" + old.ID, "health:" + old.ID}) || !reflect.DeepEqual(beforeManager, h.snap.Unit) {
		t.Fatalf("relation preflight inspected, locked or disrupted service: %d %v %v", adap.calls, h.actions, h.events)
	}
	for _, event := range h.fs.events {
		for _, mutation := range []string{"create:", "mkdir:", "rename:", "remove:", "filesync:", "dirsync:", "lock:"} {
			if strings.HasPrefix(event, mutation) {
				t.Fatalf("relation preflight mutated: %s", event)
			}
		}
	}
	absent(txPath)
	absent(newDir)
	if !sameInventory(before, inv()) || !bytes.Equal(oldUnit, bytesAt(paths.Unit, 64<<10)) ||
		!bytes.Equal(oldGate, bytesAt(paths.Activation, 16<<10)) || !bytes.Equal(oldReceipt, bytesAt(receiptPath, 64<<10)) {
		t.Fatal("relation preflight modified active installation")
	}

	// The cold transition must still have exactly its own action order.
	h.events = nil

	h.onAction = func(a ManagerAction) {
		tx := pendingTx(t, h)
		gate := publicGate(t, h)
		if tx.Phase != "quiesce_intent" || gate.State != "blocked" || gate.ReleaseID != old.ID ||
			tx.CandidateMayHaveRun || h.snap.Unit.MainPID != beforeManager.MainPID {
			t.Fatalf("manager %q called without old quiesce custody and exact active PID", a)
		}
	}
	out, err = Upgrade(ctx, adap, next)
	if !errors.Is(err, errUpgradeUnresolvedJobs) || !errors.Is(err, ErrChangesApplied) ||
		out.Status != "upgrade_partial" || out.Code != "upgrade_unresolved_jobs" || out.TransactionID == "" {
		t.Fatalf("cold upgrade refusal misreported availability or state: %+v %v", out, err)
	}
	want := []string{"operation-lock", "manager:disable", "manager:stop", "inspect:" + old.ID}
	if adap.calls != 1 || !reflect.DeepEqual(want, h.events) || !reflect.DeepEqual(h.actions, []ManagerAction{ManagerDisable, ManagerStop}) {
		t.Fatalf("unexpected or missing stop/refusal ordering: %v %v", h.events, h.actions)
	}
	after := pendingTx(t, h)
	if after.ID != out.TransactionID || after.Phase != "stopped" || !after.DesiredRunning || !after.DesiredBoot ||
		after.StoppedInventorySHA256 != before.SHA256 || after.SelectedRelease != old ||
		after.BackupReceipt != "" || after.CandidateMayHaveRun || len(after.Attempts) != 0 {
		t.Fatalf("unresolved refusal lost original intent, data or selection: %+v", after)
	}
	if !sameInventory(before, inv()) || !bytes.Equal(oldUnit, bytesAt(paths.Unit, 64<<10)) ||
		!bytes.Equal(oldReceipt, bytesAt(receiptPath, 64<<10)) ||
		h.snap.Unit.UnitFileState != "disabled" || validateStoppedObservation(h.snap) != nil {
		t.Fatal("unresolved partial refusal modified app data/selected unit/receipt, or did not stop service")
	}
	if gate := publicGate(t, h); gate.State != "blocked" || gate.TransactionID != out.TransactionID ||
		gate.ReleaseID != old.ID || gate.CandidateMayHaveRun {
		t.Fatal("old stopped activation not fenced")
	}
	absent(path.Join(paths.Control, "backups", after.ID, "verified.json"))
	if _, err := h.fs.Stat(newDir); err != nil {
		t.Fatal("unresolved check is after verified candidate staging", err)
	}
}
