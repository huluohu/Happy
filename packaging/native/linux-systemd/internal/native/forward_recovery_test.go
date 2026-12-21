package native

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path"
	"slices"
	"testing"
)

type forwardRecoveryFixtureHost struct{ *transitionHost }

func (h *forwardRecoveryFixtureHost) InspectAsService(ctx context.Context, rel Release, owner Owner) (Inspection, error) {
	i, err := h.transitionHost.InspectAsService(ctx, rel, owner)
	if err != nil || rel.Manifest.AdapterABI != 2 {
		return i, err
	}
	w := restartWireV2{Profile: rel.Manifest.CLIProfile, SourceCommit: rel.Manifest.SourceCommit}
	i.Source.Schema = 36
	i.Candidate = i.Source
	w.Result.Inspection = i
	w.Result.ReadSchemas = rel.Manifest.StateReadSchemas
	w.Result.WriteCeiling = rel.Manifest.StateWriteCeiling
	raw, err := json.Marshal(w)
	if err != nil {
		return Inspection{}, err
	}
	return parseReleaseInspection(rel, raw)
}

func forwardTransitionFixture(t *testing.T) (*forwardRecoveryFixtureHost, *VerifiedBundle, *VerifiedBundle, []byte) {
	t.Helper()
	ctx := context.Background()
	in := forwardProgramFixture(t, "predecessor")
	in.Format = restartInventoryV2
	var packed bytes.Buffer
	if _, err := BuildBundle(in, "candidate-v2-"+in.Product.SourceCommit, 1, &packed); err != nil {
		t.Fatal(err)
	}
	old, err := verifyBytes(t, packed.Bytes(), digest(packed.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	_, next := forwardBundleFixture(t, old.Manifest)
	base, _, _ := installHost(t)
	f := emptyInstallationFS(t)
	initial := &initialTransitionHost{&transitionHost{taskHost: base, fs: f}}
	if o, e := Install(ctx, initial, InstallRequest{Bundle: old, ServiceUser: "happy"}); e != nil {
		t.Fatal(o, e)
	}
	h := &forwardRecoveryFixtureHost{&transitionHost{taskHost: base, fs: f}}
	h.actions = nil
	h.snap.Unit = installedUnit()
	base.c.(*ownedCustody).observe = func() (HostSnapshot, error) { return h.snap, nil }
	data := ProductionPaths().Data
	putTest(t, f, data+"/state.json.lock", nil, 0600)
	stored := []byte(`{"synthetic":"configuration stays byte-for-byte on rollback"}`)
	putTest(t, f, data+"/state.json", stored, 0600)
	if _, err = Start(ctx, h, true); err != nil {
		t.Fatal(err)
	}
	h.actions = nil
	return h, old, next, stored
}

func TestNativeForwardRecoveryLostReloadResumesOnlyUnstartedOldSelection(t *testing.T) {
	ctx := context.Background()
	h, _, next, stored := forwardTransitionFixture(t)
	f := h.fs
	data := ProductionPaths().Data
	if _, err := h.Manager(ctx, ManagerStop); err != nil {
		t.Fatal(err)
	}
	up, err := Upgrade(ctx, h, next)
	if err != nil || up.Status != "boot_restore_pending" {
		t.Fatalf("verified model staging without candidate start: %+v %v", up, err)
	}
	req := SettleRequest{TransactionID: up.TransactionID, Action: RestoreOldSelection}
	h.fail, h.unknown = ManagerReload, true
	if _, err = Settle(ctx, h, req); !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatalf("reload loss not represented: %v", err)
	}
	h.fail, h.unknown = "", false
	h.actions = nil
	tx := pendingTx(t, h.transitionHost)
	if tx.CandidateMayHaveRun || tx.Phase != "restore_selection_intent" {
		t.Fatal("unexpected candidate authority")
	}
	if read, e := Reconcile(ctx, h, tx.ID); e != nil || !slices.Equal(read.AllowedActions, []SettlementAction{RestoreOldSelection}) || len(h.actions) != 0 {
		t.Fatalf("lost reload recovery: %+v %v", read, e)
	}
	member := path.Join(f.root, tx.NewRelease.Directory, evidencePath(tx.OldRelease.BinarySHA256, tx.NewRelease.BinarySHA256))
	authentic, err := os.ReadFile(member)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(member, append(bytes.Clone(authentic), ' '), 0644); err != nil {
		t.Fatal(err)
	}
	if wait, e := Reconcile(ctx, h, tx.ID); e == nil || len(wait.AllowedActions) != 0 || len(h.actions) != 0 {
		t.Fatalf("changed archived proof offered rollback: %+v %v", wait, e)
	}
	if _, e := Settle(ctx, h, req); e == nil || len(h.actions) != 0 {
		t.Fatal("changed archived proof allowed rollback")
	}
	if err = os.WriteFile(member, authentic, 0644); err != nil {
		t.Fatal(err)
	}
	got, err := Settle(ctx, h, req)
	if err != nil || got.Status != "aborted_before_candidate" || got.ManagementReady || got.BootEnabled ||
		!slices.Equal(h.actions, []ManagerAction{ManagerReload}) {
		t.Fatalf("old stopped selection not restored: %+v %v actions %v", got, err, h.actions)
	}
	raw, e := os.ReadFile(path.Join(f.root, data, "state.json"))
	if e != nil || !bytes.Equal(raw, stored) {
		t.Fatalf("configuration changed: %v", e)
	}
}

func TestNativeForwardRunningUpgradeRetainsStateAndExternalFiles(t *testing.T) {
	ctx := context.Background()
	h, old, next, config := forwardTransitionFixture(t)
	userFile := path.Join(t.TempDir(), "retained-user-file")
	content := []byte("owned user-file data outside the application directory")
	if err := os.WriteFile(userFile, content, 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := Preflight(ctx, h, "upgrade", InstallRequest{Bundle: next, ServiceUser: "happy"}); err != nil ||
		out.Status != "preflight_passed" || len(h.actions) != 0 {
		t.Fatalf("read-only forward preflight: %+v, %v; %v", out, err, h.actions)
	}
	h.onAction = func(a ManagerAction) {
		if a == ManagerStart {
			tx := pendingTx(t, h.transitionHost)
			gate := publicGate(t, h.transitionHost)
			if !tx.CandidateMayHaveRun || tx.BackupReceipt == "" || tx.StoppedInventorySHA256 == "" ||
				gate.State != "start-authorized" || gate.ReleaseID != next.Manifest.ReleaseID {
				t.Fatal("candidate launched before the durable backup and start boundary")
			}
		}
	}
	out, err := Upgrade(ctx, h, next)
	want := []ManagerAction{ManagerDisable, ManagerStop, ManagerReload, ManagerStart, ManagerEnable}
	if err != nil || out.Status != "running_management_ready" || !out.ManagementReady || !out.BootEnabled ||
		!slices.Equal(h.actions, want) || publicGate(t, h.transitionHost).ReleaseID != next.Manifest.ReleaseID ||
		old.Manifest.ReleaseID == next.Manifest.ReleaseID {
		t.Fatalf("exact forward upgrade: %+v, %v; %v", out, err, h.actions)
	}
	for _, item := range []struct {
		name string
		want []byte
	}{
		{path.Join(h.fs.root, ProductionPaths().Data, "state.json"), config},
		{userFile, content},
	} {
		got, err := os.ReadFile(item.name)
		if err != nil || !bytes.Equal(got, item.want) {
			t.Fatalf("bytes changed at %s: %v", path.Base(item.name), err)
		}
	}
}

func TestNativeForwardUnknownCandidateStartDoesNotAuthorizeOldSelection(t *testing.T) {
	ctx := context.Background()
	h, _, next, config := forwardTransitionFixture(t)
	h.fail, h.unknown = ManagerStart, true
	out, err := Upgrade(ctx, h, next)
	if !errors.Is(err, ErrOutcomeUnknown) || out.TransactionID == "" ||
		!pendingTx(t, h.transitionHost).CandidateMayHaveRun {
		t.Fatalf("missing durably recorded uncertain start: %+v, %v", out, err)
	}
	h.fail, h.unknown, h.actions = "", false, nil
	advice, err := Reconcile(ctx, h, out.TransactionID)
	if slices.Contains(advice.AllowedActions, RestoreOldSelection) || len(h.actions) != 0 {
		t.Fatalf("read-only inquiry offered unsafe restore: %+v, %v", advice, err)
	}
	if _, err := Settle(ctx, h, SettleRequest{TransactionID: out.TransactionID, Action: RestoreOldSelection}); err == nil ||
		len(h.actions) != 0 {
		t.Fatalf("uncertain candidate start allowed old selection: %v; %v", err, h.actions)
	}
	got, err := os.ReadFile(path.Join(h.fs.root, ProductionPaths().Data, "state.json"))
	if err != nil || !bytes.Equal(got, config) {
		t.Fatalf("refused rollback changed configuration: %v", err)
	}
}
