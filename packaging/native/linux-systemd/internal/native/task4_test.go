package native

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"reflect"
	"strings"
	"testing"
)

// All effects below are confined to owned temporary files. No subprocesses,
// actual accounts, sockets or service manager are used by this test transport.
type transitionHost struct {
	*taskHost
	fs         *fakeFS
	events     []string
	fail       ManagerAction
	unknown    bool
	notReady   bool
	unresolved int
	onAction   func(ManagerAction)
}

func (h *transitionHost) OpenOwned(_ context.Context, _ Paths, _ Owner, _ Purpose) (Custody, error) {
	h.events = append(h.events, "operation-lock")
	base := h.c.(*ownedCustody)
	c := *base
	c.closed = false
	c.state = nil
	c.operation = closerFunc(func() error { return nil })
	c.observe = func() (HostSnapshot, error) { return h.snap, nil }
	return &c, nil
}
func (h *transitionHost) Manager(_ context.Context, a ManagerAction) (UnitSnapshot, error) {
	h.events = append(h.events, "manager:"+string(a))
	h.actions = append(h.actions, a)
	if h.onAction != nil {
		h.onAction(a)
	}
	if h.fail == a {
		if h.unknown {
			return h.snap.Unit, uncertainOutcome(errors.New("lost_command_result"))
		}
		return h.snap.Unit, errors.New("command_refused")
	}
	switch a {
	case ManagerStop:
		h.snap.StoppedVerified = true
		h.snap.CgroupEmpty = true
		h.snap.ProductProcessAbsent = true
		h.snap.Unit.ActiveState = "inactive"
		h.snap.Unit.SubState = "dead"
		h.snap.Unit.MainPID = 0
		h.snap.Unit.Job = ""
	case ManagerDisable:
		h.snap.Unit.UnitFileState = "disabled"
	case ManagerEnable:
		h.snap.Unit.UnitFileState = "enabled"
	case ManagerStart:
		h.snap.StoppedVerified = false
		h.snap.CgroupEmpty = false
		h.snap.ProductProcessAbsent = false
		h.snap.Unit.ActiveState = "active"
		h.snap.Unit.SubState = "running"
		h.snap.Unit.MainPID = 55
		h.snap.Unit.ControlGroup = "/system.slice/happy.service"
	case ManagerReload:
		if h.snap.Unit.LoadState == "not-found" {
			h.snap.Unit = installedUnit()
		}
	}
	return h.snap.Unit, nil
}
func (h *transitionHost) InspectAsService(_ context.Context, r Release, o Owner) (Inspection, error) {
	if o != goodOwner() {
		return Inspection{}, errors.New("wrong_credentials")
	}
	h.events = append(h.events, "inspect:"+r.ID)
	return enrolledInspection(h.unresolved), nil
}
func (h *transitionHost) HealthAndOwnership(_ context.Context, r Release, o Owner) (ProcessHealth, error) {
	h.events = append(h.events, "health:"+r.ID)
	if h.notReady || h.snap.Unit.MainPID == 0 {
		return ProcessHealth{}, errors.New("not_ready")
	}
	v := goodTuple()
	v.ExeSHA256 = r.BinarySHA256
	return ProcessHealth{Ready: true, PID: v.PID, StartTime: v.StartTime, ExeInode: v.ExeInode, ExeSHA256: v.ExeSHA256, UID: o.UID, GID: o.GID, ControlGroup: v.ControlGroup, DataPath: v.DataPath, NetNamespaceInode: v.NetNamespaceInode, ListenAddress: v.ListenAddress, ListenSocketInode: v.ListenSocketInode, OwnedByMainPID: true, Before: v, After: v}, nil
}
func transitionFixture(t *testing.T) (*transitionHost, *VerifiedBundle) {
	t.Helper()
	base, _, b := installHost(t)
	f := emptyInstallationFS(t)
	initial := &initialTransitionHost{&transitionHost{taskHost: base, fs: f}}
	out, e := Install(context.Background(), initial, InstallRequest{Bundle: b, ServiceUser: "happy"})
	if e != nil {
		t.Fatal(out, e)
	}
	h := &transitionHost{taskHost: base, fs: f}
	h.actions = nil
	h.snap.Unit = installedUnit()
	base.c.(*ownedCustody).observe = func() (HostSnapshot, error) { return h.snap, nil }
	putTest(t, f, ProductionPaths().Data+"/state.json.lock", nil, 0600)
	putTest(t, f, ProductionPaths().Data+"/state.json", []byte(`{"synthetic":"preserve identity and jobs"}`), 0600)
	return h, b
}
func pendingTx(t *testing.T, h *transitionHost) Transaction {
	t.Helper()
	raw, e := readBounded(h.fs, ProductionPaths().Control+"/transaction.json", transactionLimit)
	if e != nil {
		t.Fatal(e)
	}
	var tx Transaction
	if e = decodeClosed(raw, transactionLimit, &tx); e != nil {
		t.Fatal(e)
	}
	return tx
}
func publicGate(t *testing.T, h *transitionHost) Activation {
	t.Helper()
	raw, e := readBounded(h.fs, ProductionPaths().Activation, 16<<10)
	if e != nil {
		t.Fatal(e)
	}
	var a Activation
	if e = decodeClosed(raw, 16<<10, &a); e != nil {
		t.Fatal(e)
	}
	return a
}
func TestGateStartDurablyAccountsBeforeManager(t *testing.T) {
	h, _ := transitionFixture(t)
	h.unresolved = 1
	h.onAction = func(a ManagerAction) {
		if a == ManagerStart {
			tx := pendingTx(t, h)
			gate := publicGate(t, h)
			if !tx.CandidateMayHaveRun || gate.State != "start-authorized" || gate.TransactionID != tx.ID {
				t.Fatal("start before durable accounting")
			}
			for _, locked := range h.fs.locks {
				if locked {
					t.Fatal("state lock not released before start")
				}
			}
		}
	}
	out, e := Start(context.Background(), h, true)
	if e != nil || out.Status != "running_management_ready" || !out.ManagementReady || !out.BootEnabled {
		t.Fatalf("%+v %v", out, e)
	}
	if gate := publicGate(t, h); gate.State != "ready" {
		t.Fatal(gate)
	}
	if _, e := h.fs.Stat(path.Join(ProductionPaths().Control, "transaction.json")); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("pending not cleared")
	}
	if strings.Join(h.events, ",") != "operation-lock,inspect:release-1,manager:start,health:release-1,manager:enable,health:release-1" {
		t.Fatal(h.events)
	}
}
func TestGateStartFailureCannotRestorePriorSelection(t *testing.T) {
	h, _ := transitionFixture(t)
	h.fail = ManagerStart
	h.unknown = true
	out, e := Start(context.Background(), h, false)
	if !errors.Is(e, ErrOutcomeUnknown) || out.TransactionID == "" {
		t.Fatalf("%+v %v", out, e)
	}
	tx := pendingTx(t, h)
	if !tx.CandidateMayHaveRun {
		t.Fatal("may-run not retained")
	}
	if len(h.actions) != 1 || h.actions[0] != ManagerStart {
		t.Fatal("unknown start blindly replayed", h.actions)
	}
}
func TestInstallExactCurrentArtifactIsNoOp(t *testing.T) {
	h, b := transitionFixture(t)
	before, _ := json.Marshal(publicGate(t, h))
	h.fs.events = nil
	out, e := Install(context.Background(), h, InstallRequest{Bundle: b, ServiceUser: "happy"})
	if e != nil || out.Status != "already_installed" {
		t.Fatalf("%+v %v", out, e)
	}
	after, _ := json.Marshal(publicGate(t, h))
	if string(before) != string(after) || len(h.actions) != 0 {
		t.Fatal("no-op changed activation/manager")
	}
	for _, e := range h.fs.events {
		if strings.HasPrefix(e, "create:") || strings.HasPrefix(e, "rename:") || strings.HasPrefix(e, "dirsync:") {
			t.Fatal("no-op wrote", e)
		}
	}
}

func TestReconcileNeverMutates(t *testing.T) {
	h, _ := transitionFixture(t)
	h.fail = ManagerStart
	h.unknown = true
	out, _ := Start(context.Background(), h, false)
	h.fs.events = nil
	h.events = nil
	h.actions = nil
	got, e := Reconcile(context.Background(), h, out.TransactionID)
	if e != nil || got.TransactionID != out.TransactionID {
		t.Fatalf("%+v %v", got, e)
	}
	for _, s := range h.events {
		if s == "operation-lock" || strings.HasPrefix(s, "manager:") {
			t.Fatal("reconcile mutation", s)
		}
	}
	for _, s := range h.fs.events {
		for _, p := range []string{"create:", "mkdir:", "rename:", "remove:", "filesync:", "dirsync:"} {
			if strings.HasPrefix(s, p) {
				t.Fatal("reconcile filesystem mutation", s)
			}
		}
	}
}
func TestSettlementCompletesOnlyObservedExactTransaction(t *testing.T) {
	h, _ := transitionFixture(t)
	h.fail = ManagerStart
	h.unknown = true
	out, _ := Start(context.Background(), h, false)
	h.fail = ""
	before := len(h.actions)
	if _, e := Settle(context.Background(), h, SettleRequest{TransactionID: "wrong", Action: LeaveStopped}); e == nil || len(h.actions) != before {
		t.Fatal("wrong ID accepted")
	}
	got, e := Settle(context.Background(), h, SettleRequest{TransactionID: out.TransactionID, Action: LeaveStopped})
	if e != nil || got.Status != "installed_stopped" {
		t.Fatalf("%+v %v", got, e)
	}
	before = len(h.actions)
	got, e = Settle(context.Background(), h, SettleRequest{TransactionID: out.TransactionID, Action: LeaveStopped})
	if e != nil || got.Status != "installed_stopped" || len(h.actions) != before {
		t.Fatalf("terminal replay %+v %v", got, e)
	}
	if _, e = Settle(context.Background(), h, SettleRequest{TransactionID: out.TransactionID, Action: StartSelected}); e == nil {
		t.Fatal("different terminal action accepted")
	}
}
func TestUnknownStartRequiresFreshStoppedAttempt(t *testing.T) {
	h, _ := transitionFixture(t)
	h.fail = ManagerStart
	h.unknown = true
	out, _ := Start(context.Background(), h, false)
	original := pendingTx(t, h)
	h.fail = ""
	h.snap.Unit.Job = "123"
	count := len(h.actions)
	if _, e := Settle(context.Background(), h, SettleRequest{TransactionID: out.TransactionID, Action: StartSelected}); e == nil || len(h.actions) != count {
		t.Fatal("pending start job replayed")
	}
	h.snap.Unit.Job = ""
	h.unresolved = 1
	got, e := Settle(context.Background(), h, SettleRequest{TransactionID: out.TransactionID, Action: StartSelected})
	if e != nil || got.Status != "running_management_ready" {
		t.Fatalf("%+v %v", got, e)
	}
	raw, e := readBounded(h.fs, ProductionPaths().Control+"/transactions/"+out.TransactionID+".json", transactionLimit)
	if e != nil {
		t.Fatal(e)
	}
	var tx Transaction
	_ = decodeClosed(raw, transactionLimit, &tx)
	if len(tx.Attempts) != len(original.Attempts)+1 || tx.Attempts[len(tx.Attempts)-1].ID == original.Attempts[len(original.Attempts)-1].ID || !tx.CandidateMayHaveRun {
		t.Fatal("attempt history not retained")
	}
}
func TestEnableSuccessLostReceiptDoesNotRepeatEffects(t *testing.T) {
	h, _ := transitionFixture(t)
	h.onAction = func(a ManagerAction) {
		if a == ManagerEnable {
			h.fs.fail = "rename"
			h.fs.failPath = "transaction.json"
		}
	}
	out, e := Start(context.Background(), h, true)
	if e == nil || out.TransactionID == "" {
		t.Fatal("terminal receipt failure missing", out, e)
	}
	h.fs.fail = ""
	h.onAction = nil
	h.actions = nil
	got, e := Settle(context.Background(), h, SettleRequest{TransactionID: out.TransactionID, Action: CompleteReady})
	if e != nil || !got.ManagementReady || !got.BootEnabled || len(h.actions) != 0 {
		t.Fatalf("%+v %v actions=%v", got, e, h.actions)
	}
}
func TestUpgradeExactCurrentArtifactIsNoOp(t *testing.T) {
	h, b := transitionFixture(t)
	h.fs.events = nil
	out, e := Upgrade(context.Background(), h, b)
	if e != nil || out.Status != "already_installed" || len(h.actions) != 0 {
		t.Fatalf("%+v %v", out, e)
	}
	for _, s := range h.fs.events {
		if strings.HasPrefix(s, "create:") || strings.HasPrefix(s, "rename:") {
			t.Fatal("no-op write", s)
		}
	}
}

func (h *taskHost) BeginInstall(ctx context.Context, p Paths, o Owner, tx Transaction) (Custody, error) {
	c, e := h.OpenOwned(ctx, p, o, NewInstall)
	if e != nil {
		return nil, e
	}
	if e = writeRecord(c, "transaction.json", tx); e != nil {
		return nil, e
	}
	return c, nil
}
func (h *taskHost) OpenInstallSettlement(ctx context.Context, p Paths, o Owner, id string) (Custody, error) {
	return h.OpenOwned(ctx, p, o, ExistingInstall)
}
func (h *taskHost) ReadOwned(context.Context, Paths, Owner) (OwnedReader, error) {
	c := h.c.(*ownedCustody)
	return &ownedReader{fs: c.fs, paths: c.paths, owner: c.owner, ownership: c.ownership}, nil
}
func (h *transitionHost) OpenInstallSettlement(ctx context.Context, p Paths, o Owner, id string) (Custody, error) {
	return h.OpenOwned(ctx, p, o, ExistingInstall)
}
func (h *initialCustodyHost) BeginInstall(_ context.Context, p Paths, o Owner, tx Transaction) (Custody, error) {
	return openOwnedFSWithTransaction(h.fs, p, o, NewInstall, nil, &tx)
}

func nextBundle(t *testing.T, old Manifest) *VerifiedBundle {
	t.Helper()
	in := fixtureInventory(t, "amd64")
	var draft bytes.Buffer
	next, e := BuildBundle(in, "release-2", 2, &draft)
	if e != nil {
		t.Fatal(e)
	}
	in.Predecessors = []Manifest{old}
	addEvidenceFiles(t, &in, fixtureEvidence(old, next))
	var raw bytes.Buffer
	if _, e = BuildBundle(in, "release-2", 2, &raw); e != nil {
		t.Fatal(e)
	}
	b, e := verifyBytes(t, raw.Bytes(), digest(raw.Bytes()))
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func TestUpgradeOrdersValidateStopBackupSelectAuthorizeStart(t *testing.T) {
	for _, mode := range []string{"running-enabled", "stopped-disabled", "stopped-enabled"} {
		t.Run(mode, func(t *testing.T) {
			h, old := transitionFixture(t)
			next := nextBundle(t, old.Manifest)
			if mode != "stopped-disabled" {
				if _, e := Start(context.Background(), h, true); e != nil {
					t.Fatal(e)
				}
			}
			if mode == "stopped-enabled" {
				h.snap.StoppedVerified = true
				h.snap.CgroupEmpty = true
				h.snap.ProductProcessAbsent = true
				h.snap.Unit.ActiveState = "inactive"
				h.snap.Unit.SubState = "dead"
				h.snap.Unit.MainPID = 0
			}
			h.actions = nil
			h.events = nil
			h.onAction = func(a ManagerAction) {
				tx := pendingTx(t, h)
				gate := publicGate(t, h)
				if a == ManagerDisable || a == ManagerStop {
					if gate.State != "blocked" || tx.CandidateMayHaveRun {
						t.Fatal("quiesce gate/accounting order")
					}
				}
				if a == ManagerStart {
					if tx.BackupReceipt == "" || tx.StoppedInventorySHA256 == "" || !tx.CandidateMayHaveRun || gate.ReleaseID != "release-2" || gate.State != "start-authorized" {
						t.Fatal("start before backup/select/accounting", tx)
					}
				}
				if a == ManagerEnable && gate.State != "ready" {
					t.Fatal("boot enabled before ready")
				}
			}
			out, e := Upgrade(context.Background(), h, next)
			if e != nil {
				t.Fatalf("%+v %v", out, e)
			}
			want := "running_management_ready"
			if mode == "stopped-disabled" {
				want = "installed_stopped"
			}
			if mode == "stopped-enabled" {
				want = "boot_restore_pending"
			}
			if out.Status != want {
				t.Fatal(out)
			}
			if mode == "running-enabled" {
				want := []ManagerAction{ManagerDisable, ManagerStop, ManagerReload, ManagerStart, ManagerEnable}
				if !reflect.DeepEqual(h.actions, want) {
					t.Fatal(h.actions)
				}
			} else {
				for _, a := range h.actions {
					if a == ManagerStart || a == ManagerEnable {
						t.Fatal("stopped upgraded service started", h.actions)
					}
				}
			}
			if mode == "stopped-enabled" {
				tx := pendingTx(t, h)
				if !tx.DesiredBoot || tx.CandidateMayHaveRun {
					t.Fatal(tx)
				}
			}
		})
	}
}
func TestCandidateMayHaveRunForbidsOldSelection(t *testing.T) {
	for _, gap := range []bool{false, true} {
		t.Run(fmt.Sprint(gap), func(t *testing.T) {
			h, old := transitionFixture(t)
			next := nextBundle(t, old.Manifest)
			if _, e := Start(context.Background(), h, false); e != nil {
				t.Fatal(e)
			}
			h.notReady = true
			if gap {
				h.fail = ManagerStart
				h.unknown = true
			} else {
				h.onAction = func(a ManagerAction) {
					if a == ManagerStart {
						p, _ := h.fs.resolve(ProductionPaths().Data + "/state.json")
						if e := os.WriteFile(p, []byte("candidate wrote new identity"), 0600); e != nil {
							t.Fatal(e)
						}
					}
				}
			}
			out, e := Upgrade(context.Background(), h, next)
			if e == nil {
				t.Fatal("missing startup failure")
			}
			h.fail = ""
			h.onAction = nil
			tx := pendingTx(t, h)
			if !tx.CandidateMayHaveRun {
				t.Fatal("missing may-run")
			}
			before, _ := readBounded(h.fs, ProductionPaths().Data+"/state.json", 1024)
			count := len(h.actions)
			if _, e = Settle(context.Background(), h, SettleRequest{TransactionID: out.TransactionID, Action: RestoreOldSelection}); e == nil || len(h.actions) != count {
				t.Fatal("unsafe old selection")
			}
			after, _ := readBounded(h.fs, ProductionPaths().Data+"/state.json", 1024)
			if !bytes.Equal(before, after) {
				t.Fatal("product data restored")
			}
		})
	}
}
func TestSettlementHistoricalUnknownBeforeBackupCanRestoreOldSelection(t *testing.T) {
	h, old := transitionFixture(t)
	next := nextBundle(t, old.Manifest)
	if _, e := Start(context.Background(), h, true); e != nil {
		t.Fatal(e)
	}
	h.unresolved = 1
	out, e := Upgrade(context.Background(), h, next)
	if e == nil {
		t.Fatal("upgrade admitted unknown jobs")
	}
	tx := pendingTx(t, h)
	if tx.StoppedInventorySHA256 == "" || tx.BackupReceipt != "" || tx.CandidateMayHaveRun {
		t.Fatal("wrong stopped-before-inspect boundary", tx)
	}
	got, e := Settle(context.Background(), h, SettleRequest{TransactionID: out.TransactionID, Action: RestoreOldSelection})
	if e != nil || got.Status != "aborted_before_candidate" {
		t.Fatalf("%+v %v", got, e)
	}
	if publicGate(t, h).ReleaseID != old.Manifest.ReleaseID || publicGate(t, h).State != "selected" || got.BootEnabled {
		t.Fatal("old selected recovery failed")
	}
	if got, e = Start(context.Background(), h, false); e != nil || !got.ManagementReady {
		t.Fatalf("old normal restart blocked by history: %+v %v", got, e)
	}
}
func TestSettlementStopSelectedCanStartNewTransaction(t *testing.T) {
	h, _ := transitionFixture(t)
	h.fail = ManagerStart
	h.unknown = true
	out, _ := Start(context.Background(), h, false)
	h.fail = ""
	stopped, e := Settle(context.Background(), h, SettleRequest{TransactionID: out.TransactionID, Action: StopSelected})
	if e != nil || stopped.Status != "stopped_same_release" {
		t.Fatal(stopped, e)
	}
	if publicGate(t, h).State != "blocked" {
		t.Fatal("settlement stop not blocked")
	}
	ready, e := Start(context.Background(), h, false)
	if e != nil || !ready.ManagementReady {
		t.Fatal(ready, e)
	}
}
func TestGateAcrossPowerLoss(t *testing.T) {
	for _, state := range []string{"blocked", "selected", "start-authorized", "ready"} {
		for _, boot := range []string{"boot-1", "after-power-loss"} {
			t.Run(state+"/"+boot, func(t *testing.T) {
				f := goodServiceReader()
				f.a.State = state
				f.s.BootID = boot
				f.a.CandidateMayHaveRun = state == "ready" || state == "start-authorized"
				e := ServiceCheck(context.Background(), f)
				want := state == "ready" || state == "start-authorized" && boot == "boot-1"
				if (e == nil) != want {
					t.Fatal(state, boot, e)
				}
			})
		}
	}
}
func TestGateCannotAllowRunBeforeMayHaveRunIsDurable(t *testing.T) {
	// Each injected cut is at a real temporary-tree publication/sync boundary.
	// Selected/blocked remain denial states even if private may-run is visible.
	for cut := 1; cut <= 39; cut++ {
		t.Run(fmt.Sprintf("boundary-%02d", cut), func(t *testing.T) {
			h, _ := transitionFixture(t)
			n := 0
			h.fs.mutate = func(event string) {
				parts := strings.SplitN(event, ":", 2)
				if len(parts) < 2 {
					return
				}
				if oneOf(parts[0], "create", "filesync", "rename", "dirsync") {
					n++
					if n == cut {
						h.fs.fail = parts[0]
						h.fs.failPath = parts[1]
					}
				}
			}
			_, _ = Start(context.Background(), h, true)
			if n < cut {
				t.Fatalf("boundary %d was not reached; only %d", cut, n)
			}
			h.fs.mutate = nil
			h.fs.fail = ""
			gate := publicGate(t, h)
			if gate.State == "start-authorized" || gate.State == "ready" {
				raw, e := readBounded(h.fs, ProductionPaths().Control+"/transaction.json", transactionLimit)
				if errors.Is(e, os.ErrNotExist) {
					raw, e = readBounded(h.fs, ProductionPaths().Control+"/transactions/"+gate.TransactionID+".json", transactionLimit)
				}
				if e != nil {
					t.Fatal(e)
				}
				var tx Transaction
				if e = decodeClosed(raw, transactionLimit, &tx); e != nil || !tx.CandidateMayHaveRun || tx.ID != gate.TransactionID {
					t.Fatal("executable gate without private accounting")
				}
				exactSync := false
				for _, event := range h.fs.events {
					if event == "filesync:"+h.fs.root+ProductionPaths().Control+"/transaction.json" {
						exactSync = true
					}
				}
				if !exactSync {
					t.Fatal("public execution without exact private descriptor fsync")
				}
			}
		})
	}
}

type initialTransitionHost struct{ *transitionHost }

func (h *initialTransitionHost) BeginInstall(_ context.Context, p Paths, o Owner, tx Transaction) (Custody, error) {
	c, e := openOwnedFSWithTransaction(h.fs, p, o, NewInstall, func() (HostSnapshot, error) { return h.snap, nil }, &tx)
	if c != nil {
		h.c = c
	}
	return c, e
}
func (h *initialTransitionHost) ReadOwned(_ context.Context, p Paths, o Owner) (OwnedReader, error) {
	return readOwnedFS(h.fs, p, o)
}
func (h *initialTransitionHost) OpenInstallSettlement(_ context.Context, p Paths, o Owner, id string) (Custody, error) {
	c, e := openInitialSettlementFS(h.fs, p, o, id, func() (HostSnapshot, error) { return h.snap, nil })
	if c != nil {
		h.c = c
	}
	return c, e
}
func TestSettlementInitialPartialInstallExactOwnership(t *testing.T) {
	for _, mode := range []string{"missing", "unobserved-existing", "wrong-id", "wrong-bundle", "orphan"} {
		t.Run(mode, func(t *testing.T) {
			base, _, bundle := installHost(t)
			f := emptyInstallationFS(t)
			h := &initialTransitionHost{&transitionHost{taskHost: base, fs: f}}
			f.mutate = func(event string) {
				if event == "mkdir:"+ProductionPaths().Data {
					f.fail = "mkdir"
					f.failPath = ProductionPaths().Data
				}
			}
			out, e := Install(context.Background(), h, InstallRequest{Bundle: bundle, ServiceUser: "happy"})
			if e == nil || out.TransactionID == "" {
				t.Fatalf("no recoverable initial transaction %+v %v", out, e)
			}
			f.fail = ""
			f.mutate = nil
			h.actions = nil
			id := out.TransactionID
			candidate := bundle
			switch mode {
			case "unobserved-existing":
				if e = f.Mkdir(ProductionPaths().Data, 0700, goodOwner()); e != nil {
					t.Fatal(e)
				}
			case "wrong-id":
				id = "another"
			case "wrong-bundle":
				candidate = nextBundle(t, bundle.Manifest)
			case "orphan":
				p, _ := f.resolve(ProductionPaths().Control + "/transaction.json")
				if e = os.Rename(p, p+".retained-evidence"); e != nil {
					t.Fatal(e)
				}
			}
			f.events = nil
			got, e := Settle(context.Background(), h, SettleRequest{TransactionID: id, Action: FinishInstall, Bundle: candidate})
			if mode == "missing" {
				if e != nil || got.Status != "installed_initialization_required" || !got.RequiresInitialization {
					t.Fatalf("%+v %v", got, e)
				}
				names, _ := f.Names(ProductionPaths().Data)
				if len(names) != 0 {
					t.Fatal("initialized product data", names)
				}
			} else {
				if e == nil {
					t.Fatal("unsafe initial adoption", got)
				}
				for _, event := range f.events {
					if strings.HasPrefix(event, "create:") || strings.HasPrefix(event, "rename:") || strings.HasPrefix(event, "mkdir:") {
						t.Fatal("refusal after mutation", event)
					}
				}
			}
		})
	}
}
func TestManagerExecutableAuthorizationBoundary(t *testing.T) {
	h, _ := transitionFixture(t)
	h.fail = ManagerStart
	h.unknown = true
	_, _ = Start(context.Background(), h, false)
	tx := pendingTx(t, h)
	a := publicGate(t, h)
	var r InstallationReceipt
	raw, _ := readBounded(h.fs, ProductionPaths().Control+"/receipt.json", transactionLimit)
	_ = decodeClosed(raw, transactionLimit, &r)
	if e := validateExecutableManager(ManagerStart, tx, a, r, h.snap); e != nil {
		t.Fatal(e)
	}
	for _, mut := range []func(*Transaction, *Activation, *HostSnapshot){func(tx *Transaction, a *Activation, s *HostSnapshot) { tx.CandidateMayHaveRun = false }, func(tx *Transaction, a *Activation, s *HostSnapshot) { a.BootID = "another" }, func(tx *Transaction, a *Activation, s *HostSnapshot) { a.State = "selected" }, func(tx *Transaction, a *Activation, s *HostSnapshot) { s.CgroupEmpty = false }, func(tx *Transaction, a *Activation, s *HostSnapshot) { s.Unit.Job = "9" }, func(tx *Transaction, a *Activation, s *HostSnapshot) { tx.SelectedRelease.ID = "foreign" }} {
		tt, aa, ss := tx, a, h.snap
		mut(&tt, &aa, &ss)
		if validateExecutableManager(ManagerStart, tt, aa, r, ss) == nil {
			t.Fatal("unsafe executable manager admission")
		}
	}
}

func TestManagerLoadedDefinitionRejectsStaleOrForeignExecution(t *testing.T) {
	r := testRelease()
	o := goodOwner()
	properties := map[string]string{"NeedDaemonReload": "no", "Type": "exec", "User": "1001", "Group": "1001", "DynamicUser": "no", "SupplementaryGroups": "", "WorkingDirectory": "/var/lib/happy", "Restart": "no", "KillMode": "control-group", "SendSIGKILL": "no", "UMask": "0077", "LimitCORE": "0", "Environment": "", "EnvironmentFiles": "", "ExecStart": "{ path=" + r.Directory + "/happy ; argv[]=" + r.Directory + "/happy -listen 127.0.0.1:16666 -data /var/lib/happy -password-policy /var/lib/happy/password-policy.json ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }", "ExecStartPre": "{ path=" + r.Directory + "/happy-native ; argv[]=" + r.Directory + "/happy-native service-check ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"}
	encode := func() []byte {
		var b strings.Builder
		for _, key := range strings.Split(definitionProperties, ",") {
			fmt.Fprintf(&b, "%s=%s\n", key, properties[key])
		}
		return []byte(b.String())
	}
	raw := encode()
	if e := validateLoadedDefinition(raw, r, o); e != nil {
		t.Fatal(e)
	}
	for key, wrong := range map[string]string{"NeedDaemonReload": "yes", "User": "0", "Group": "0", "DynamicUser": "yes", "ExecStart": "/other", "ExecStartPre": "", "Environment": "TOKEN=foreign", "KillMode": "process", "SendSIGKILL": "yes"} {
		original := properties[key]
		properties[key] = wrong
		if validateLoadedDefinition(encode(), r, o) == nil {
			t.Fatal("accepted", key)
		}
		properties[key] = original
	}
	for _, bad := range [][]byte{append(append([]byte{}, raw...), []byte("User=1001\n")...), append(append([]byte{}, raw...), []byte("Unknown=value\n")...), bytes.Replace(raw, []byte("NeedDaemonReload=no\n"), nil, 1)} {
		if validateLoadedDefinition(bad, r, o) == nil {
			t.Fatal("non-closed manager definition")
		}
	}
}

func TestManagerLoadedDefinitionOmittedEnvironmentFilesRequiresTypedProof(t *testing.T) {
	r, o := testRelease(), goodOwner()
	exec := func(path, argv string) string {
		return "{ path=" + path + " ; argv[]=" + argv + " ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"
	}
	raw := []byte(strings.Join([]string{"NeedDaemonReload=no", "Type=exec", "User=1001", "Group=1001", "DynamicUser=no",
		"SupplementaryGroups=", "WorkingDirectory=/var/lib/happy", "Restart=no", "KillMode=control-group",
		"SendSIGKILL=no", "UMask=0077", "LimitCORE=0", "Environment=",
		"ExecStart=" + exec(r.Directory+"/happy", r.Directory+"/happy -listen 127.0.0.1:16666 -data /var/lib/happy -password-policy /var/lib/happy/password-policy.json"),
		"ExecStartPre=" + exec(r.Directory+"/happy-native", r.Directory+"/happy-native service-check"), ""}, "\n"))
	for _, tc := range []struct {
		name       string
		projection []byte
		proof      func() ([]byte, error)
		calls      int
		allow      bool
	}{
		{"stock", raw, func() ([]byte, error) { return []byte("a(sb) 0\n"), nil }, 1, true},
		{"no verifier", raw, nil, 0, false},
		{"nonempty", raw, func() ([]byte, error) { return []byte("a(sb) 1 \"/foreign\" false\n"), nil }, 1, false},
		{"wrong signature", raw, func() ([]byte, error) { return []byte("as 0\n"), nil }, 1, false},
		{"multiple replies", raw, func() ([]byte, error) { return []byte("a(sb) 0\na(sb) 0\n"), nil }, 1, false},
		{"changed", raw, func() ([]byte, error) { return nil, fmt.Errorf("snapshot changed") }, 1, false},
		{"missing environment too", bytes.Replace(raw, []byte("Environment=\n"), nil, 1), func() ([]byte, error) { return []byte("a(sb) 0\n"), nil }, 0, false},
		{"foreign executable", bytes.Replace(raw, []byte("service-check"), []byte("other"), 1), func() ([]byte, error) { return []byte("a(sb) 0\n"), nil }, 0, false},
		{"configured environment file", append(bytes.Clone(raw), []byte("EnvironmentFiles=/foreign\n")...), func() ([]byte, error) { return []byte("a(sb) 0\n"), nil }, 0, false},
		{"explicit empty as before", append(bytes.Clone(raw), []byte("EnvironmentFiles=\n")...), nil, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := 0
			var verify func() ([]byte, error)
			if tc.proof != nil {
				verify = func() ([]byte, error) { n++; return tc.proof() }
			}
			got := validateLoadedDefinitionWithTypedEnvironmentFiles(tc.projection, r, o, verify)
			if (got == nil) != tc.allow || n != tc.calls {
				t.Fatalf("allowed=%t error=%v proof calls=%d", got == nil, got, n)
			}
		})
	}
}

func TestReconcileOrdinaryStopPreservesReadyProvenance(t *testing.T) {
	h, _ := transitionFixture(t)
	if _, e := Start(context.Background(), h, true); e != nil {
		t.Fatal(e)
	}
	before, _ := json.Marshal(publicGate(t, h))
	stopped, e := Stop(context.Background(), h)
	if e != nil {
		t.Fatal(stopped, e)
	}
	h.events = nil
	h.actions = nil
	got, e := Reconcile(context.Background(), h, stopped.TransactionID)
	if e != nil || got.Status != "stopped_same_release" || got.ManagementReady || !got.BootEnabled {
		t.Fatalf("%+v %v", got, e)
	}
	after, _ := json.Marshal(publicGate(t, h))
	if !bytes.Equal(before, after) || len(h.actions) != 0 {
		t.Fatal("ordinary stop gate changed")
	}
}
func TestSettlementRejectsForeignActivationBeforeEffects(t *testing.T) {
	h, _ := transitionFixture(t)
	h.fail = ManagerStart
	h.unknown = true
	out, _ := Start(context.Background(), h, false)
	h.fail = ""
	gate := publicGate(t, h)
	gate.TransactionID = "foreign-transaction"
	p, _ := h.fs.resolve(ProductionPaths().Activation)
	if e := os.WriteFile(p, mustJSON(gate), 0644); e != nil {
		t.Fatal(e)
	}
	h.fs.events = nil
	h.actions = nil
	_, e := Settle(context.Background(), h, SettleRequest{TransactionID: out.TransactionID, Action: LeaveStopped})
	if e == nil {
		t.Fatal("foreign activation adopted")
	}
	for _, event := range h.fs.events {
		if strings.HasPrefix(event, "rename:") {
			t.Fatal("refused after changing metadata", event)
		}
	}
	if len(h.actions) > 0 {
		t.Fatal("foreign manager state changed")
	}
}
func TestSettlementSelectionFailureRestoresWithoutDataRestore(t *testing.T) {
	for _, fault := range []string{"unit-write", "reload", "receipt", "backup-corruption", "data-drift"} {
		t.Run(fault, func(t *testing.T) {
			h, old := transitionFixture(t)
			next := nextBundle(t, old.Manifest)
			if fault == "unit-write" {
				h.fs.fail = "rename"
				h.fs.failPath = ProductionPaths().Unit
			} else if fault == "receipt" {
				h.fs.mutate = func(event string) {
					if event == "rename:"+ProductionPaths().Control+"/receipt.json" {
						h.fs.fail = "rename"
						h.fs.failPath = "receipt.json"
					}
				}
			} else {
				h.fail = ManagerReload
				h.unknown = true
			}
			out, e := Upgrade(context.Background(), h, next)
			if e == nil {
				t.Fatal("fault missed")
			}
			h.fs.fail = ""
			h.fs.mutate = nil
			h.fail = ""
			h.onAction = nil
			tx := pendingTx(t, h)
			if tx.CandidateMayHaveRun || tx.BackupReceipt == "" {
				t.Fatal("wrong pre-execution state")
			}
			if fault == "backup-corruption" {
				p, _ := h.fs.resolve(ProductionPaths().Control + "/backups/" + tx.ID + "/data/state.json")
				if e := os.WriteFile(p, []byte("corrupted"), 0600); e != nil {
					t.Fatal(e)
				}
			}
			if fault == "data-drift" {
				p, _ := h.fs.resolve(ProductionPaths().Data + "/state.json")
				if e := os.WriteFile(p, []byte("modified after stopping"), 0600); e != nil {
					t.Fatal(e)
				}
			}
			before, _ := readBounded(h.fs, ProductionPaths().Data+"/state.json", 1024)
			h.actions = nil
			if fault == "unit-write" {
				rec, e := Reconcile(context.Background(), h, out.TransactionID)
				if e != nil {
					t.Fatal(e)
				}
				found := false
				for _, a := range rec.AllowedActions {
					if a == RestoreOldSelection {
						found = true
					}
				}
				if !found {
					t.Fatal("safe restore action omitted", rec)
				}
			}
			got, e := Settle(context.Background(), h, SettleRequest{TransactionID: out.TransactionID, Action: RestoreOldSelection})
			if fault == "backup-corruption" || fault == "data-drift" {
				if e == nil || len(h.actions) != 0 {
					t.Fatal("changed cold proof accepted", got, e)
				}
			} else if e != nil || got.Status != "aborted_before_candidate" {
				t.Fatalf("%+v %v", got, e)
			}
			after, _ := readBounded(h.fs, ProductionPaths().Data+"/state.json", 1024)
			if !bytes.Equal(before, after) {
				t.Fatal("restored data")
			}
		})
	}
}
func TestSettlementCompleteReadyOldAfterUnknownStop(t *testing.T) {
	h, old := transitionFixture(t)
	next := nextBundle(t, old.Manifest)
	if _, e := Start(context.Background(), h, true); e != nil {
		t.Fatal(e)
	}
	h.fail = ManagerStop
	h.unknown = true
	out, e := Upgrade(context.Background(), h, next)
	if e == nil {
		t.Fatal("stop fault missed")
	}
	h.fail = ""
	h.actions = nil
	got, e := Settle(context.Background(), h, SettleRequest{TransactionID: out.TransactionID, Action: CompleteReady})
	if e != nil || got.Status != "aborted_before_candidate" || !got.ManagementReady || !got.BootEnabled {
		t.Fatalf("%+v %v", got, e)
	}
	if !reflect.DeepEqual(h.actions, []ManagerAction{ManagerEnable}) {
		t.Fatal("old running service restarted", h.actions)
	}
	if publicGate(t, h).ReleaseID != old.Manifest.ReleaseID {
		t.Fatal("selected candidate after failed stop")
	}
}
func TestSettlementCompleteReadyUnknownStartObservesExactRunningCandidate(t *testing.T) {
	h, _ := transitionFixture(t)
	h.fail = ManagerStart
	h.unknown = true
	out, _ := Start(context.Background(), h, false)
	h.fail = ""
	_, _ = h.Manager(context.Background(), ManagerStart)
	h.actions = nil
	got, e := Settle(context.Background(), h, SettleRequest{TransactionID: out.TransactionID, Action: CompleteReady})
	if e != nil || !got.ManagementReady || len(h.actions) > 0 {
		t.Fatal(got, e, h.actions)
	}
}
func TestReconcileChangedObservationIsUnknownAndReadOnly(t *testing.T) {
	h, _ := transitionFixture(t)
	h.fail = ManagerStart
	h.unknown = true
	out, _ := Start(context.Background(), h, false)
	h.fail = ""
	h.actions = nil
	n := 0
	h.fs.mutate = func(event string) {
		if event == "open:"+ProductionPaths().Control+"/transaction.json" {
			n++
			if n == 2 {
				h.snap.BootID = "changed-boot"
			}
		}
	}
	got, e := Reconcile(context.Background(), h, out.TransactionID)
	h.fs.mutate = nil
	if !errors.Is(e, ErrOutcomeUnknown) || len(got.AllowedActions) != 0 || len(h.actions) > 0 {
		t.Fatal(got, e, h.actions)
	}
}
func TestSettlementTerminalNoOpRefusesDiskDrift(t *testing.T) {
	h, _ := transitionFixture(t)
	h.fail = ManagerStart
	h.unknown = true
	out, _ := Start(context.Background(), h, false)
	h.fail = ""
	if _, e := Settle(context.Background(), h, SettleRequest{TransactionID: out.TransactionID, Action: LeaveStopped}); e != nil {
		t.Fatal(e)
	}
	p, _ := h.fs.resolve(ProductionPaths().Unit)
	if e := os.WriteFile(p, []byte("changed unit"), 0644); e != nil {
		t.Fatal(e)
	}
	h.actions = nil
	if _, e := Settle(context.Background(), h, SettleRequest{TransactionID: out.TransactionID, Action: LeaveStopped}); e == nil || len(h.actions) > 0 {
		t.Fatal("terminal drift accepted")
	}
}
func TestSettlementFinishUninstallRefusesStartupTransaction(t *testing.T) {
	h, _ := transitionFixture(t)
	h.fail = ManagerStart
	h.unknown = true
	out, _ := Start(context.Background(), h, false)
	raw := mustJSON(pendingTx(t, h))
	h.actions = nil
	got, e := Settle(context.Background(), h, SettleRequest{TransactionID: out.TransactionID, Action: FinishUninstall})
	if e == nil || errors.Is(e, ErrUnavailable) || got.TransactionID != "" || len(h.actions) > 0 || !bytes.Equal(raw, mustJSON(pendingTx(t, h))) {
		t.Fatal("startup transaction accepted as removal", got, e)
	}
}

func TestGateHealthFailureSeparatelyReportsStop(t *testing.T) {
	for _, mode := range []string{"stopped", "unknown-stop", "failed-stop", "blocked-publication"} {
		t.Run(mode, func(t *testing.T) {
			h, _ := transitionFixture(t)
			h.notReady = true
			want := "verified_stopped"
			if mode == "unknown-stop" {
				h.fail = ManagerStop
				h.unknown = true
				want = "unknown"
			}
			if mode == "failed-stop" {
				h.fail = ManagerStop
				want = "not_verified"
			}
			if mode == "blocked-publication" {
				h.onAction = func(a ManagerAction) {
					if a == ManagerStart {
						h.fs.fail = "rename"
						h.fs.failPath = ProductionPaths().Activation
					}
				}
				want = "not_attempted"
			}
			out, e := Start(context.Background(), h, false)
			if e == nil || out.StopStatus != want || out.ManagementReady || !pendingTx(t, h).CandidateMayHaveRun {
				t.Fatalf("%+v %v", out, e)
			}
			if mode == "unknown-stop" && !errors.Is(e, ErrOutcomeUnknown) {
				t.Fatal("lost stop certainty marker")
			}
		})
	}
}

func TestInitialTransactionSerializesBeforeOperationLockExists(t *testing.T) {
	base, _, bundle := installHost(t)
	f := emptyInstallationFS(t)
	h := &initialTransitionHost{&transitionHost{taskHost: base, fs: f}}
	seen := false
	f.mutate = func(event string) {
		if event == "create:"+ProductionPaths().Control+"/operation.lock" {
			seen = true
			locked := false
			for _, b := range f.locks {
				locked = locked || b
			}
			if !locked {
				t.Error("initial transaction descriptor not locked before operation-lock creation")
			}
			f.fail = "create"
			f.failPath = "operation.lock"
		}
	}
	out, e := Install(context.Background(), h, InstallRequest{Bundle: bundle, ServiceUser: "happy"})
	if e == nil || out.TransactionID == "" || !seen {
		t.Fatal(out, e, seen)
	}
	f.mutate = nil
	f.fail = ""
	txFile, _, e := f.Open(ProductionPaths().Control + "/transaction.json")
	if e != nil {
		t.Fatal(e)
	}
	defer txFile.Close()
	bootstrap, e := f.Lock(txFile)
	if e != nil {
		t.Fatal(e)
	}
	defer bootstrap.Close()
	f.events = nil
	_, e = Settle(context.Background(), h, SettleRequest{TransactionID: out.TransactionID, Action: FinishInstall, Bundle: bundle})
	if e == nil {
		t.Fatal("concurrent initial settlement bypassed transaction lock")
	}
	for _, event := range f.events {
		if strings.HasPrefix(event, "rename:") || strings.HasPrefix(event, "create:") || strings.HasPrefix(event, "mkdir:") {
			t.Fatal("concurrent settlement changed provenance", event)
		}
	}
}

func TestSettlementFinishInstallWithoutBundleRequiresVerifiedStaging(t *testing.T) {
	base, f, b := installHost(t)
	base.managerErr = uncertainOutcome(errors.New("reload_result_lost"))
	out, e := Install(context.Background(), base, InstallRequest{Bundle: b, ServiceUser: "happy"})
	if e == nil {
		t.Fatal("fault missed")
	}
	h := &transitionHost{taskHost: base, fs: f}
	h.snap.Unit = installedUnit()
	h.managerErr = nil
	got, e := Settle(context.Background(), h, SettleRequest{TransactionID: out.TransactionID, Action: FinishInstall})
	if e != nil || got.Status != "installed_initialization_required" {
		t.Fatal(got, e)
	}
	h.actions = nil
	got, e = Settle(context.Background(), h, SettleRequest{TransactionID: out.TransactionID, Action: FinishInstall})
	if e != nil || got.Status != "installed_initialization_required" || len(h.actions) != 0 {
		t.Fatal("terminal finish-install repeated", got, e, h.actions)
	}
}
func TestReconcileReleaseChangesDuringObservationIsUnknown(t *testing.T) {
	h, b := transitionFixture(t)
	h.fail = ManagerStart
	h.unknown = true
	out, _ := Start(context.Background(), h, false)
	h.fail = ""
	release := bundleRelease(b)
	changed := false
	unitReads := 0
	h.fs.mutate = func(event string) {
		if event == "open:"+ProductionPaths().Unit {
			unitReads++
		}
		if !changed && unitReads == 2 && event == "open:"+ProductionPaths().Unit {
			changed = true
			p, _ := h.fs.resolve(release.Directory + "/happy")
			fd, e := os.OpenFile(p, os.O_WRONLY, 0)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = fd.WriteAt([]byte("drift"), 0); e != nil {
				t.Fatal(e)
			}
			fd.Close()
		}
	}
	_, e := Reconcile(context.Background(), h, out.TransactionID)
	h.fs.mutate = nil
	if !errors.Is(e, ErrOutcomeUnknown) {
		t.Fatal("changing release should be uncertain", e)
	}
}

func TestInitialSettlementRejectsChangedUnitBeforeFillingMissingResources(t *testing.T) {
	base, _, b := installHost(t)
	f := emptyInstallationFS(t)
	h := &initialTransitionHost{&transitionHost{taskHost: base, fs: f}}
	f.mutate = func(event string) {
		if event == "mkdir:"+ProductionPaths().Data {
			f.fail = "mkdir"
			f.failPath = ProductionPaths().Data
		}
	}
	out, e := Install(context.Background(), h, InstallRequest{Bundle: b, ServiceUser: "happy"})
	if e == nil || out.TransactionID == "" {
		t.Fatal(out, e)
	}
	f.mutate = nil
	f.fail = ""
	putTest(t, f, ProductionPaths().Unit, []byte("foreign unit"), 0644)
	f.events = nil
	_, e = Settle(context.Background(), h, SettleRequest{TransactionID: out.TransactionID, Action: FinishInstall, Bundle: b})
	if e == nil {
		t.Fatal("foreign unit accepted")
	}
	for _, event := range f.events {
		if strings.HasPrefix(event, "create:") || strings.HasPrefix(event, "rename:") || strings.HasPrefix(event, "mkdir:") {
			t.Fatal("filled resources before rejecting foreign unit", event)
		}
	}
}
func TestSettlementAttemptLimitAndBootIntentRemainExplicit(t *testing.T) {
	h, _ := transitionFixture(t)
	h.fail = ManagerStart
	h.unknown = true
	out, _ := Start(context.Background(), h, true)
	h.fail = ""
	c, e := h.OpenOwned(context.Background(), ProductionPaths(), goodOwner(), ExistingInstall)
	if e != nil {
		t.Fatal(e)
	}
	tx := pendingTx(t, h)
	for len(tx.Attempts) < 16 {
		if e = recordAttempt(&tx, StartSelected, "start"); e != nil {
			t.Fatal(e)
		}
	}
	if e = writeRecord(c, "transaction.json", tx); e != nil {
		t.Fatal(e)
	}
	c.Close()
	h.actions = nil
	if _, e = Settle(context.Background(), h, SettleRequest{TransactionID: out.TransactionID, Action: StartSelected}); e == nil || len(h.actions) != 0 {
		t.Fatal("unbounded attempts")
	}
	if got := pendingTx(t, h); len(got.Attempts) != 16 || !got.DesiredBoot {
		t.Fatal("silently discarded intent/history")
	}
}
func TestManagerEnableRequiresObservedReadyIntent(t *testing.T) {
	h, _ := transitionFixture(t)
	h.fail = ManagerStart
	h.unknown = true
	_, _ = Start(context.Background(), h, true)
	tx := pendingTx(t, h)
	a := publicGate(t, h)
	var r InstallationReceipt
	raw, _ := readBounded(h.fs, ProductionPaths().Control+"/receipt.json", transactionLimit)
	_ = decodeClosed(raw, transactionLimit, &r)
	if validateExecutableManager(ManagerEnable, tx, a, r, h.snap) == nil {
		t.Fatal("enable before ready")
	}
	tx.Phase = "management_ready"
	a.State = "ready"
	s := h.snap
	s.Unit.MainPID = 55
	s.Unit.ActiveState = "active"
	s.Unit.SubState = "running"
	if e := validateExecutableManager(ManagerEnable, tx, a, r, s); e != nil {
		t.Fatal(e)
	}
	tx.DesiredBoot = false
	if validateExecutableManager(ManagerEnable, tx, a, r, s) == nil {
		t.Fatal("enable without intent")
	}
}

func TestEnableRaceCannotFinalizeAStoppedProcessAsReady(t *testing.T) {
	h, _ := transitionFixture(t)
	h.onAction = func(a ManagerAction) {
		if a == ManagerEnable {
			h.snap.Unit.MainPID = 0
			h.snap.Unit.ActiveState = "inactive"
			h.snap.Unit.SubState = "dead"
			h.snap.StoppedVerified = true
			h.snap.CgroupEmpty = true
			h.snap.ProductProcessAbsent = true
		}
	}
	out, e := Start(context.Background(), h, true)
	if e == nil || out.ManagementReady || out.TransactionID == "" {
		t.Fatal("stopped process finalized ready", out, e)
	}
	if pendingTx(t, h).TerminalStatus != "" {
		t.Fatal("false terminal ready receipt")
	}
}

// Review I1: visible bytes after a failed publication directory fsync are not
// sufficient evidence of a durable release/unit name.
func TestFinishInstallReestablishesArtifactPublicationDurability(t *testing.T) {
	for _, target := range []string{"release-parent", "unit-parent"} {
		t.Run(target, func(t *testing.T) {
			base, _, bundle := installHost(t)
			f := emptyInstallationFS(t)
			h := &initialTransitionHost{&transitionHost{taskHost: base, fs: f}}
			release := bundleRelease(bundle)
			published := false
			renameName, parent := release.Directory, ProductionPaths().Releases
			if target == "unit-parent" {
				renameName = ProductionPaths().Unit
				parent = path.Dir(renameName)
			}
			f.mutate = func(event string) {
				f.fail = ""
				f.failPath = ""
				if event == "rename:"+renameName {
					published = true
				}
				if published && event == "dirsync:"+parent {
					f.fail = "dirsync"
					f.failPath = parent
				}
			}
			first, e := Install(context.Background(), h, InstallRequest{Bundle: bundle, ServiceUser: "happy"})
			if !errors.Is(e, ErrOutcomeUnknown) || first.TransactionID == "" || !published {
				t.Fatalf("first publication did not fail: %+v %v", first, e)
			}
			if _, e = f.Stat(renameName); e != nil {
				t.Fatalf("renamed artifact must remain visible: %v", e)
			}
			h.actions = nil
			f.events = nil
			second, e := Settle(context.Background(), h, SettleRequest{TransactionID: first.TransactionID, Action: FinishInstall})
			if !errors.Is(e, ErrOutcomeUnknown) || second.Status == "installed_initialization_required" {
				t.Fatalf("persistent publication sync accepted: %+v %v", second, e)
			}
			tx := pendingTx(t, h.transitionHost)
			if tx.TerminalStatus != "" || tx.CandidateMayHaveRun {
				t.Fatal("failed artifact resync cleared pending or authorized execution")
			}
			if len(h.actions) != 0 {
				t.Fatalf("manager called before publication durability: %v", h.actions)
			}
			f.mutate = nil
			f.fail = ""
			f.failPath = ""
			f.events = nil
			third, e := Settle(context.Background(), h, SettleRequest{TransactionID: first.TransactionID, Action: FinishInstall})
			if e != nil || third.Status != "installed_initialization_required" {
				t.Fatalf("exact settlement failed: %+v %v", third, e)
			}
			synced := false
			for _, event := range f.events {
				if event == "dirsync:"+parent {
					synced = true
				}
				if event == "rename:"+renameName {
					t.Fatal("durability recovery rewrote the visible artifact")
				}
			}
			if !synced {
				t.Fatal("artifact publication parent was not resynced")
			}
		})
	}
}

// Review I2: the winner has released bootstrap custody but still owns the
// operation lock, while its initial transaction bytes have not changed yet.
func TestInitialCreatorCannotOverwriteSettlementWinnerOwnership(t *testing.T) {
	base, _, bundle := installHost(t)
	f := emptyInstallationFS(t)
	h := &initialTransitionHost{&transitionHost{taskHost: base, fs: f}}
	var winner *ownedCustody
	var winnerOwnership []byte
	winnerEvents := 0
	interleaved := false
	f.mutate = func(event string) {
		if interleaved || event != "open:"+ProductionPaths().Control+"/transaction.json" {
			return
		}
		interleaved = true
		f.mutate = nil
		raw, e := os.ReadFile(f.root + ProductionPaths().Control + "/transaction.json")
		if e != nil {
			t.Fatal(e)
		}
		var tx Transaction
		if e = decodeClosed(raw, transactionLimit, &tx); e != nil {
			t.Fatal(e)
		}
		winner, e = openInitialSettlementFS(f, ProductionPaths(), goodOwner(), tx.ID, func() (HostSnapshot, error) { return h.snap, nil })
		if e != nil {
			t.Fatal("settlement did not win bootstrap gap", e)
		}
		winnerOwnership, e = os.ReadFile(f.root + ProductionPaths().Control + "/ownership.json")
		if e != nil {
			t.Fatal(e)
		}
		unchanged, e := os.ReadFile(f.root + ProductionPaths().Control + "/transaction.json")
		if e != nil || !bytes.Equal(raw, unchanged) {
			t.Fatal("test changed the transaction before creator resumed")
		}
		winnerEvents = len(f.events)
	}
	first, e := Install(context.Background(), h, InstallRequest{Bundle: bundle, ServiceUser: "happy"})
	if winner == nil || !interleaved {
		t.Fatal("bootstrap interleaving not reached")
	}
	defer winner.Close()
	if e == nil || first.TransactionID == "" {
		t.Fatalf("stale initial creator was not refused: %+v %v", first, e)
	}
	after, e := os.ReadFile(f.root + ProductionPaths().Control + "/ownership.json")
	if e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(after, winnerOwnership) {
		t.Fatal("creator overwrote the winner's durable ownership observations")
	}
	for _, event := range f.events[winnerEvents:] {
		if strings.HasPrefix(event, "create:") || strings.HasPrefix(event, "rename:") || strings.HasPrefix(event, "mkdir:") {
			t.Fatal("stale creator wrote after settlement won", event)
		}
	}
	if e = winner.guard(); e != nil {
		t.Fatal("winner custody damaged", e)
	}
	if e = winner.Close(); e != nil {
		t.Fatal(e)
	}
	reopened, e := openOwnedFS(f, ProductionPaths(), goodOwner(), ExistingInstall, func() (HostSnapshot, error) { return h.snap, nil })
	if e != nil {
		t.Fatal("new ownership unusable after creator refused", e)
	}
	reopened.Close()
}

// Review I3: completion receipt publication precedes the journal-reference
// write; that gap must not make a completed backup invisible to settlement.
func TestRestoreOldSelectionChecksCompletedBackupAfterLostPointer(t *testing.T) {
	for _, mode := range []string{"valid-completed", "corrupt-completed", "incomplete-debris"} {
		t.Run(mode, func(t *testing.T) {
			h, old := transitionFixture(t)
			next := nextBundle(t, old.Manifest)
			faulted := false
			h.fs.mutate = func(event string) {
				if faulted {
					return
				}
				if mode == "incomplete-debris" {
					if strings.HasPrefix(event, "create:"+ProductionPaths().Control+"/backups/") && strings.HasSuffix(event, "/data/state.json") {
						faulted = true
						h.fs.fail = "create"
						h.fs.failPath = "/data/state.json"
					}
					return
				}
				if event != "rename:"+ProductionPaths().Control+"/transaction.json" {
					return
				}
				raw, e := os.ReadFile(h.fs.root + ProductionPaths().Control + "/transaction.json")
				if e != nil {
					return
				}
				var tx Transaction
				if decodeClosed(raw, transactionLimit, &tx) != nil {
					return
				}
				if _, e = os.Stat(h.fs.root + ProductionPaths().Control + "/backups/" + tx.ID + "/verified.json"); e == nil {
					faulted = true
					h.fs.fail = "rename"
					h.fs.failPath = "/transaction.json"
				}
			}
			first, e := Upgrade(context.Background(), h, next)
			if e == nil || !faulted || first.TransactionID == "" {
				t.Fatalf("backup/reference failure not reached: %+v %v", first, e)
			}
			h.fs.mutate = nil
			h.fs.fail = ""
			h.fs.failPath = ""
			tx := pendingTx(t, h)
			if tx.BackupReceipt != "" || tx.CandidateMayHaveRun {
				t.Fatal("test did not leave the pointer gap")
			}
			receiptPath := ProductionPaths().Control + "/backups/" + tx.ID + "/verified.json"
			_, receiptErr := h.fs.Stat(receiptPath)
			if (receiptErr == nil) != (mode != "incomplete-debris") {
				t.Fatal("wrong backup completion state", receiptErr)
			}
			backupState := ProductionPaths().Control + "/backups/" + tx.ID + "/data/state.json"
			if mode == "corrupt-completed" {
				if e = os.WriteFile(h.fs.root+backupState, []byte("corrupted completed backup"), 0600); e != nil {
					t.Fatal(e)
				}
			}
			beforeData, e := os.ReadFile(h.fs.root + ProductionPaths().Data + "/state.json")
			if e != nil {
				t.Fatal(e)
			}
			h.actions = nil
			h.fs.events = nil
			settled, e := Settle(context.Background(), h, SettleRequest{TransactionID: tx.ID, Action: RestoreOldSelection})
			if mode == "corrupt-completed" {
				if e == nil || len(h.actions) != 0 {
					t.Fatalf("corrupt completed backup ignored: %+v %v", settled, e)
				}
				if pendingTx(t, h).TerminalStatus != "" {
					t.Fatal("invalid backup cleared pending")
				}
			} else {
				if e != nil || settled.Status != "aborted_before_candidate" {
					t.Fatalf("safe recovery refused: %+v %v", settled, e)
				}
				if mode == "valid-completed" {
					opened := false
					for _, event := range h.fs.events {
						if event == "open:"+backupState {
							opened = true
						}
					}
					if !opened {
						t.Fatal("completed backup was not verified")
					}
				}
			}
			afterData, e := os.ReadFile(h.fs.root + ProductionPaths().Data + "/state.json")
			if e != nil || !bytes.Equal(beforeData, afterData) {
				t.Fatal("settlement changed product data", e)
			}
		})
	}
}

// Original artifacts may be re-observed after the failure window, but once the
// durability proof begins the same-content replacement is not the synced inode.
func TestFinishInstallRejectsArtifactReplacementDuringResync(t *testing.T) {
	for _, target := range []string{"release-member", "release-root", "unit", "unit-content"} {
		t.Run(target, func(t *testing.T) {
			base, _, bundle := installHost(t)
			f := emptyInstallationFS(t)
			h := &initialTransitionHost{&transitionHost{taskHost: base, fs: f}}
			p := ProductionPaths()
			published := false
			f.mutate = func(event string) {
				if event == "rename:"+p.Unit {
					published = true
				}
				if published && event == "dirsync:"+path.Dir(p.Unit) {
					f.fail = "dirsync"
					f.failPath = path.Dir(p.Unit)
				}
			}
			first, e := Install(context.Background(), h, InstallRequest{Bundle: bundle, ServiceUser: "happy"})
			if !errors.Is(e, ErrOutcomeUnknown) || first.TransactionID == "" {
				t.Fatal(first, e)
			}
			f.fail = ""
			f.failPath = ""
			replaced := false
			f.mutate = func(event string) {
				if replaced {
					return
				}
				expected := "dirsync:" + p.Releases
				if strings.HasPrefix(target, "unit") {
					expected = "dirsync:" + path.Dir(p.Unit)
				}
				if event != expected {
					return
				}
				replaced = true
				name := p.Unit
				if target == "release-member" {
					name = path.Join(bundleRelease(bundle).Directory, "happy")
				}
				if target == "release-root" {
					name = bundleRelease(bundle).Directory
					if e := os.Rename(f.root+name, f.root+name+"-retained"); e != nil {
						t.Fatal(e)
					}
					if e := os.CopyFS(f.root+name, os.DirFS(f.root+name+"-retained")); e != nil {
						t.Fatal(e)
					}
					return
				}
				raw, e := os.ReadFile(f.root + name)
				if e != nil {
					t.Fatal(e)
				}
				if target == "unit-content" {
					raw[0] ^= 1
					if e = os.WriteFile(f.root+name, raw, 0644); e != nil {
						t.Fatal(e)
					}
					return
				}
				st, e := os.Stat(f.root + name)
				if e != nil {
					t.Fatal(e)
				}
				temporary := f.root + "/replacement"
				if e = os.WriteFile(temporary, raw, st.Mode().Perm()); e != nil {
					t.Fatal(e)
				}
				if e = os.Rename(temporary, f.root+name); e != nil {
					t.Fatal(e)
				}
			}
			h.actions = nil
			out, e := Settle(context.Background(), h, SettleRequest{TransactionID: first.TransactionID, Action: FinishInstall})
			f.mutate = nil
			if !replaced {
				t.Fatal("artifact durability boundary was not reached", out, e)
			}
			if e == nil || len(h.actions) != 0 {
				t.Fatal("changed artifact was accepted", out, e, h.actions)
			}
			if tx := pendingTx(t, h.transitionHost); tx.TerminalStatus != "" || tx.CandidateMayHaveRun {
				t.Fatal("replacement cleared pending or authorized execution")
			}
		})
	}
}

func TestSystemdBusOwnerOnlyOneUniqueName(t *testing.T) {
	if got, err := systemdBusOwner([]byte("s \":1.42\"\n")); err != nil || got != ":1.42" {
		t.Fatalf("got %q, %v", got, err)
	}
	for _, raw := range []string{"s \"org.freedesktop.systemd1\"\n", "s \":1.42\"\ns \":1.43\"\n", "s \":1.42 \"\n", "s \":1.42\"", "o \":1.42\"\n", "s \":1.42.3\"\n"} {
		if _, err := systemdBusOwner([]byte(raw)); err == nil {
			t.Fatalf("accepted unknown owner serialization %q", raw)
		}
	}
}

func TestManagerEnvironmentFilesProofDoesNotCrossObservationChanges(t *testing.T) {
	first := managerDefinitionStamp{
		owner:      ":1.42",
		definition: []byte("NeedDaemonReload=no\n"),
		unit:       UnitSnapshot{LoadState: "loaded", FragmentPath: "/etc/systemd/system/happy.service"},
		file:       ObjectIdentity{Inode: 9},
	}
	if e := verifyStableDefinitionStamp(first, first); e != nil {
		t.Fatal(e)
	}
	for _, mutate := range []func(*managerDefinitionStamp){
		func(v *managerDefinitionStamp) { v.owner = ":1.43" },
		func(v *managerDefinitionStamp) { v.definition = []byte("NeedDaemonReload=yes\n") },
		func(v *managerDefinitionStamp) { v.unit.FragmentPath += ".foreign" },
		func(v *managerDefinitionStamp) { v.file.Inode++ },
	} {
		later := first
		mutate(&later)
		if verifyStableDefinitionStamp(first, later) == nil {
			t.Fatal("accepted a proof across a changed observation")
		}
	}
}

func (*transitionHost) InspectUpgradeUserMediaAsService(context.Context, Release, Owner) (string, error) {
	return "", nil
}
