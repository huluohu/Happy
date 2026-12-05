package native

import (
	"context"
	"errors"
	"io"
	"os"
	"path"
	"strings"
	"testing"
)

// Test transport only: reload observes the actual owned temporary unit's absence.
type retainedHost struct{ *transitionHost }

func (h *retainedHost) Manager(ctx context.Context, a ManagerAction) (UnitSnapshot, error) {
	u, e := h.transitionHost.Manager(ctx, a)
	if e == nil && a == ManagerReload {
		if _, se := h.fs.Stat(ProductionPaths().Unit); errors.Is(se, os.ErrNotExist) {
			h.snap.Unit = UnitSnapshot{LoadState: "not-found", ActiveState: "inactive", SubState: "dead"}
			u = h.snap.Unit
		}
	}
	return u, e
}
func retainedFixture(t *testing.T) (*retainedHost, *VerifiedBundle) {
	base, _, b := installHost(t)
	f := emptyInstallationFS(t)
	real := &initialTransitionHost{&transitionHost{taskHost: base, fs: f}}
	if out, e := Install(context.Background(), real, InstallRequest{Bundle: b, ServiceUser: "happy"}); e != nil {
		t.Fatal(out, e)
	}
	h := real.transitionHost
	h.actions = nil
	h.events = nil
	putTest(t, f, ProductionPaths().Data+"/state.json.lock", nil, 0600)
	putTest(t, f, ProductionPaths().Data+"/state.json", []byte(`{"synthetic":"preserve identity and jobs"}`), 0600)
	for _, n := range []string{"identity-required", "jobs.json", "password-policy.json", "private-key"} {
		putTest(t, h.fs, ProductionPaths().Data+"/"+n, []byte("distinct-secret-"+n), 0600)
	}
	putTest(t, h.fs, ProductionPaths().Data+"/business-config", []byte("https://business.example/distinct-internal-route"), 0600)
	putTest(t, h.fs, ProductionPaths().Control+"/backups/retained-evidence", []byte("backup-secret-hash"), 0600)
	return &retainedHost{h}, b
}
func retainedBytes(t *testing.T, h *retainedHost) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, n := range []string{"state.json", "state.json.lock", "business-config", "identity-required", "jobs.json", "password-policy.json", "private-key"} {
		b, e := readBounded(h.fs, ProductionPaths().Data+"/"+n, 1<<20)
		if e != nil {
			t.Fatal(e)
		}
		out[n] = string(b)
	}
	b, e := readBounded(h.fs, ProductionPaths().Control+"/backups/retained-evidence", 1<<20)
	if e != nil {
		t.Fatal(e)
	}
	out["backup"] = string(b)
	return out
}
func assertRetained(t *testing.T, h *retainedHost, want map[string]string) {
	t.Helper()
	got := retainedBytes(t, h)
	for n, b := range want {
		if got[n] != b {
			t.Fatal("retained bytes changed", n)
		}
	}
}
func TestUninstallRetainsPrivateData(t *testing.T) {
	h, b := retainedFixture(t)
	before := retainedBytes(t, h)
	if _, e := Start(context.Background(), h, true); e != nil {
		t.Fatal(e)
	}
	h.events = nil
	h.fs.events = nil
	h.onAction = func(a ManagerAction) {
		if a == ManagerDisable || a == ManagerStop {
			if publicGate(t, h.transitionHost).State != "blocked" {
				t.Fatal("manager before blocked")
			}
		}
	}
	h.fs.mutate = func(event string) {
		if strings.HasPrefix(event, "remove:") && (strings.Contains(event, "/opt/happy/releases/") || strings.HasSuffix(event, "/happy.service")) {
			locked := false
			for _, v := range h.fs.locks {
				locked = locked || v
			}
			if !locked || validateStoppedObservation(h.snap) != nil || h.snap.Unit.UnitFileState == "enabled" {
				t.Fatal("removal before stopped lock", event)
			}
		}
	}
	out, e := Uninstall(context.Background(), h)
	if e != nil || out.Status != "removed_data_retained" || !out.RetainedData {
		t.Fatalf("%+v %v", out, e)
	}
	if strings.Join(h.events, ",") != "operation-lock,manager:disable,manager:stop,manager:reload" {
		t.Fatal(h.events)
	}
	for _, p := range []string{ProductionPaths().Unit, bundleRelease(b).Directory} {
		if _, e := h.fs.Stat(p); !errors.Is(e, os.ErrNotExist) {
			t.Fatal("not removed", p, e)
		}
	}
	assertRetained(t, h, before)
	out, e = Reconcile(context.Background(), h, out.TransactionID)
	if e != nil || !out.RetainedData {
		t.Fatal(out, e)
	}
}
func TestUninstallStopUncertaintyPreservesExecutables(t *testing.T) {
	h, b := retainedFixture(t)
	if _, e := Start(context.Background(), h, true); e != nil {
		t.Fatal(e)
	}
	h.fail = ManagerStop
	h.unknown = true
	out, e := Uninstall(context.Background(), h)
	if !errors.Is(e, ErrOutcomeUnknown) || out.TransactionID == "" {
		t.Fatal(out, e)
	}
	for _, p := range []string{ProductionPaths().Unit, path.Join(bundleRelease(b).Directory, "happy")} {
		if _, e := h.fs.Stat(p); e != nil {
			t.Fatal(p, e)
		}
	}
}
func TestUninstallChangedFilesRefuseBeforeRemoval(t *testing.T) {
	for _, target := range []string{"unit", "program", "unknown"} {
		t.Run(target, func(t *testing.T) {
			h, b := retainedFixture(t)
			p := ProductionPaths().Unit
			if target == "program" {
				p = path.Join(bundleRelease(b).Directory, "happy")
			}
			if target == "unknown" {
				p = path.Join(bundleRelease(b).Directory, "unknown")
			}
			local, _ := h.fs.resolve(p)
			if e := os.WriteFile(local, []byte("foreign"), 0644); e != nil {
				t.Fatal(e)
			}
			h.fs.events = nil
			if _, e := Uninstall(context.Background(), h); e == nil {
				t.Fatal("foreign accepted")
			}
			for _, ev := range h.fs.events {
				if strings.HasPrefix(ev, "remove:") {
					t.Fatal("removed after mismatch", ev)
				}
			}
		})
	}
}
func TestPartialRemovalSettlesWithSameTransaction(t *testing.T) {
	for _, fault := range []string{"happy", "manifest.json", "unit", "reload", "receipt", "archive"} {
		t.Run(fault, func(t *testing.T) {
			h, _ := retainedFixture(t)
			before := retainedBytes(t, h)
			switch fault {
			case "reload":
				h.fail = ManagerReload
			case "receipt":
				h.fs.fail = "rename"
				h.fs.failPath = "receipt.json"
			case "archive":
				h.fs.fail = "rename"
				h.fs.failPath = "/transactions/"
			case "unit":
				h.fs.fail = "remove"
				h.fs.failPath = "/happy.service"
			default:
				h.fs.fail = "remove"
				h.fs.failPath = "/" + fault
			}
			out, e := Uninstall(context.Background(), h)
			if e == nil || out.TransactionID == "" {
				t.Fatal(out, e)
			}
			id := out.TransactionID
			h.fail = ""
			h.fs.fail = ""
			h.events = nil
			h.fs.events = nil
			report, e := Reconcile(context.Background(), h, id)
			if e != nil {
				t.Fatal(report, e)
			}
			assertReadOnly(t, h)
			if _, e := Settle(context.Background(), h, SettleRequest{TransactionID: "wrong-id", Action: FinishUninstall}); e == nil {
				t.Fatal("wrong ID accepted")
			}
			out, e = Settle(context.Background(), h, SettleRequest{TransactionID: id, Action: FinishUninstall})
			if e != nil || out.Status != "removed_data_retained" || out.TransactionID != id {
				t.Fatal(out, e)
			}
			assertRetained(t, h, before)
			h.events = nil
			h.fs.events = nil
			out, e = Settle(context.Background(), h, SettleRequest{TransactionID: id, Action: FinishUninstall})
			if e != nil || !out.RetainedData {
				t.Fatal(out, e)
			}
			for _, ev := range h.events {
				if strings.HasPrefix(ev, "manager:") {
					t.Fatal("terminal replay", ev)
				}
			}
		})
	}
}
func assertReadOnly(t *testing.T, h *retainedHost) {
	t.Helper()
	for _, ev := range h.events {
		if ev == "operation-lock" || strings.HasPrefix(ev, "manager:") || strings.HasPrefix(ev, "inspect:") {
			t.Fatal("mutating observation", ev)
		}
	}
	for _, ev := range h.fs.events {
		for _, p := range []string{"create:", "mkdir:", "rename:", "remove:", "filesync:", "dirsync:"} {
			if strings.HasPrefix(ev, p) {
				t.Fatal("mutating observation", ev)
			}
		}
	}
}

func (h *retainedHost) ReadOwned(_ context.Context, p Paths, o Owner) (OwnedReader, error) {
	return readOwnedFS(h.fs, p, o)
}
func (h *retainedHost) OpenOwned(_ context.Context, p Paths, o Owner, purpose Purpose) (Custody, error) {
	h.events = append(h.events, "operation-lock")
	return openOwnedFS(h.fs, p, o, purpose, func() (HostSnapshot, error) { return h.snap, nil })
}
func TestPartialRemovalInitialCancellation(t *testing.T) {
	for _, mode := range []string{"complete", "missing-manifest", "foreign-data"} {
		t.Run(mode, func(t *testing.T) {
			base, _, b := installHost(t)
			f := emptyInstallationFS(t)
			h0 := &initialTransitionHost{&transitionHost{taskHost: base, fs: f, fail: ManagerReload}}
			out, e := Install(context.Background(), h0, InstallRequest{Bundle: b, ServiceUser: "happy"})
			if e == nil || out.TransactionID == "" {
				t.Fatal(out, e)
			}
			h := &retainedHost{h0.transitionHost}
			h.fail = ""
			if mode == "missing-manifest" {
				p, _ := f.resolve(path.Join(bundleRelease(b).Directory, "manifest.json"))
				if e = os.Remove(p); e != nil {
					t.Fatal(e)
				}
			}
			if mode == "foreign-data" {
				putTest(t, f, ProductionPaths().Data+"/foreign", []byte("retain"), 0600)
			}
			result, e := Settle(context.Background(), h, SettleRequest{TransactionID: out.TransactionID, Action: FinishUninstall})
			if mode != "complete" {
				if e == nil {
					t.Fatal("unsafe cancel")
				}
				return
			}
			if e != nil || !result.RetainedData {
				t.Fatal(result, e)
			}
			if _, e = f.Stat(ProductionPaths().Data + "/state.json.lock"); !errors.Is(e, os.ErrNotExist) {
				t.Fatal("created product lock")
			}
		})
	}
}
func TestUninstallRetainsNeverInitializedEmptyData(t *testing.T) {
	base, _, b := installHost(t)
	f := emptyInstallationFS(t)
	h0 := &initialTransitionHost{&transitionHost{taskHost: base, fs: f}}
	if out, e := Install(context.Background(), h0, InstallRequest{Bundle: b, ServiceUser: "happy"}); e != nil {
		t.Fatal(out, e)
	}
	h := &retainedHost{h0.transitionHost}
	out, e := Uninstall(context.Background(), h)
	if e != nil || !out.RetainedData {
		t.Fatal(out, e)
	}
	if _, e = f.Stat(ProductionPaths().Data + "/state.json.lock"); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("created product lock")
	}
}
func TestPartialRemovalEveryManifestMemberAndSync(t *testing.T) {
	fixture, b := retainedFixture(t)
	_ = fixture
	targets := []string{}
	for _, member := range b.Manifest.Files {
		targets = append(targets, path.Join(bundleRelease(b).Directory, member.Path))
	}
	targets = append(targets, bundleRelease(b).Directory, ProductionPaths().Unit)
	for _, target := range targets {
		t.Run(path.Base(target), func(t *testing.T) {
			h, _ := retainedFixture(t)
			h.fs.fail = "remove"
			h.fs.failPath = target
			out, e := Uninstall(context.Background(), h)
			if e == nil || out.TransactionID == "" {
				t.Fatal(out, e)
			}
			h.fs.fail = ""
			result, e := Settle(context.Background(), h, SettleRequest{TransactionID: out.TransactionID, Action: FinishUninstall})
			if e != nil || !result.RetainedData {
				t.Fatal(result, e)
			}
		})
	}
}
func TestUninstallReloadRequiresExactRemovedArtifacts(t *testing.T) {
	h, _ := retainedFixture(t)
	h.fail = ManagerReload
	out, e := Uninstall(context.Background(), h)
	if e == nil {
		t.Fatal(out)
	}
	h.fail = ""
	tx := pendingTx(t, h.transitionHost)
	v, e := h.ReadOwned(context.Background(), ProductionPaths(), goodOwner())
	if e != nil {
		t.Fatal(e)
	}
	id := publicGate(t, h.transitionHost).InstallID
	if e = verifyRemovalReload(v, tx, id, h.snap); e != nil {
		t.Fatal(e)
	}
	for _, kind := range []string{"ordinary", "phase", "running", "enabled", "unit", "release", "intent"} {
		t.Run(kind, func(t *testing.T) {
			bad := tx
			s := h.snap
			switch kind {
			case "ordinary":
				bad.Operation = "upgrade"
			case "phase":
				bad.Phase = "validated"
			case "running":
				s.Unit.MainPID = 77
			case "enabled":
				s.Unit.UnitFileState = "enabled"
			case "unit":
				putTest(t, h.fs, ProductionPaths().Unit, []byte("foreign"), 0644)
				defer func() { p, _ := h.fs.resolve(ProductionPaths().Unit); _ = os.Remove(p) }()
			case "release":
				if e := h.fs.Mkdir(tx.SelectedRelease.Directory, 0755, Owner{}); e != nil {
					t.Fatal(e)
				}
				defer func() { p, _ := h.fs.resolve(tx.SelectedRelease.Directory); _ = os.Remove(p) }()
			case "intent":
				bad.ID = "different"
			}
			if verifyRemovalReload(v, bad, id, s) == nil {
				t.Fatal("reload admitted", kind)
			}
		})
	}
}

type lockFaultHost struct {
	*retainedHost
	fault         error
	fallbackCalls int
}
type lockFaultCustody struct {
	Custody
	host *lockFaultHost
}

func (h *lockFaultHost) OpenOwned(ctx context.Context, p Paths, o Owner, purpose Purpose) (Custody, error) {
	c, e := h.retainedHost.OpenOwned(ctx, p, o, purpose)
	return &lockFaultCustody{c, h}, e
}
func (c *lockFaultCustody) LockExistingState() (io.Closer, error) { return nil, c.host.fault }
func (c *lockFaultCustody) VerifyUninitializedRemoval(tx Transaction) error {
	c.host.fallbackCalls++
	return c.Custody.VerifyUninitializedRemoval(tx)
}
func TestUninstallMissingLockExceptionNeverHidesOtherErrors(t *testing.T) {
	for _, fault := range []error{errors.New("lock_busy"), errors.New("state_lock_missing"), os.ErrPermission, uncertainOutcome(errors.New("read failed"))} {
		base, _, b := installHost(t)
		f := emptyInstallationFS(t)
		h0 := &initialTransitionHost{&transitionHost{taskHost: base, fs: f}}
		if _, e := Install(context.Background(), h0, InstallRequest{Bundle: b, ServiceUser: "happy"}); e != nil {
			t.Fatal(e)
		}
		h := &lockFaultHost{retainedHost: &retainedHost{h0.transitionHost}, fault: fault}
		out, e := Uninstall(context.Background(), h)
		if e == nil || h.fallbackCalls != 0 {
			t.Fatal(out, e, h.fallbackCalls)
		}
		if _, e = f.Stat(ProductionPaths().Unit); e != nil {
			t.Fatal("removed without lock", e)
		}
	}
}
func TestUninstallEmptyDataAfterRecordedStartNeverUsesException(t *testing.T) {
	h, _ := retainedFixture(t)
	if _, e := Start(context.Background(), h, false); e != nil {
		t.Fatal(e)
	}
	if _, e := Stop(context.Background(), h); e != nil {
		t.Fatal(e)
	}
	names, e := h.fs.Names(ProductionPaths().Data)
	if e != nil {
		t.Fatal(e)
	}
	for _, n := range names {
		p, _ := h.fs.resolve(path.Join(ProductionPaths().Data, n))
		if e = os.Remove(p); e != nil {
			t.Fatal(e)
		}
	}
	out, e := Uninstall(context.Background(), h)
	if e == nil {
		t.Fatal("recorded execution ignored", out)
	}
	if _, e = h.fs.Stat(ProductionPaths().Unit); e != nil {
		t.Fatal("unit removed", e)
	}
}
func TestPartialRemovalMissingManifestIsNotComplete(t *testing.T) {
	h, b := retainedFixture(t)
	h.fs.fail = "remove"
	h.fs.failPath = "/manifest.json"
	out, e := Uninstall(context.Background(), h)
	if e == nil {
		t.Fatal(out)
	}
	h.fs.fail = ""
	p, _ := h.fs.resolve(path.Join(bundleRelease(b).Directory, "manifest.json"))
	if e = os.Remove(p); e != nil {
		t.Fatal(e)
	}
	v, e := h.ReadOwned(context.Background(), ProductionPaths(), goodOwner())
	if e != nil {
		t.Fatal(e)
	}
	h.fs.events = nil
	_, complete, e := v.VerifyRemoval(releaseIdentity(bundleRelease(b)), out.TransactionID)
	if e != nil || complete {
		t.Fatal("partial root counted complete", complete, e)
	}
	noMutations(t, h.fs)
}
func TestPartialRemovalDirectorySyncUncertaintySettles(t *testing.T) {
	for _, boundary := range []string{"release", "unit", "retained"} {
		t.Run(boundary, func(t *testing.T) {
			h, b := retainedFixture(t)
			armed := false
			h.fs.mutate = func(event string) {
				if armed {
					return
				}
				target := false
				switch boundary {
				case "release":
					target = event == "remove:"+bundleRelease(b).Directory
				case "unit":
					target = event == "remove:"+ProductionPaths().Unit
				case "retained":
					target = strings.HasPrefix(event, "rename:"+ProductionPaths().Control+"/transactions/retained-")
				}
				if target {
					armed = true
					h.fs.fail = "dirsync"
					switch boundary {
					case "release":
						h.fs.failPath = ProductionPaths().Releases
					case "unit":
						h.fs.failPath = path.Dir(ProductionPaths().Unit)
					case "retained":
						h.fs.failPath = ProductionPaths().Control + "/transactions"
					}
				}
			}
			out, e := Uninstall(context.Background(), h)
			if !armed || !errors.Is(e, ErrOutcomeUnknown) {
				t.Fatal(out, e, armed)
			}
			h.fs.mutate = nil
			h.fs.fail = ""
			result, e := Settle(context.Background(), h, SettleRequest{TransactionID: out.TransactionID, Action: FinishUninstall})
			if e != nil || !result.RetainedData {
				t.Fatal(result, e)
			}
		})
	}
}
func TestUninstallUninitializedOriginIsImmutable(t *testing.T) {
	h, _ := retainedFixture(t)
	h.fail = ManagerReload
	out, e := Uninstall(context.Background(), h)
	if e == nil {
		t.Fatal(out)
	}
	h.fail = ""
	tx := pendingTx(t, h.transitionHost)
	if !hasUninitializedOrigin(tx) {
		t.Fatal("source not recorded")
	}
	c, e := h.OpenOwned(context.Background(), ProductionPaths(), goodOwner(), ExistingInstall)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	for _, kind := range []string{"drop", "replace", "reorder", "authorized", "wrong-operation"} {
		t.Run(kind, func(t *testing.T) {
			bad := tx
			bad.Attempts = append([]Attempt{}, tx.Attempts...)
			switch kind {
			case "drop":
				bad.Attempts = bad.Attempts[1:]
			case "replace":
				bad.Attempts[0].Intent = uninitializedIntentPrefix + "other"
			case "reorder":
				bad.Attempts[0], bad.Attempts[1] = bad.Attempts[1], bad.Attempts[0]
			case "authorized":
				bad.CandidateMayHaveRun = true
			case "wrong-operation":
				bad.Operation = "upgrade"
			}
			if e = writeRecord(c, "transaction.json", bad); e == nil {
				t.Fatal("origin changed")
			}
		})
	}
}
