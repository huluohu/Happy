package native

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Exact projection of core.InspectLocalRecovery for the same enrolled state as
// source and candidate; historical unknown/running count is never rewritten.
func enrolledInspection(n int) Inspection {
	s := StateInspection{Format: "enrolled", Schema: 17, Services: 2, EnabledServices: 1, UnresolvedJobs: n}
	b := []string{"independent_authorization_required", "qualified_apply_unavailable"}
	if n > 0 {
		b = append(b, "unresolved_jobs")
	}
	b = append(b, "candidate_identity_not_authority")
	return Inspection{Mode: "read-only", Source: s, Candidate: s, EnrolledFence: true, Disposition: "enrolled_backup_untrusted", Blockers: b}
}
func TestRestartPreservesHistoricalJobSemantics(t *testing.T) {
	for _, history := range []string{"historical-unknown", "interrupted-running", "unknown-then-success"} {
		t.Run(history, func(t *testing.T) {
			r := enrolledInspection(1)
			raw, e := os.ReadFile("testdata/inspection-" + history + ".json")
			if e != nil {
				t.Fatal(e)
			}
			original, _ := json.Marshal(r)
			got, e := ParseInspection(raw)
			if e != nil {
				t.Fatal(e)
			}
			if e = AdmitInspection(got, RestartAdmission); e != nil {
				t.Fatal(e)
			}
			if e = AdmitInspection(got, UpgradeAdmission); e == nil || e.Error() != "upgrade_unresolved_jobs" {
				t.Fatalf("upgrade: %v", e)
			}
			after, _ := json.Marshal(r)
			if string(original) != string(after) {
				t.Fatal("history changed")
			}
		})
	}
	for _, mut := range []func(*Inspection){func(r *Inspection) { r.PendingJournal = true }, func(r *Inspection) { r.Source.Format = "invalid" }, func(r *Inspection) { r.EnrolledFence = false }, func(r *Inspection) { r.Blockers = append(r.Blockers, "enrolled_marker_missing") }, func(r *Inspection) { r.Blockers = append(r.Blockers, "enrolled_marker_invalid") }, func(r *Inspection) { r.Source.Schema = 13; r.Candidate.Schema = 13 }, func(r *Inspection) { r.Blockers = append(r.Blockers, "unknown") }, func(r *Inspection) { r.Candidate.UnresolvedJobs++ }, func(r *Inspection) { r.Blockers = append(r.Blockers, "unresolved_jobs") }} {
		r := enrolledInspection(0)
		mut(&r)
		for _, a := range []Admission{RestartAdmission, UpgradeAdmission} {
			if AdmitInspection(r, a) == nil {
				t.Fatal("invalid admission")
			}
		}
	}
	r := enrolledInspection(0)
	if e := AdmitInspection(r, UpgradeAdmission); e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(r)
	for _, bad := range []string{strings.Replace(string(raw), `"mode":"read-only"`, `"mode":"read-only","mode":"read-only"`, 1), strings.Replace(string(raw), `"mode"`, `"Mode"`, 1), strings.Replace(string(raw), `"mode":"read-only"`, `"extra":false,"mode":"read-only"`, 1), strings.Replace(string(raw), `"pendingJournal":false,`, "", 1)} {
		if _, e := ParseInspection([]byte(bad)); e == nil {
			t.Fatal("ambiguous inspector accepted")
		}
	}
}
func testRelease() Release {
	m := fixtureManifest()
	r := manifestRelease(m, strings.Repeat("a", 64), "")
	r.Directory = ProductionPaths().Releases + "/" + r.ID + "-" + r.BinarySHA256[:16]
	return r
}
func testActivation() Activation {
	r := testRelease()
	u, _ := RenderUnit(r, goodOwner())
	return Activation{Format: "happy-activation-v1", InstallID: "installation-1", ReleaseID: r.ID, BinarySHA256: r.BinarySHA256, HelperSHA256: r.HelperSHA256, ManifestSHA256: r.ManifestSHA256, UnitSHA256: digest(u), UID: 1001, GID: 1001, TransactionID: "transaction-1", BootID: "boot-1", State: "ready", CandidateMayHaveRun: true}
}

type FakeServiceReader struct {
	a         Activation
	s         ServiceIdentity
	r         Release
	inspected int
}

func (f *FakeServiceReader) ReadActivation(context.Context) (Activation, error) { return f.a, nil }
func (f *FakeServiceReader) Self(context.Context) (ServiceIdentity, error)      { return f.s, nil }
func (f *FakeServiceReader) VerifySelected(context.Context, Activation) (Release, error) {
	return f.r, nil
}
func (f *FakeServiceReader) InspectOwnData(context.Context, Release) (Inspection, error) {
	f.inspected++
	return enrolledInspection(1), nil
}
func goodServiceReader() *FakeServiceReader {
	r := testRelease()
	return &FakeServiceReader{a: testActivation(), r: r, s: ServiceIdentity{EUID: 1001, EGID: 1001, SupplementaryGroups: []uint32{}, BootID: "boot-1", Executable: ProcessTuple{ExeInode: 42, ExeSHA256: r.HelperSHA256}}}
}
func TestServiceCheckCannotUseRootController(t *testing.T) {
	f := goodServiceReader()
	if e := ServiceCheck(context.Background(), f); e != nil {
		t.Fatal(e)
	}
	if f.inspected != 1 {
		t.Fatal("self inspect missing")
	}
	for _, mut := range []func(*FakeServiceReader){func(f *FakeServiceReader) { f.s.EUID = 0 }, func(f *FakeServiceReader) { f.s.EGID = 0 }, func(f *FakeServiceReader) { f.s.SupplementaryGroups = []uint32{2} }, func(f *FakeServiceReader) { f.a.State = "selected" }, func(f *FakeServiceReader) { f.a.State = "blocked" }, func(f *FakeServiceReader) { f.a.State = "start-authorized"; f.s.BootID = "different" }, func(f *FakeServiceReader) { f.a.CandidateMayHaveRun = false }, func(f *FakeServiceReader) { f.s.Executable.ExeSHA256 = strings.Repeat("f", 64) }, func(f *FakeServiceReader) { f.a.UnitSHA256 = strings.Repeat("f", 64) }} {
		f := goodServiceReader()
		mut(f)
		if ServiceCheck(context.Background(), f) == nil || f.inspected != 0 {
			t.Fatal("invalid service admitted or inspected")
		}
	}
	f = goodServiceReader()
	f.a.State = "start-authorized"
	if e := ServiceCheck(context.Background(), f); e != nil {
		t.Fatal(e)
	}
	f = goodServiceReader()
	f.s.BootID = "new-boot"
	if e := ServiceCheck(context.Background(), f); e != nil {
		t.Fatal(e)
	}
}
func TestUnitGolden(t *testing.T) {
	r := testRelease()
	raw, e := RenderUnit(r, goodOwner())
	if e != nil {
		t.Fatal(e)
	}
	gold, e := os.ReadFile("testdata/happy.service.golden")
	if e != nil {
		t.Fatal(e)
	}
	if string(raw) != string(gold) {
		t.Fatalf("unit mismatch:\n%s", raw)
	}
	for _, v := range []string{"\nExecStart=/bad", "/tmp/arbitrary", "release;sh", "../escape", "%n"} {
		bad := r
		bad.Directory = v
		if _, e := RenderUnit(bad, goodOwner()); e == nil {
			t.Fatal(v)
		}
	}
}
func goodTuple() ProcessTuple {
	r := testRelease()
	return ProcessTuple{PID: 55, StartTime: 99, ExeInode: 123, ExeSHA256: r.BinarySHA256, UID: 1001, GID: 1001, ControlGroup: "/system.slice/happy.service", DataPath: ProductionPaths().Data, NetNamespaceInode: 88, ListenAddress: "127.0.0.1:16666", ListenSocketInode: 77, OwnedByMainPID: true}
}
func TestReadyRequiresMainPIDOwnedListenSocket(t *testing.T) {
	for _, mut := range []func(*ProcessTuple){nil, func(v *ProcessTuple) { v.OwnedByMainPID = false }, func(v *ProcessTuple) { v.ListenSocketInode = 0 }, func(v *ProcessTuple) { v.UID = 0 }, func(v *ProcessTuple) { v.ControlGroup = "/other" }, func(v *ProcessTuple) { v.NetNamespaceInode = 0 }, func(v *ProcessTuple) { v.StartTime++ }, func(v *ProcessTuple) { v.ListenSocketInode++ }, func(v *ProcessTuple) { v.ListenAddress = "0.0.0.0:16666" }, func(v *ProcessTuple) { v.PID++ }} {
		n := 0
		probes := 0
		obs := func(context.Context) (ProcessTuple, error) {
			n++
			v := goodTuple()
			if n > 1 && mut != nil {
				mut(&v)
			}
			return v, nil
		}
		probe := func(context.Context) error { probes++; return nil }
		h, e := observeReadiness(context.Background(), testRelease(), goodOwner(), obs, probe, func(context.Context, time.Duration) error { return nil })
		if mut == nil {
			if e != nil || !h.Ready || probes != 2 || n != 4 {
				t.Fatalf("%+v %v probes=%d observations=%d", h, e, probes, n)
			}
		} else if e == nil || h.Ready {
			t.Fatal("wrong process or socket accepted")
		}
	}
	_, e := observeReadiness(context.Background(), testRelease(), goodOwner(), func(context.Context) (ProcessTuple, error) { return ProcessTuple{}, errors.New("proc unreadable") }, func(context.Context) error { return nil }, func(context.Context, time.Duration) error { return nil })
	if e == nil {
		t.Fatal("unreadable proc accepted")
	}
}

type taskHost struct {
	snap       HostSnapshot
	c          Custody
	actions    []ManagerAction
	managerErr error
	onOpen     func()
	onStop     func()
	opened     int
}

func (h *taskHost) Observe(context.Context) (HostSnapshot, error) { return h.snap, nil }
func (h *taskHost) OpenOwned(context.Context, Paths, Owner, Purpose) (Custody, error) {
	h.opened++
	if h.onOpen != nil {
		h.onOpen()
	}
	return h.c, nil
}
func (h *taskHost) Manager(_ context.Context, a ManagerAction) (UnitSnapshot, error) {
	h.actions = append(h.actions, a)
	if h.managerErr != nil {
		return UnitSnapshot{}, h.managerErr
	}
	if a == ManagerStop && h.onStop != nil {
		h.onStop()
	}
	if a == ManagerDisable {
		h.snap.Unit.UnitFileState = "disabled"
	}
	if a == ManagerReload {
		h.snap.Unit = installedUnit()
	}
	return h.snap.Unit, nil
}
func (h *taskHost) InspectAsService(context.Context, Release, Owner) (Inspection, error) {
	return enrolledInspection(0), nil
}
func (h *taskHost) HealthAndOwnership(context.Context, Release, Owner) (ProcessHealth, error) {
	return ProcessHealth{}, ErrUnavailable
}
func installedUnit() UnitSnapshot {
	return UnitSnapshot{LoadState: "loaded", ActiveState: "inactive", SubState: "dead", FragmentPath: ProductionPaths().Unit, UnitFileState: "disabled", Result: "success"}
}
func installHost(t *testing.T) (*taskHost, *fakeFS, *VerifiedBundle) {
	c, f := testCustody(t)
	raw, _ := json.Marshal(c.ownership)
	putTest(t, f, ProductionPaths().Control+"/ownership.json", raw, 0600)
	s := stoppedSnapshot()
	s.OS = "linux"
	s.Arch = "amd64"
	s.SystemdVersion = 255
	s.BootID = "boot-1"
	s.Account = goodAccount()
	s.Unit = UnitSnapshot{LoadState: "not-found", ActiveState: "inactive", SubState: "dead"}
	c.observe = func() (HostSnapshot, error) { return s, nil }
	b, _ := fixtureBundle(t, "amd64")
	bundle, e := verifyBytes(t, b, digest(b))
	if e != nil {
		t.Fatal(e)
	}
	return &taskHost{snap: s, c: c}, f, bundle
}
func TestInstallEndsInitializationRequired(t *testing.T) {
	h, f, b := installHost(t)
	o, e := Install(context.Background(), h, InstallRequest{Bundle: b, ServiceUser: "happy"})
	if e != nil || !o.RequiresInitialization || o.Status != "installed_initialization_required" {
		t.Fatalf("%+v %v", o, e)
	}
	if len(h.actions) != 1 || h.actions[0] != ManagerReload {
		t.Fatal(h.actions)
	}
	for _, n := range []string{"state.json", "state.json.lock", "password-policy.json", "bootstrap-token"} {
		if _, e := f.Stat(ProductionPaths().Data + "/" + n); !errors.Is(e, os.ErrNotExist) {
			t.Fatal("product data initialized", n)
		}
	}
	raw, e := readBounded(f, ProductionPaths().Activation, 16<<10)
	var a Activation
	if e != nil || decodeClosed(raw, 16<<10, &a) != nil || a.State != "selected" || a.CandidateMayHaveRun {
		t.Fatal("wrong gate")
	}
}
func TestInstallRefusesForeignAndReportsPartialReload(t *testing.T) {
	for _, mut := range []func(*HostSnapshot){func(s *HostSnapshot) { s.Unit.DropInPaths = []string{"/foreign"} }, func(s *HostSnapshot) { s.Unit.UnitFileState = "alias" }, func(s *HostSnapshot) { s.Unit.Triggers = []string{"foreign.socket"} }, func(s *HostSnapshot) { s.Unit.LoadState = "loaded" }} {
		h, _, b := installHost(t)
		mut(&h.snap)
		if _, e := Install(context.Background(), h, InstallRequest{Bundle: b, ServiceUser: "happy"}); e == nil || h.opened != 0 {
			t.Fatal("foreign installation mutated")
		}
	}
	h, _, b := installHost(t)
	h.managerErr = uncertainOutcome(errors.New("lost response"))
	o, e := Install(context.Background(), h, InstallRequest{Bundle: b, ServiceUser: "happy"})
	if e == nil || o.Status != "install_unknown" {
		t.Fatalf("%+v %v", o, e)
	}
}

type busyCustody struct{ Custody }

func (busyCustody) LockExistingState() (io.Closer, error) { return nil, errors.New("lock_busy") }
func TestStopRequiresDeadCgroupAndExistingLock(t *testing.T) {
	for _, mut := range []func(*HostSnapshot){nil, func(s *HostSnapshot) { s.Unit.Job = "42" }, func(s *HostSnapshot) { s.Unit.MainPID = 55 }, func(s *HostSnapshot) { s.CgroupEmpty = false }, func(s *HostSnapshot) { s.Unit.ActiveState = "active" }} {
		s := stoppedSnapshot()
		s.Unit = installedUnit()
		if mut != nil {
			mut(&s)
		}
		e := validateStoppedObservation(s)
		if (e == nil) != (mut == nil) {
			t.Fatal("stop evidence", e)
		}
	}
	o, e := Start(context.Background(), nil, true)
	if !errors.Is(e, ErrUnavailable) || o.ManagementReady {
		t.Fatal("ungated start exposed")
	}
}

func TestUnitRejectsHiddenForeignLinks(t *testing.T) {
	for _, name := range []string{"happy.service.d", "service.d", "multi-user.target.wants"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			foreign := t.TempDir()
			if e := os.Symlink(foreign, filepath.Join(dir, name)); e != nil {
				t.Fatal(e)
			}
			root, e := os.OpenRoot(dir)
			if e != nil {
				t.Fatal(e)
			}
			defer root.Close()
			if scanUnitLinks(root, ".", 0, func(string, string) error { return errors.New("foreign") }) == nil {
				t.Fatal("symlinked override/enablement directory silently ignored")
			}
		})
	}
}
func TestUnitShowExactProperties(t *testing.T) {
	raw := "LoadState=loaded\nActiveState=inactive\nSubState=dead\nMainPID=0\nControlGroup=\nFragmentPath=/etc/systemd/system/happy.service\nDropInPaths=\nUnitFileState=disabled\nResult=success\nJob=\nTriggers=\nTriggeredBy=\n"
	got, e := ParseUnitSnapshot([]byte(raw))
	if e != nil || got.Job != "" || got.MainPID != 0 {
		t.Fatalf("%+v %v", got, e)
	}
	for _, s := range []string{raw + "Job=0\n", raw + "Bogus=x\n", strings.Replace(raw, "Result=success\n", "", 1), strings.Replace(raw, "MainPID=0", "MainPID=invalid", 1), strings.Replace(raw, "Job=\n", "Job=(0, /)\n", 1), strings.Replace(raw, "LoadState=loaded", "LoadState=guess", 1)} {
		if _, e := ParseUnitSnapshot([]byte(s)); e == nil {
			t.Fatal("ambiguous manager accepted")
		}
	}
}
func TestReadySocketTableRejectsWrongListener(t *testing.T) {
	header := "  sl  local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
	row := "0: 0100007F:411A 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1001 0 77\n"
	if n, e := listenSocket([]byte(header+row), []byte(header)); e != nil || n != 77 {
		t.Fatalf("%d %v", n, e)
	}
	for _, raw := range []string{header, header + row + row, header + strings.Replace(row, "0100007F", "00000000", 1), header + strings.Replace(row, "77", "0", 1), "not proc", header + "broken\n"} {
		if _, e := listenSocket([]byte(raw), []byte(header)); e == nil {
			t.Fatal("bad listen table accepted")
		}
	}
	if _, e := listenSocket([]byte(header+row), []byte(header+strings.Replace(row, "0100007F", "00000000000000000000000000000000", 1))); e == nil {
		t.Fatal("IPv6 port conflict accepted")
	}
}
func TestStopFailuresRetainDataAndNeverKill(t *testing.T) {
	cases := []string{"success", "lost-response", "pending-job", "main-pid", "live-cgroup", "busy-lock", "missing-lock", "close-error", "transaction-sync"}
	for _, name := range cases {
		t.Run(name, func(t *testing.T) {
			h, f, b := installHost(t)
			if _, e := Install(context.Background(), h, InstallRequest{Bundle: b, ServiceUser: "happy"}); e != nil {
				t.Fatal(e)
			}
			c := h.c.(*ownedCustody)
			c.closed = false
			c.operation = closerFunc(func() error { return nil })
			c.observe = func() (HostSnapshot, error) { return h.snap, nil }
			h.actions = nil
			putTest(t, f, ProductionPaths().Data+"/state.json", []byte("synthetic retained state"), 0600)
			putTest(t, f, ProductionPaths().Data+"/state.json.identity-required", []byte("retained marker"), 0600)
			if name != "missing-lock" {
				putTest(t, f, ProductionPaths().Data+"/state.json.lock", nil, 0600)
			}
			switch name {
			case "close-error":
				c.operation = closerFunc(func() error { return errors.New("close_unknown") })
			case "transaction-sync":
				f.fail = "dirsync"
				f.failPath = ProductionPaths().Control
			case "lost-response":
				h.managerErr = uncertainOutcome(errors.New("manager_timeout_or_bus_loss"))
			case "pending-job":
				h.snap.Unit.Job = "42"
			case "main-pid":
				h.snap.Unit.MainPID = 55
			case "live-cgroup":
				h.snap.CgroupEmpty = false
			case "busy-lock":
				fd, _, e := f.Open(ProductionPaths().Data + "/state.json.lock")
				if e != nil {
					t.Fatal(e)
				}
				defer fd.Close()
				lease, e := f.Lock(fd)
				if e != nil {
					t.Fatal(e)
				}
				defer lease.Close()
			}
			out, e := Stop(context.Background(), h)
			if name == "transaction-sync" && out.Status != "stop_unknown" {
				t.Fatal("uncertain transaction reported non-partial", out)
			}
			if name == "success" {
				if e != nil || out.Status != "stopped_same_release" {
					t.Fatalf("%+v %v", out, e)
				}
			} else if e == nil || out.Status == "stopped_same_release" {
				t.Fatal("false stopped success")
			}
			for _, a := range h.actions {
				if a != ManagerStop {
					t.Fatalf("unexpected action %s", a)
				}
			}
			state, e := readBounded(f, ProductionPaths().Data+"/state.json", 1024)
			if e != nil || string(state) != "synthetic retained state" {
				t.Fatal("data modified")
			}
			marker, e := readBounded(f, ProductionPaths().Data+"/state.json.identity-required", 1024)
			if e != nil || string(marker) != "retained marker" {
				t.Fatal("marker modified")
			}
		})
	}
}

func TestUnitArchivedStopDoesNotAuthorizeManualEnable(t *testing.T) {
	a := testActivation()
	r := InstallationReceipt{InstallID: a.InstallID, Owner: goodOwner(), Release: releaseIdentity(testRelease())}
	tx := Transaction{ID: a.TransactionID, GateState: "ready", TerminalStatus: "running_management_ready", Owner: r.Owner, DesiredBoot: true, SelectedRelease: r.Release}
	if !archivedBootLinkAuthorized(a, r, tx) {
		t.Fatal("recorded enable rejected")
	}
	a.State = "selected"
	tx.GateState = "selected"
	tx.TerminalStatus = "stopped_same_release"
	if archivedBootLinkAuthorized(a, r, tx) {
		t.Fatal("historical boot intent authorized a new manual link")
	}
}
func TestReadyExactProcProjection(t *testing.T) {
	if e := processOwner([]byte("Uid:\t1001 1001 1001 1001\nGid:\t1001 1001 1001 1001\nGroups:\t1001\n"), goodOwner()); e != nil {
		t.Fatal(e)
	}
	for _, raw := range []string{"Uid: 1001 0 1001 1001\nGid: 1001 1001 1001 1001\nGroups:\n", "Uid: 1001 1001 1001 1001\nGid: 1001 1001 1001 1001\nGroups: 0\n", "Uid: 1001\n"} {
		if processOwner([]byte(raw), goodOwner()) == nil {
			t.Fatal("wrong process credentials accepted")
		}
	}
	r := testRelease()
	args := strings.Join([]string{r.Directory + "/happy", "-listen", managementAddress, "-data", ProductionPaths().Data, "-password-policy", ProductionPaths().Data + "/password-policy.json", ""}, "\x00")
	if !exactProcessArguments([]byte(args), r) || exactProcessArguments([]byte(args+"extra\x00"), r) {
		t.Fatal("argv check")
	}
	if processGroup([]byte("0::/system.slice/happy.service\n"), "/system.slice/happy.service") != nil || processGroup([]byte("0::/other\n"), "/system.slice/happy.service") == nil {
		t.Fatal("cgroup check")
	}
	stat := "55 (happy with ) space) S " + strings.Repeat("0 ", 18) + "99 0\n"
	if n, e := processStartTime([]byte(stat), 55); e != nil || n != 99 {
		t.Fatalf("%d %v", n, e)
	}
	if _, e := processStartTime([]byte(stat), 56); e == nil {
		t.Fatal("PID reuse accepted")
	}
	expected := "-data|/var/lib/happy|-recovery-inspect|/var/lib/happy/state.json"
	if strings.Join(inspectionArguments(), "|") != expected {
		t.Fatal("guessed product flag")
	}
}

func TestUnitJobMatchesSystemd255Projection(t *testing.T) {
	raw := "LoadState=loaded\nActiveState=inactive\nSubState=dead\nMainPID=0\nControlGroup=\nFragmentPath=/etc/systemd/system/happy.service\nDropInPaths=\nUnitFileState=disabled\nResult=success\nJob=\nTriggers=\nTriggeredBy=\n"
	if _, e := ParseUnitSnapshot([]byte(raw)); e != nil {
		t.Fatal(e)
	}
	if _, e := ParseUnitSnapshot([]byte(strings.Replace(raw, "Job=\n", "Job=0\n", 1))); e == nil {
		t.Fatal("unverified zero representation accepted")
	}
}

func TestStopReobservesUnderOperationLock(t *testing.T) {
	h, _, _ := readyStopHost(t, true)
	h.onOpen = func() { h.snap.Unit.UnitFileState = "disabled" }
	out, e := Stop(context.Background(), h)
	if e != nil || out.Status != "stopped_same_release" || out.BootEnabled {
		t.Fatalf("%+v %v", out, e)
	}
	if len(h.actions) != 1 || h.actions[0] != ManagerStop {
		t.Fatal("ordinary stop changed boot intent", h.actions)
	}
}

func TestUnitRejectsUnknownTypedValues(t *testing.T) {
	raw := "LoadState=loaded\nActiveState=inactive\nSubState=dead\nMainPID=0\nControlGroup=\nFragmentPath=/etc/systemd/system/happy.service\nDropInPaths=\nUnitFileState=disabled\nResult=success\nJob=\nTriggers=\nTriggeredBy=\n"
	for _, pair := range [][2]string{{"Result=success", "Result=unknown"}, {"SubState=dead", "SubState=unexpected"}, {"UnitFileState=disabled", "UnitFileState=unknown"}, {"FragmentPath=/etc/systemd/system/happy.service", "FragmentPath=../foreign"}} {
		if _, e := ParseUnitSnapshot([]byte(strings.Replace(raw, pair[0], pair[1], 1))); e == nil {
			t.Fatal("unknown typed property accepted", pair)
		}
	}
}
func TestReadyNeverProbesUnownedProcess(t *testing.T) {
	for _, mut := range []func(*ProcessTuple){func(p *ProcessTuple) { p.OwnedByMainPID = false }, func(p *ProcessTuple) { p.NetNamespaceInode = 0 }, func(p *ProcessTuple) { p.ControlGroup = "/foreign" }, func(p *ProcessTuple) { p.UID = 0 }} {
		probes := 0
		_, e := observeReadiness(context.Background(), testRelease(), goodOwner(), func(context.Context) (ProcessTuple, error) { p := goodTuple(); mut(&p); return p, nil }, func(context.Context) error { probes++; return nil }, func(context.Context, time.Duration) error { return nil })
		if e == nil || probes != 0 {
			t.Fatal("probed foreign process")
		}
	}
}

func TestStopBlankManagerCgroupStillObservesFixedTree(t *testing.T) {
	n, e := cgroupObservationTarget("")
	if e != nil || n != "/system.slice/happy.service" {
		t.Fatal("blank manager field inferred empty cgroup")
	}
	if _, e := cgroupObservationTarget("/foreign"); e == nil {
		t.Fatal("foreign cgroup")
	}
}
func TestInstallRejectsOccupiedManagementPort(t *testing.T) {
	header := []byte("sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n")
	row := []byte("0: 0100007F:411A 00000000:0000 0A 0:0 00:0 0 1002 0 77\n")
	if e := managementPortAvailable(header, header); e != nil {
		t.Fatal(e)
	}
	if managementPortAvailable(append(append([]byte{}, header...), row...), header) == nil {
		t.Fatal("foreign port listener accepted")
	}
}

func TestUnitRunningManagerVersionIsAuthoritative(t *testing.T) {
	for _, raw := range []string{"Version=255\n", "Version=255.4-1ubuntu8\n", "Version=256~rc1\n"} {
		n, e := parseManagerVersion([]byte(raw))
		if e != nil || n < 255 {
			t.Fatalf("%q %d %v", raw, n, e)
		}
	}
	for _, raw := range []string{"systemd 255 (client only)\n", "Version=254\n", "Version=255\nVersion=255\n", "version=255\n", "Version=255junk\n", "Version=\n"} {
		if _, e := parseManagerVersion([]byte(raw)); e == nil {
			t.Fatal("untrusted/old manager version", raw)
		}
	}
}

func readyStopHost(t *testing.T, enabled bool) (*taskHost, *fakeFS, Activation) {
	t.Helper()
	h, f, b := installHost(t)
	if _, e := Install(context.Background(), h, InstallRequest{Bundle: b, ServiceUser: "happy"}); e != nil {
		t.Fatal(e)
	}
	c := h.c.(*ownedCustody)
	c.closed = false
	c.operation = closerFunc(func() error { return nil })
	c.observe = func() (HostSnapshot, error) { return h.snap, nil }
	h.actions = nil
	var receipt InstallationReceipt
	var a Activation
	if e := readRecord(c, "receipt.json", &receipt); e != nil {
		t.Fatal(e)
	}
	if e := readRecord(c, "activation.json", &a); e != nil {
		t.Fatal(e)
	}
	tx := Transaction{Format: "happy-transaction-v1", ID: "ready-before-stop", Operation: "start", Phase: "completed", NewRelease: receipt.Release, NewUnitSHA256: receipt.UnitSHA256, Owner: receipt.Owner, DesiredRunning: true, DesiredBoot: enabled, SelectedRelease: receipt.Release, CandidateMayHaveRun: true, GateState: "ready", Attempts: []Attempt{}, TerminalStatus: "running_management_ready"}
	if e := writeRecord(c, "transaction.json", tx); e != nil {
		t.Fatal(e)
	}
	a.State = "ready"
	a.CandidateMayHaveRun = true
	a.TransactionID = tx.ID
	if e := writeRecord(c, "activation.json", a); e != nil {
		t.Fatal(e)
	}
	if e := c.ArchiveTerminal(tx); e != nil {
		t.Fatal(e)
	}
	putTest(t, f, ProductionPaths().Data+"/state.json.lock", nil, 0600)
	h.snap.Unit.UnitFileState = "disabled"
	if enabled {
		h.snap.Unit.UnitFileState = "enabled"
	}
	h.snap.Unit.ActiveState = "active"
	h.snap.Unit.SubState = "running"
	h.snap.Unit.MainPID = 42
	h.onStop = func() { h.snap.Unit.ActiveState = "inactive"; h.snap.Unit.SubState = "dead"; h.snap.Unit.MainPID = 0 }
	return h, f, a
}
func TestStopPreservesReadyBootEligibility(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(map[bool]string{false: "disabled", true: "enabled"}[enabled], func(t *testing.T) {
			h, f, before := readyStopHost(t, enabled)
			raw, e := readBounded(f, ProductionPaths().Activation, 16<<10)
			if e != nil {
				t.Fatal(e)
			}
			out, e := Stop(context.Background(), h)
			if e != nil {
				t.Fatal(e)
			}
			after, e := readBounded(f, ProductionPaths().Activation, 16<<10)
			if e != nil || string(raw) != string(after) {
				t.Fatal("ordinary stop changed established ready gate/provenance")
			}
			if out.BootEnabled != enabled || h.snap.Unit.UnitFileState != map[bool]string{false: "disabled", true: "enabled"}[enabled] {
				t.Fatal("ordinary stop changed boot intent", out)
			}
			if len(h.actions) != 1 || h.actions[0] != ManagerStop {
				t.Fatal("ordinary stop changed enablement", h.actions)
			}
			var a Activation
			if e := decodeClosed(after, 16<<10, &a); e != nil || a != before {
				t.Fatal("activation changed")
			}
			reader := goodServiceReader()
			reader.a = a
			reader.r = bundleReleaseForStop(t, f, a)
			reader.s.Executable.ExeSHA256 = a.HelperSHA256
			if e := ServiceCheck(context.Background(), reader); e != nil {
				t.Fatal("ordinary restart/boot was blocked", e)
			}
		})
	}
}
func bundleReleaseForStop(t *testing.T, f *fakeFS, a Activation) Release {
	t.Helper()
	dir := ProductionPaths().Releases + "/" + a.ReleaseID + "-" + a.BinarySHA256[:16]
	raw, e := readBounded(f, dir+"/manifest.json", maxManifestBytes)
	if e != nil {
		t.Fatal(e)
	}
	m, e := parseManifest(raw)
	if e != nil {
		t.Fatal(e)
	}
	return manifestRelease(m, digest(raw), dir)
}

func TestStopIntentRequiresEstablishedExactProvenance(t *testing.T) {
	h, _, a := readyStopHost(t, true)
	c := h.c.(*ownedCustody)
	var r InstallationReceipt
	var prior Transaction
	if e := readRecord(c, "receipt.json", &r); e != nil {
		t.Fatal(e)
	}
	if e := readRecord(c, "transactions/"+a.TransactionID+".json", &prior); e != nil {
		t.Fatal(e)
	}
	tx := Transaction{Format: "happy-transaction-v1", ID: "ordinary-stop-1", Operation: "stop", Phase: "stop_intent", OldRelease: r.Release, NewRelease: r.Release, OldUnitSHA256: r.UnitSHA256, NewUnitSHA256: r.UnitSHA256, Owner: r.Owner, DesiredBoot: true, SelectedRelease: r.Release, CandidateMayHaveRun: a.CandidateMayHaveRun, GateState: a.State, Attempts: []Attempt{}}
	if e := validateOrdinaryStopIntent(tx, a, r, prior, h.snap.Unit); e != nil {
		t.Fatal(e)
	}
	for name, edit := range map[string]func(*Transaction, *Activation, *Transaction){
		"other-operation":      func(x *Transaction, _ *Activation, _ *Transaction) { x.Operation = "upgrade" },
		"pending-start":        func(x *Transaction, _ *Activation, _ *Transaction) { x.Phase = "start_intent" },
		"same-transaction":     func(x *Transaction, a *Activation, _ *Transaction) { x.ID = a.TransactionID },
		"wrong-release":        func(x *Transaction, _ *Activation, _ *Transaction) { x.SelectedRelease.ID = "other" },
		"wrong-owner":          func(x *Transaction, _ *Activation, _ *Transaction) { x.Owner.UID++ },
		"wrong-unit":           func(x *Transaction, _ *Activation, _ *Transaction) { x.NewUnitSHA256 = digest([]byte("other")) },
		"boot-mismatch":        func(x *Transaction, _ *Activation, _ *Transaction) { x.DesiredBoot = false },
		"unbound-history":      func(_ *Transaction, _ *Activation, p *Transaction) { p.ID = "other" },
		"unterminated-history": func(_ *Transaction, _ *Activation, p *Transaction) { p.Phase = "ready_intent" },
		"not-ready-history":    func(_ *Transaction, _ *Activation, p *Transaction) { p.TerminalStatus = "stopped_same_release" },
		"unproven-boot":        func(_ *Transaction, _ *Activation, p *Transaction) { p.DesiredBoot = false },
		"blocked-gate":         func(_ *Transaction, a *Activation, _ *Transaction) { a.State = "blocked" },
	} {
		t.Run(name, func(t *testing.T) {
			x, gate, p := tx, a, prior
			edit(&x, &gate, &p)
			if e := validateOrdinaryStopIntent(x, gate, r, p, h.snap.Unit); e == nil {
				t.Fatal("unbound ordinary stop authorized")
			}
		})
	}
}

func TestStopDoesNotAdvertiseUnpublishedIntent(t *testing.T) {
	for _, tc := range []struct {
		name, fault, status         string
		changed, unknown, published bool
	}{
		{"before-create", "create", "refused", false, false, false},
		{"created-metadata-failure", "create-metadata", "stop_partial", true, false, false},
		{"created-rename-failure", "rename", "stop_partial", true, false, false},
		{"created-sync-unknown", "filesync", "stop_unknown", true, true, false},
		{"published-dirsync-unknown", "dirsync", "stop_unknown", true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, f, _ := readyStopHost(t, true)
			before, e := readBounded(f, ProductionPaths().Activation, 16<<10)
			if e != nil {
				t.Fatal(e)
			}
			state := []byte("retain existing data")
			putTest(t, f, ProductionPaths().Data+"/state.json", state, 0600)
			f.fail = tc.fault
			f.failPath = ProductionPaths().Control
			out, e := Stop(context.Background(), h)
			if e == nil || out.Status != tc.status || errors.Is(e, ErrChangesApplied) != tc.changed || errors.Is(e, ErrOutcomeUnknown) != tc.unknown {
				t.Errorf("%+v err=%v", out, e)
			}
			if out.TransactionID != "" || len(out.AllowedActions) != 0 {
				t.Errorf("unestablished transaction advertised: %+v", out)
			}
			if len(h.actions) != 0 || h.snap.Unit.UnitFileState != "enabled" || h.snap.Unit.MainPID != 42 {
				t.Errorf("initial write failure changed manager state: actions=%v unit=%+v", h.actions, h.snap.Unit)
			}
			after, ae := readBounded(f, ProductionPaths().Activation, 16<<10)
			if ae != nil || !bytes.Equal(before, after) {
				t.Fatal("activation changed", ae)
			}
			got, se := readBounded(f, ProductionPaths().Data+"/state.json", 1024)
			if se != nil || !bytes.Equal(state, got) {
				t.Fatal("data changed", se)
			}
			_, pe := f.Stat(ProductionPaths().Control + "/transaction.json")
			if (pe == nil) != tc.published {
				t.Fatalf("published=%v err=%v", tc.published, pe)
			}
		})
	}
}

func (*taskHost) InspectUpgradeUserMediaAsService(context.Context, Release, Owner) (string, error) {
	return "", nil
}
