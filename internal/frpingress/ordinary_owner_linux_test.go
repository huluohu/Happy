//go:build linux && happy_managed_stcp_owner

package frpingress

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"testing"
	"time"
)

func TestManagedSTCPOwnerRequiresSeparateCurrentApproval(t *testing.T) {
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err = dir.Chmod(0700); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	owner := sha256.Sum256([]byte("happy:frp:owner:v1\x00alice\x00epoch"))
	digest := sha256.Sum256([]byte("reviewed local configuration"))
	m := &ManagedSTCPOwner{ctx: ctx, approval: OwnerManagedFRPApproval{Policy: dir, Digest: digest}, target: "A", other: "B", port: 18001, version: 1,
		profile: ordinaryProfile{owner: owner, helper: [32]byte{1}, manifest: [32]byte{2}, services: []ordinaryService{{1}, {2}}}}
	defer m.Close()
	live := true
	call := func(session, action, preview string, confirm bool) ManagedSTCPResult {
		return m.Control(ctx, "alice", "epoch", session, action, preview, confirm, func() bool { return live })
	}
	v := m.View(ctx, "alice", "epoch", "s", func() bool { return live })
	if v.Status != "new" || v.Service != "A" || v.OtherService != "B" || v.Digest != hex.EncodeToString(digest[:]) {
		t.Fatal("missing reviewed pair")
	}
	if refused := m.View(ctx, "alice", "other", "s", func() bool { return live }); refused != (ManagedSTCPResult{Status: "refused"}) {
		t.Fatal("scope disclosed without current owner")
	}
	p := call("s", "enroll", "", false)
	if p.Status != "preview" || p.Preview == "" || p.Service != v.Service || p.OtherService != v.OtherService || p.Digest != v.Digest || p.Port != 18001 {
		t.Fatal(p)
	}
	if call("other", "enroll", p.Preview, true).Status != "refused" || call("s", "start", p.Preview, true).Status != "refused" || call("s", "retire", p.Preview, true).Status != "refused" {
		t.Fatal("approval crossed operation or session")
	}
	live = false
	if call("s", "enroll", p.Preview, true).Status != "refused" {
		t.Fatal("controller not current")
	}
	live = true
	m.expires = time.Now().Add(-time.Second)
	if call("s", "enroll", p.Preview, true).Status != "refused" {
		t.Fatal("approval expired")
	}
	p = call("s", "enroll", "", false)
	enrolled := call("s", "enroll", p.Preview, true)
	if enrolled.Status != "enrolled" || enrolled.OtherService != v.OtherService || enrolled.Digest != v.Digest ||
		call("s", "enroll", p.Preview, true).Status != "refused" {
		t.Fatal("approval must be one-shot")
	}
	root, err := managedHelperRoot(int(dir.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	pin, err := m.profile.binding()
	if err != nil {
		t.Fatal(err)
	}
	record, err := readOrdinary(root, pin, 2)
	if err != nil || record.Version != 1 || record.Retired[0] != "" || record.Retired[1] != "" || m.run != nil {
		t.Fatal("enrollment is not launch or retirement")
	}
}

// A normal restore of the original enrolled ledger can finish after the
// operator confirms "resume". It must not trigger even the launch-time
// authority check. This fixture deliberately has no executable or boot data.
func TestManagedOwnerResumeCannotFollowRestoredEnrolledState(t *testing.T) {
	m, root, enrolled := coldResumeFixture(t)
	ctx := context.Background()
	preview := m.Control(ctx, "alice", "epoch", "s", "start", "", false, func() bool { return true })
	if preview.Status != "preview" || preview.Version != 2 || m.reviewedState != "resume" {
		t.Fatal("expected explicit resume approval")
	}
	restored := false
	live := func() bool {
		if restored {
			t.Fatal("resume reached launcher after restoration of enrolled ledger")
		}
		if m.challenge == "" {
			if err := root.WriteFile(ordinaryFile, enrolled, 0600); err != nil {
				t.Fatal(err)
			}
			restored = true
		}
		return true
	}
	got := m.Control(ctx, "alice", "epoch", "s", "start", preview.Preview, true, live)
	if !restored || got.Status != "refused" || m.run != nil || m.challenge != "" {
		t.Fatal("resume did not stop after the ledger changed")
	}
}

func coldResumeFixture(t *testing.T) (*ManagedSTCPOwner, *os.Root, []byte) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	policy, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	owner := sha256.Sum256([]byte("happy:frp:owner:v1\x00alice\x00epoch"))
	a, b := ordinaryService{1}, ordinaryService{2}
	p := ordinaryProfile{owner: owner, manifest: [32]byte{3}, helper: [32]byte{4}, services: []ordinaryService{a, b}}
	m := &ManagedSTCPOwner{ctx: ctx, profile: p, approval: OwnerManagedFRPApproval{Policy: policy, Digest: [32]byte{1}},
		target: "A", other: "B", targetID: a, port: 18001, version: 1, request: [32]byte{5}}
	t.Cleanup(m.Close)
	if err := initOrdinary(root, p); err != nil {
		t.Fatal(err)
	}
	enrolled, err := root.ReadFile(ordinaryFile)
	if err != nil {
		t.Fatal(err)
	}
	scope := ordinaryScope{owner: owner, boot: [32]byte{8}, uid: os.Geteuid()}
	manager, err := openOrdinary(ctx, root, p, scope)
	if err != nil {
		t.Fatal(err)
	}
	_, err = manager.retire(ctx, scope, a, 1, m.request)
	if closeErr := manager.close(ctx); err != nil || closeErr != nil {
		t.Fatal(err, closeErr)
	}
	return m, root, enrolled
}

func TestManagedOwnerColdResumeRequiresCurrentApproval(t *testing.T) {
	for _, change := range []string{"detached", "withdrawn", "restored", "pending"} {
		t.Run(change, func(t *testing.T) {
			m, root, enrolled := coldResumeFixture(t)
			ctx := context.Background()
			live := func() bool { return true }
			invoke := func(session, token string, check func() bool) ManagedSTCPResult {
				return m.Control(ctx, "alice", "epoch", session, "start", token, token != "", check)
			}
			retired, err := root.ReadFile(ordinaryFile)
			if err != nil {
				t.Fatal(err)
			}
			m.approval.Bootstrap = []byte("approved fixture bytes")
			m.approval.Digest = sha256.Sum256(m.approval.Bootstrap)
			if err := root.WriteFile("approved.json", m.approval.Bootstrap, 0600); err != nil {
				t.Fatal(err)
			}
			preview := invoke("s", "", live)
			if preview.Status != "preview" || preview.Preview == "" || preview.Version != 2 || m.reviewedState != "resume" {
				t.Fatal("missing cold approval")
			}
			if invoke("other", preview.Preview, live).Status != "refused" || m.challenge != preview.Preview {
				t.Fatal("foreign session used approval")
			}
			switch change {
			case "detached":
				path := m.approval.Policy.Name()
				if err := os.Rename(path, t.TempDir()+"/old"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path+"/approved.json", m.approval.Bootstrap, 0600); err != nil {
					t.Fatal(err)
				}
			case "withdrawn":
				if err := root.Remove("approved.json"); err != nil {
					t.Fatal(err)
				}
			case "restored":
				if err := root.WriteFile(ordinaryFile, enrolled, 0600); err != nil {
					t.Fatal(err)
				}
			case "pending":
				if err := root.WriteFile(ordinaryPending, []byte("pending"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			// The first post-consumption check precedes the disk gate.
			// A second would enter StartReviewedOwnerManagedFRP. No real
			// executable, credential or relay is installed in this fixture.
			consumed := false
			guard := func() bool {
				if consumed {
					t.Fatal("stale cold resume reached launcher")
				}
				consumed = m.challenge == ""
				return true
			}
			if invoke("s", preview.Preview, guard).Status != "refused" || m.challenge != "" || m.run != nil {
				t.Fatal("old choice survived")
			}
			if change == "restored" {
				if err := root.WriteFile(ordinaryFile, retired, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if change == "pending" {
				if err := root.Remove(ordinaryPending); err != nil {
					t.Fatal(err)
				}
			}
			if invoke("s", preview.Preview, live).Status != "refused" || m.run != nil {
				t.Fatal("confirmation revived")
			}
		})
	}
}

// Only the state transition is exercised here; no helper is installed or launched.
// The recorded ledger is produced by the real manager, not fabricated.
func TestManagedOwnerReapedHandoffRequiresExactWitnessAndFreshLogin(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	policy, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	owner := sha256.Sum256([]byte("happy:frp:owner:v1\x00alice\x00epoch"))
	a, b := ordinaryService{1}, ordinaryService{2}
	p := ordinaryProfile{owner: owner, manifest: [32]byte{3}, helper: [32]byte{4}, services: []ordinaryService{a, b}}
	m := &ManagedSTCPOwner{ctx: ctx, profile: p, approval: OwnerManagedFRPApproval{Policy: policy, Digest: [32]byte{1}},
		target: "A", other: "B", targetID: a, port: 18001, version: 1, request: [32]byte{5}}
	defer m.Close()
	if err := initOrdinary(root, p); err != nil {
		t.Fatal(err)
	}
	enrolled, err := root.ReadFile(ordinaryFile)
	if err != nil {
		t.Fatal(err)
	}
	scope := ordinaryScope{owner: owner, boot: [32]byte{8}, uid: os.Geteuid()}
	manager, err := openOrdinary(ctx, root, p, scope)
	if err != nil {
		t.Fatal(err)
	}
	_, err = manager.retire(ctx, scope, a, 1, m.request)
	if closeErr := manager.close(ctx); err != nil || closeErr != nil {
		t.Fatal(err, closeErr)
	}

	done := make(chan struct{})
	run := &OwnerManagedFRPRun{scope: scope, service: a, request: m.request, version: 1, done: done}
	m.run, m.session, m.used = run, "original", true
	// The fixture has no subprocess or pipes.
	defer func() { m.run = nil }()
	result := ManagedSTCPResult{Status: "retired", Service: "A", OtherService: "B", Port: 18001, Version: 2, Digest: hex.EncodeToString(m.approval.Digest[:])}
	witness := &managedDrainReceipt{run, "original", m.request, result}
	m.confirmed = witness
	ended := time.Now()
	live := func() bool { return true }
	fresh := func(t time.Time) bool { return t == ended }
	view := func(session string, check func(time.Time) bool) ManagedSTCPResult {
		return m.ViewLogin(ctx, "alice", "epoch", session, live, 7, check)
	}
	refused := func() {
		t.Helper()
		if got := view("new", fresh); got != (ManagedSTCPResult{Status: "refused"}) {
			t.Fatal("unwitnessed resume", got.Status)
		}
	}
	refused()
	close(done)
	refused()
	m.reapedAt = ended
	m.launchAuthVersion = 8
	refused()
	m.launchAuthVersion = 7
	if view("original", fresh).Status != "stopped" || view("new", nil).Status != "refused" || view("new", func(time.Time) bool { return false }).Status != "refused" {
		t.Fatal("stale login admitted")
	}
	run.waitErr = ErrRetirementUnavailable
	refused()
	run.waitErr = nil
	m.confirmed = nil
	refused()
	m.confirmed = witness
	witness.result.OtherService = "C"
	refused()
	witness.result = result
	if err := root.WriteFile(ordinaryPending, []byte("pending"), 0600); err != nil {
		t.Fatal(err)
	}
	refused()
	if err := root.Remove(ordinaryPending); err != nil {
		t.Fatal(err)
	}
	expected := result
	expected.Status = "resume"
	if got := view("new", fresh); got != expected {
		t.Fatal("missing direct resume without previous receipt", got.Status)
	}
	act := func(session, token string) ManagedSTCPResult {
		return m.ControlLogin(ctx, "alice", "epoch", session, "start", token, token != "", live, 7, fresh)
	}
	preview := act("new", "")
	if preview.Status != "preview" || preview.Preview == "" || preview.Version != 2 || preview.Receipt != nil || m.session != "original" {
		t.Fatal("recovery preview relabeled old launch")
	}
	if act("different", preview.Preview).Status != "refused" || act("original", preview.Preview).Status != "refused" {
		t.Fatal("cross-session approval")
	}
	if act("new", preview.Preview).Status != "refused" || m.challenge != "" || m.run != run {
		t.Fatal("launched without rechecking current approved.json")
	}
	preview = act("new", "")
	if preview.Status != "preview" || preview.Preview == "" {
		t.Fatal("new decision missing")
	}
	if err := root.WriteFile(ordinaryFile, enrolled, 0600); err != nil {
		t.Fatal(err)
	}
	refused()
	if act("new", preview.Preview).Status != "refused" || m.run != run || m.challenge != "" {
		t.Fatal("fell back to enrolled or retained the stale confirmation")
	}
}
