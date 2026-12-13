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
