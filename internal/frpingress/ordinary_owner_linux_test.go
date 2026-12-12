//go:build linux && happy_managed_stcp_owner

package frpingress

import (
	"context"
	"crypto/sha256"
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
	m := &ManagedSTCPOwner{ctx: ctx, approval: OwnerManagedFRPApproval{Policy: dir}, target: "A", port: 18001, version: 1,
		profile: ordinaryProfile{owner: owner, helper: [32]byte{1}, manifest: [32]byte{2}, services: []ordinaryService{{1}, {2}}}}
	defer m.Close()
	live := true
	call := func(session, action, preview string, confirm bool) ManagedSTCPResult {
		return m.Control(ctx, "alice", "epoch", session, action, preview, confirm, func() bool { return live })
	}
	p := call("s", "enroll", "", false)
	if p.Status != "preview" || p.Preview == "" || p.Service != "A" || p.Port != 18001 {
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
	if call("s", "enroll", p.Preview, true).Status != "enrolled" || call("s", "enroll", p.Preview, true).Status != "refused" {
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
