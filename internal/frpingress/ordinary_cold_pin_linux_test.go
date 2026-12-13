//go:build linux && happy_managed_stcp_owner

package frpingress

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"
)

func TestManagedColdResumePinNeverEnablesEnrollmentOrFallback(t *testing.T) {
	for _, change := range []string{"old", "missing", "damaged lock", "pending", "lost approval", "new approval", "detached"} {
		t.Run(change, func(t *testing.T) {
			m, root, enrolled := coldResumeFixture(t)
			ctx := context.Background()
			live := func() bool { return true }
			call := func(action, token string) ManagedSTCPResult {
				return m.Control(ctx, "alice", "epoch", "s", action, token, token != "", live)
			}
			retired, err := root.ReadFile(ordinaryFile)
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(retired)
			pin := hex.EncodeToString(sum[:])
			m.approval.Bootstrap = []byte("owned policy")
			m.approval.Digest = sha256.Sum256(m.approval.Bootstrap)
			put := func(name string, b []byte) {
				if err := root.WriteFile(name, b, 0600); err != nil {
					t.Fatal(err)
				}
			}
			remove := func(name string) {
				if err := root.Remove(name); err != nil {
					t.Fatal(err)
				}
			}
			put("approved.json", m.approval.Bootstrap)
			if !m.pinColdResume(pin) {
				t.Fatal("recorded target not selected")
			}
			if v := m.View(ctx, "alice", "epoch", "s", live); v.Status != "resume" || v.Version != 2 || v.Receipt != nil || v.Service != "A" || v.OtherService != "B" {
				t.Fatal("wrong cold selection")
			}
			if call("enroll", "").Status != "refused" || call("retire", "").Status != "refused" {
				t.Fatal("unexpected cold operation")
			}
			review := call("start", "")
			if review.Status != "preview" || review.Preview == "" || review.Version != 2 || m.run != nil {
				t.Fatal("not an explicit resume review")
			}
			switch change {
			case "old":
				put(ordinaryFile, enrolled)
			case "missing":
				remove(ordinaryFile)
				remove(ordinaryLock)
			case "damaged lock":
				put(ordinaryLock, []byte("not empty"))
			case "pending":
				put(ordinaryPending, []byte("pending"))
			case "lost approval":
				remove("approved.json")
			case "new approval":
				put("approved.json", []byte("replacement"))
			case "detached":
				path := m.approval.Policy.Name()
				if err := os.Rename(path, t.TempDir()+"/old"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			}
			if m.View(ctx, "alice", "epoch", "s", live).Status != "refused" || m.challenge != "" || m.run != nil {
				t.Fatal("old review survived changed authority")
			}
			if call("start", "").Status != "refused" || call("enroll", "").Status != "refused" {
				t.Fatal("cold pin fell back")
			}
			if change == "detached" {
				return
			}
			if change == "pending" {
				remove(ordinaryPending)
			}
			if change == "missing" || change == "damaged lock" {
				put(ordinaryLock, nil)
			}
			put(ordinaryFile, retired)
			put("approved.json", m.approval.Bootstrap)
			if call("start", review.Preview).Status != "refused" || m.run != nil || call("start", "").Status != "preview" {
				t.Fatal("restored copy must require fresh approval")
			}
		})
	}
}

func TestManagedColdResumePinRequiresOriginalExactRecord(t *testing.T) {
	for _, change := range []string{"blank", "zero", "old digest", "old bytes", "wrong service", "wrong request", "wrong version", "already pinned"} {
		t.Run(change, func(t *testing.T) {
			m, root, old := coldResumeFixture(t)
			retired, e := root.ReadFile(ordinaryFile)
			if e != nil {
				t.Fatal(e)
			}
			m.approval.Bootstrap = []byte("owned policy")
			m.approval.Digest = sha256.Sum256(m.approval.Bootstrap)
			if e = root.WriteFile("approved.json", m.approval.Bootstrap, 0600); e != nil {
				t.Fatal(e)
			}
			sum := sha256.Sum256(retired)
			pin := hex.EncodeToString(sum[:])
			switch change {
			case "blank":
				pin = ""
			case "zero":
				pin = strings.Repeat("0", 64)
			case "old digest":
				sum = sha256.Sum256(old)
				pin = hex.EncodeToString(sum[:])
			case "old bytes":
				if e = root.WriteFile(ordinaryFile, old, 0600); e != nil {
					t.Fatal(e)
				}
			case "wrong service":
				m.targetID = m.profile.services[1]
			case "wrong request":
				m.request[0]++
			case "wrong version":
				m.version++
			case "already pinned":
				if !m.pinColdResume(pin) {
					t.Fatal("initial pin refused")
				}
			}
			if m.pinColdResume(pin) || m.run != nil {
				t.Fatal("accepted a different approval or ledger")
			}
		})
	}
}

func TestManagedColdResumePinFollowsApprovedSecondTarget(t *testing.T) {
	m, root, enrolled := coldResumeFixture(t)
	ctx := context.Background()
	if err := root.WriteFile(ordinaryFile, enrolled, 0600); err != nil {
		t.Fatal(err)
	}
	m.target, m.other, m.targetID = "B", "A", m.profile.services[1]
	scope := ordinaryScope{owner: m.profile.owner, boot: [32]byte{8}, uid: os.Geteuid()}
	manager, err := openOrdinary(ctx, root, m.profile, scope)
	if err != nil {
		t.Fatal(err)
	}
	_, err = manager.retire(ctx, scope, m.targetID, 1, m.request)
	if closeErr := manager.close(ctx); err != nil || closeErr != nil {
		t.Fatal(err, closeErr)
	}
	retired, err := root.ReadFile(ordinaryFile)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(retired)
	m.approval.Bootstrap = []byte("owned second policy")
	m.approval.Digest = sha256.Sum256(m.approval.Bootstrap)
	if err = root.WriteFile("approved.json", m.approval.Bootstrap, 0600); err != nil {
		t.Fatal(err)
	}
	if !m.pinColdResume(hex.EncodeToString(sum[:])) {
		t.Fatal("second target pin refused")
	}
	v := m.Control(ctx, "alice", "epoch", "s", "start", "", false, func() bool { return true })
	if v.Status != "preview" || v.Version != 2 || v.Service != "B" || v.OtherService != "A" || v.Receipt != nil || m.run != nil {
		t.Fatal("resume target reordered or started")
	}
}
