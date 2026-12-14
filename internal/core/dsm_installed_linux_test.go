//go:build linux

package core

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDSMInstalledPlan(t *testing.T) {
	g, p := fileInitializationGateway(t)
	if g.InstalledDSMReadback() != nil {
		t.Fatal("ordinary process advertised installed tools")
	}
	hash := sha256.Sum256([]byte("synthetic"))
	exe := "/volume1/@appstore/Happy/bin/happy"
	plan := DSMNativeReviewPlan{
		Owner: p.Actor, Epoch: p.IdentityEpoch, Store: "fs-" + strings.Repeat("a", 32), ToolRoot: "/volume1/@appstore/Happy/share/happy/readback-v1", Pair: "/vault/backup", OriginalRoot: "/old/data", Staged: "/new/data", Reader: exe,
		ParentDevice: 1, ParentInode: 2, BackupTool: hash, Product: hash, Receipt: hash, Registration: hash, ReaderDigest: hash, Target: DSMRelocationTarget{hash, sha256.Sum256([]byte("/new/data")), 3, 4, 5},
	}
	for i := range plan.ReadbackSHA256 {
		plan.ReadbackSHA256[i] = hash
	}
	raw, e := json.Marshal(plan)
	if e != nil {
		t.Fatal(e)
	}
	pin := sha256.Sum256(append([]byte("happy:dsm:native-plan:v1\x00"), raw...))
	wire := append(raw, '\n')
	digest := []byte(hex.EncodeToString(pin[:]) + "\n")
	got, approved, ok := parseDSMInstallation(wire, digest, exe)
	if !ok || got != plan || approved != pin {
		t.Fatal("exact local plan")
	}
	for _, bad := range [][]byte{raw, append([]byte(" "), wire...), append([]byte(`{"Owner":"bogus",`), wire[1:]...), append(wire, '\n')} {
		if _, _, ok := parseDSMInstallation(bad, digest, exe); ok {
			t.Fatal("ambiguous plan")
		}
	}
	if _, _, ok := parseDSMInstallation(wire, digest, exe+".new"); ok {
		t.Fatal("different reader")
	}
	if _, _, ok := parseDSMInstallation(wire, digest[:64], exe); ok {
		t.Fatal("incomplete approval")
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "plan.json")
	if e = os.WriteFile(file, wire, 0640); e != nil {
		t.Fatal(e)
	}
	if dsmSystemInput(file, 32<<10) != nil {
		t.Fatal("app-owned plan")
	}
	d := InstalledDSMReadback{g, plan, pin}
	if d.Eligible(p) {
		t.Fatal("unissued session")
	}
	if _, e = g.IssueManagementSession(p); e != nil || !d.Eligible(p) {
		t.Fatal("fresh original owner", e)
	}
	g.RevokeAccountSession(p)
	if d.Eligible(p) {
		t.Fatal("revoked session")
	}
}
