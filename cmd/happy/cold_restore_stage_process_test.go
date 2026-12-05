package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
)

func TestNativeHappyLogsInAfterVerifiedColdRestoreStaging(t *testing.T) {
	dir := t.TempDir()
	old, stageParent := filepath.Join(dir, "source"), filepath.Join(dir, "staging")
	for _, p := range []string{old, stageParent, filepath.Join(old, "fixture")} {
		if e := os.Mkdir(p, 0700); e != nil {
			t.Fatal(e)
		}
	}
	payload := []byte{0, 0xff, 0x81, 4, 9}
	if e := os.WriteFile(filepath.Join(old, "fixture", "witness.bin"), payload, 0600); e != nil {
		t.Fatal(e)
	}
	policy, e := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"owned restore fixture","license":"CC0 synthetic","entries":["blocked synthetic password"]}`))
	if e != nil {
		t.Fatal(e)
	}
	statePath := filepath.Join(old, "state.json")
	local, e := core.OpenLocalIdentity(statePath, policy)
	if e != nil {
		t.Fatal(e)
	}
	const pass = "owned cold restore password witness"
	q, e := local.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: "startup-owner", DisplayName: "Owned restore fixture"}, pass)
	if e == nil {
		_, e = local.Execute(q.ID, true)
	}
	local.Close()
	if e != nil {
		t.Fatal(e)
	}
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	bind := listener.Addr().String()
	_, port, _ := net.SplitHostPort(bind)
	listener.Close()
	origin := "https://localhost:" + port
	tlsPath, _, roots := nativeManagementTLSFixture(t, old)
	stop := startNativeDeviceProcess(t, old, bind, origin, tlsPath, "", roots)
	defer stop()
	client := nativeDeviceHTTPClient(t, bind, origin, roots)
	client.passwordLogin(t, pass)
	draft := map[string]any{"name": "restore-wol", "kind": "wol", "enabled": false, "wol": map[string]any{"mac": "02:11:22:33:44:55", "interfaceName": "fixture0", "sourceIPv4": "192.168.44.2", "subnetCIDR": "192.168.44.0/24", "mode": "unicast", "destinationIPv4": "192.168.44.3", "port": 9}}
	var reviewed core.Plan
	if e = json.Unmarshal(client.require(t, "/api/preview", draft), &reviewed); e != nil {
		t.Fatal(e)
	}
	var applied core.Job
	if e = json.Unmarshal(client.require(t, "/api/execute", map[string]any{"planId": reviewed.ID, "key": "k-cold-state-witness", "confirm": true}), &applied); e != nil || applied.Status != "succeeded" {
		t.Fatal("cannot establish original saved settings", e)
	}
	stop()
	before, e := os.ReadFile(statePath)
	if e != nil {
		t.Fatal(e)
	}
	archive := filepath.Join(dir, "private-volume.tar.gz")
	tar := exec.CommandContext(t.Context(), "tar", "--format=gnu", "-C", old, "-czf", archive, ".")
	if out, e := tar.CombinedOutput(); e != nil {
		t.Fatal(e, string(out))
	}
	if e = os.Chmod(archive, 0600); e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(archive)
	if e != nil {
		t.Fatal(e)
	}
	script, e := filepath.Abs("../../docker/stage-cold-restore.py")
	if e != nil {
		t.Fatal(e)
	}
	stageCmd := exec.CommandContext(t.Context(), "python3", script, archive, "--sha256", fmt.Sprintf("%x", sha256.Sum256(b)), "--private-parent", stageParent)
	out, e := stageCmd.CombinedOutput()
	if e != nil || !bytes.HasPrefix(out, []byte("restore_stage_ready ")) {
		t.Fatal(e, string(out))
	}
	now := strings.TrimSpace(strings.TrimPrefix(string(out), "restore_stage_ready "))
	if filepath.Dir(now) != stageParent {
		t.Fatal("invalid stage destination")
	}
	for path, want := range map[string][]byte{"state.json": before, "fixture/witness.bin": payload} {
		got, e := os.ReadFile(filepath.Join(now, path))
		if e != nil || !bytes.Equal(want, got) {
			t.Fatal("restore bytes differ", path, e)
		}
	}
	// Use TLS input in the staged copy as well, rather than the original.
	stopRestored := startNativeDeviceProcess(t, now, bind, origin, filepath.Join(now, filepath.Base(tlsPath)), "", roots)
	defer stopRestored()
	current := nativeDeviceHTTPClient(t, bind, origin, roots)
	current.passwordLogin(t, pass)
	var state core.State
	if e = json.Unmarshal(current.require(t, "/api/state", nil), &state); e != nil || len(state.Services) != 1 || state.Services[0].Name != "restore-wol" {
		t.Fatal("restored owner cannot see original saved settings", e)
	}
	if got, e := os.ReadFile(statePath); e != nil || !bytes.Equal(before, got) {
		t.Fatal("original state changed during staged service", e)
	}
	t.Log("GNU cold archive restored owner, exact config and sentinel bytes into separate Linux directory; actual Happy logged in from staged copy")
}
