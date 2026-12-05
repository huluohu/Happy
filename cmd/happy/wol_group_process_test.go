package main

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
)

func TestNativeWOLGroupPersistsOverManagementHTTPS(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	policy, err := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"owned groups fixture","license":"CC0 test fixture","entries":["blocked synthetic password"]}`))
	if err != nil {
		t.Fatal(err)
	}
	local, err := core.OpenLocalIdentity(filepath.Join(dir, "state.json"), policy)
	if err != nil {
		t.Fatal(err)
	}
	const pass = "synthetic private wol group fixture"
	enroll, err := local.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: "startup-owner", DisplayName: "Owned WOL fixture"}, pass)
	if err == nil {
		_, err = local.Execute(enroll.ID, true)
	}
	local.Close()
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	bind := l.Addr().String()
	_, port, _ := net.SplitHostPort(bind)
	l.Close()
	origin := "https://localhost:" + port
	input, _, roots := nativeManagementTLSFixture(t, dir)
	stop := startNativeDeviceProcess(t, dir, bind, origin, input, "", roots)
	defer stop()
	owner := nativeDeviceHTTPClient(t, bind, origin, roots)
	owner.passwordLogin(t, pass)
	draft := core.Spec{Kind: "wol", Name: "fixture-device", Enabled: true, WOL: &core.WOLConfig{MAC: "02:11:22:33:44:55", InterfaceName: "fixture0", SourceIPv4: "192.168.44.2", SubnetCIDR: "192.168.44.0/24", Mode: "unicast", DestinationIPv4: "192.168.44.3", Port: 9, Group: "家庭实验室"}}
	var review core.Plan
	request := map[string]any{"kind": "wol", "name": draft.Name, "enabled": true, "wol": draft.WOL}
	if err := json.Unmarshal(owner.require(t, "/api/preview", request), &review); err != nil || review.After.WOL == nil || review.After.WOL.Group != draft.WOL.Group {
		t.Fatal("group not bound to approval", err)
	}
	var applied core.Job
	if err := json.Unmarshal(owner.require(t, "/api/execute", map[string]any{"planId": review.ID, "key": "k-wol-group-fixture", "confirm": true}), &applied); err != nil || applied.Status != "succeeded" {
		t.Fatal("group approval not applied", applied.Status, err)
	}
	stop()
	stop2 := startNativeDeviceProcess(t, dir, bind, origin, input, "", roots)
	defer stop2()
	owner = nativeDeviceHTTPClient(t, bind, origin, roots)
	owner.passwordLogin(t, pass)
	var after core.State
	if err := json.Unmarshal(owner.require(t, "/api/state", nil), &after); err != nil {
		t.Fatal(err)
	}
	if len(after.Services) != 1 || after.Services[0].WOL == nil || *after.Services[0].WOL != *draft.WOL {
		t.Fatalf("persisted group/target mismatch: %+v", after.Services)
	}
	for _, j := range after.Jobs {
		if j.Operation == "wol.send" {
			t.Fatal("grouping queued a wake packet")
		}
	}
	t.Log("approved one grouped device through native HTTPS; same label and network target read back after restart; no wake job")
}
