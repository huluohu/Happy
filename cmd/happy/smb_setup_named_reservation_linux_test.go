//go:build linux

package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"happy.local/happy/internal/frpingress"
)

func TestSMBSavedStartRejectsPreparedNamedFRPPortOverlap(t *testing.T) {
	data := t.TempDir()
	root, err := os.OpenRoot(data)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := validateSavedSMBNamedPortReservation(data, 16666, 17450); err != nil {
		t.Fatal("empty app data gained a named reservation", err)
	}
	var m namedFRPManifest
	m.Version, m.Generation, m.ListenPort = 1, strings.Repeat("f", 64), 17450
	for i, host := range []string{"a.frp.test", "b.frp.test"} {
		m.Services[i].ID = strings.Repeat([]string{"1", "2"}[i], 64)
		m.Services[i].Host = host
		m.Services[i].Port = uint16(17451 + i)
		m.Services[i].ProfileSHA256 = strings.Repeat([]string{"a", "b"}[i], 64)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile(frpNamedManifest, raw, 0600); err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		for _, p := range []int{17450, 17451, 17452} {
			if err := validateSavedSMBNamedPortReservation(data, 16666, p); err == nil || err.Error() != "smb_saved_named_port_conflict" {
				t.Fatal("saved SMB could supersede stopped named FRP on port", p, err)
			}
		}
		if err := validateSavedSMBNamedPortReservation(data, 16666, 17453); err != nil {
			t.Fatal("disjoint port was rejected", err)
		}
	}
	check()
	cfg, err := readNamedFRPManifest(root, 16666)
	if err != nil || cfg == nil {
		t.Fatal("fixture manifest invalid", err)
	}
	if err := frpingress.Initialize(root, cfg.Binding); err != nil {
		t.Fatal(err)
	}
	check()
	if err := root.WriteFile(frpNamedManifest, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := validateSavedSMBNamedPortReservation(data, 16666, 17453); err == nil || err.Error() != "smb_saved_named_reservation_unavailable" {
		t.Fatal("unreadable authority appeared unreserved", err)
	}
	if err := root.Remove(frpNamedManifest); err != nil {
		t.Fatal(err)
	}
	if err := validateSavedSMBNamedPortReservation(data, 16666, 17453); err == nil || err.Error() != "smb_saved_named_reservation_unavailable" {
		t.Fatal("existing named ledger without manifest appeared unreserved", err)
	}
}
