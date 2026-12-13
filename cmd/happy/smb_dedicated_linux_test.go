//go:build linux

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"happy.local/happy/internal/core"
)

func TestNativeSMBDedicatedTransportRequiresReviewedOptIn(t *testing.T) {
	dir := t.TempDir()
	data, source, custody := filepath.Join(dir, "data"), filepath.Join(dir, "source"), filepath.Join(dir, "custody")
	for _, d := range []string{data, source, custody} {
		if err := os.Mkdir(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(custody, "profile")
	key := filepath.Join(custody, "credential")
	if err := os.WriteFile(key, []byte("placeholder"), 0600); err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"directory": source, "credentialFile": key, "port": 14445, "version": 1}
	write := func() {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(file, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write()
	old, err := core.LoadNativeSMBProfile(file, data, "16666")
	if err != nil || old.DedicatedAccountTransports {
		t.Fatal("shared default changed", err)
	}
	for _, bad := range []any{nil, false, "true", 1} {
		body["dedicatedAccountTransports"] = bad
		write()
		if _, err := core.LoadNativeSMBProfile(file, data, "16666"); err == nil {
			t.Fatal("invalid policy admitted")
		}
	}
	for _, version := range []int{1, 2} {
		body["version"] = version
		if version == 2 {
			body["suspendedAccounts"] = []string{"alice"}
		}
		body["dedicatedAccountTransports"] = true
		write()
		approved, gate, e := core.OpenNativeSMBStartup(file, data, "16666")
		if e != nil || !approved.DedicatedAccountTransports || !gate.Current(approved) {
			t.Fatal("opt-in missing", e)
		}
		changed := approved
		changed.DedicatedAccountTransports = false
		if gate.Current(changed) {
			t.Fatal("unreviewed transport policy")
		}
		delete(body, "dedicatedAccountTransports")
		write()
		if gate.Current(approved) {
			t.Fatal("old policy after profile edit")
		}
		gate.Close()
	}
	r := &localSMBRuntime{dedicatedAccountTransports: true}
	if r.Status().DedicatedAccountTransports {
		t.Fatal("inactive advertised")
	}
	r.ready.Store(true)
	if !r.Status().DedicatedAccountTransports {
		t.Fatal("active policy missing")
	}
}
