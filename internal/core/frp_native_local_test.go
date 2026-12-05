//go:build linux

package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNativeFRPLocalProfileRejectsWrongScopeOrPort(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private-frp")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "profile.json")
	cfg := map[string]any{"version": 1, "serverBinary": "/owned/frps", "serverSHA256": strings.Repeat("a", 64), "clientBinary": "/owned/frpc", "clientSHA256": strings.Repeat("b", 64),
		"controlPort": 18411, "relayPort": 18412, "targetPort": 18413, "mode": "tcp"}
	save := func() {
		t.Helper()
		raw, _ := json.Marshal(cfg)
		if e := os.WriteFile(path, raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	save()
	if got, e := LoadNativeFRPLocalProfile(path, 16666); e != nil || got.RelayPort != 18412 {
		t.Fatal("correct local profile not accepted", e)
	}
	for _, option := range []string{"controlPort", "relayPort", "targetPort"} {
		previous := cfg[option]
		cfg[option] = 16666
		save()
		if _, e := LoadNativeFRPLocalProfile(path, 16666); e == nil {
			t.Fatal("accepted management port", option)
		}
		cfg[option] = previous
	}
	cfg["publicAddress"] = "0.0.0.0"
	save()
	if _, e := LoadNativeFRPLocalProfile(path, 16666); e == nil {
		t.Fatal("accepted a caller-supplied bind address")
	}
	delete(cfg, "publicAddress")
	cfg["mode"] = "arbitrary"
	save()
	if _, e := LoadNativeFRPLocalProfile(path, 16666); e == nil {
		t.Fatal("accepted an unrecognized mode")
	}
	cfg["mode"] = "tcp"
	save()
	if e := os.Chmod(path, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := LoadNativeFRPLocalProfile(path, 16666); e == nil {
		t.Fatal("accepted writable/unprivate config shape")
	}
}
