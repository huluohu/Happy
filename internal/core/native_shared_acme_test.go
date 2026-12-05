package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestNativeSharedACMEProfilePinsExactlyOneRenewal(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("native Linux only")
	}
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	profile := filepath.Join(root, "profile.json")
	sites := []nativeSharedACMESite{
		{Host: "a.test", Leaf: strings.Repeat("a", 64), TLSInput: filepath.Join(root, "a.json"), Renewal: filepath.Join(root, "renewal.json"), HTTP01: "127.0.0.1:18444"},
		{Host: "b.test", Leaf: strings.Repeat("b", 64), TLSInput: filepath.Join(root, "b.json")},
	}
	write := func(port string, items []nativeSharedACMESite) {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{"version": 1, "listen": port, "sites": items})
		if err := os.WriteFile(profile, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	good := "127.0.0.1:18443"
	write(good, sites)
	if address, parsed, _, err := readNativeSharedTLS(profile); err != nil || address != good || len(parsed) != 2 {
		t.Fatal("valid pre-approved input rejected", err)
	}
	tests := []struct {
		name   string
		change func([]nativeSharedACMESite) string
	}{
		{"public bind", func(_ []nativeSharedACMESite) string { return "0.0.0.0:18443" }},
		{"duplicate host", func(s []nativeSharedACMESite) string { s[1].Host = s[0].Host; return good }},
		{"alias cert input", func(s []nativeSharedACMESite) string { s[1].TLSInput = s[0].TLSInput; return good }},
		{"wildcard host", func(s []nativeSharedACMESite) string { s[0].Host = "*.test"; return good }},
		{"unapproved second worker", func(s []nativeSharedACMESite) string {
			s[1].Renewal = filepath.Join(root, "other.json")
			s[1].HTTP01 = "127.0.0.1:18445"
			return good
		}},
		{"listener used for challenge", func(s []nativeSharedACMESite) string { s[0].HTTP01 = good; return good }},
		{"nonlocal challenge", func(s []nativeSharedACMESite) string { s[0].HTTP01 = "192.168.4.10:18445"; return good }},
		{"ambiguous leaf fingerprint", func(s []nativeSharedACMESite) string { s[0].Leaf = strings.Repeat("A", 64); return good }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			current := append([]nativeSharedACMESite(nil), sites...)
			p := tc.change(current)
			write(p, current)
			if _, _, _, e := readNativeSharedTLS(profile); e == nil {
				t.Fatal("unexpected trust profile admission")
			}
		})
	}
}
