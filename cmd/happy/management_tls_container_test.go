package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestManagementTLSCheckUsesDockerBrowserOriginAndExactCA(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("Docker public CA loader requires Linux or macOS")
	}
	dir, other := filepath.Join(t.TempDir(), "state"), filepath.Join(t.TempDir(), "state")
	for _, root := range []string{dir, other} {
		if err := os.Mkdir(root, 0700); err != nil {
			t.Fatal(err)
		}
	}
	_, valid, _ := nativeManagementTLSFixture(t, dir)
	_, unrelated, _ := nativeManagementTLSFixture(t, other)
	ca := filepath.Join(dir, "management-ca.pem")
	check := func(addr string) error {
		return runManagementTLSCheck([]string{"--data=" + dir, "--listen=" + addr})
	}
	copyCA := func(src string) {
		t.Helper()
		data, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(ca, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	copyCA(valid)
	if err := check("localhost:16666"); err != nil {
		t.Fatalf("localhost-only certificate refused: %v", err)
	}
	for _, addr := range []string{"127.0.0.1:16666", "LOCALHOST:16666", "localhost:016666", "external.test:16666"} {
		if err := check(addr); err != errManagementTLSCustody {
			t.Errorf("unexpectedly admitted %q", addr)
		}
	}
	copyCA(unrelated)
	if err := check("localhost:16666"); err != errManagementTLSCustody {
		t.Fatal("unrelated CA accepted")
	}
}
