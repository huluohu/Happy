//go:build linux

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestFolderEnrollmentInspectCLI(t *testing.T) {
	d := t.TempDir()
	if err := os.Chmod(d, 0700); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"state.json.lock", ".folders-enrollment-private"} {
		if err := os.WriteFile(filepath.Join(d, n), []byte("never print"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var b bytes.Buffer
	for _, bad := range [][]string{{}, {"--data", "/"}, {"--data", "relative"}, {"--data", d, "--data", d}, {"--data", d, "--owner-input", "private"}} {
		if err := runFolderEnrollmentInspect(bad, &b); err != errFolderInspectUsage || b.Len() != 0 {
			t.Fatal("accepted invalid arguments")
		}
	}
	if err := runFolderEnrollmentInspect([]string{"--data", d}, &b); err != nil || b.String() != "{\"status\":\"pending_stage_present\"}\n" {
		t.Fatal("wrong public projection")
	}
}
