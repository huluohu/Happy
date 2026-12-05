//go:build linux

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSMBWorkbenchExportUsesPinnedSnapshotAndNoOverwrite(t *testing.T) {
	parent := t.TempDir()
	source, copyDir, output := filepath.Join(parent, "source"), filepath.Join(parent, "copy"), filepath.Join(parent, "output")
	for _, dir := range []string{source, copyDir, output} {
		if e := os.Mkdir(dir, 0700); e != nil {
			t.Fatal(e)
		}
	}
	ws, e := openSMBWorkbench(source)
	if e != nil {
		t.Fatal(e)
	}
	expected := []byte{0, 0xff, 0xa3, 1, 10}
	if e = ws.WriteFile("/evidence.bin", expected, 0600); e != nil {
		t.Fatal(e)
	}
	if e = ws.WriteFile("/do-not-export.bin", []byte("other private file"), 0600); e != nil {
		t.Fatal(e)
	}
	ws.Close()
	copyProof, e := copySMBWorkbench(source, copyDir)
	if e != nil {
		t.Fatal(e)
	}
	original, e := os.ReadFile(filepath.Join(copyDir, smbWorkspaceState))
	if e != nil {
		t.Fatal(e)
	}
	dest := filepath.Join(output, "salvaged.bin")
	binary := os.Getenv("HAPPY_SMB_WORKBENCH_EXPORT_BINARY")
	run := func(sum, file, location string) ([]byte, error) {
		opts := []string{"--source=" + copyDir, "--expect-sha256=" + sum, "--file=" + file, "--output=" + location}
		if binary != "" {
			return exec.CommandContext(t.Context(), binary, append([]string{smbWorkbenchExportCommand}, opts...)...).Output()
		}
		var out bytes.Buffer
		e := runSMBWorkbenchExport(opts, &out)
		return out.Bytes(), e
	}
	reject := func(sum, name, location string) {
		t.Helper()
		if out, e := run(sum, name, location); e == nil || len(out) != 0 {
			t.Fatalf("unexpected export: %s %v", out, e)
		}
	}
	reject(strings.Repeat("1", 64), "evidence.bin", dest)
	reject(copyProof.SHA256, "missing.bin", dest)
	reject(copyProof.SHA256, "../evidence.bin", dest)
	reject(copyProof.SHA256, "evidence.bin", filepath.Join(copyDir, "unwanted.bin"))
	alias := filepath.Join(parent, "alias")
	if e = os.Symlink(output, alias); e != nil {
		t.Fatal(e)
	}
	reject(copyProof.SHA256, "evidence.bin", filepath.Join(alias, "salvaged.bin"))
	ws, e = openSMBWorkbench(copyDir)
	if e != nil {
		t.Fatal(e)
	}
	reject(copyProof.SHA256, "evidence.bin", dest)
	ws.Close()
	if items, e := os.ReadDir(output); e != nil || len(items) != 0 {
		t.Fatal("rejected operation created an output", items, e)
	}
	raw, e := run(copyProof.SHA256, "evidence.bin", dest)
	var receipt struct {
		SnapshotSHA256, FileSHA256 string
		Bytes                      int
	}
	sum := sha256.Sum256(expected)
	if e != nil || json.Unmarshal(raw, &receipt) != nil || receipt.SnapshotSHA256 != copyProof.SHA256 || receipt.FileSHA256 != hex.EncodeToString(sum[:]) || receipt.Bytes != len(expected) {
		t.Fatalf("bad receipt: %s %v", raw, e)
	}
	if file, e := os.Stat(dest); e != nil || file.Mode() != 0600 {
		t.Fatal("bad output permissions", e)
	}
	if got, e := os.ReadFile(dest); e != nil || !bytes.Equal(got, expected) {
		t.Fatal("wrong recovered bytes", e)
	}
	if err := os.WriteFile(dest, []byte("keep existing output"), 0600); err != nil {
		t.Fatal(err)
	}
	reject(copyProof.SHA256, "evidence.bin", dest)
	if got, e := os.ReadFile(dest); e != nil || string(got) != "keep existing output" {
		t.Fatal("existing output changed", e)
	}
	linked := filepath.Join(output, "linked.bin")
	if err := os.Symlink(dest, linked); err != nil {
		t.Fatal(err)
	}
	reject(copyProof.SHA256, "evidence.bin", linked)
	if items, e := os.ReadDir(output); e != nil || len(items) != 2 {
		t.Fatal("unexpected extra output", items, e)
	}
	if got, e := os.ReadFile(filepath.Join(copyDir, smbWorkspaceState)); e != nil || !bytes.Equal(original, got) {
		t.Fatal("source copy changed", e)
	}
}
