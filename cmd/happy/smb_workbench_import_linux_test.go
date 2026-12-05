//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSMBWorkbenchImportCreatesOnlyNewVerifiedCopy(t *testing.T) {
	root := t.TempDir()
	original, inputDir, output := filepath.Join(root, "source"), filepath.Join(root, "input"), filepath.Join(root, "output")
	for _, dir := range []string{original, inputDir, output} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	initial, err := openSMBWorkbench(original)
	if err != nil {
		t.Fatal(err)
	}
	if err := initial.WriteFile("/Keep.bin", []byte("keep existing content"), 0600); err != nil {
		t.Fatal(err)
	}
	initial.Close()
	stateFile := filepath.Join(original, smbWorkspaceState)
	prior, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	old := fmt.Sprintf("%x", sha256.Sum256(prior))
	payload := []byte{0, 1, 255, 19, 7}
	want := fmt.Sprintf("%x", sha256.Sum256(payload))
	input := filepath.Join(inputDir, "review.bin")
	if err := os.WriteFile(input, payload, 0600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(inputDir, "alias.bin")
	if err := os.Symlink(input, alias); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(inputDir, "linked.bin")
	binary := os.Getenv("HAPPY_NATIVE_SMB_WITNESS_BINARY")
	run := func(path, target, name, snapshot, sum string) ([]byte, error) {
		opts := []string{"--source=" + original, "--destination=" + target, "--input=" + path,
			"--name=" + name, "--expect-sha256=" + snapshot, "--input-sha256=" + sum}
		if binary != "" {
			return exec.CommandContext(t.Context(), binary, append([]string{smbWorkbenchImportCommand}, opts...)...).Output()
		}
		var out bytes.Buffer
		err := runSMBWorkbenchImport(opts, &out)
		return out.Bytes(), err
	}
	reject := func(path, target, name, snapshot, sum string) {
		t.Helper()
		if raw, err := run(path, target, name, snapshot, sum); err == nil || len(raw) != 0 {
			t.Fatalf("unexpected import %q %v", raw, err)
		}
	}
	bad := strings.Repeat("0", 64)
	reject(input, output, "审计 Q4.bin", bad, want)
	reject(input, output, "审计 Q4.bin", old, bad)
	reject(input, output, "KEEP.BIN", old, want)
	reject(input, output, "../unsafe.bin", old, want)
	oversized := filepath.Join(inputDir, "oversized.bin")
	if err := os.WriteFile(oversized, make([]byte, smbScratchFileLimit+1), 0600); err != nil {
		t.Fatal(err)
	}
	reject(oversized, output, "oversized.bin", old, want)
	reject(input, original, "审计 Q4.bin", old, want)
	reject(alias, output, "审计 Q4.bin", old, want)
	if err := os.Link(input, linked); err != nil {
		t.Fatal(err)
	}
	reject(linked, output, "审计 Q4.bin", old, want)
	if err := os.Remove(linked); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(input, 0644); err != nil {
		t.Fatal(err)
	}
	reject(input, output, "审计 Q4.bin", old, want)
	if err := os.Chmod(input, 0600); err != nil {
		t.Fatal(err)
	}
	lock, err := openSMBWorkbench(original)
	if err != nil {
		t.Fatal(err)
	}
	reject(input, output, "审计 Q4.bin", old, want)
	lock.Close()
	if entries, err := os.ReadDir(output); err != nil || len(entries) != 0 {
		t.Fatal(entries, err)
	}
	raw, err := run(input, output, "审计 Q4.bin", old, want)
	var receipt smbWorkbenchImportReceipt
	if err != nil || json.Unmarshal(raw, &receipt) != nil || receipt.SourceSHA256 != old || receipt.FileSHA256 != want || receipt.Bytes != len(payload) || receipt.SnapshotSHA256 == old {
		t.Fatal(string(raw), err)
	}
	reject(input, output, "other.bin", old, want)
	got, err := os.ReadFile(filepath.Join(output, smbWorkspaceState))
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(got)) != receipt.SnapshotSHA256 {
		t.Fatal("copied snapshot digest mismatch", err)
	}
	state, err := openSMBWorkbench(output)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { state.Close() })
	if b, err := state.ReadFile("/审计 q4.BIN"); err != nil || !bytes.Equal(b, payload) {
		t.Fatal(b, err)
	}
	if b, err := state.ReadFile("/Keep.bin"); err != nil || string(b) != "keep existing content" {
		t.Fatal(b, err)
	}
	if b, err := os.ReadFile(stateFile); err != nil || !bytes.Equal(b, prior) {
		t.Fatal("source changed", err)
	}
	if b, err := os.ReadFile(input); err != nil || !bytes.Equal(b, payload) {
		t.Fatal("input changed", err)
	}
	state.Close()
	if witness := os.Getenv("HAPPY_NATIVE_SMB_SIGNED_CLIENT"); witness != "" && binary != "" {
		credential := filepath.Join(inputDir, "auth.json")
		if err := os.WriteFile(credential, []byte(`{"username":"import-reviewer","password":"owned-smb-import-reviewer-credential-01"}`), 0600); err != nil {
			t.Fatal(err)
		}
		addr := rawFreeTCP4Address(t)
		_, port, _ := net.SplitHostPort(addr)
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, binary, "smb-local", "--workbench-review="+output,
			"--credentials="+credential, "--port="+port, "--expect-sha256="+receipt.SnapshotSHA256)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = cmd.Process.Signal(os.Interrupt); _ = cmd.Wait() }()
		const timeout = 4 * time.Second
		deadline := time.Now().Add(timeout)
		for {
			probe, err := (&net.Dialer{Timeout: 100 * time.Millisecond}).DialContext(ctx, "tcp4", addr)
			if err == nil {
				_ = probe.Close()
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("copied snapshot review did not start", err)
			}
			time.Sleep(25 * time.Millisecond)
		}
		proof, err := exec.CommandContext(ctx, witness, addr, credential, "workbench-review-import").CombinedOutput()
		if err != nil || !bytes.Contains(proof, []byte("Verified signed read-only workbench review")) {
			t.Fatalf("signed readback: %v %s", err, proof)
		}
		t.Logf("Signed readback of imported bytes and original content: %s", proof)
	}

}
