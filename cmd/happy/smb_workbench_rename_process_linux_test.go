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
	"testing"
	"time"
)

func TestNativeSMBWorkbenchRenameRetainsExactSignedBytesAndColdAudit(t *testing.T) {
	bin, witness := os.Getenv("HAPPY_NATIVE_SMB_WITNESS_BINARY"), os.Getenv("HAPPY_NATIVE_SMB_SIGNED_CLIENT")
	if bin == "" || witness == "" {
		t.Skip("exact native application and independent signed SMB client required")
	}
	ctx, stop := context.WithTimeout(t.Context(), 70*time.Second)
	defer stop()
	dir := t.TempDir()
	for _, n := range []string{"workbench", "credentials", "cold-copy", "verified-export"} {
		if err := os.Mkdir(filepath.Join(dir, n), 0700); err != nil {
			t.Fatal(err)
		}
	}
	writeCredential := func(file, username, password string) string {
		t.Helper()
		p := filepath.Join(dir, "credentials", file)
		if err := os.WriteFile(p, []byte(fmt.Sprintf(`{"username":%q,"password":%q}`, username, password)), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	writer := writeCredential("writer.json", "owner-fixture", "owned-workbench-rename-fixture-password")
	reader := writeCredential("reader.json", "audit-fixture", "owned-workbench-rename-audit-password")
	workbench := filepath.Join(dir, "workbench")
	copied := filepath.Join(dir, "cold-copy")
	outDir := filepath.Join(dir, "verified-export")
	addr := rawFreeTCP4Address(t)
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	run := func(match string, args ...string) []byte {
		t.Helper()
		data, e := exec.CommandContext(ctx, bin, args...).CombinedOutput()
		if e != nil || !bytes.Contains(data, []byte(match)) {
			t.Fatalf("native owned operation: %v %q", e, data)
		}
		return data
	}
	withServer := func(modes []string, credential, phrase string, abrupt bool, stage string) {
		t.Helper()
		srvCtx, cancel := context.WithTimeout(ctx, 18*time.Second)
		defer cancel()
		log, e := os.CreateTemp(dir, "native-smb-*.log")
		if e != nil {
			t.Fatal(e)
		}
		defer log.Close()
		args := append([]string{"smb-local", "--credentials=" + credential, "--port=" + port}, modes...)
		cmd := exec.CommandContext(srvCtx, bin, args...)
		cmd.Stdout, cmd.Stderr = log, log
		if e = cmd.Start(); e != nil {
			t.Fatal(e)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		reaped := false
		defer func() {
			if !reaped {
				_ = cmd.Process.Kill()
				<-done
			}
		}()
		ok := false
		for end := time.Now().Add(4 * time.Second); time.Now().Before(end); {
			got, _ := os.ReadFile(log.Name())
			if bytes.Contains(got, []byte(phrase)) && bytes.Contains(got, []byte(addr)) {
				ok = true
				break
			}
			select {
			case e := <-done:
				reaped = true
				t.Fatal("native listener rejected scope", e, string(got))
			default:
			}
			time.Sleep(15 * time.Millisecond)
		}
		if !ok {
			t.Fatal("native owned SMB listener not ready")
		}
		data, e := exec.CommandContext(srvCtx, witness, addr, credential, stage).CombinedOutput()
		if e != nil || !bytes.Contains(data, []byte("Verified exact signed workbench rename "+stage)) {
			t.Fatalf("independent signed client: %v %s", e, data)
		}
		t.Log(string(data))
		if abrupt {
			e = cmd.Process.Kill()
		} else {
			e = cmd.Process.Signal(os.Interrupt)
		}
		if e != nil {
			t.Fatal(e)
		}
		e = <-done
		reaped = true
		if abrupt && e == nil || !abrupt && e != nil {
			t.Fatal("unexpected server shutdown", e)
		}
	}
	writeModes := []string{"--scratch-store=" + workbench, "--workbench-rename=on"}
	withServer(writeModes, writer, "rename enabled, one client", true, "workbench-rename-initial")
	withServer(writeModes, writer, "rename enabled, one client", false, "workbench-rename-restart")
	copyJSON := run(`"files":2`, "smb-workbench-copy", "--source="+workbench, "--destination="+copied)
	var receipt smbWorkbenchCopyReceipt
	if err := json.Unmarshal(copyJSON, &receipt); err != nil || receipt.Files != 2 || receipt.PendingLeftUntouched {
		t.Fatal("invalid confirmed cold copy receipt", err)
	}
	snapshot, e := os.ReadFile(filepath.Join(copied, smbWorkspaceState))
	if e != nil {
		t.Fatal(e)
	}
	digest := receipt.SHA256
	if fmt.Sprintf("%x", sha256.Sum256(snapshot)) != digest {
		t.Fatal("cold snapshot does not match the trusted copy receipt")
	}
	withServer([]string{"--workbench-review=" + copied, "--expect-sha256=" + digest}, reader,
		"signed read-only workbench review", false, "workbench-rename-audit")
	after, e := os.ReadFile(filepath.Join(copied, smbWorkspaceState))
	if e != nil || !bytes.Equal(after, snapshot) {
		t.Fatal("read-only audit changed cold copy", e)
	}
	exportJSON := run(`"bytes":8`, "smb-workbench-export", "--source="+copied, "--expect-sha256="+digest,
		"--file=定稿 q4.BIN", "--output="+filepath.Join(outDir, "定稿 q4.BIN"))
	var exported smbWorkbenchExportReceipt
	if err := json.Unmarshal(exportJSON, &exported); err != nil || exported.SnapshotSHA256 != digest {
		t.Fatal("unverified export receipt", err)
	}
	got, e := os.ReadFile(filepath.Join(outDir, "定稿 q4.BIN"))
	if e != nil || !bytes.Equal(got, []byte{0, 255, 9, 19, 0, 251, 6, 69}) ||
		fmt.Sprintf("%x", sha256.Sum256(got)) != exported.FileSHA256 {
		t.Fatal("export did not preserve renamed bytes", e)
	}
	if original, e := os.ReadFile(filepath.Join(workbench, smbWorkspaceState)); e != nil || !bytes.Equal(original, snapshot) {
		t.Fatal("cold audit/export changed original workbench", e)
	}
}
