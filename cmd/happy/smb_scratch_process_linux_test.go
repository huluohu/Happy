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

func TestNativeSMBVolatileScratchActualSignedWrites(t *testing.T) {
	testNativeSMBScratchWrites(t, false, false, false, false, false)
}

func TestNativeSMBWorkbenchRetainsSignedWritesAfterAbruptRestart(t *testing.T) {
	testNativeSMBScratchWrites(t, true, false, false, false, false)
}

func TestNativeSMBWorkbenchColdCopySignedReadback(t *testing.T) {
	testNativeSMBScratchWrites(t, true, true, false, false, false)
}

func TestNativeSMBWorkbenchColdCopyReviewDeniesMutation(t *testing.T) {
	testNativeSMBScratchWrites(t, true, true, true, false, false)
}

func TestNativeSMBWorkbenchRestoresPinnedStateWithSimulatedPendingFile(t *testing.T) {
	testNativeSMBScratchWrites(t, true, true, true, true, false)
}

func TestNativeSMBWorkbenchChineseFilenameRestart(t *testing.T) {
	testNativeSMBScratchWrites(t, true, false, false, false, true)
}

func TestNativeSMBWorkbenchChineseFilenameColdCopyAndExport(t *testing.T) {
	testNativeSMBScratchWrites(t, true, true, true, false, true)
}

func testNativeSMBScratchWrites(t *testing.T, persistent, coldCopy, review, salvage, chinese bool) {
	t.Helper()
	witness := os.Getenv("HAPPY_NATIVE_SMB_SIGNED_CLIENT")
	if witness == "" {
		t.Skip("independent signed SMB client supplied separately")
	}
	private := filepath.Join(t.TempDir(), "credentials")
	if err := os.Mkdir(private, 0700); err != nil {
		t.Fatal(err)
	}
	credential := filepath.Join(private, "smb.json")
	if err := os.WriteFile(credential, []byte(`{"username":"scratch-reader","password":"retained-only-in-fixture-scratch-password"}`), 0600); err != nil {
		t.Fatal(err)
	}
	reviewCredential := filepath.Join(private, "review.json")
	if review {
		if err := os.WriteFile(reviewCredential, []byte(`{"username":"independent-reviewer","password":"only-used-for-the-read-only-independent-fixture"}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var state string
	if persistent {
		state = filepath.Join(t.TempDir(), "workbench")
		if err := os.Mkdir(state, 0700); err != nil {
			t.Fatal(err)
		}
	}
	var clone, expectedDigest string
	if coldCopy {
		clone = filepath.Join(t.TempDir(), "copy")
		if err := os.Mkdir(clone, 0700); err != nil {
			t.Fatal(err)
		}
	}
	addr := rawFreeTCP4Address(t)
	_, port, _ := net.SplitHostPort(addr)
	for i := 0; i < 2; i++ {
		t.Run(fmt.Sprint(i+1), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
			defer cancel()
			args := []string{"smb-local", "--scratch=volatile", "--credentials=" + credential, "--port=" + port}
			mode, phrase := "scratch", "signed read and write"
			if persistent {
				args[1] = "--scratch-store=" + state
				mode, phrase = "workbench-initial", "Verified exact signed workbench bytes, restart=false"
				if i == 1 {
					mode, phrase = "workbench-restart", "Verified exact signed workbench bytes, restart=true"
				}
			}
			activeCredential := credential
			var before []byte
			if review && i == 1 {
				args[1] = "--workbench-review=" + state
				activeCredential = reviewCredential
				args[2] = "--credentials=" + activeCredential
				wrong := append(append([]string(nil), args...), "--expect-sha256="+strings.Repeat("0", 64))
				bad := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, wrong...)...)
				bad.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
				if bin := os.Getenv("HAPPY_NATIVE_SMB_WITNESS_BINARY"); bin != "" {
					bad = exec.CommandContext(ctx, bin, wrong...)
				}
				if msg, e := bad.CombinedOutput(); e == nil || !bytes.Contains(msg, []byte("smb_workbench_review_digest_mismatch")) {
					t.Fatalf("review did not refuse wrong snapshot before listening: %v %q", e, msg)
				}
				args = append(args, "--expect-sha256="+expectedDigest)
				mode, phrase = "workbench-review", "Verified signed read-only workbench review"
				var e error
				before, e = os.ReadFile(filepath.Join(state, smbWorkspaceState))
				if e != nil {
					t.Fatal(e)
				}
			}
			cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, args...)...)
			cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
			if bin := os.Getenv("HAPPY_NATIVE_SMB_WITNESS_BINARY"); bin != "" {
				cmd = exec.CommandContext(ctx, bin, args...)
			}
			var output bytes.Buffer
			cmd.Stdout, cmd.Stderr = &output, &output
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			stopped := false
			defer func() {
				if !stopped {
					cmd.Process.Kill()
					<-done
				}
			}()
			start := time.Now()
			for {
				c, e := net.DialTimeout("tcp4", addr, 100*time.Millisecond)
				if e == nil {
					c.Close()
					break
				}
				select {
				case err := <-done:
					stopped = true
					t.Fatalf("scratch failed to start: %v %q", err, output.String())
				default:
				}
				if time.Since(start) > 4*time.Second {
					t.Fatal("scratch not ready")
				}
				time.Sleep(20 * time.Millisecond)
			}
			if chinese {
				mode += "-chinese"
			}
			log, e := exec.CommandContext(ctx, witness, addr, activeCredential, mode).CombinedOutput()
			if e != nil || !bytes.Contains(log, []byte(phrase)) {
				t.Fatalf("signed scratch witness: %v %s", e, log)
			}
			t.Log(string(log))
			if persistent && i == 0 {
				if err := cmd.Process.Kill(); err != nil {
					t.Fatal(err)
				}
				if err := <-done; err == nil {
					t.Fatal("first workbench process did not terminate abruptly")
				}
				stopped = true
				if coldCopy {
					options := []string{"smb-workbench-copy", "--source=" + state, "--destination=" + clone}
					var trustedDigest, pendingPath string
					pending := []byte(`{"Data_Bench.bin":"dW5jb25maXJtZWQ="}`)
					if salvage {
						committed, err := os.ReadFile(filepath.Join(state, smbWorkspaceState))
						if err != nil {
							t.Fatal(err)
						}
						trustedDigest = fmt.Sprintf("%x", sha256.Sum256(committed))
						pendingPath = filepath.Join(state, smbWorkspaceTemp)
						if err := os.WriteFile(pendingPath, pending, 0600); err != nil {
							t.Fatal(err)
						}
						options = append(options, "--salvage-confirmed", "--expect-sha256="+trustedDigest)
					}
					var copyCmd *exec.Cmd
					if bin := os.Getenv("HAPPY_NATIVE_SMB_WITNESS_BINARY"); bin != "" {
						copyCmd = exec.CommandContext(ctx, bin, options...)
					} else {
						copyCmd = exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, options...)...)
						copyCmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
					}
					report, err := copyCmd.CombinedOutput()
					if err != nil || !bytes.Contains(report, []byte(`"sha256":`)) {
						t.Fatalf("cold copy: %s %v", report, err)
					}
					var receipt smbWorkbenchCopyReceipt
					if json.Unmarshal(report, &receipt) != nil || len(receipt.SHA256) != 64 {
						t.Fatal("cold copy did not provide an exact digest")
					}
					if salvage {
						got, e := os.ReadFile(pendingPath)
						if e != nil || !bytes.Equal(got, pending) || !receipt.PendingLeftUntouched ||
							receipt.SHA256 != trustedDigest {
							t.Fatal("salvage did not leave the refused generation and verified receipt", e)
						}
					}
					expectedDigest = receipt.SHA256
					t.Logf("cold copy receipt: %s", report)
					if review {
						outputDir := filepath.Join(t.TempDir(), "export")
						if err := os.Mkdir(outputDir, 0700); err != nil {
							t.Fatal(err)
						}
						name, exportName := "Data_Bench.bin", "selected.bin"
						if chinese {
							name, exportName = "审计 q4.BIN", "核对 Q4.bin"
						}
						dest := filepath.Join(outputDir, exportName)
						args := []string{smbWorkbenchExportCommand, "--source=" + clone,
							"--expect-sha256=" + expectedDigest, "--file=" + name, "--output=" + dest}
						var exportCmd *exec.Cmd
						if bin := os.Getenv("HAPPY_NATIVE_SMB_WITNESS_BINARY"); bin != "" {
							exportCmd = exec.CommandContext(ctx, bin, args...)
						} else {
							exportCmd = exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, args...)...)
							exportCmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
						}
						if raw, e := exportCmd.CombinedOutput(); e != nil || !bytes.Contains(raw, []byte(expectedDigest)) {
							t.Fatalf("export from signed client copy: %v %q", e, raw)
						}
						want := []byte{0, 250, 0, 44, 9, 39, 42}
						if actual, e := os.ReadFile(dest); e != nil || !bytes.Equal(actual, want) {
							t.Fatal("export did not restore the selected SMB-written bytes", e)
						}
					}
					state = clone
				}
				return
			}
			_ = cmd.Process.Signal(os.Interrupt)
			select {
			case err := <-done:
				stopped = true
				shop := "writes disappear on stop"
				if persistent {
					shop = "signed persistent workbench share"
				}
				if review {
					shop = "signed read-only workbench review"
					after, e := os.ReadFile(filepath.Join(state, smbWorkspaceState))
					if e != nil || !bytes.Equal(before, after) {
						t.Fatal("review changed persisted bytes", e)
					}
				}
				if err != nil || !bytes.Contains(output.Bytes(), []byte(shop)) {
					t.Fatalf("scratch shutdown: %v %q", err, output.String())
				}
			case <-ctx.Done():
				t.Fatal("scratch did not stop")
			}
		})
	}
}
