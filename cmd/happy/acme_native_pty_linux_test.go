//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"happy.local/happy/internal/core"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func acmeCLIInput(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	vault := filepath.Join(dir, "vault")
	if e := os.Mkdir(vault, 0700); e != nil {
		t.Fatal(e)
	}
	key := make([]byte, 32)
	if _, e := rand.Read(key); e != nil {
		t.Fatal(e)
	}
	master := filepath.Join(dir, "master.json")
	raw, _ := json.Marshal(map[string]any{"version": 1, "key": base64.RawStdEncoding.EncodeToString(key)})
	// Existing master encoding is version then key, rather than sorted config encoding.
	raw = []byte(fmt.Sprintf(`{"version":1,"key":"%s"}`, base64.RawStdEncoding.EncodeToString(key)))
	if e := os.WriteFile(master, raw, 0600); e != nil {
		t.Fatal(e)
	}
	_, caPath, _ := nativeManagementTLSFixture(t, dir)
	caPEM, e := os.ReadFile(caPath)
	if e != nil {
		t.Fatal(e)
	}
	ca, _ := pem.Decode(caPEM)
	if ca == nil {
		t.Fatal("CA absent")
	}
	obj := map[string]any{"version": 1, "vault": vault, "master": master, "installation": "cli-native", "issuer": "owned-issuer", "account": "owned-account", "sourceService": "challenge-source", "identityEpoch": strings.Repeat("b", 64), "binding": map[string]any{"owner": strings.Repeat("a", 64), "epoch": 1}, "directoryURL": "https://issuer.test:18443/directory", "address": "127.0.0.1:18443", "termsURL": "https://issuer.test:18443/terms", "transportCertificates": [][]byte{ca.Bytes}, "issuerCertificates": [][]byte{ca.Bytes}}
	raw, _ = json.Marshal(obj)
	input := filepath.Join(dir, "prepare.json")
	if e = os.WriteFile(input, raw, 0600); e != nil {
		t.Fatal(e)
	}
	return input, vault
}
func acmePTY(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	m, e := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { m.Close() })
	if e = unix.IoctlSetPointerInt(int(m.Fd()), unix.TIOCSPTLCK, 0); e != nil {
		t.Fatal(e)
	}
	n, e := unix.IoctlGetInt(int(m.Fd()), unix.TIOCGPTN)
	if e != nil {
		t.Fatal(e)
	}
	s, e := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { s.Close() })
	return m, s
}
func TestACMENativeCLIActualControllingTTY(t *testing.T) {
	for _, mode := range []string{"confirm", "wrong", "long", "eof", "interrupt"} {
		t.Run(mode, func(t *testing.T) {
			input, vault := acmeCLIInput(t)
			m, s := acmePTY(t)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRcloneCLIHelperProcess$", "--", "--acme-prepare-input="+input)
			cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
			cmd.Stdin = s
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			stdout, e := cmd.StdoutPipe()
			if e != nil {
				t.Fatal(e)
			}
			if e = cmd.Start(); e != nil {
				t.Fatal(e)
			}
			dec := json.NewDecoder(stdout)
			var review struct {
				Plan   core.ACMENativePreparePlan `json:"plan"`
				Notice string                     `json:"notice"`
			}
			if e = dec.Decode(&review); e != nil {
				_ = cmd.Wait()
				t.Fatal("no public plan", e, stderr.String())
			}
			if review.Plan.ID == "" || !strings.Contains(review.Notice, "uninstalled") {
				t.Fatal("misleading plan", review)
			}
			switch mode {
			case "confirm":
				_, e = io.WriteString(m, review.Plan.ID+"\n")
			case "wrong":
				_, e = io.WriteString(m, "wrong\n")
			case "long":
				_, e = io.WriteString(m, strings.Repeat("a", 200)+"\n")
			case "eof":
				_, e = m.Write([]byte{4})
			case "interrupt":
				e = cmd.Process.Signal(os.Interrupt)
			}
			if e != nil {
				t.Fatal(e)
			}
			if mode == "confirm" {
				var result struct {
					Result core.ACMENativePrepareResult `json:"result"`
				}
				if e = dec.Decode(&result); e != nil || result.Result.State != "key-only" {
					t.Fatal("missing result", result, e)
				}
			}
			e = cmd.Wait()
			if (mode == "confirm") != (e == nil) {
				t.Fatal(mode, e, stderr.String())
			}
			if mode == "confirm" {
				h, e := core.OpenACMENativePrepared(context.Background(), input)
				if e != nil {
					t.Fatal(e)
				}
				h.Close()
			} else {
				if _, e = os.Stat(filepath.Join(vault, "vault.json")); !os.IsNotExist(e) {
					t.Fatal("cancelled command wrote", e)
				}
			}
			for _, p := range []string{filepath.Join(vault, "recovery.json"), filepath.Join(filepath.Dir(vault), "state.json"), filepath.Join(filepath.Dir(vault), "access-token")} {
				if _, e = os.Stat(p); !os.IsNotExist(e) {
					t.Fatal("unexpected enrollment/server state", p, e)
				}
			}
		})
	}
}

type acmeOutputFailure struct{ writes, failAt int }

func (w *acmeOutputFailure) Write(b []byte) (int, error) {
	w.writes++
	if w.writes == w.failAt {
		return 0, errors.New("owned output failure")
	}
	return len(b), nil
}
func TestACMENativeCLIOutputFailureDoesNotRetry(t *testing.T) {
	for _, at := range []int{1, 2} {
		t.Run(fmt.Sprint(at), func(t *testing.T) {
			input, vault := acmeCLIInput(t)
			w := &acmeOutputFailure{failAt: at}
			confirmed := 0
			e := executeACMEPrepare(context.Background(), input, w, func(context.Context, core.ACMENativePreparePlan) bool { confirmed++; return true })
			if at == 1 {
				if e == nil || e.Error() != "acme_prepare_review_output_failed" || confirmed != 0 {
					t.Fatal(e, confirmed)
				}
				if _, e = os.Stat(filepath.Join(vault, "vault.json")); !os.IsNotExist(e) {
					t.Fatal("plan output failure wrote", e)
				}
			} else {
				if e == nil || e.Error() != "outcome_unknown" || confirmed != 1 {
					t.Fatal(e, confirmed)
				}
				h, e := core.OpenACMENativePrepared(context.Background(), input)
				if e != nil {
					t.Fatal(e)
				}
				h.Close()
			}
		})
	}
}
func TestACMENativeCLIShortContextAndTerminalClosure(t *testing.T) {
	input, vault := acmeCLIInput(t)
	_, s := acmePTY(t)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	e := acmePrepareWithTerminal(ctx, input, io.Discard, func() (*os.File, error) { return s, nil })
	if e == nil || e.Error() != "acme_prepare_cancelled" {
		t.Fatal(e)
	}
	if _, e = s.Stat(); e == nil {
		t.Fatal("terminal descriptor left open")
	}
	if _, e = os.Stat(filepath.Join(vault, "vault.json")); !os.IsNotExist(e) {
		t.Fatal("timeout wrote", e)
	}
	called := false
	e = acmePrepareWithTerminal(context.Background(), "/never-read", io.Discard, func() (*os.File, error) { called = true; return nil, os.ErrPermission })
	if !called || e == nil || e.Error() != "local_terminal_required" {
		t.Fatal(e)
	}
}
