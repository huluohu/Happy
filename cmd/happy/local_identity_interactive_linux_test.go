package main

import (
	"bytes"
	"context"
	"golang.org/x/sys/unix"
	"happy.local/happy/internal/core"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestLocalInteractiveInvalidTTYBeforePolicy(t *testing.T) {
	n, e := os.OpenFile("/dev/null", os.O_RDWR, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer n.Close()
	var out bytes.Buffer
	e = localIdentityWithTerminal(context.Background(), t.TempDir(), "initialize-interactive", "", "missing-policy", &out, func() (*os.File, error) { return n, nil })
	if e == nil || e.Error() != "local_terminal_required" {
		t.Fatalf("invalid terminal reached policy/custody: %v", e)
	}
}
func TestLocalInteractiveActualPTY(t *testing.T) {
	cases := []string{"success", "mismatch", "cancel", "overflow", "eof", "INT", "TERM", "HUP", "QUIT", "TSTP"}
	for _, mode := range cases {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			os.Chmod(dir, 0700)
			policy := filepath.Join(dir, "policy.json")
			if e := os.WriteFile(policy, []byte(`{"version":1,"source":"synthetic TTY","license":"CC0 fixture","entries":["known rejected synthetic phrase"]}`), 0600); e != nil {
				t.Fatal(e)
			}
			m, s := acmePTY(t)
			terminalFD := int(s.Fd())
			originalFlags, e := unix.FcntlInt(uintptr(terminalFD), unix.F_GETFL, 0)
			if e != nil {
				t.Fatal(e)
			}
			original, e := unix.IoctlGetTermios(terminalFD, unix.TCGETS)
			if e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRcloneCLIHelperProcess$", "--", "-data", dir, "-identity-action", "initialize-interactive", "-password-policy", policy)
			cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
			cmd.Stdin = s
			cmd.Stdout = s
			cmd.Stderr = s
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
			if e = cmd.Start(); e != nil {
				t.Fatal(e)
			}
			waited := false
			defer func() {
				if !waited {
					cmd.Process.Kill()
					cmd.Wait()
				}
			}()
			var transcript []byte
			until := func(needle string) {
				t.Helper()
				deadline := time.Now().Add(6 * time.Second)
				for !bytes.Contains(transcript, []byte(needle)) {
					if time.Now().After(deadline) {
						t.Fatalf("prompt absent %q: %q", needle, transcript)
					}
					var ready unix.FdSet
					ready.Set(int(m.Fd()))
					tv := unix.NsecToTimeval((100 * time.Millisecond).Nanoseconds())
					n, e := unix.Select(int(m.Fd())+1, &ready, nil, nil, &tv)
					if e == unix.EINTR {
						continue
					}
					if e != nil {
						t.Fatal(e)
					}
					if n == 0 {
						continue
					}
					b := make([]byte, 4096)
					n, e = unix.Read(int(m.Fd()), b)
					if e != nil {
						t.Fatal(e)
					}
					transcript = append(transcript, b[:n]...)
					if len(transcript) > 65536 {
						t.Fatal("unbounded terminal output")
					}
				}
			}
			write := func(v string) {
				t.Helper()
				if _, e := m.Write([]byte(v)); e != nil {
					t.Fatal(e)
				}
			}
			until("Username: ")
			write("tty-owner\n")
			until("Display name: ")
			write("TTY fixture\n")
			until("New password (hidden): ")
			hidden, e := unix.IoctlGetTermios(terminalFD, unix.TCGETS)
			if e != nil || hidden.Lflag&(unix.ECHO|unix.ECHONL) != 0 {
				t.Fatal("password prompt appeared before echo disabled", e)
			}
			password := "synthetic interactive password fixed test phrase"
			signals := map[string]syscall.Signal{"INT": syscall.SIGINT, "TERM": syscall.SIGTERM, "HUP": syscall.SIGHUP, "QUIT": syscall.SIGQUIT, "TSTP": syscall.SIGTSTP}
			if sig, ok := signals[mode]; ok {
				if e := cmd.Process.Signal(sig); e != nil {
					t.Fatal(e)
				}
			} else if mode == "overflow" {
				write(strings.Repeat("x", 1025) + "\nqueued-secret\n")
			} else if mode == "eof" {
				write("\x04")
			} else {
				write(password + "\n")
				until("Confirm password (hidden): ")
				if mode == "mismatch" {
					write("different synthetic phrase\n")
				} else {
					write(password + "\n")
					until("Type the exact plan ID")
					match := regexp.MustCompile(`"id":"([a-f0-9]{48})"`).FindSubmatch(transcript)
					if len(match) != 2 {
						t.Fatal("public plan absent")
					}
					if mode == "cancel" {
						write("cancel\n")
					} else {
						write(string(match[1]) + "\n")
					}
				}
			}
			e = cmd.Wait()
			waited = true
			// Drain remaining output and require input queue cleanup after all handled exits.
			for {
				var ready unix.FdSet
				ready.Set(int(m.Fd()))
				tv := unix.NsecToTimeval((10 * time.Millisecond).Nanoseconds())
				n, err := unix.Select(int(m.Fd())+1, &ready, nil, nil, &tv)
				if err != nil || n == 0 {
					break
				}
				b := make([]byte, 4096)
				n, err = unix.Read(int(m.Fd()), b)
				if err != nil || n == 0 {
					break
				}
				transcript = append(transcript, b[:n]...)
			}
			queued, qe := unix.IoctlGetInt(terminalFD, unix.TIOCINQ)
			if qe != nil || queued != 0 {
				t.Fatalf("queued secret not flushed: %d %v", queued, qe)
			}
			if (mode == "success") != (e == nil) {
				t.Fatalf("mode %s wrong outcome %v output=%q", mode, e, transcript)
			}
			restored, e := unix.IoctlGetTermios(terminalFD, unix.TCGETS)
			if e != nil || *restored != *original {
				t.Fatalf("mode not restored for %s: %v", mode, e)
			}
			finalFlags, fe := unix.FcntlInt(uintptr(terminalFD), unix.F_GETFL, 0)
			if fe != nil || finalFlags != originalFlags {
				t.Fatalf("fd flags not restored: %d -> %d, %v", originalFlags, finalFlags, fe)
			}
			if bytes.Contains(transcript, []byte(password)) {
				t.Fatal("password echoed")
			}
			if mode == "success" {
				g, e := core.Open(filepath.Join(dir, "state.json"))
				if e != nil {
					t.Fatal(e)
				}
				defer g.Close()
				if _, e = g.AuthenticateIdentity("tty-owner", password, "tty-fixture"); e != nil {
					t.Fatal(e)
				}
			} else {
				if _, e = os.Stat(filepath.Join(dir, "state.json")); !os.IsNotExist(e) {
					t.Fatal("cancel/error saved identity", e)
				}
			}
			filepath.WalkDir(dir, func(path string, d os.DirEntry, e error) error {
				if e != nil {
					t.Fatal(e)
				}
				if !d.IsDir() {
					b, e := os.ReadFile(path)
					if e != nil {
						t.Fatal(e)
					}
					if bytes.Contains(b, []byte(password)) {
						t.Fatal("plaintext secret on disk")
					}
				}
				return nil
			})
		})
	}
}
