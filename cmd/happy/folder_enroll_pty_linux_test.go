//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/identity"
)

func TestNativeFolderEnrollmentActualControllingTTY(t *testing.T) {
	for _, mode := range []string{"confirm", "decline", "wrong-password", "no-tty", "service-running", "incomplete"} {
		t.Run(mode, func(t *testing.T) {
			d := filepath.Join(t.TempDir(), "owned")
			if err := os.Mkdir(d, 0700); err != nil {
				t.Fatal(err)
			}
			initFolderCommandFixture(t, d)
			state := filepath.Join(d, "state.json")
			before, e := os.ReadFile(state)
			if e != nil {
				t.Fatal(e)
			}
			input := filepath.Join(d, "owner-fixture.json")
			pass := "synthetic native browser folder fixture"
			if mode == "wrong-password" {
				pass = "definitely wrong fixture"
			}
			raw, _ := json.Marshal(map[string]string{"username": "fixture-owner", "password": pass})
			if e = os.WriteFile(input, raw, 0600); e != nil {
				t.Fatal(e)
			}
			if mode == "incomplete" {
				if err := os.Mkdir(filepath.Join(d, "private-folders-v1"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "service-running" {
				g, e := core.Open(state)
				if e != nil {
					t.Fatal(e)
				}
				defer g.Close()
			}
			ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
			defer cancel()
			args := []string{"folders-enroll", "--data=" + d, "--owner-input=" + input}
			cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, args...)...)
			cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
			if native := os.Getenv("HAPPY_FOLDER_WITNESS_BINARY"); native != "" {
				cmd = exec.CommandContext(ctx, native, args...)
			}
			var terminal *os.File
			if mode != "no-tty" {
				m, s := acmePTY(t)
				terminal = m
				cmd.Stdin = s
				cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
			} else {
				cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			}
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			out, e := cmd.StdoutPipe()
			if e != nil {
				t.Fatal(e)
			}
			if e = cmd.Start(); e != nil {
				t.Fatal(e)
			}
			if mode == "confirm" || mode == "decline" {
				dec := json.NewDecoder(out)
				var review struct {
					Plan struct{ ID, Operation string }
				}
				if e = dec.Decode(&review); e != nil || review.Plan.ID == "" || review.Plan.Operation != "files.folders.enroll" {
					_ = cmd.Wait()
					t.Fatalf("no enrolment review: %+v %v %s", review, e, stderr.String())
				}
				line := review.Plan.ID
				if mode == "decline" {
					line = "cancel"
				}
				if _, e = io.WriteString(terminal, line+"\n"); e != nil {
					t.Fatal(e)
				}
				if mode == "confirm" {
					var result struct {
						Status string `json:"status"`
					}
					if e = dec.Decode(&result); e != nil || result.Status != "enrolled" {
						t.Fatalf("bad result %+v %v", result, e)
					}
				}
			}
			rest, _ := io.ReadAll(io.LimitReader(out, 8192))
			e = cmd.Wait()
			if (e == nil) != (mode == "confirm") || strings.Contains(stderr.String()+string(rest), pass) {
				t.Fatalf("unexpected result: %v %s", e, stderr.String())
			}
			p := filepath.Join(d, "file-folders-enrolled-v1.json")
			if _, err := os.Stat(p); (err == nil) != (mode == "confirm") {
				t.Fatalf("manifest: %v", err)
			}
			if got, err := os.ReadFile(state); err != nil || !bytes.Equal(got, before) {
				t.Fatal("activation changed manager state")
			}
			if _, err := os.Stat(filepath.Join(d, "private-files-v1")); !os.IsNotExist(err) {
				t.Fatal("activation changed legacy store")
			}
			if mode != "confirm" && mode != "incomplete" {
				if _, err := os.Stat(filepath.Join(d, "private-folders-v1")); !os.IsNotExist(err) {
					t.Fatal("denied command wrote directory")
				}
			}
		})
	}
}

func initFolderCommandFixture(t *testing.T, dir string) {
	t.Helper()
	policy, e := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"owned folder fixture","license":"CC0 synthetic","entries":["blocked synthetic password"]}`))
	if e != nil {
		t.Fatal(e)
	}
	local, e := core.OpenLocalIdentity(filepath.Join(dir, "state.json"), policy)
	if e != nil {
		t.Fatal(e)
	}
	defer local.Close()
	p, e := local.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: "fixture-owner", DisplayName: "Nested folder fixture"}, "synthetic native browser folder fixture")
	if e == nil {
		_, e = local.Execute(p.ID, true)
	}
	if e != nil {
		t.Fatal(e)
	}
}

func TestNativeFolderEnrollmentThenHTTPS(t *testing.T) {
	testNativeEnrolledFoldersHTTPRestart(t, func(t *testing.T, dir, input string) {
		confirmFolderEnrollmentPTY(t, dir, input, "")
	})
}

func confirmFolderEnrollmentPTY(t *testing.T, dir, input, mediaRoot string) {
	t.Helper()
	m, slave := acmePTY(t)
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	args := []string{"folders-enroll", "--data=" + dir, "--owner-input=" + input}
	if mediaRoot != "" {
		args = append(args, "--media-root="+mediaRoot)
	}
	cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestRcloneCLIHelperProcess$", "--"}, args...)...)
	cmd.Env = append(os.Environ(), "HAPPY_TEST_RCLONE_CLI=1")
	if native := os.Getenv("HAPPY_FOLDER_WITNESS_BINARY"); native != "" {
		cmd = exec.CommandContext(ctx, native, args...)
	}
	cmd.Stdin = slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, e := cmd.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() {
		if cmd.ProcessState == nil {
			cancel()
			_ = cmd.Wait()
		}
	}()
	dec := json.NewDecoder(out)
	var review struct {
		Plan core.LocalFolderEnrollmentPlan
	}
	if e = dec.Decode(&review); e != nil || review.Plan.ID == "" || review.Plan.MediaRoot != mediaRoot {
		t.Fatalf("review: %+v %v", review, e)
	}
	if _, e = io.WriteString(m, review.Plan.ID+"\n"); e != nil {
		t.Fatal(e)
	}
	var result struct{ Status string }
	if e = dec.Decode(&result); e != nil || result.Status != "enrolled" {
		t.Fatalf("result: %+v %v", result, e)
	}
	if e = cmd.Wait(); e != nil {
		t.Fatalf("enrollment exit: %v %s", e, stderr.String())
	}
	t.Log("controlling-terminal enrollment completed before the normal HTTPS process")
}
