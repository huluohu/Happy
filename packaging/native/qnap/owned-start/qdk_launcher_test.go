//go:build linux

package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestQDKActorLauncherSessionAndDisconnect(t *testing.T) {
	uid, gid := os.Geteuid(), os.Getegid()
	if liveCustody(uid, gid) != nil || probeQNAPWorkerKernel() != nil {
		t.Skip("real nonroot guarded Linux child required")
	}
	for _, tc := range []struct {
		name, in, out string
		clean         bool
	}{
		{"normal", "start\nstatus\nstop\nstatus\nquit\n", "ready\n0\n0\n0\n3\n", true},
		{"running backup refused", "start\nbackup-begin\nstatus\nstop\nstatus\nquit\n", "ready\n0\nbackup-refused\n0\n0\n3\n", true},
		{"invalid backup review", "start\nstop\nbackup-begin\nstatus\nquit\n", "ready\n0\n0\nbackup-refused\n3\n", true},
		{"duplicate start", "start\nstart\nstatus\nstop\nstatus\nquit\n", "ready\n0\n1\n0\n0\n3\n", true},
		{"unknown before start", "start\n", "ready\n1\n", false},
		{"maintenance", "start\ncheck-owner\nstatus\nquiesce\nstatus\nquiesce\nquit\n", "ready\n0\n1\n0\n0\n3\n0\n", true},
		{"refused inspection", "start\nquiesce\ncheck-owner\nstatus\nquit\n", "ready\n0\n0\n1\n3\n", true},
		{"disconnect", "start\nstatus\n", "ready\n0\n0\n", false},
		{"running quit", "start\nquit\n", "ready\n0\n", false},
		{"partial", "sta", "ready\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkg := t.TempDir()
			if err := os.Mkdir(filepath.Join(pkg, "bin"), 0700); err != nil {
				t.Fatal(err)
			}
			script, err := os.ReadFile("../Happy.sh")
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(filepath.Join(pkg, "Happy-local-actor.sh"), script, 0755); err != nil {
				t.Fatal(err)
			}
			testExe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			helper := "#!/bin/sh\nexport HAPPY_QDK_BRIDGE_FIXTURE=yes\nexec \"" + testExe + "\" -test.run='^TestQDKFixtureBridgeClient$' -- \"$@\"\n"
			if tc.name == "unknown before start" {
				helper = strings.Replace(helper, "#!/bin/sh\n", "#!/bin/sh\n[ \"$7\" != status ] || exit 1\n", 1)
			}
			if err = os.WriteFile(filepath.Join(pkg, "bin", "happy-qnap-owned-start"), []byte(helper), 0755); err != nil {
				t.Fatal(err)
			}
			pins := filepath.Join(pkg, "pins")
			if err := os.Mkdir(pins, 0700); err != nil {
				t.Fatal(err)
			}
			actor, reviewFile := filepath.Join(pins, "actor.json"), filepath.Join(pins, "review.json")
			p := plan{Format: reviewFormat, Identity: review{UID: uid, GID: gid}}
			p.Identity.Roots[0].Path = pkg
			reviewPin := actorFixture(t, reviewFile, p)
			actorPin := actorFixture(t, actor, approvedPackageActor{Format: packageActorFormat, UID: uid, GID: gid, ReviewSHA: reviewPin})
			approved := []string{actor, actorPin, reviewFile, reviewPin}
			w := retainedQNAPWorker{knownStopped: true, authorize: func() error { return checkSupervisorActor(approved, p) }}
			var output bytes.Buffer
			var child *exec.Cmd
			input, caller, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer input.Close()
			if _, err := caller.WriteString(tc.in); err != nil {
				t.Fatal(err)
			}
			if err := caller.Close(); err != nil {
				t.Fatal(err)
			}
			err = launchQDKActorSession(approved, pkg, input, &output, &w, func() (*exec.Cmd, func(), error) {
				if child != nil {
					t.Error("unexpected second child preparation")
				}
				child = exec.Command("/bin/sleep", "15")
				return child, func() {}, nil
			})
			if (err == nil) != tc.clean || output.String() != tc.out {
				t.Fatalf("session clean=%t output=%q err=%v", tc.clean, output.String(), err)
			}
			noStart := tc.name == "partial" || tc.name == "unknown before start"
			if !noStart && (child == nil || child.ProcessState == nil) {
				t.Fatal("actual retained child not reaped")
			}
			if noStart && child != nil {
				t.Fatal("unconfirmed operation started child")
			}
		})
	}
}

func TestQDKLauncherMaintenance(t *testing.T) {
	if qdkAction("backup-begin") || qdkAction("backup-end") || qdkAction("quiesce") || qdkAction("check-owner") {
		t.Fatal("compound actions must not be accepted on the control wire")
	}
	for _, tc := range []struct {
		action, receipt, trace string
		results                []int
		failed                 bool
		want                   int
	}{
		{"check-owner", ownerPreconditionReceipt, "status inspect status", []int{3, 3}, false, 0},
		{"check-owner", ownerPreconditionReceipt, "status", []int{0}, false, 1},
		{"check-owner", ownerPreconditionReceipt, "status", []int{1}, false, 1},
		{"check-owner", ownerPreconditionReceipt, "status inspect status", []int{3, 0}, false, 1},
		{"check-owner", ownerPreconditionReceipt, "status inspect status", []int{3, 1}, false, 1},
		{"check-owner", ownerPreconditionReceipt, "status inspect", []int{3}, true, 1},
		{"check-owner", ownerPreconditionReceipt + "\n", "status inspect", []int{3}, false, 1},
		{"check-owner", "", "status inspect", []int{3}, false, 1},
		{"quiesce", "", "status stop status", []int{0, 0, 3}, false, 0},
		{"quiesce", "", "status status", []int{3, 3}, false, 0},
		{"quiesce", "", "status", []int{1}, false, 1},
		{"quiesce", "", "status stop", []int{0, 1}, false, 1},
		{"quiesce", "", "status stop status", []int{0, 0, 0}, false, 1},
		{"quiesce", "", "status stop status", []int{0, 0, 1}, false, 1},
	} {
		t.Run(tc.action, func(t *testing.T) {
			var calls []string
			next := 0
			call := func(action string) int {
				calls = append(calls, action)
				if next >= len(tc.results) {
					t.Fatal("unexpected retry")
				}
				next++
				return tc.results[next-1]
			}
			inspect := func(out io.Writer) error {
				calls = append(calls, "inspect")
				_, err := io.WriteString(out, tc.receipt)
				if tc.failed {
					return errors.New("refused")
				}
				return err
			}
			got := qdkLauncherMaintenance(tc.action, call, inspect)
			trace := strings.Join(calls, " ")
			if got != tc.want || trace != tc.trace || next != len(tc.results) {
				t.Fatalf("result=%d trace=%q want %d %q", got, trace, tc.want, tc.trace)
			}
		})
	}
}
