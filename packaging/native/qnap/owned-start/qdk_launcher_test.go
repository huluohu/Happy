//go:build linux

package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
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
				child = exec.Command("/bin/sleep", "15")
				return child, func() {}, nil
			})
			if (err == nil) != tc.clean || output.String() != tc.out {
				t.Fatalf("session clean=%t output=%q err=%v", tc.clean, output.String(), err)
			}
			if tc.name != "partial" && (child == nil || child.ProcessState == nil) {
				t.Fatal("actual retained child not reaped")
			}
			if tc.name == "partial" && child != nil {
				t.Fatal("truncated operation started child")
			}
		})
	}
}
