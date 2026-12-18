//go:build linux

package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestQNAPLocalWorkerBindsReviewedFilesRoot(t *testing.T) {
	// The child only echoes its exact argv, without opening any role path.
	fixture := filepath.Join(t.TempDir(), "echo-argv")
	if err := os.WriteFile(fixture, []byte("#!/bin/sh\nprintf '%s\\000' \"$@\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	image, err := os.Open(fixture)
	if err != nil {
		t.Fatal(err)
	}
	defer image.Close()
	var p plan
	p.Identity.Roots[0].Path = "/private/package"
	p.Identity.Roots[1].Path = "/private/app data"
	t.Setenv("HAPPY_MEDIA_ROOT", "/unreviewed")
	for _, files := range []string{"/private/approved files=one", "/private/review two"} {
		p.Identity.Roots[2].Path = files
		cmd := qnapWorkerCommand(p, image)
		if cmd.Path != "/proc/self/fd/3" || len(cmd.ExtraFiles) != 1 || cmd.ExtraFiles[0] != image {
			t.Fatal("worker did not retain the selected descriptor")
		}
		got, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		want := []string{
			"-data", "/private/app data", "-listen", "127.0.0.1:16666",
			"-password-policy", "/private/app data/password-policy.json",
			"-management-origin", "https://127.0.0.1:16666",
			"-management-tls-input", "/private/app data/management-tls.json", "-management-trust-ca",
			"--require-enrolled-media-root=" + files,
		}
		if string(got) != strings.Join(want, "\x00")+"\x00" {
			t.Fatalf("wrong split-storage worker arguments: %q", got)
		}
	}
}

func TestQNAPLocalSupervisorRunsOwnChildThroughSamePinnedActor(t *testing.T) {
	uid, gid := os.Geteuid(), os.Getegid()
	if liveCustody(uid, gid) != nil {
		t.Skip("ordinary nonroot process under kernel no_new_privs required")
	}
	root := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	actor, reviewFile := filepath.Join(root, "actor.json"), filepath.Join(root, "review.json")
	want := plan{Format: reviewFormat, Identity: review{UID: uid, GID: gid}}
	reviewPin := actorFixture(t, reviewFile, want)
	actorPin := actorFixture(t, actor, approvedPackageActor{Format: packageActorFormat, UID: uid, GID: gid, ReviewSHA: reviewPin})
	paths := []string{actor, actorPin, reviewFile, reviewPin}
	got, err := selectSupervisorPlan(paths, func(p plan) error {
		if p != want {
			t.Fatal("owner preflight ran on different review")
		}
		return nil
	})
	if err != nil || got != want {
		t.Fatalf("explicit actor review: %+v %v", got, err)
	}
	var out bytes.Buffer
	var child *exec.Cmd
	c := retainedQNAPWorker{knownStopped: true, authorize: func() error {
		return checkSupervisorActor(paths, want)
	}}
	makeOwnChild := func() (*exec.Cmd, func(), error) {
		if child != nil {
			t.Fatal("worker launched twice")
		}
		child = exec.Command("/bin/sleep", "15")
		return child, func() {}, nil
	}
	if err := supervisorProtocol(strings.NewReader("start\nstatus\nstop\nstatus\nquit\n"), &out, &c, makeOwnChild, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if out.String() != "ready\n0\n0\n0\n3\n" || child == nil || child.ProcessState == nil {
		t.Fatalf("unexpected actual lifecycle: %q", out.String())
	}
	paths[1] = strings.Repeat("0", 64)
	if err := checkSupervisorActor(paths, want); err == nil {
		t.Fatal("rebound actor accepted")
	}
}

func TestQNAPLocalSupervisorUnknownStaysUnknownAndRetainsSlot(t *testing.T) {
	dir, err := openDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	slot, err := claimSupervisorSlot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer slot.Close()
	if other, err := claimSupervisorSlot(dir); err == nil {
		other.Close()
		t.Fatal("second claim treated retained marker as an empty slot")
	}
	stopped := retainedQNAPWorker{authorize: func() error { return nil }}
	var out bytes.Buffer
	noLaunch := func() (*exec.Cmd, func(), error) {
		return nil, nil, errors.New("test refused wrong review")
	}
	if err := supervisorProtocol(strings.NewReader("status\nquit\n"), &out, &stopped, noLaunch, func() error { return nil }); err == nil || out.String() != "ready\n1\n" {
		t.Fatalf("unknown worker was reported stopped: %v %q", err, out.String())
	}
	if err := releaseSupervisorSlot(dir, slot, &stopped); err == nil {
		t.Fatal("unknown worker released exclusive marker")
	}
	stopped.knownStopped = true
	if err := releaseSupervisorSlot(dir, slot, &stopped); err != nil {
		t.Fatal(err)
	}
	other, err := claimSupervisorSlot(dir)
	if err != nil {
		t.Fatal("confirmed stopped did not release owned marker")
	}
	other.Close()
}

func TestQNAPLocalSupervisorRejectsUnframedOrUnadmittedStart(t *testing.T) {
	if err := run([]string{"--supervise-local-as"}); err == nil {
		t.Fatal("local supervisor without separately pinned approvals ran")
	}
	worker := retainedQNAPWorker{knownStopped: true, authorize: func() error { return nil }}
	for _, raw := range []string{"start", "start\r\nquit\n", strings.Repeat("a", 80)} {
		var out bytes.Buffer
		err := supervisorProtocol(strings.NewReader(raw), &out, &worker, func() (*exec.Cmd, func(), error) {
			t.Fatalf("invalid framing reached worker: %q", raw)
			return nil, nil, os.ErrInvalid
		}, func() error { return nil })
		if raw == "start\r\nquit\n" {
			if err != nil || out.String() != "ready\n1\n" {
				t.Fatalf("invalid command incorrectly accepted: %v %q", err, out.String())
			}
		} else if err == nil {
			t.Fatalf("incomplete or oversized frame accepted: %q", raw)
		}
	}
}
