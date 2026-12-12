//go:build linux

package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestQDKFixtureBridgeClient(t *testing.T) {
	if os.Getenv("HAPPY_QDK_BRIDGE_FIXTURE") != "yes" {
		return
	}
	args := os.Args
	for i, a := range args {
		if a == "--" && len(args[i+1:]) == 7 {
			args = args[i+1:]
			break
		}
	}
	if len(args) != 7 || args[0] != "--qdk-action-as" {
		os.Exit(1)
	}
	p, err := selectSupervisorPlan(args[2:6], func(plan) error { return nil })
	if err != nil || args[1] != p.Identity.Roots[0].Path {
		os.Exit(1)
	}
	ch, err := openQDKChannel(3, p.Identity.UID, p.Identity.GID)
	if err != nil {
		os.Exit(1)
	}
	defer ch.Close()
	os.Exit(ch.call(args[6], args[3], args[5]))
}

func TestQDKBridgeIndependentHappyHooksShareOneOwnedWorker(t *testing.T) {
	uid, gid := os.Geteuid(), os.Getegid()
	if liveCustody(uid, gid) != nil || probeQNAPWorkerKernel() != nil {
		t.Skip("Linux package actor and pidfd required")
	}
	r := t.TempDir()
	pkg := filepath.Join(r, "package")
	pins := filepath.Join(r, "pins")
	for _, name := range []string{pkg, pins, filepath.Join(pkg, "bin"), filepath.Join(r, "init.d")} {
		if err := os.Mkdir(name, 0700); err != nil {
			t.Fatal(err)
		}
	}
	hook := filepath.Join(pkg, "Happy.sh")
	script, err := os.ReadFile("../Happy.sh")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(hook, script, 0755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(r, "init.d", "Happy.sh")
	if err = os.Symlink(hook, link); err != nil {
		t.Fatal(err)
	}
	testExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	helper := fmt.Sprintf("#!/bin/sh\nexec %q -test.run='^TestQDKFixtureBridgeClient$' -- \"$@\"\n", testExe)
	if err = os.WriteFile(filepath.Join(pkg, "bin", "happy-qnap-owned-start"), []byte(helper), 0755); err != nil {
		t.Fatal(err)
	}
	actor, reviewFile := filepath.Join(pins, "actor.json"), filepath.Join(pins, "review.json")
	p := plan{Format: reviewFormat, Identity: review{UID: uid, GID: gid}}
	p.Identity.Roots[0].Path = pkg
	reviewPin := actorFixture(t, reviewFile, p)
	actorPin := actorFixture(t, actor, approvedPackageActor{Format: packageActorFormat, UID: uid, GID: gid, ReviewSHA: reviewPin})
	approved := []string{actor, actorPin, reviewFile, reviewPin}
	socket, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	client := os.NewFile(uintptr(socket[1]), "qdk-client")
	defer client.Close()
	worker := retainedQNAPWorker{knownStopped: true, authorize: func() error { return checkSupervisorActor(approved, p) }}
	server, err := openQDKChannel(socket[0], uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	var child *exec.Cmd
	done := make(chan error, 1)
	go func() {
		for range 4 {
			if err := server.serveOne(&worker, actorPin, reviewPin, func() (*exec.Cmd, func(), error) {
				child = exec.Command("/bin/sleep", "15")
				return child, func() {}, nil
			}); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	for i, op := range []string{"start", "status", "stop", "status"} {
		cmd := exec.Command(link, op)
		cmd.Env = []string{"PATH=/bin:/usr/bin", "HAPPY_QDK_BRIDGE_FIXTURE=yes",
			"HAPPY_QDK_ACTOR_FILE=" + actor, "HAPPY_QDK_ACTOR_SHA256=" + actorPin,
			"HAPPY_QDK_OWNER_REVIEW=" + reviewFile, "HAPPY_QDK_OWNER_REVIEW_SHA256=" + reviewPin}
		cmd.ExtraFiles = []*os.File{client}
		err := cmd.Run()
		if i == 3 {
			if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 3 {
				t.Fatalf("stopped QDK status not observed: %v", err)
			}
		} else if err != nil {
			t.Fatalf("actual independent QDK %s callback: %v", op, err)
		}
	}
	if err := <-done; err != nil || child == nil || child.ProcessState == nil {
		t.Fatalf("exact regular fixture child did not get reaped: %v", err)
	}
	if s := strconv.Itoa(os.Geteuid()); s == "0" {
		t.Fatal("not a package actor")
	}
	unconfigured := exec.Command(link, "start")
	unconfigured.Env = []string{"PATH=/bin:/usr/bin"}
	unconfigured.Stdout = io.Discard
	if out, err := unconfigured.CombinedOutput(); err == nil || strings.Contains(string(out), "ready") {
		t.Fatal("unknown callback bypassed pin requirement")
	}
}

func TestQDKBridgeRefusesSubstitutedReceiptAndOrdinaryDescriptor(t *testing.T) {
	uid, gid := os.Geteuid(), os.Getegid()
	if uid <= 0 || gid <= 0 {
		t.Skip("ordinary nonroot actor required")
	}
	f, err := os.CreateTemp(t.TempDir(), "not-a-socket-")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if c, err := openQDKChannel(int(f.Fd()), uid, gid); err == nil {
		c.Close()
		t.Fatal("ordinary descriptor adopted as control channel")
	}

	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := openQDKChannel(pair[0], uid+1, gid); err == nil {
		c.Close()
		t.Fatal("different actor selected a channel")
	}
	server, err := openQDKChannel(pair[0], uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client, err := openQDKChannel(pair[1], uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	done := make(chan error, 1)
	go func() {
		_, err := server.receive(5000)
		if err == nil {
			err = server.send(qdkBridgeFormat + " " + strings.Repeat("o", 32) + " 0")
		}
		done <- err
	}()
	if status := client.call("status", strings.Repeat("a", 64), strings.Repeat("b", 64)); status != 1 {
		t.Fatal("receipt from another request was accepted")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
