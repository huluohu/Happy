//go:build linux

package main

import (
	"bufio"
	"context"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A subprocess is needed to exercise the actual socket-creator PID check.
// Only this test replaces the mounted owner plan with an ordinary sleep child.
func TestQDKManagerFixtureProcess(t *testing.T) {
	if os.Getenv("HAPPY_QDK_MANAGER_FIXTURE") != "yes" {
		return
	}
	ch, err := openQDKManagerChannel()
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	w := retainedQNAPWorker{knownStopped: true, authorize: func() error {
		return liveCustody(os.Geteuid(), os.Getegid())
	}}
	var children []*exec.Cmd
	err = serveQDKManager(ch, strings.Repeat("a", 64), strings.Repeat("b", 64), os.Stdout, &w,
		func() (*exec.Cmd, func(), error) {
			child := exec.Command("/bin/sleep", "15")
			children = append(children, child)
			return child, func() {}, nil
		}, func() error { return nil })
	if err != nil {
		_ = w.stop(context.Background())
		t.Fatal(err)
	}
	if len(children) != 2 || children[0].ProcessState == nil || children[1].ProcessState == nil {
		t.Fatal("both real workers must be reaped")
	}
}

func TestQDKManagerInheritedCallbacks(t *testing.T) {
	uid, gid := os.Geteuid(), os.Getegid()
	if liveCustody(uid, gid) != nil || probeQNAPWorkerKernel() != nil {
		t.Skip("requires ordinary guarded Linux actor with pidfd support")
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	server := os.NewFile(uintptr(pair[0]), "qdk-manager")
	defer server.Close()
	client, err := openQDKChannel(pair[1], uid, gid)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if managerSocket(pair[0]) {
		t.Fatal("self-created descriptor is not an inherited manager channel")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestQDKManagerFixtureProcess$")
	cmd.Env = []string{"HAPPY_QDK_MANAGER_FIXTURE=yes"}
	cmd.ExtraFiles = []*os.File{server}
	cmd.Stderr = os.Stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	server.Close()
	reader := bufio.NewReader(stdout)
	if ready, err := reader.ReadString('\n'); err != nil || ready != "ready\n" {
		t.Fatalf("manager not ready: %q %v", ready, err)
	}
	actor, owner := strings.Repeat("a", 64), strings.Repeat("b", 64)
	if client.call("start", owner, actor) != 1 {
		t.Fatal("reversed approvals accepted")
	}
	for _, step := range []struct {
		action string
		want   int
	}{{"status", 3}, {"start", 0}, {"status", 0}, {"quit", 1}, {"restart", 0},
		{"status", 0}, {"stop", 0}, {"status", 3}, {"remove", 0}, {"quit", 0}} {
		if got := client.call(step.action, actor, owner); got != step.want {
			t.Fatalf("%s: got %d, want %d", step.action, got, step.want)
		}
	}
	out, _ := io.ReadAll(reader)
	if err := cmd.Wait(); err != nil {
		t.Fatalf("manager did not confirm complete release: %s %v", out, err)
	}
}
