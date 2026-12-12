//go:build linux

package main

import (
	"bufio"
	"context"
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestQNAPOwnedWorkerChild(t *testing.T) {
	if os.Getenv("HAPPY_QNAP_OWNED_CHILD_FIXTURE") != "1" {
		return
	}
	term := make(chan os.Signal, 1)
	signal.Notify(term, syscall.SIGTERM)
	os.Stdout.WriteString("ready\n")
	<-term
	os.Exit(0)
}

func TestQNAPLifecycleOnlyARegisteredOwnedChildCanBeObservedOrStopped(t *testing.T) {
	if os.Geteuid() == 0 || os.Getegid() == 0 {
		t.Skip("ordinary package actor required")
	}
	if err := probeQNAPWorkerKernel(); err != nil {
		t.Skipf("owned pidfd operations unavailable: %v", err)
	}
	admitted := true
	c := retainedQNAPWorker{knownStopped: true, authorize: func() error {
		if !admitted {
			return errors.New("actor changed")
		}
		return nil
	}}
	if got, err := c.status(); err != nil || got != qnapWorkerStopped {
		t.Fatalf("reviewed fresh slot: %v %v", got, err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestQNAPOwnedWorkerChild$")
	cmd.Env = []string{"HAPPY_QNAP_OWNED_CHILD_FIXTURE=1"}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if got := c.dispatch(ctx, []string{"start"}, func() (*exec.Cmd, error) { return cmd, nil }); got != 0 {
		t.Fatalf("owned start dispatch refused: %d", got)
	}
	t.Cleanup(func() {
		admitted = true
		cleanup, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = c.stop(cleanup)
	})
	ready := make(chan string, 1)
	go func() {
		s, _ := bufio.NewReader(out).ReadString('\n')
		ready <- s
	}()
	select {
	case s := <-ready:
		if s != "ready\n" {
			t.Fatalf("ordinary child not ready: %q", s)
		}
	case <-ctx.Done():
		t.Fatal("owned child startup deadline passed")
	}
	if got, err := c.status(); err != nil || got != qnapWorkerRunning {
		t.Fatalf("active retained child: %v %v", got, err)
	}
	if err := c.start(exec.Command("/bin/false")); err == nil {
		t.Fatal("second start with an already owned child")
	}
	admitted = false
	if err := c.stop(ctx); err == nil {
		t.Fatal("refused actor reached child mutation")
	}
	if got, _ := c.status(); got != qnapWorkerUnknown {
		t.Fatal("unapproved actor got positive status")
	}
	admitted = true
	if got := c.dispatch(ctx, []string{"stop"}, nil); got != 0 {
		t.Fatalf("owned stop dispatch refused: %d", got)
	}
	if got, err := c.status(); err != nil || got != qnapWorkerStopped || cmd.ProcessState == nil || !cmd.ProcessState.Success() {
		t.Fatalf("confirmed child exit is not observed: %v %v", got, err)
	}
	var lost retainedQNAPWorker
	lost.authorize = c.authorize
	if got, _ := lost.status(); got != qnapWorkerUnknown || lost.start(exec.Command("/bin/false")) == nil {
		t.Fatal("lost supervisor custody treated as fresh stopped slot")
	}
}

func TestQNAPLifecycleRefusalKeepsStartAttemptUnexecuted(t *testing.T) {
	reject := func() error { return errors.New("review rejected") }
	c := retainedQNAPWorker{knownStopped: true, authorize: reject}
	cmd := exec.Command("/bin/false")
	if c.start(cmd) == nil || cmd.Process != nil {
		t.Fatal("unauthorized command executed")
	}
	if got, _ := c.status(); got != qnapWorkerUnknown {
		t.Fatal("unauthorized status was reported as a terminal state")
	}
}

func TestQNAPLifecycleTimedOutStopNeverDoublesTheSignal(t *testing.T) {
	wait := make(chan struct{})
	fd, err := unix.Eventfd(0, unix.EFD_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	calls := 0
	c := retainedQNAPWorker{authorize: func() error { return nil },
		child: &qnapChild{pidfd: fd, done: wait},
		signalChild: func(seen int) error {
			if seen != fd {
				t.Fatal("bad process descriptor")
			}
			calls++
			return nil
		}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if c.stop(ctx) == nil || calls != 0 {
		t.Fatal("expired operation sent a signal")
	}
	for i := 0; i < 2; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
		err := c.stop(ctx)
		cancel()
		if err == nil {
			t.Fatal("unknown stop was reported as complete")
		}
	}
	if calls != 1 {
		t.Fatalf("retained stop attempt was replayed: %d", calls)
	}
}

func TestQNAPLifecycleDispatchRequiresAConfirmedStopBeforeRestart(t *testing.T) {
	c := retainedQNAPWorker{authorize: func() error { return nil }}
	prepare := func() (*exec.Cmd, error) {
		t.Fatal("unknown worker slot reached start preparation")
		return nil, os.ErrInvalid
	}
	ctx := context.Background()
	for _, action := range []string{"start", "restart", "stop", "remove", "unknown"} {
		if result := c.dispatch(ctx, []string{action}, prepare); result != 1 {
			t.Fatalf("unsettled %s incorrectly reported success: %d", action, result)
		}
	}
	if result := c.dispatch(ctx, []string{"status"}, prepare); result != 1 {
		t.Fatalf("status without current authority: %d", result)
	}
	if result := c.dispatch(ctx, []string{"start", "extra"}, prepare); result != 1 {
		t.Fatalf("accepted extra lifecycle argument: %d", result)
	}
	c.knownStopped = true
	if result := c.dispatch(ctx, []string{"remove"}, prepare); result != 0 {
		t.Fatalf("confirmed stopped process cannot settle removal preparation: %d", result)
	}
	if result := c.dispatch(ctx, []string{"status"}, prepare); result != 3 {
		t.Fatalf("confirmed stopped must remain observable: %d", result)
	}
}
