//go:build linux

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type qnapWorkerStatus uint8

const (
	qnapWorkerUnknown qnapWorkerStatus = iota
	qnapWorkerRunning
	qnapWorkerStopped
)

type qnapChild struct {
	pidfd    int
	done     chan struct{}
	reaped   bool // Published only by closing done.
	stopping bool
}

// retainedQNAPWorker lives inside one package-owned supervisor, not a pidfile.
// It does not grant manager admission, enrollment, or mount authority. The
// caller must first bind the installed package, an admitted nonroot actor, and
// a private reviewed state generation, and must supply an exact owned command.
// Never set knownStopped on supervisor loss or from an absent process/PID.
type retainedQNAPWorker struct {
	operations       sync.Mutex
	mu               sync.Mutex
	authorize        func() error
	restartPreflight func() error // Set for the direct serial and inherited-manager entries.
	knownStopped     bool
	child            *qnapChild
	signalChild      func(int) error // Private test substitution, never a CLI input.
}

func probeQNAPWorkerKernel() error {
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	// Signal 0 is a permission/kernel capability check, not a mutation.
	return unix.PidfdSendSignal(fd, 0, nil, 0)
}

func (c *retainedQNAPWorker) admitted() error {
	if os.Geteuid() == 0 || os.Getegid() == 0 || c.authorize == nil {
		return errors.New("QNAP package actor has no independent lifecycle admission")
	}
	return c.authorize()
}

func (c *retainedQNAPWorker) refresh() qnapWorkerStatus {
	if c.child == nil {
		if c.knownStopped {
			return qnapWorkerStopped
		}
		return qnapWorkerUnknown
	}
	child := c.child
	select {
	case <-child.done:
		if child.pidfd >= 0 {
			unix.Close(child.pidfd)
		}
		// Absence and a child we were unable to track cannot prove exit.
		c.child, c.knownStopped = nil, child.reaped && child.pidfd >= 0
		if c.knownStopped {
			return qnapWorkerStopped
		}
		return qnapWorkerUnknown
	default:
	}
	if child.pidfd < 0 || child.stopping {
		return qnapWorkerUnknown
	}
	snapshot := []unix.PollFd{{Fd: int32(child.pidfd), Events: unix.POLLIN}}
	n, err := unix.Poll(snapshot, 0)
	if err != nil || n != 0 {
		return qnapWorkerUnknown
	}
	return qnapWorkerRunning
}

// The child is the supervisor's retained PIDFD record, not an OS PID or
// a caller assertion. Compare this observation across a slow preflight.
type qnapWorkerObservation struct {
	state qnapWorkerStatus
	child *qnapChild
}

func (c *retainedQNAPWorker) observeStatus() (qnapWorkerObservation, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.admitted(); err != nil {
		return qnapWorkerObservation{state: qnapWorkerUnknown}, err
	}
	state := c.refresh()
	return qnapWorkerObservation{state: state, child: c.child}, nil
}

func (c *retainedQNAPWorker) status() (qnapWorkerStatus, error) {
	observed, err := c.observeStatus()
	return observed.state, err
}

func (c *retainedQNAPWorker) start(cmd *exec.Cmd) error {
	return c.startPrepared(context.Background(), func() (*exec.Cmd, error) { return cmd, nil })
}

func (c *retainedQNAPWorker) startPrepared(ctx context.Context, prepare func() (*exec.Cmd, error)) error {
	// Keep the credentials checked by the package guard on the forking thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.admitted(); err != nil {
		return err
	}
	if ctx == nil || ctx.Err() != nil || c.refresh() != qnapWorkerStopped || prepare == nil {
		return errors.New("QNAP worker start lacks a fresh slot or exact caller-prepared command")
	}
	if err := probeQNAPWorkerKernel(); err != nil {
		return errors.New("QNAP pidfd lifecycle unavailable")
	}
	cmd, err := prepare()
	if err != nil || ctx.Err() != nil || cmd == nil || !filepath.IsAbs(cmd.Path) || cmd.SysProcAttr != nil ||
		cmd.Process != nil || cmd.Cancel != nil || cmd.WaitDelay != 0 {
		return errors.New("QNAP worker command unavailable or not admissible")
	}
	if err := c.admitted(); err != nil {
		return err
	}
	fd := -1
	// Capture the exact child at clone time. Don't acquire a pidfd by opening a
	// later pathname/PID and don't let a CommandContext cancel via bare PID.
	cmd.SysProcAttr = &syscall.SysProcAttr{PidFD: &fd}
	if err := cmd.Start(); err != nil {
		// Do not infer reusable state from an uncertain failed exec boundary.
		c.knownStopped = false
		return errors.New("QNAP worker start not confirmed")
	}
	child := &qnapChild{pidfd: fd, done: make(chan struct{})}
	c.child, c.knownStopped = child, false
	go func() {
		_ = cmd.Wait()
		child.reaped = cmd.ProcessState != nil
		close(child.done)
	}()
	if c.refresh() != qnapWorkerRunning {
		return errors.New("QNAP child not observed live after start")
	}
	return nil
}

func (c *retainedQNAPWorker) stop(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.admitted(); err != nil {
		return err
	}
	if ctx == nil {
		return errors.New("QNAP stop requires a bounded operation")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.refresh() == qnapWorkerStopped {
		return nil
	}
	child := c.child
	if child == nil || child.pidfd < 0 {
		return errors.New("QNAP stop has no retained worker")
	}
	if !child.stopping {
		// A timed-out callback only waits on retry; never sends a second stop
		// or opens a newly resolved number. Do not signal a process group.
		child.stopping = true
		send := c.signalChild
		if send == nil {
			send = func(fd int) error { return unix.PidfdSendSignal(fd, unix.SIGTERM, nil, 0) }
		}
		if err := send(child.pidfd); err != nil && err != unix.ESRCH {
			return errors.New("QNAP stop submission not confirmed")
		}
	}
	select {
	case <-ctx.Done():
		return errors.New("QNAP worker stop not confirmed")
	case <-child.done:
		if c.refresh() != qnapWorkerStopped {
			return errors.New("QNAP worker exit not confirmed")
		}
		return nil
	}
}

// dispatch is for the retained supervisor, not a stateless QDK invocation.
// QDK calls start, stop, restart and remove; status is a Happy extension.
// Remove only settles the retained worker. No file/directory is removed.
func (c *retainedQNAPWorker) dispatch(ctx context.Context, args []string, prepare func() (*exec.Cmd, error)) int {
	if len(args) != 1 || ctx == nil || ctx.Err() != nil {
		return 1
	}
	c.operations.Lock()
	defer c.operations.Unlock()
	switch args[0] {
	case "status":
		state, err := c.status()
		if err == nil && state == qnapWorkerRunning {
			return 0
		}
		if err == nil && state == qnapWorkerStopped {
			return 3
		}
	case "start":
		if c.startPrepared(ctx, prepare) == nil {
			return 0
		}
	case "stop", "remove":
		if c.stop(ctx) == nil {
			return 0
		}
	case "restart":
		// Direct supervisors do not have the foreground launcher's outer
		// callback guard. Observe the same exact child on both sides of
		// their non-serving preflight, before any signal is possible.
		if c.restartPreflight != nil && !qdkRestartReady(c, c.restartPreflight) {
			return 1
		}
		if c.stop(ctx) == nil && c.startPrepared(ctx, prepare) == nil {
			return 0
		}
	}
	return 1
}
