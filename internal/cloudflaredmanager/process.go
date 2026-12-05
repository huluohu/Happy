package cloudflaredmanager

import (
	"context"
	"os/exec"
	"sync/atomic"
	"time"
)

// managedProcess is an internal joined native-process primitive. It is not a
// public run API: the future component adapter must build a fixed official
// command after durable authority/journal admission, never user-provided args.
// A live connector is not started by any current exported API.
type managedProcess struct {
	cancel context.CancelFunc
	done   chan struct{}
	result processStatus // published by closing done
}
type processStatus struct {
	Exited bool
	Code   string
}

// processOutput counts and discards, never retaining child output. A shared
// stdout/stderr budget cancels the child rather than allowing an output flood
// to silently consume unbounded CPU. No raw child error/output enters a receipt.
type processOutput struct {
	size     atomic.Int64
	exceeded atomic.Bool
	cancel   context.CancelFunc
}

func (o *processOutput) Write(p []byte) (int, error) {
	if o.size.Add(int64(len(p))) > 1<<20 {
		o.exceeded.Store(true)
		o.cancel()
	}
	return len(p), nil
}

func startManaged(ctx context.Context, makeCommand func(context.Context) *exec.Cmd) (*managedProcess, error) {
	if ctx == nil || ctx.Err() != nil || makeCommand == nil {
		return nil, ErrInvalid
	}
	run, cancel := context.WithCancel(ctx)
	cmd := makeCommand(run)
	if cmd == nil || run.Err() != nil {
		cancel()
		return nil, ErrInvalid
	}
	if prepareProcess(cmd) != nil {
		cancel()
		return nil, ErrUnavailable
	}
	cmd.WaitDelay = 500 * time.Millisecond
	output := &processOutput{cancel: cancel}
	cmd.Stdout = output
	cmd.Stderr = output
	if e := cmd.Start(); e != nil {
		cancel()
		return nil, ErrUnavailable
	}
	p := &managedProcess{cancel: cancel, done: make(chan struct{})}
	go func() {
		e := joinCommand(cmd)
		code := "exited"
		switch {
		case output.exceeded.Load():
			code = "output_limit"
		case run.Err() != nil:
			code = "stopped"
		case e != nil:
			code = "process_failed"
		}
		p.result = processStatus{Exited: true, Code: code}
		cancel()
		close(p.done)
	}()
	return p, nil
}
func (p *managedProcess) Status() processStatus {
	select {
	case <-p.done:
		return p.result
	default:
		return processStatus{Code: "running"}
	}
}
func (p *managedProcess) Stop(ctx context.Context) error {
	if ctx == nil {
		return ErrInvalid
	}
	p.cancel()
	select {
	case <-p.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// joinCommand never sends a numeric group signal after reaping: observe exit,
// terminate descendants while the group leader identity is still reserved,
// then reap the direct child and join its I/O workers. Context cancellation
// still gets Cmd.WaitDelay's bounded direct-process kill from os/exec.watchCtx.
func joinCommand(cmd *exec.Cmd) error {
	observed := awaitProcessExit(cmd)
	if observed == nil {
		killProcessGroup(cmd)
	} else if cmd.Process != nil {
		cmd.Process.Kill()
	}
	e := cmd.Wait()
	if observed != nil {
		return ErrUnavailable
	}
	return e
}
