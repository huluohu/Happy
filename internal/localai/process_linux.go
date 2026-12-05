//go:build linux && amd64

package localai

import (
	"context"
	"golang.org/x/sys/unix"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"
)

func (r *Runner) invoke(ctx context.Context, prompt string) ([]byte, error) {
	run, cancel := context.WithCancel(ctx)
	defer cancel()
	rd, wr, e := os.Pipe()
	if e != nil {
		return nil, ErrUnavailable
	}
	defer rd.Close()
	defer wr.Close()
	args := []string{"--offline", "-m", "/proc/self/fd/4", "-f", "/proc/self/fd/5", "-t", "2", "-tb", "2", "-c", "1024", "-n", strconv.Itoa(r.Descriptor().MaxGeneratedTokens), "-no-cnv", "--no-context-shift", "--no-display-prompt", "--simple-io", "--temp", "0"}
	cmd := exec.CommandContext(run, "/proc/self/fd/3", args...)
	cmd.Env = []string{"LANG=C.UTF-8", "LC_ALL=C.UTF-8", "OMP_NUM_THREADS=2"}
	cmd.Dir = "/"
	cmd.ExtraFiles = []*os.File{r.engine.sealed, r.model.sealed, rd}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return os.ErrProcessDone
		}
		return cmd.Process.Signal(syscall.SIGTERM)
	}
	cmd.WaitDelay = 500 * time.Millisecond
	out, errout := &boundedOutput{cancel: cancel}, &boundedOutput{cancel: cancel}
	cmd.Stdout = out
	cmd.Stderr = errout
	if cmd.Start() != nil {
		return nil, ErrUnavailable
	}
	rd.Close()
	written := make(chan error, 1)
	go func() {
		_, e := wr.WriteString("<|im_start|>system\nYou are a helpful assistant. Return plain text only.<|im_end|>\n<|im_start|>user\n" + prompt + "<|im_end|>\n<|im_start|>assistant\n")
		wr.Close()
		written <- e
	}()
	// Do not reap until the group has been cleaned. WNOWAIT retains PID identity.
	var info unix.Siginfo
	for {
		e = unix.Waitid(unix.P_PID, cmd.Process.Pid, &info, unix.WEXITED|unix.WNOWAIT, nil)
		if e != unix.EINTR {
			break
		}
	}
	if e == nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	} else {
		_ = cmd.Process.Kill()
	}
	waitErr := cmd.Wait()
	wr.Close()
	writeErr := <-written
	defer clear(errout.buf.Bytes())
	if out.exceeded || errout.exceeded {
		clear(out.buf.Bytes())
		return nil, ErrOutputLimit
	}
	if ctx.Err() != nil {
		clear(out.buf.Bytes())
		return nil, safeContext(ctx, ErrCancelled)
	}
	if e != nil || waitErr != nil || writeErr != nil {
		clear(out.buf.Bytes())
		return nil, ErrInference
	}
	return out.buf.Bytes(), nil
}
