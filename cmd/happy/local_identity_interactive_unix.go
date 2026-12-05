//go:build darwin || linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"golang.org/x/sys/unix"
	"happy.local/happy/internal/core"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
	"unicode/utf8"
)

// The local action only collects an initial credential; it never grants recovery
// authority. Signals that would abandon or suspend a hidden terminal cancel it.
func runLocalInteractive(parent context.Context, directory, policyPath string, output io.Writer, terminal *os.File) error {
	ctx, stop := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT, syscall.SIGTSTP)
	defer stop()
	if ctx.Err() != nil {
		return errors.New("local_confirmation_cancelled")
	}
	if _, err := interactiveTermios(int(terminal.Fd())); err != nil {
		return errors.New("local_terminal_required")
	}
	policy, err := core.LoadLocalIdentityPolicy(policyPath)
	if err != nil {
		return err
	}
	c, err := core.OpenLocalIdentity(filepath.Join(directory, "state.json"), policy)
	if err != nil {
		return err
	}
	defer c.Close()
	deadline := time.Now().Add(3 * time.Minute)
	var values [4][]byte
	defer func() {
		for _, v := range values {
			clear(v)
		}
	}()
	prompts := []string{"Username: ", "Display name: ", "New password (hidden): ", "Confirm password (hidden): "}
	limits := []int{48, 320, 1024, 1024}
	for i := range values {
		values[i], err = readInteractiveLine(ctx, terminal, prompts[i], limits[i], i >= 2, deadline)
		if err != nil {
			return err
		}
	}
	if string(values[2]) != string(values[3]) {
		return errors.New("local_input_invalid")
	}
	if ctx.Err() != nil {
		return errors.New("local_confirmation_cancelled")
	}
	plan, err := c.Preview(core.LocalIdentityDraft{Operation: "initialize", Username: string(values[0]), DisplayName: string(values[1])}, string(values[2]))
	// Go-managed temporary strings are not a physical erasure guarantee.
	for _, v := range values {
		clear(v)
	}
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(output)
	if err = encoder.Encode(struct {
		Plan core.LocalIdentityPlan `json:"plan"`
	}{plan}); err != nil {
		return errors.New("local_review_output_failed")
	}
	if ctx.Err() != nil || !confirmLocalTerminal(ctx, terminal, plan) || ctx.Err() != nil {
		c.Cancel(plan.ID)
		return errors.New("local_confirmation_cancelled")
	}
	job, err := c.Execute(plan.ID, true)
	if job.ID != "" {
		if e := encoder.Encode(struct {
			Job core.Job `json:"job"`
		}{job}); e != nil {
			return errors.New("outcome_unknown")
		}
	}
	return err
}

func readInteractiveLine(ctx context.Context, terminal *os.File, prompt string, limit int, hidden bool, deadline time.Time) (line []byte, err error) {
	fd := int(terminal.Fd())
	original, e := interactiveTermios(fd)
	if e != nil {
		return nil, errors.New("local_terminal_required")
	}
	flags, e := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	if e != nil {
		return nil, errors.New("local_terminal_required")
	}
	desired := *original
	if hidden {
		desired.Lflag &^= unix.ECHO | unix.ECHONL
	}
	// Flush pretyped input before each prompt. Restoration flushes excess data on
	// every path so unconsumed passwords cannot become a confirmation or shell input.
	defer func() {
		if e := setInteractiveTermios(fd, original); e != nil {
			err = errors.New("local_terminal_restore_failed")
		}
		if _, e := unix.FcntlInt(uintptr(fd), unix.F_SETFL, flags); e != nil {
			err = errors.New("local_terminal_restore_failed")
		}
		if err != nil {
			clear(line)
			line = nil
		}
	}()
	if _, e := unix.FcntlInt(uintptr(fd), unix.F_SETFL, flags|unix.O_NONBLOCK); e != nil {
		return nil, errors.New("local_terminal_required")
	}
	if setInteractiveTermios(fd, &desired) != nil {
		return nil, errors.New("local_terminal_required")
	}
	if e = writeInteractiveText(ctx, fd, prompt, deadline); e != nil {
		return nil, e
	}
	line = make([]byte, 0, limit)
	var b [1]byte
	defer clear(b[:])
	for ctx.Err() == nil && time.Now().Before(deadline) {
		var ready unix.FdSet
		if fd < 0 || fd >= len(ready.Bits)*unix.NFDBITS {
			return line, errors.New("local_terminal_required")
		}
		ready.Set(fd)
		wait := min(250*time.Millisecond, time.Until(deadline))
		if wait <= 0 {
			break
		}
		timeout := unix.NsecToTimeval(wait.Nanoseconds())
		n, e := unix.Select(fd+1, &ready, nil, nil, &timeout)
		if e == unix.EINTR {
			continue
		}
		if e != nil {
			return line, errors.New("local_terminal_required")
		}
		if n == 0 {
			continue
		}
		n, e = unix.Read(fd, b[:])
		if e == unix.EINTR || e == unix.EAGAIN {
			continue
		}
		if e != nil || n == 0 {
			return line, errors.New("local_confirmation_cancelled")
		}
		if b[0] == '\n' {
			if !utf8.Valid(line) {
				return line, errors.New("local_input_invalid")
			}
			if hidden {
				if e = writeInteractiveText(ctx, fd, "\n", deadline); e != nil {
					return line, e
				}
			}
			return line, nil
		}
		if len(line) >= limit {
			return line, errors.New("local_input_invalid")
		}
		line = append(line, b[0])
	}
	return line, errors.New("local_confirmation_cancelled")
}

// fd is temporarily nonblocking. Do not use os.File.Write here: the file's
// poller may retry internally without this operation's context/deadline.
func writeInteractiveText(ctx context.Context, fd int, text string, deadline time.Time) error {
	b := []byte(text)
	for len(b) > 0 {
		if ctx.Err() != nil || !time.Now().Before(deadline) {
			return errors.New("local_confirmation_cancelled")
		}
		n, e := unix.Write(fd, b)
		if n > 0 {
			b = b[n:]
		}
		if e == unix.EINTR {
			continue
		}
		if e != nil && e != unix.EAGAIN {
			return errors.New("local_terminal_required")
		}
		if len(b) == 0 {
			return nil
		}
		if e == nil && n == 0 {
			return errors.New("local_terminal_required")
		}
		var ready unix.FdSet
		if fd < 0 || fd >= len(ready.Bits)*unix.NFDBITS {
			return errors.New("local_terminal_required")
		}
		ready.Set(fd)
		wait := min(250*time.Millisecond, time.Until(deadline))
		if wait <= 0 {
			continue
		}
		timeout := unix.NsecToTimeval(wait.Nanoseconds())
		_, e = unix.Select(fd+1, nil, &ready, nil, &timeout)
		if e != nil && e != unix.EINTR {
			return errors.New("local_terminal_required")
		}
	}
	return nil
}
