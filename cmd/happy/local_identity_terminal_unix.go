//go:build darwin || linux

package main

import (
	"context"
	"fmt"
	"happy.local/happy/internal/core"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func openLocalTerminal() (*os.File, error) { return os.OpenFile("/dev/tty", os.O_RDWR, 0) }
func confirmLocalTerminal(ctx context.Context, terminal *os.File, p core.LocalIdentityPlan) bool {
	if _, e := fmt.Fprintln(terminal, "Review the public plan. This local operation invalidates prior account authority and keeps configured services stopped. Type the exact plan ID to confirm; any other line cancels:", p.ID); e != nil {
		return false
	}
	return readLocalTerminalID(ctx, terminal, p.ID, p.Expires)
}

// Shared bounded exact-ID reader; callers own the terminal and policy-specific prompt.
func readLocalTerminalID(ctx context.Context, terminal *os.File, expected string, expires time.Time) bool {
	if expected == "" {
		return false
	}
	value, ok := readLocalTerminalLine(ctx, terminal, expires)
	return ok && value == expected
}

func readLocalTerminalLine(ctx context.Context, terminal *os.File, expires time.Time) (string, bool) {
	var line [129]byte
	used := 0
	for ctx.Err() == nil && time.Now().Before(expires) {
		// Darwin's /dev/tty can report POLLNVAL through poll. Select is
		// scheduled for native controlling-terminal checks on both target OSes.
		fd := int(terminal.Fd())
		var readable unix.FdSet
		if fd < 0 || fd >= len(readable.Bits)*unix.NFDBITS {
			return "", false
		}
		readable.Set(fd)
		wait := min(250*time.Millisecond, time.Until(expires))
		if wait <= 0 {
			return "", false
		}
		timeout := unix.NsecToTimeval(wait.Nanoseconds())
		n, e := unix.Select(fd+1, &readable, nil, nil, &timeout)
		if e == unix.EINTR {
			continue
		}
		if e != nil {
			return "", false
		}
		if n == 0 || !readable.IsSet(fd) {
			continue
		}
		n, e = unix.Read(int(terminal.Fd()), line[used:])
		if e != nil || n == 0 {
			return "", false
		}
		used += n
		if used == len(line) {
			return "", false
		}
		if line[used-1] == '\n' {
			return strings.TrimSuffix(strings.TrimSuffix(string(line[:used]), "\n"), "\r"), true
		}
	}
	return "", false
}
