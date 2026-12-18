//go:build linux

package main

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestMountedRestoreReadyProcessDeadlineReleasesFlock(t *testing.T) {
	constexprFixture := "HAPPY_OWNED_READY_DEADLINE_FIXTURE"
	if path := os.Getenv(constexprFixture); path != "" {
		if filepath.Base(path) != "owned-deadline-lock" {
			os.Exit(91)
		}
		lock, e := os.OpenFile(path, os.O_RDWR, 0)
		if e != nil || unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
			os.Exit(92)
		}
		// Do not close the lock or stdin inside the operation: only the same
		// dedicated main process exit can make this Linux flock available.
		ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
		defer cancel()
		err := superviseMountedRestoreReady(ctx, func() error {
			if _, e := os.Stdout.Write([]byte{'L'}); e != nil {
				return e
			}
			var expected [64]byte
			_, e := io.ReadFull(os.Stdin, expected[:])
			return e
		})
		if !errors.Is(err, errDockerMountedRestoreReady) {
			os.Exit(93)
		}
		os.Exit(41)
	}
	path := filepath.Join(t.TempDir(), "owned-deadline-lock")
	lock, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if e != nil {
		t.Fatal(e)
	}
	defer lock.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestMountedRestoreReadyProcessDeadlineReleasesFlock$")
	cmd.Env = append(os.Environ(), constexprFixture+"="+path)
	in, e := cmd.StdinPipe()
	if e != nil {
		t.Fatal(e)
	}
	defer in.Close()
	out, e := cmd.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	var ready [1]byte
	if _, e = io.ReadFull(out, ready[:]); e != nil || ready[0] != 'L' {
		_ = cmd.Wait()
		t.Fatal("owned process did not obtain flock", e)
	}
	if e = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(e, unix.EWOULDBLOCK) {
		_ = cmd.Wait()
		t.Fatal("state lock was not held before hung input", e)
	}
	if _, e = in.Write([]byte("partial")); e != nil {
		_ = cmd.Wait()
		t.Fatal(e)
	}
	// Wait without closing stdin; the negative must not depend on EOF or a
	// test-driven kill. CommandContext is only a final failure guard.
	e = cmd.Wait()
	var exit *exec.ExitError
	if !errors.As(e, &exit) || exit.ExitCode() != 41 || ctx.Err() != nil {
		t.Fatal("helper did not exit itself with the private refusal", e)
	}
	if e = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); e != nil {
		t.Fatal("flock left held after refusal/deadline", e)
	}
}
