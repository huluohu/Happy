//go:build linux

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

var manualActorPin = strings.Repeat("a", 64)
var manualReviewPin = strings.Repeat("b", 64)

func TestManualRestartFixtureProcess(t *testing.T) {
	mode, app := os.Getenv("HAPPY_TEST_MANUAL_RESTART"), os.Getenv("HAPPY_TEST_MANUAL_APP")
	if mode == "" {
		return
	}
	image, err := os.Open(filepath.Join(app, "fixture"))
	if err != nil {
		t.Fatal(err)
	}
	defer image.Close()
	worker := retainedQNAPWorker{knownStopped: true}
	var saved *qnapChild
	simulateChangedRecord := filepath.Join(app, "change-retained-record")
	worker.authorize = func() error {
		if saved != nil {
			if _, err := os.Stat(simulateChangedRecord); errors.Is(err, os.ErrNotExist) {
				// Restore the test's original custody record before any
				// real signal. This is never a product operation.
				worker.child, saved = saved, nil
			}
		}
		return liveCustody(os.Geteuid(), os.Getegid())
	}
	defer worker.stop(context.Background())
	var plan plan
	plan.Identity.Roots[1].Path = app
	plan.Identity.Roots[2].Path = filepath.Join(filepath.Dir(app), "files")
	var preflights int
	restartPreflight := func() error {
		preflights++
		if err := checkQDKRestartInputs(plan, image); err != nil {
			return err
		}
		if _, err := os.Stat(simulateChangedRecord); err == nil {
			// Simulate replacement of the held observation without
			// replacing the actual owned PIDFD or signalling it.
			worker.mu.Lock()
			saved = worker.child
			worker.child = &qnapChild{pidfd: saved.pidfd, done: saved.done}
			worker.mu.Unlock()
		}
		return nil
	}
	prepare := func() (*exec.Cmd, func(), error) {
		cmd := exec.Command("/proc/self/fd/3", "-data", app)
		cmd.ExtraFiles = []*os.File{image}
		return cmd, func() {}, nil
	}
	switch mode {
	case "stdio":
		err = supervisorProtocol(os.Stdin, os.Stdout, &worker, prepare, restartPreflight)
	case "manager":
		var channel *qdkChannel
		channel, err = openQDKManagerChannel()
		if err == nil {
			defer channel.Close()
			err = serveQDKManager(channel, manualActorPin, manualReviewPin, os.Stdout, &worker, prepare, restartPreflight)
		}
	default:
		t.Fatal("unknown fixture transport")
	}
	if err != nil {
		t.Fatal(err)
	}
	if preflights != 4 {
		t.Fatalf("expected one preflight per restart, got %d", preflights)
	}
}

func TestManualRestartKeepsOriginalPIDOnRefusedInputs(t *testing.T) {
	if liveCustody(os.Geteuid(), os.Getegid()) != nil || probeQNAPWorkerKernel() != nil {
		t.Skip("requires a real authorized nonroot kernel actor and PIDFDs")
	}
	for _, mode := range []string{"stdio", "manager"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			app := filepath.Join(root, "app")
			if err := os.Mkdir(app, 0700); err != nil {
				t.Fatal(err)
			}
			put := func(name, value string, permissions os.FileMode) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(app, name), []byte(value), permissions); err != nil {
					t.Fatal(err)
				}
			}
			put("fixture", `#!/bin/sh
case "$1" in
  -data)
    test "$#" = 2 && test -f "$2/tls-ready" && test -f "$2/media-ready" || exit 11
    printf '%s\n' "$$" >"$2/pid"
    exec /bin/sleep 30 ;;
  management-tls-check)
    test "$#" = 5 && test "$2" = --data && test "$4" = --listen &&
      test "$5" = 127.0.0.1:16666 && test -f "$3/tls-ready" ;;
  folders-enrollment-root-check)
    test "$#" = 5 && test "$2" = --data && test "$4" = --media-root &&
      test "$5" = "${3%/app}/files" && test -f "$3/media-ready" ;;
  *) exit 88 ;;
esac
`, 0700)
			for _, flag := range []string{"tls-ready", "media-ready"} {
				put(flag, "", 0600)
			}
			if err := os.Mkdir(filepath.Join(root, "files"), 0700); err != nil {
				t.Fatal(err)
			}
			self, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, self, "-test.run=^TestManualRestartFixtureProcess$")
			cmd.Env = []string{"HAPPY_TEST_MANUAL_RESTART=" + mode, "HAPPY_TEST_MANUAL_APP=" + app}
			cmd.Stderr = os.Stderr
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			cursor := bufio.NewReader(out)
			var connection *qdkChannel
			var server *os.File
			var stdin io.WriteCloser
			if mode == "manager" {
				pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
				if err != nil {
					t.Fatal(err)
				}
				server = os.NewFile(uintptr(pair[0]), "test-direct-manager")
				defer server.Close()
				connection, err = openQDKChannel(pair[1], os.Geteuid(), os.Getegid())
				if err != nil {
					t.Fatal(err)
				}
				defer connection.Close()
				cmd.ExtraFiles = []*os.File{server}
			} else {
				stdin, err = cmd.StdinPipe()
				if err != nil {
					t.Fatal(err)
				}
				defer stdin.Close()
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			if server != nil {
				server.Close()
			}
			waited := false
			defer func() {
				if !waited {
					if connection != nil {
						connection.Close()
					} else {
						stdin.Close()
					}
					_ = cmd.Wait()
				}
			}()
			if line, err := cursor.ReadString('\n'); err != nil || line != "ready\n" {
				t.Fatalf("private supervision not ready: %q %v", line, err)
			}
			call := func(action string) int {
				t.Helper()
				if connection != nil {
					return connection.call(action, manualActorPin, manualReviewPin)
				}
				if _, err := fmt.Fprintln(stdin, action); err != nil {
					t.Fatal(err)
				}
				if action == "quit" {
					return 0
				}
				var answer int
				if _, err := fmt.Fscanln(cursor, &answer); err != nil {
					t.Fatalf("missing receipt for %s: %v", action, err)
				}
				return answer
			}
			pid := func(unlike int) int {
				t.Helper()
				deadline := time.Now().Add(2 * time.Second)
				for time.Now().Before(deadline) {
					raw, err := os.ReadFile(filepath.Join(app, "pid"))
					var number int
					if _, scan := fmt.Sscan(string(raw), &number); err == nil && scan == nil && number > 1 && number != unlike {
						return number
					}
					time.Sleep(10 * time.Millisecond)
				}
				t.Fatal("owned fixture did not publish its actual PID")
				return 0
			}
			if call("status") != 3 || call("start") != 0 {
				t.Fatal("owned original start not confirmed")
			}
			old := pid(0)
			if connection != nil && (connection.call("restart", manualReviewPin, manualActorPin) != 1 ||
				call("status") != 0 || unix.Kill(old, 0) != nil || pid(0) != old) {
				t.Fatal("a manager callback with substituted pins reached the worker")
			}
			for _, rejected := range []string{"tls-ready", "media-ready"} {
				if err := os.Remove(filepath.Join(app, rejected)); err != nil {
					t.Fatal(err)
				}
				reply, status := call("restart"), call("status")
				alive := unix.Kill(old, 0)
				if reply != 1 || status != 0 || alive != nil || pid(0) != old {
					t.Fatalf("%s refusal failed to preserve original PID %d: restart=%d status=%d old PID observation=%v",
						rejected, old, reply, status, alive)
				}
				put(rejected, "", 0600)
			}
			put("change-retained-record", "", 0600)
			if call("restart") != 1 || call("status") != 0 || unix.Kill(old, 0) != nil || pid(0) != old {
				t.Fatal("preflight for a different retained record stopped the original actual process")
			}
			if err := os.Remove(filepath.Join(app, "change-retained-record")); err != nil {
				t.Fatal(err)
			}
			if call("restart") != 0 || call("status") != 0 {
				t.Fatal("approved normal restart stopped working")
			}
			replacement := pid(old)
			if !errors.Is(unix.Kill(old, 0), unix.ESRCH) || unix.Kill(replacement, 0) != nil {
				t.Fatal("normal restart did not reap the original and retain the new actual process")
			}
			if call("stop") != 0 || call("status") != 3 || !errors.Is(unix.Kill(replacement, 0), unix.ESRCH) || call("quit") != 0 {
				t.Fatal("explicit stop and quit no longer confirmed")
			}
			waited = true
			if output, err := io.ReadAll(cursor); err != nil || cmd.Wait() != nil {
				t.Fatalf("retained supervision did not release cleanly: %s %v", output, err)
			}
		})
	}
}
