//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const qdkLocalHook = "Happy-local-actor.sh"

func runQDKActorMain(args []string) {
	// A closed receipt pipe must surface as a write error, allowing the
	// session to settle its exact child instead of dying on SIGPIPE.
	signal.Ignore(syscall.SIGPIPE)
	if err := runQDKActorLauncher(args, os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func runQDKActorLauncher(args []string, input io.Reader, output io.Writer) error {
	// The existing supervisor verifies the actor, the owner plan and live dual
	// storage custody before acquiring the private worker slot.
	return withQNAPLocalSupervisor(args, func(w *retainedQNAPWorker, prepare qnapPrepareCommand, _ func() error) error {
		p, err := selectSupervisorPlan(args, checkStart)
		if err != nil {
			return err
		}
		pkg := p.Identity.Roots[0]
		dir, err := openDir(pkg.Path)
		if err != nil {
			return err
		}
		defer dir.Close()
		s, err := rootOwner(dir)
		m, me := mntFD(dir)
		if err != nil || me != nil || m != pkg.ID || s.mode&0022 != 0 ||
			(s.uid != 0 && int(s.uid) != p.Identity.UID) {
			return errors.New("QDK launcher package custody differs")
		}
		return launchQDKActorSession(args, pkg.Path, input, output, w, prepare, func() error {
			return preflightQDKRestart(args, p, prepare)
		})
	})
}

// The package files are trusted install inputs, never caller-selected scripts.
func checkQDKLocalEntrypoints(pkg string) error {
	dir, err := openDir(pkg)
	if err != nil {
		return err
	}
	defer dir.Close()
	bin, err := openDir(filepath.Join(pkg, "bin"))
	if err != nil {
		return err
	}
	defer bin.Close()
	mount, err := mntFD(dir)
	if err != nil {
		return err
	}
	for _, folder := range []*os.File{dir, bin} {
		s, err := rootOwner(folder)
		m, me := mntFD(folder)
		if err != nil || me != nil || m != mount || s.mode&0022 != 0 ||
			(s.uid != 0 && int(s.uid) != os.Geteuid()) {
			return errors.New("unsafe QDK local actor package directory")
		}
	}
	hook, err := openChild(dir, qdkLocalHook, 0755, -1)
	if err != nil {
		return err
	}
	defer hook.Close()
	helper, err := openChild(bin, "happy-qnap-owned-start", 0755, -1)
	if err != nil {
		return err
	}
	return helper.Close()
}

// Unlike launching a second process, preflight uses only pinned, non-serving
// check commands. Always repeat the normal authorization after stop.
func preflightQDKRestart(args []string, p plan, prepare qnapPrepareCommand) error {
	samePlan := func() error {
		now, err := selectSupervisorPlan(args, func(plan) error { return nil })
		if err != nil || now != p {
			return errors.New("QDK restart approvals changed")
		}
		who, err := identity([3]string{p.Identity.Roots[0].Path, p.Identity.Roots[1].Path, p.Identity.Roots[2].Path})
		if err != nil || who != p.Identity {
			return errors.New("QDK restart storage custody changed")
		}
		return nil
	}
	if prepare == nil || samePlan() != nil {
		return errors.New("QDK restart preflight not authorized")
	}
	cmd, release, err := prepare()
	if release != nil {
		defer release()
	}
	if err != nil || cmd == nil || cmd.Path != "/proc/self/fd/3" || len(cmd.ExtraFiles) != 1 || cmd.ExtraFiles[0] == nil {
		return errors.New("QDK restart cannot prepare the reviewed worker executable")
	}
	app := p.Identity.Roots[1]
	data, err := openDir(app.Path)
	if err != nil {
		return err
	}
	defer data.Close()
	rows, err := mounts()
	if err != nil {
		return err
	}
	held, err := observe(data, app.Path, rows)
	if err != nil || held != app {
		return errors.New("QDK restart application state differs")
	}
	if err := withOwnerFiles(app.Path, data, p.Identity.UID,
		ownerPins{State: p.StateSHA, Marker: p.MarkerSHA, Policy: p.PolicySHA}, func() error {
			return checkQDKRestartInputs(p, cmd.ExtraFiles[0])
		}); err != nil {
		return err
	}
	return samePlan()
}

func checkQDKRestartInputs(p plan, exact *os.File) error {
	app, media := p.Identity.Roots[1].Path, p.Identity.Roots[2].Path
	if exact == nil || !canonical(app) || !canonical(media) || app == media {
		return errors.New("QDK restart requires exact application and user-file paths")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	for _, arguments := range [][]string{
		{"management-tls-check", "--data", app, "--listen", qnapLocalManagementAddress},
		{"folders-enrollment-root-check", "--data", app, "--media-root", media},
	} {
		cmd := exec.CommandContext(ctx, "/proc/self/fd/3", arguments...)
		cmd.Dir = "/"
		cmd.Env = []string{"PATH=/bin:/usr/bin", "LANG=C", "HOME=/nonexistent"}
		cmd.ExtraFiles = []*os.File{exact}
		var stdout, stderr boundBuffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); err != nil || stdout.Len() != 0 || stderr.Len() != 0 {
			return errors.New("QDK restart TLS or enrolled user-file binding not confirmed")
		}
	}
	return nil
}

func launchQDKActorSession(args []string, pkg string, input io.Reader, output io.Writer,
	worker *retainedQNAPWorker, prepare qnapPrepareCommand, launchPreflight func() error) error {
	if len(args) != 4 || !canonical(pkg) || !shaRE.MatchString(args[1]) || !shaRE.MatchString(args[3]) ||
		liveCustody(os.Geteuid(), os.Getegid()) != nil {
		return errors.New("explicit nonroot QDK actor launcher custody required")
	}
	if err := checkQDKLocalEntrypoints(pkg); err != nil {
		return err
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	serverFile := os.NewFile(uintptr(pair[0]), "qdk-actor-supervisor")
	defer serverFile.Close()
	clientFile := os.NewFile(uintptr(pair[1]), "qdk-actor-callback")
	defer clientFile.Close()
	server, err := openQDKChannel(pair[0], os.Geteuid(), os.Getegid())
	if err != nil {
		return err
	}
	client, err := openQDKChannel(pair[1], os.Geteuid(), os.Getegid())
	if err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() {
		// Closing the peer promptly also wakes a callback when the server rejects
		// an invalid message instead of making it wait for its full timeout.
		defer serverFile.Close()
		for {
			if err := server.serveOne(worker, args[1], args[3], prepare); err != nil {
				done <- err
				return
			}
		}
	}()
	finish := func() error { clientFile.Close(); return <-done }
	clean := false
	defer func() {
		if !clean {
			_ = finish()
			_ = worker.stop(context.Background())
		}
	}()
	emit := func(s string) error {
		if n, err := io.WriteString(output, s); err != nil {
			return err
		} else if n != len(s) {
			return io.ErrShortWrite
		}
		return nil
	}
	if err := emit("ready\n"); err != nil {
		return err
	}
	call := func(action string) int {
		if err := checkQDKLocalEntrypoints(pkg); err != nil {
			return 1
		}
		ctx, cancel := context.WithTimeout(context.Background(), 23*time.Second)
		cmd := exec.CommandContext(ctx, filepath.Join(pkg, qdkLocalHook), action)
		cmd.Dir = "/"
		cmd.Env = []string{"PATH=/bin:/usr/bin", "LANG=C", "HOME=/nonexistent", "HAPPY_QDK_ACTOR_FILE=" + args[0],
			"HAPPY_QDK_ACTOR_SHA256=" + args[1], "HAPPY_QDK_OWNER_REVIEW=" + args[2], "HAPPY_QDK_OWNER_REVIEW_SHA256=" + args[3]}
		cmd.ExtraFiles = []*os.File{clientFile}
		err := cmd.Run()
		cancel()
		if err == nil {
			return 0
		}
		var exited *exec.ExitError
		if action == "status" && errors.As(err, &exited) && exited.ExitCode() == 3 {
			return 3
		}
		return 1
	}
	checkLaunch := func() error {
		// Check the approved launcher files without executing their callbacks.
		if err := checkQDKLocalEntrypoints(pkg); err != nil {
			return err
		}
		if launchPreflight == nil {
			return errors.New("missing QDK launch preflight")
		}
		if err := launchPreflight(); err != nil {
			return err
		}
		return checkQDKLocalEntrypoints(pkg)
	}
	sc := bufio.NewScanner(input)
	sc.Buffer(make([]byte, 64), 64)
	sc.Split(qdkLauncherLines)
	for sc.Scan() {
		action := sc.Text()
		if action == "backup-begin" {
			if call("status") != 3 {
				if err := emit("backup-refused\n"); err != nil {
					return err
				}
				continue
			}
			p, err := selectSupervisorPlan(args, checkStart)
			if err != nil || p.Identity.Roots[0].Path != pkg {
				if err := emit("backup-refused\n"); err != nil {
					return err
				}
				continue
			}
			current := func() bool {
				now, err := selectSupervisorPlan(args, func(plan) error { return nil })
				if err != nil || now != p {
					return false
				}
				// This is a read-only custody check, not the product
				// inspect command. Do not execute anything under the hold.
				paths := [3]string{p.Identity.Roots[0].Path, p.Identity.Roots[1].Path, p.Identity.Roots[2].Path}
				held, err := identity(paths)
				return err == nil && held == p.Identity
			}
			if err := qdkBackupSession(worker, p, sc, emit, current); err != nil {
				return err
			}
			continue
		}
		if action == "quit" {
			if client.call("quit", args[1], args[3]) != 0 {
				return errors.New("explicit confirmed stop required before QDK launcher quit")
			}
			result := finish()
			clean = true
			if result != errQDKBridgeQuit {
				return errors.New("QDK launcher quit not confirmed")
			}
			return nil
		}
		if action == "check-owner" || action == "quiesce" {
			code := qdkLauncherMaintenance(action, call, func(out io.Writer) error {
				return checkWithApprovedPackageActor(args[0], args[1], args[2], args[3], out, checkStart)
			})
			// A refused read-only check must not disconnect a running worker.
			if err := emit(fmt.Sprintf("%d\n", code)); err != nil {
				return err
			}
			continue
		}
		if !qdkAction(action) {
			return errors.New("unknown QDK launcher action")
		}
		if action == "restart" && !qdkRestartReady(worker, checkLaunch) {
			// No executable QDK callback was dispatched. Leave the original
			// process and session unchanged, unlike an uncertain callback.
			if err := emit("1\n"); err != nil {
				return err
			}
			continue
		}
		if action == "start" {
			// Only the held supervisor, not a callback receipt, proves
			// which worker is stopped. No executable hook runs before the
			// first-start check, so a refusal leaves this slot usable.
			before, err := worker.observeStatus()
			if err != nil || before.state == qnapWorkerUnknown {
				_ = emit("1\n")
				return errors.New("QDK actor status before start not confirmed")
			}
			if before.state != qnapWorkerStopped || !qdkUnchangedAfterPreflight(worker, before, checkLaunch) {
				if err := emit("1\n"); err != nil {
					return err
				}
				continue
			}
		}
		code := call(action)
		if code == 1 {
			_ = emit("1\n")
			return errors.New("QDK actor callback not confirmed")
		}
		if err := emit(fmt.Sprintf("%d\n", code)); err != nil {
			return err
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	return errors.New("QDK actor launcher disconnected without confirmed quit")
}

func qdkRestartReady(worker *retainedQNAPWorker, preflight func() error) bool {
	before, err := worker.observeStatus()
	if err != nil || (before.state != qnapWorkerRunning && before.state != qnapWorkerStopped) {
		return false
	}
	return qdkUnchangedAfterPreflight(worker, before, preflight)
}

func qdkUnchangedAfterPreflight(worker *retainedQNAPWorker, before qnapWorkerObservation, preflight func() error) bool {
	if preflight == nil || preflight() != nil {
		return false
	}
	after, err := worker.observeStatus()
	return err == nil && before == after
}

// Compound operations belong only to the serial foreground session.
// The wire still carries ordinary authenticated status and stop requests.
func qdkLauncherMaintenance(action string, call func(string) int, inspect func(io.Writer) error) int {
	switch action {
	case "check-owner":
		if call("status") != 3 {
			return 1
		}
		var receipt boundBuffer
		if inspect(&receipt) != nil || receipt.String() != ownerPreconditionReceipt {
			return 1
		}
	case "quiesce":
		switch call("status") {
		case 0:
			if call("stop") != 0 {
				return 1
			}
		case 3:
		default:
			return 1
		}
	default:
		return 1
	}
	if call("status") != 3 {
		return 1
	}
	return 0
}

func qdkLauncherLines(b []byte, eof bool) (int, []byte, error) {
	if i := bytes.IndexByte(b, '\n'); i >= 0 {
		return i + 1, b[:i], nil
	}
	if eof && len(b) != 0 {
		return 0, nil, errors.New("incomplete QDK launcher action")
	}
	return 0, nil, nil
}
