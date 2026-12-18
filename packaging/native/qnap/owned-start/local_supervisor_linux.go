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
	"path/filepath"
	"runtime"

	"golang.org/x/sys/unix"
)

const localSlotName = ".happy-qnap-worker-slot-v1"
const qnapLocalManagementAddress = "127.0.0.1:16666"

func selectSupervisorPlan(args []string, verify func(plan) error) (plan, error) {
	var selected plan
	if len(args) != 4 {
		return selected, errors.New("explicit private actor and owner review pins required")
	}
	err := checkWithApprovedPackageActor(args[0], args[1], args[2], args[3], io.Discard, func(p plan) error {
		if err := verify(p); err != nil {
			return err
		}
		selected = p
		return nil
	})
	return selected, err
}

func checkSupervisorActor(args []string, p plan) error {
	if len(args) != 4 {
		return errors.New("supervisor actor review unavailable")
	}
	a, err := readApprovedPackageActor(args[0], args[1])
	if err != nil || a.ReviewSHA != args[3] || a.UID != p.Identity.UID || a.GID != p.Identity.GID {
		return errors.New("supervisor actor or owner-review binding changed")
	}
	return liveCustody(a.UID, a.GID)
}

func claimSupervisorSlot(data *os.File) (*os.File, error) {
	fd, err := unix.Openat(int(data.Fd()), localSlotName,
		unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, errors.New("QNAP local worker slot unavailable or previous session requires review")
	}
	slot := os.NewFile(uintptr(fd), localSlotName)
	const record = "happy-qnap-local-worker-slot-v1\n"
	if n, err := io.WriteString(slot, record); err != nil || n != len(record) {
		slot.Close()
		return nil, errors.New("QNAP local worker slot write not confirmed")
	}
	if err := slot.Sync(); err != nil || data.Sync() != nil {
		slot.Close() // Preserve the name even if its persistence is uncertain.
		return nil, errors.New("QNAP local worker slot not confirmed durable")
	}
	return slot, nil
}

func releaseSupervisorSlot(data, slot *os.File, worker *retainedQNAPWorker) error {
	if status, err := worker.status(); err != nil || status != qnapWorkerStopped {
		return errors.New("QNAP worker custody unresolved; retaining slot")
	}
	pin, err := statStamp(slot)
	var named unix.Stat_t
	if err != nil || int(pin.uid) != os.Geteuid() || int(pin.gid) != os.Getegid() ||
		pin.mode&07777 != 0600 || pin.nlink != 1 ||
		unix.Fstatat(int(data.Fd()), localSlotName, &named, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		pin.dev != uint64(named.Dev) || pin.ino != named.Ino || pin.mode != named.Mode ||
		pin.uid != named.Uid || pin.gid != named.Gid || pin.nlink != uint64(named.Nlink) {
		return errors.New("QNAP local worker slot replaced or not owned")
	}
	if err := unix.Unlinkat(int(data.Fd()), localSlotName, 0); err != nil {
		return errors.New("QNAP local worker slot removal not confirmed")
	}
	return data.Sync()
}

func supervisorProtocol(input io.Reader, output io.Writer, worker *retainedQNAPWorker,
	prepare qnapPrepareCommand, restartPreflight func() error) error {
	if restartPreflight == nil {
		return errors.New("QNAP local supervisor restart authorization unavailable")
	}
	worker.restartPreflight = restartPreflight
	reply := func(s string) error {
		n, err := io.WriteString(output, s)
		if err == nil && n != len(s) {
			return io.ErrShortWrite
		}
		return err
	}
	if err := reply("ready\n"); err != nil {
		return err
	}
	scan := bufio.NewScanner(input)
	scan.Buffer(make([]byte, 64), 64)
	scan.Split(func(b []byte, atEOF bool) (int, []byte, error) {
		if i := bytes.IndexByte(b, '\n'); i >= 0 {
			return i + 1, b[:i], nil
		}
		if atEOF && len(b) != 0 {
			return 0, nil, errors.New("QNAP supervisor command is not newline-terminated")
		}
		return 0, nil, nil
	})
	for scan.Scan() {
		op := scan.Text()
		// Quit is a transport operation, not a package lifecycle mutation.
		if op == "quit" {
			if status, err := worker.status(); err == nil && status == qnapWorkerStopped {
				return nil
			}
			return errors.New("explicit stop required before ending QNAP supervision")
		}
		var release func()
		code := worker.dispatch(context.Background(), []string{op}, func() (*exec.Cmd, error) {
			cmd, cleanup, err := prepare()
			release = cleanup
			return cmd, err
		})
		if release != nil {
			release()
		}
		if err := reply(fmt.Sprintf("%d\n", code)); err != nil {
			return err
		}
	}
	return errors.New("QNAP supervisor input ended without confirmed quit")
}

func prepareQNAPLocalWorker(p plan) (*exec.Cmd, func(), error) {
	// Recheck the exact owner evidence for every fresh start/restart; an
	// earlier check-start receipt is not permission to use changed state.
	if err := checkStart(p); err != nil {
		return nil, nil, err
	}
	pkg := p.Identity.Roots[0]
	dir, err := openDir(filepath.Join(pkg.Path, "bin"))
	if err != nil {
		return nil, nil, err
	}
	defer dir.Close()
	owner, err := rootOwner(dir)
	id, mountErr := mntFD(dir)
	if err != nil || mountErr != nil || id != pkg.ID || owner.mode&0022 != 0 ||
		(owner.uid != 0 && int(owner.uid) != p.Identity.UID) {
		return nil, nil, errors.New("QNAP package executable directory differs")
	}
	f, err := openChild(dir, "happy", 0755, -1)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	exact, err := pinExecutable(f, p.ProductSHA)
	if err != nil {
		return nil, nil, err
	}
	return qnapWorkerCommand(p, exact), func() { exact.Close() }, nil
}

// Only the service start binds folder enrollment. The offline owner
// inspection is a separate non-serving product mode.
func qnapWorkerCommand(p plan, exact *os.File) *exec.Cmd {
	app, files := p.Identity.Roots[1], p.Identity.Roots[2]
	cmd := exec.Command("/proc/self/fd/3", "-data", app.Path, "-listen", qnapLocalManagementAddress,
		"-password-policy", filepath.Join(app.Path, "password-policy.json"),
		"-management-origin", "https://"+qnapLocalManagementAddress,
		"-management-tls-input", filepath.Join(app.Path, "management-tls.json"), "-management-trust-ca",
		"--require-enrolled-media-root="+files.Path)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "HOME=/nonexistent"}
	cmd.ExtraFiles = []*os.File{exact}
	return cmd
}

func runQNAPLocalSupervisor(args []string, input io.Reader, output io.Writer) error {
	return withQNAPLocalSupervisor(args, func(c *retainedQNAPWorker, prepare qnapPrepareCommand, restartPreflight func() error) error {
		return supervisorProtocol(input, output, c, prepare, restartPreflight)
	})
}

type qnapPrepareCommand func() (*exec.Cmd, func(), error)

func withQNAPLocalSupervisor(args []string, session func(*retainedQNAPWorker, qnapPrepareCommand, func() error) error) error {
	p, lease, err := claimReviewedPackage(args)
	if err != nil {
		return err
	}
	defer lease.dir.Close()
	_, err = selectSupervisorPlan(args, func(current plan) error {
		if current != p {
			return errors.New("QNAP package review changed before inspection")
		}
		return checkStart(current)
	})
	if err != nil {
		return err
	}
	paths := [3]string{p.Identity.Roots[0].Path, p.Identity.Roots[1].Path, p.Identity.Roots[2].Path}
	app, err := openDir(paths[1])
	if err != nil {
		return err
	}
	defer app.Close()
	authorize := func() error {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if err := lease.check(); err != nil {
			return err
		}
		if err := checkSupervisorActor(args, p); err != nil {
			return err
		}
		now, err := identity(paths)
		if err != nil || now != p.Identity {
			return errors.New("QNAP supervisor reviewed role identity changed")
		}
		rows, err := mounts()
		if err != nil {
			return err
		}
		held, err := observe(app, paths[1], rows)
		if err != nil || held != p.Identity.Roots[1] {
			return errors.New("QNAP supervisor does not hold the reviewed application root")
		}
		return nil
	}
	if err := authorize(); err != nil {
		return err
	}
	slot, err := claimSupervisorSlot(app)
	if err != nil {
		return err
	}
	defer slot.Close()
	c := retainedQNAPWorker{knownStopped: true, authorize: authorize}
	prepare := func() (*exec.Cmd, func(), error) { return prepareQNAPLocalWorker(p) }
	restartPreflight := func() error { return preflightQDKRestart(args, p, prepare) }
	err = session(&c, prepare, restartPreflight)
	if err != nil {
		// Session loss permits only best-effort stop of its own exact child.
		// Even if stop succeeds, keep the slot for an independent review.
		_ = c.stop(context.Background())
		return err
	}
	return releaseSupervisorSlot(app, slot, &c)
}
