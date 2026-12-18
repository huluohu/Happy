//go:build linux

package native

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path"
	"strconv"
	"syscall"
	"time"
)

func namespaceInode(name string) (uint64, error) {
	s, e := os.Stat(name)
	if e != nil {
		return 0, e
	}
	v, ok := s.Sys().(*syscall.Stat_t)
	if !ok || v.Ino == 0 {
		return 0, errors.New("namespace_unverified")
	}
	return v.Ino, nil
}
func (h *linuxHost) processTuple(ctx context.Context, r Release, o Owner) (ProcessTuple, error) {
	return h.processTupleWith(ctx, r, o, validateOwnedUnit, exactProcessArguments)
}

func (h *linuxHost) processTupleWith(ctx context.Context, r Release, o Owner, unit func(UnitSnapshot) error, argv func([]byte, Release) bool) (ProcessTuple, error) {
	var v ProcessTuple
	if e := ctx.Err(); e != nil {
		return v, e
	}
	u, e := h.unit(ctx)
	if e != nil {
		return v, e
	}
	if e = unit(u); e != nil {
		return v, e
	}
	if u.MainPID == 0 || u.ActiveState != "active" || u.SubState != "running" || u.Job != "" || u.ControlGroup != "/system.slice/happy.service" {
		return v, errors.New("main_process_not_running")
	}
	v.PID = u.MainPID
	v.ControlGroup = u.ControlGroup
	root := "/proc/" + strconv.FormatUint(v.PID, 10)
	stat, e := readSmall(root+"/stat", 16<<10)
	if e != nil {
		return v, e
	}
	v.StartTime, e = processStartTime(stat, v.PID)
	if e != nil {
		return v, e
	}
	status, e := readSmall(root+"/status", 64<<10)
	if e != nil {
		return v, e
	}
	if e = processOwner(status, o); e != nil {
		return v, e
	}
	v.UID = o.UID
	v.GID = o.GID
	args, e := readSmall(root+"/cmdline", 64<<10)
	if e != nil {
		return v, e
	}
	if !argv(args, r) {
		return v, errors.New("process_arguments_mismatch")
	}
	v.DataPath = ProductionPaths().Data
	group, e := readSmall(root+"/cgroup", 64<<10)
	if e != nil {
		return v, e
	}
	if e = processGroup(group, u.ControlGroup); e != nil {
		return v, e
	}
	selfNS, e := namespaceInode("/proc/self/ns/net")
	if e != nil {
		return v, e
	}
	v.NetNamespaceInode, e = namespaceInode(root + "/ns/net")
	if e != nil || v.NetNamespaceInode != selfNS {
		return v, errors.New("process_network_namespace_mismatch")
	}
	fs := h.filesystem()
	installed, id, e := openTrustedProgram(fs, r, "happy")
	if e != nil {
		return v, e
	}
	defer installed.Close()
	executable, e := os.Open(root + "/exe")
	if e != nil {
		return v, e
	}
	defer executable.Close()
	v.ExeSHA256, e = verifySharedExecutableDigest(installed, executable, id, r.BinarySHA256, hashFile, func() (ObjectIdentity, ObjectIdentity, error) {
		named, e := fs.Stat(path.Join(r.Directory, "happy"))
		if e != nil {
			return named, ObjectIdentity{}, e
		}
		current, e := os.Open(root + "/exe")
		if e != nil {
			return named, ObjectIdentity{}, e
		}
		defer current.Close()
		process, e := linuxIdentity(int(current.Fd()))
		return named, process, e
	})
	if e != nil {
		return v, e
	}
	v.ExeInode = id.Inode
	tcp, e := readSmall("/proc/net/tcp", 8<<20)
	if e != nil {
		return v, e
	}
	tcp6, e := readSmall("/proc/net/tcp6", 8<<20)
	if e != nil {
		return v, e
	}
	v.ListenSocketInode, e = listenSocket(tcp, tcp6)
	pending := errors.Is(e, errReadinessPending)
	if e != nil && !pending {
		return v, e
	}
	if !pending {
		v.ListenAddress = managementAddress
		fds, e := os.ReadDir(root + "/fd")
		if e != nil || len(fds) > 100000 {
			return v, errors.New("process_fds_unreadable")
		}
		socket := "socket:[" + strconv.FormatUint(v.ListenSocketInode, 10) + "]"
		for _, fd := range fds {
			name := root + "/fd/" + fd.Name()
			target, e := os.Readlink(name)
			if e != nil {
				return v, e
			}
			if target == socket {
				s, e := os.Stat(name)
				if e != nil {
					return v, e
				}
				st, ok := s.Sys().(*syscall.Stat_t)
				if !ok || st.Ino != v.ListenSocketInode || st.Uid != o.UID || st.Gid != o.GID {
					return v, errors.New("socket_owner_mismatch")
				}
				v.OwnedByMainPID = true
			}
		}
		if !v.OwnedByMainPID {
			return v, errors.New("listener_not_owned_by_mainpid")
		}
	}
	// Re-read the identity anchors within this observation, in addition to the
	// complete tuple before and after each of the two actual health probes.
	after, e := readSmall(root+"/stat", 16<<10)
	if e != nil {
		return v, e
	}
	start, e := processStartTime(after, v.PID)
	if e != nil || start != v.StartTime {
		return v, errors.New("pid_reused")
	}
	ns, e := namespaceInode(root + "/ns/net")
	if e != nil || ns != selfNS {
		return v, errors.New("network_namespace_changed")
	}
	u2, e := h.unit(ctx)
	if e = verifyFinalReadinessManager(ctx, u, u2, e); e != nil {
		return v, e
	}
	if pending {
		return v, errReadinessPending
	}
	return v, nil
}

// A named release file and /proc/MainPID/exe must pin the same complete
// inode identity. Digest the process descriptor once, not two reads of that
// same inode; never carry this proof across observations or pinned probes.
func verifySharedExecutableDigest(named, process *os.File, expected ObjectIdentity, want string,
	hash func(*os.File, int64) (string, error), reobserve func() (ObjectIdentity, ObjectIdentity, error)) (string, error) {
	identity := func(f *os.File) bool {
		current, e := linuxIdentity(int(f.Fd()))
		return e == nil && current == expected
	}
	if !identity(named) || !identity(process) {
		return "", errors.New("process_executable_inode_mismatch")
	}
	got, e := hash(process, expected.Size)
	if e != nil || got != want {
		return "", errors.New("process_executable_digest")
	}
	if !identity(named) || !identity(process) {
		return "", errors.New("process_executable_inode_changed")
	}
	namedNow, processNow, e := reobserve()
	if e != nil || namedNow != expected || processNow != expected {
		return "", errors.New("process_executable_path_changed")
	}
	return got, nil
}

func (h *linuxHost) HealthAndOwnership(ctx context.Context, r Release, o Owner) (ProcessHealth, error) {
	return h.healthAndOwnershipWith(ctx, r, o, h.processTuple)
}

func (h *linuxHost) healthAndOwnershipWith(ctx context.Context, r Release, o Owner, tuple func(context.Context, Release, Owner) (ProcessTuple, error)) (ProcessHealth, error) {
	if e := validateRelease(r); e != nil {
		return ProcessHealth{}, e
	}
	if o != h.owner {
		return ProcessHealth{}, errors.New("health_owner_mismatch")
	}
	creds, e := inspectionCredentials(o)
	if e != nil {
		return ProcessHealth{}, e
	}
	probe := func(ctx context.Context) error {
		f, _, e := verifyProgram(h.filesystem(), r, "happy")
		if e != nil {
			return e
		}
		defer f.Close()
		_, e = runDescriptor(ctx, f, path.Join(r.Directory, "happy"), healthArguments(r), &syscall.Credential{Uid: creds.UID, Gid: creds.GID, Groups: creds.Groups}, 1024, 2*time.Second)
		// The pinned product reports ordinary not-ready as exit 1. Execution,
		// credential, timeout and malformed-command failures are not retries.
		var execution *commandExecutionError
		var exit *exec.ExitError
		if errors.As(e, &execution) && execution.Started && errors.As(e, &exit) && exit.ExitCode() == 1 {
			return errReadinessPending
		}
		return e
	}
	pause := func(ctx context.Context, d time.Duration) error {
		timer := time.NewTimer(d)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		}
	}
	return observeReadiness(ctx, r, o, func(ctx context.Context) (ProcessTuple, error) { return tuple(ctx, r, o) }, probe, pause)
}
