package native

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"
)

var errReadinessPending = errors.New("readiness_pending")

var (
	errReadinessManagerUnreadable = errors.New("manager_readiness_reobserve_failed")
	errReadinessManagerChanged    = errors.New("manager_process_changed")
)

func verifyFinalReadinessManager(ctx context.Context, before, after UnitSnapshot, readErr error) error {
	if readErr != nil {
		return errors.Join(errReadinessManagerUnreadable, ctx.Err(), readErr)
	}
	// A stable PID/cgroup is not proof that the manager still owns the
	// same unit definition or boot link at the end of the observation.
	if validateOwnedUnit(after) != nil || after.UnitFileState != before.UnitFileState ||
		after.MainPID != before.MainPID || after.ControlGroup != before.ControlGroup ||
		after.ActiveState != "active" || after.SubState != "running" || after.Job != "" {
		return errReadinessManagerChanged
	}
	return nil
}

const managementAddress = "127.0.0.1:16666"

func validTuple(v ProcessTuple, r Release, o Owner) bool {
	return v.PID > 0 && v.StartTime > 0 && v.ExeInode > 0 && v.ExeSHA256 == r.BinarySHA256 && v.UID == o.UID && v.GID == o.GID && v.ControlGroup == "/system.slice/happy.service" && v.DataPath == ProductionPaths().Data && v.NetNamespaceInode > 0 && v.ListenAddress == managementAddress && v.ListenSocketInode > 0 && v.OwnedByMainPID
}
func observeReadiness(ctx context.Context, r Release, o Owner, observe func(context.Context) (ProcessTuple, error), probe func(context.Context) error, pause func(context.Context, time.Duration) error) (ProcessHealth, error) {
	// Two samples each verify executable and listener ownership before and
	// after the product probe. Give all four observations a bounded window on
	// slow hosts without relaxing process identity or overriding caller cancellation.
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var first, last, process, attributed ProcessTuple
	successes := 0
	for successes < 2 {
		if e := ctx.Err(); e != nil {
			return ProcessHealth{}, e
		}
		before, e := observe(ctx)
		pending := errors.Is(e, errReadinessPending)
		if e != nil && !pending {
			return ProcessHealth{}, e
		}
		// Only a fully checked process with no listener yet may be pending. Once a
		// socket is attributed, disappearance or replacement is not startup delay.
		base := before
		base.ListenAddress = ""
		base.ListenSocketInode = 0
		base.OwnedByMainPID = false
		check := base
		check.ListenAddress = managementAddress
		check.ListenSocketInode = 1
		check.OwnedByMainPID = true
		if !validTuple(check, r, o) || (pending && before != base) {
			return ProcessHealth{}, errors.New("readiness_identity_mismatch")
		}
		if process != (ProcessTuple{}) && process != base {
			return ProcessHealth{}, errors.New("readiness_identity_changed")
		}
		process = base
		if pending {
			if attributed != (ProcessTuple{}) {
				return ProcessHealth{}, errors.New("readiness_identity_changed")
			}
			successes = 0
		} else {
			if !validTuple(before, r, o) {
				return ProcessHealth{}, errors.New("readiness_identity_mismatch")
			}
			if attributed != (ProcessTuple{}) && attributed != before {
				return ProcessHealth{}, errors.New("readiness_identity_changed")
			}
			attributed = before
			probeErr := probe(ctx)
			if probeErr != nil && !errors.Is(probeErr, errReadinessPending) {
				return ProcessHealth{}, probeErr
			}
			after, e := observe(ctx)
			if e != nil {
				return ProcessHealth{}, e
			}
			if before != after || !validTuple(after, r, o) {
				return ProcessHealth{}, errors.New("readiness_identity_changed")
			}
			if probeErr != nil {
				successes = 0
			} else {
				if successes == 0 {
					first = before
				}
				last = after
				successes++
			}
		}
		if successes < 2 {
			if e := pause(ctx, 500*time.Millisecond); e != nil {
				return ProcessHealth{}, e
			}
		}
	}

	if e := ctx.Err(); e != nil {
		return ProcessHealth{}, e
	}
	return ProcessHealth{Ready: true, PID: last.PID, StartTime: last.StartTime, ExeInode: last.ExeInode, ExeSHA256: last.ExeSHA256, UID: last.UID, GID: last.GID, ControlGroup: last.ControlGroup, DataPath: last.DataPath, NetNamespaceInode: last.NetNamespaceInode, ListenAddress: last.ListenAddress, ListenSocketInode: last.ListenSocketInode, OwnedByMainPID: last.OwnedByMainPID, Before: first, After: last}, nil
}
func processStartTime(raw []byte, pid uint64) (uint64, error) {
	s := string(raw)
	i := strings.LastIndex(s, ") ")
	j := strings.Index(s, " (")
	if i < 0 || j < 0 {
		return 0, errors.New("proc_stat_invalid")
	}
	p, e := strconv.ParseUint(s[:j], 10, 32)
	if e != nil || p != pid {
		return 0, errors.New("proc_pid_mismatch")
	}
	f := strings.Fields(s[i+2:])
	if len(f) < 20 {
		return 0, errors.New("proc_stat_short")
	}
	n, e := strconv.ParseUint(f[19], 10, 64)
	if e != nil || n == 0 {
		return 0, errors.New("proc_starttime_invalid")
	}
	return n, nil
}

// Every LISTEN on the management port must be the unique IPv4 loopback socket.
// IPv6/wildcard/duplicate listeners fail closed, including SO_REUSEPORT cases.
func listenSocket(tcp, tcp6 []byte) (uint64, error) {
	var inode uint64
	count := 0
	for family, raw := range [][]byte{tcp, tcp6} {
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		if len(lines) == 0 || !strings.Contains(lines[0], "local_address") {
			return 0, errors.New("proc_tcp_header_invalid")
		}
		for _, line := range lines[1:] {
			f := strings.Fields(line)
			if len(f) < 10 {
				return 0, errors.New("proc_tcp_invalid")
			}
			a := strings.Split(f[1], ":")
			if len(a) != 2 {
				return 0, errors.New("proc_tcp_address_invalid")
			}
			port, e := strconv.ParseUint(a[1], 16, 16)
			if e != nil {
				return 0, e
			}
			if port != 16666 || f[3] != "0A" {
				continue
			}
			if family != 0 || a[0] != "0100007F" {
				return 0, errors.New("management_listener_conflict")
			}
			n, e := strconv.ParseUint(f[9], 10, 64)
			if e != nil || n == 0 {
				return 0, errors.New("proc_socket_inode_invalid")
			}
			count++
			inode = n
		}
	}
	if count == 0 {
		return 0, errReadinessPending
	}
	if count != 1 {
		return 0, errors.New("management_listener_not_unique")
	}
	return inode, nil
}

func processOwner(raw []byte, owner Owner) error {
	seen := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		p := strings.SplitN(line, ":", 2)
		if len(p) != 2 || !oneOf(p[0], "Uid", "Gid", "Groups") {
			continue
		}
		if seen[p[0]] {
			return errors.New("proc_owner_duplicate")
		}
		seen[p[0]] = true
		fields := strings.Fields(p[1])
		want := owner.UID
		if p[0] == "Gid" || p[0] == "Groups" {
			want = owner.GID
		}
		if p[0] != "Groups" && len(fields) != 4 {
			return errors.New("proc_owner_invalid")
		}
		for _, v := range fields {
			n, e := strconv.ParseUint(v, 10, 32)
			if e != nil || uint32(n) != want {
				return errors.New("proc_owner_mismatch")
			}
		}
	}
	if len(seen) != 3 {
		return errors.New("proc_owner_missing")
	}
	return nil
}
func exactProcessArguments(raw []byte, r Release) bool {
	return string(raw) == strings.Join(append(serviceArguments(r), ""), "\x00")
}
func processGroup(raw []byte, group string) error {
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) != 1 || lines[0] != "0::"+group || group != "/system.slice/happy.service" {
		return errors.New("proc_cgroup_mismatch")
	}
	return nil
}

func managementPortAvailable(tcp, tcp6 []byte) error {
	for _, raw := range [][]byte{tcp, tcp6} {
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		if len(lines) == 0 || !strings.Contains(lines[0], "local_address") {
			return errors.New("proc_tcp_header_invalid")
		}
		for _, line := range lines[1:] {
			f := strings.Fields(line)
			if len(f) < 10 {
				return errors.New("proc_tcp_invalid")
			}
			a := strings.Split(f[1], ":")
			if len(a) != 2 {
				return errors.New("proc_tcp_address_invalid")
			}
			port, e := strconv.ParseUint(a[1], 16, 16)
			if e != nil {
				return e
			}
			if port == 16666 && f[3] == "0A" {
				return errors.New("management_port_occupied")
			}
		}
	}
	return nil
}
