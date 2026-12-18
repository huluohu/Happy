package native

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

var errBaiduRootWitnessRefused = errors.New("baidu_root_startup_witness_refused")

const baiduStockBusSocket = "system_bus_socket"

// Only the stock root-owned, PID1-listened system socket is admitted. Other
// D-Bus deployments have no fallback to an environment or user socket.
func connectBaiduRootStockBus(ctx context.Context) (*net.UnixConn, error) {
	const dirs = baiduLinuxOPath | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	const sock = baiduLinuxOPath | syscall.O_NOFOLLOW
	fd, err := syscall.Open("/", dirs, 0)
	if err != nil {
		return nil, errBaiduRootWitnessRefused
	}
	root := os.NewFile(uintptr(fd), "happy-root-bus-path")
	defer root.Close()
	if !baiduRootDirectory(root) {
		return nil, errBaiduRootWitnessRefused
	}
	run, err := openBaiduFDAt(root, "run", dirs)
	if err != nil {
		return nil, errBaiduRootWitnessRefused
	}
	defer run.Close()
	if !baiduRootDirectory(run) {
		return nil, errBaiduRootWitnessRefused
	}
	dbus, err := openBaiduFDAt(run, "dbus", dirs)
	if err != nil {
		return nil, errBaiduRootWitnessRefused
	}
	defer dbus.Close()
	if !baiduRootDirectory(dbus) {
		return nil, errBaiduRootWitnessRefused
	}
	before, err := openBaiduFDAt(dbus, baiduStockBusSocket, sock)
	if err != nil {
		return nil, errBaiduRootWitnessRefused
	}
	defer before.Close()
	s, _, mt, ok := baiduFDStat(before)
	if !ok || s.Uid != 0 || s.Gid != 0 || s.Nlink != 1 || s.Mode&syscall.S_IFMT != syscall.S_IFSOCK {
		return nil, errBaiduRootWitnessRefused
	}
	// Pin the parent FD for connect; never fall back to the pathname on error.
	addr := "/proc/" + strconv.Itoa(os.Getpid()) + "/fd/" + strconv.FormatUint(uint64(dbus.Fd()), 10) + "/" + baiduStockBusSocket
	var proc syscall.Statfs_t
	if syscall.Statfs("/proc/"+strconv.Itoa(os.Getpid())+"/fd", &proc) != nil || proc.Type != baiduLinuxProcFS {
		return nil, errBaiduRootWitnessRefused
	}
	d := net.Dialer{}
	conn, err := d.DialContext(ctx, "unix", addr)
	if err != nil {
		return nil, errBaiduRootWitnessRefused
	}
	bus, ok := conn.(*net.UnixConn)
	if !ok {
		_ = conn.Close()
		return nil, errBaiduRootWitnessRefused
	}
	peer, e := baiduBusPeer(bus)
	after, err := openBaiduFDAt(dbus, baiduStockBusSocket, sock)
	if err != nil {
		_ = bus.Close()
		return nil, errBaiduRootWitnessRefused
	}
	defer after.Close()
	last, _, lastMount, ok := baiduFDStat(after)
	if !ok || !baiduFDStatSame(s, last) || mt != lastMount || e != nil || peer != (syscall.Ucred{Pid: 1}) {
		_ = bus.Close()
		return nil, errBaiduRootWitnessRefused
	}
	return bus, nil
}

type baiduRootProcessWitness struct {
	Actor                    baiduUnitSelfWitness
	MountNSDev, MountNSInode uint64
	Exe                      ObjectIdentity
}

func baiduProcActor(payload string) (uid, gid uint32, ok bool) {
	var seenU, seenG bool
	for _, line := range strings.Split(payload, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || (f[0] != "Uid:" && f[0] != "Gid:") {
			continue
		}
		if len(f) != 5 {
			return 0, 0, false
		}
		n, err := strconv.ParseUint(f[1], 10, 32)
		if err != nil || n == uint64(^uint32(0)) {
			return 0, 0, false
		}
		for _, value := range f[2:] {
			if value != f[1] {
				return 0, 0, false
			}
		}
		if f[0] == "Uid:" {
			if seenU {
				return 0, 0, false
			}
			uid, seenU = uint32(n), true
		} else {
			if seenG {
				return 0, 0, false
			}
			gid, seenG = uint32(n), true
		}
	}
	return uid, gid, seenU && seenG
}

func baiduReadRootProc(pid uint32, wantExe string) (w baiduRootProcessWitness, ok bool) {
	if pid == 0 {
		return w, false
	}
	prefix := "/proc/" + strconv.FormatUint(uint64(pid), 10)
	var fs syscall.Statfs_t
	if syscall.Statfs(prefix, &fs) != nil || fs.Type != baiduLinuxProcFS {
		return w, false
	}
	stat, valid := baiduBoundedProc(prefix + "/stat")
	end := strings.LastIndexByte(stat, ')')
	if !valid || end < 0 || !strings.HasPrefix(stat, strconv.FormatUint(uint64(pid), 10)+" (") {
		return w, false
	}
	fields := strings.Fields(stat[end+1:])
	if len(fields) < 20 || fields[0] == "Z" || fields[0] == "X" {
		return w, false
	}
	start, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil || start == 0 {
		return w, false
	}
	status, valid := baiduBoundedProc(prefix + "/status")
	uid, gid, good := baiduProcActor(status)
	if !valid || !good {
		return w, false
	}
	group, valid := baiduBoundedProc(prefix + "/cgroup")
	if !valid || !strings.HasSuffix(group, "\n") {
		return w, false
	}
	group = strings.TrimSuffix(group, "\n")
	if !strings.HasPrefix(group, "0::/") || strings.ContainsAny(group, "\x00\r\n") || path.Clean(group[3:]) != group[3:] {
		return w, false
	}
	ns, err := os.Open(prefix + "/ns/mnt")
	if err != nil {
		return w, false
	}
	defer ns.Close()
	var st syscall.Stat_t
	if syscall.Fstat(int(ns.Fd()), &st) != nil || st.Ino == 0 {
		return w, false
	}
	w.Actor = baiduUnitSelfWitness{pid, uid, gid, start, group[3:]}
	w.MountNSDev, w.MountNSInode = uint64(st.Dev), uint64(st.Ino)
	if wantExe != "" {
		f, err := os.Open(prefix + "/exe")
		if err != nil {
			return w, false
		}
		defer f.Close()
		obj, err := linuxIdentity(int(f.Fd()))
		if err != nil || obj.Kind != "file" || obj.UID != 0 || obj.GID != 0 || obj.Mode != 0755 || obj.Links != 1 ||
			obj.Size <= 0 || obj.Size > maxProgramBytes {
			return w, false
		}
		h, err := hashFile(f, obj.Size)
		after, ae := linuxIdentity(int(f.Fd()))
		if err != nil || ae != nil || h != wantExe || after != obj {
			return w, false
		}
		w.Exe = obj
	}
	statAfter, valid := baiduBoundedProc(prefix + "/stat")
	if !valid {
		return w, false
	}
	actualEnd := strings.LastIndexByte(statAfter, ')')
	if actualEnd < 0 || !strings.HasPrefix(statAfter, strconv.FormatUint(uint64(pid), 10)+" (") {
		return w, false
	}
	fieldsAfter := strings.Fields(statAfter[actualEnd+1:])
	return w, len(fieldsAfter) >= 20 && fieldsAfter[0] != "Z" && fieldsAfter[0] != "X" && fieldsAfter[19] == fields[19]
}

func baiduRootProcessStill(fd int) bool {
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	n, err := unix.Poll(poll, 0)
	return err == nil && n == 0 && poll[0].Revents == 0
}

func baiduLoadCredentialArray(raw []byte) (mask uint8, ok bool) {
	// body offset after variant signature/alignment for a(ss).
	const base = 8
	d := baiduUnitCursor{append(make([]byte, base), raw...), base}
	n, good := d.u()
	if !good || !d.align(8) || int(n) != len(d.bytes)-d.at {
		return 0, false
	}
	for d.at < len(d.bytes) {
		if !d.align(8) {
			return 0, false
		}
		name, a := d.s()
		source, b := d.s()
		if !a || !b {
			return 0, false
		}
		var bit uint8
		switch {
		case name == baiduProfileLeaf && source == "/etc/happy/credentials/baidu/profile.json":
			bit = 1
		case name == baiduAppKeyLeaf && source == "/etc/happy/credentials/baidu/app-key":
			bit = 2
		default:
			return 0, false
		}
		if mask&bit != 0 {
			return 0, false
		}
		mask |= bit
	}
	return mask, true
}

func (b *baiduFixedUnitBroker) baiduLoadedCredentialSources() bool {
	raw, ok := b.property(baiduServiceInterface, "LoadCredential", "a(ss)", 4)
	mask, exact := baiduLoadCredentialArray(raw)
	if !ok || !exact || mask != 3 {
		return false
	}
	raw, ok = b.property(baiduServiceInterface, "LoadCredentialEncrypted", "a(ss)", 4)
	mask, exact = baiduLoadCredentialArray(raw)
	if !ok || !exact || mask != 0 {
		return false
	}
	raw, ok = b.property(baiduServiceInterface, "ImportCredentialEx", "a(ss)", 4)
	mask, exact = baiduLoadCredentialArray(raw)
	if !ok || !exact || mask != 0 {
		return false
	}
	raw, ok = b.property(baiduServiceInterface, "ImportCredential", "as", 4)
	return ok && len(raw) == 4 && binary.LittleEndian.Uint32(raw) == 0
}

// The approved unit itself must contain the two and only two credential
// directives. Never query SetCredential* over D-Bus: those getters can
// return inline bytes. D-Bus also proves the loaded source list and no
// overrides/transient state/reload; the checked file digest is independent.
func baiduExactCredentialUnitText(raw []byte) bool {
	if len(raw) == 0 || len(raw) > 64<<10 || strings.ContainsAny(string(raw), "\x00\r\\") {
		return false
	}
	section := ""
	var mask uint8
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = line
			continue
		}
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		key, _, ok := strings.Cut(line, "=")
		if !ok || !strings.Contains(strings.TrimSpace(key), "Credential") {
			continue
		}
		if section != "[Service]" {
			return false
		}
		var bit uint8
		switch line {
		case "LoadCredential=baidu-profile:/etc/happy/credentials/baidu/profile.json":
			bit = 1
		case "LoadCredential=baidu-app-key:/etc/happy/credentials/baidu/app-key":
			bit = 2
		default:
			return false
		}
		if mask&bit != 0 {
			return false
		}
		mask |= bit
	}
	return mask == 3
}

func baiduMetadataOnlyRootLeaves(dir *os.File, uid, gid uint32) (pin baiduCredentialDirPin, p, k baiduRootStartupLeaf, ok bool) {
	pin, ro, valid := observeBaiduCredentialDir(dir)
	if !valid || !ro || !admitBaiduStockCredentialDir(dir, pin, uid, gid) {
		return pin, p, k, false
	}
	one := func(name string, max int64) (baiduRootStartupLeaf, bool) {
		f, err := openBaiduFDAt(dir, name, baiduLinuxOPath|syscall.O_NOFOLLOW)
		if err != nil {
			return baiduRootStartupLeaf{}, false
		}
		defer f.Close()
		o, ok := inspectBaiduCredentialLeaf(f, uid, gid, max)
		s := o.Stat
		return baiduRootStartupLeaf{uint64(s.Dev), uint64(s.Ino), o.Mount, uint64(s.Nlink), s.Size, s.Ctim.Sec*1e9 + s.Ctim.Nsec, s.Uid, s.Gid, s.Mode & 07777},
			ok && o.Mount == pin.Mount && uint64(s.Dev) == pin.Device
	}
	p, a := one(baiduProfileLeaf, 8192)
	k, b := one(baiduAppKeyLeaf, 4096)
	return pin, p, k, a && b && p.Inode != k.Inode && baiduStillFixedCredentialDirectory(dir, pin, uid, gid)
}

type baiduRootStartupSession struct {
	attest         func(context.Context) (baiduRootStartupObservation, error)
	confirmProduct func(context.Context, baiduRootStartupObservation, ProcessTuple) error
}

// Read-only collector for the real root controller. No endpoint, InvocationID,
// observation provider or raw credential comes from its caller. The frozen
// managed profile is not in stock main and there is no consumer call site.
func (c *ownedCustody) withBaiduRootStartupWitness(parent context.Context, approved baiduRootStartupApproval, afterStart UnitSnapshot,
	use func(context.Context, baiduRootStartupSession) error,
) error {
	if os.Geteuid() != 0 || parent == nil || parent.Err() != nil || invalidBaiduRootStartupCustody(c) ||
		use == nil || afterStart.MainPID <= 1 || afterStart.MainPID > uint64(^uint32(0)) ||
		afterStart.ActiveState != "active" || afterStart.SubState != "running" || afterStart.Job != "" ||
		afterStart.ControlGroup != baiduFixedCgroup || validateBaiduSelectedUnit(afterStart) != nil {
		return errBaiduRootWitnessRefused
	}
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	var a Activation
	var tx Transaction
	var installed InstallationReceipt
	if readRecord(c, "activation.json", &a) != nil || readRecord(c, "transaction.json", &tx) != nil || readRecord(c, "receipt.json", &installed) != nil ||
		a.InstallID != c.ownership.InstallID || installed.Owner != c.owner || !checkBaiduRootStartupPrivate(a, tx, installed, approved) {
		return errBaiduRootWitnessRefused
	}
	release, err := c.VerifyRelease(tx.SelectedRelease)
	if err != nil {
		return errBaiduRootWitnessRefused
	}
	unit, err := c.ReadUnit()
	if err != nil || digest(unit) != a.UnitSHA256 || !baiduExactCredentialUnitText(unit) {
		return errBaiduRootWitnessRefused
	}
	fs, ok := c.fs.(*linuxFS)
	if !ok {
		return errBaiduRootWitnessRefused
	}
	launcher, launcherObject, err := verifyProgram(fs, release, "happy-native")
	if err != nil {
		return errBaiduRootWitnessRefused
	}
	defer launcher.Close()
	product, productObject, err := verifyProgram(fs, release, "happy")
	if err != nil {
		return errBaiduRootWitnessRefused
	}
	defer product.Close()
	pid := uint32(afterStart.MainPID)
	mainFD, err := unix.PidfdOpen(int(pid), 0)
	if err != nil {
		return errBaiduRootWitnessRefused
	}
	defer unix.Close(mainFD)
	managerFD, err := unix.PidfdOpen(1, 0)
	if err != nil {
		return errBaiduRootWitnessRefused
	}
	defer unix.Close(managerFD)
	manager, ok := baiduReadRootProc(1, approved.ManagerSHA)
	launcherWitness, valid := baiduReadRootProc(pid, a.BinarySHA256)
	controller, local := baiduReadRootProc(uint32(os.Getpid()), "")
	boot, err := bootID()
	if !ok || !valid || !local || err != nil || boot != a.BootID || manager.Actor.UID != 0 || manager.Actor.GID != 0 ||
		launcherWitness.Actor.Cgroup != baiduFixedCgroup || launcherWitness.Actor.UID != a.UID || launcherWitness.Actor.GID != a.GID ||
		!sameObject(launcherWitness.Exe, productObject) || launcherWitness.MountNSDev != controller.MountNSDev ||
		launcherWitness.MountNSInode != controller.MountNSInode || manager.MountNSInode != controller.MountNSInode ||
		manager.MountNSDev != controller.MountNSDev || !baiduRootProcessStill(mainFD) || !baiduRootProcessStill(managerFD) {
		return errBaiduRootWitnessRefused
	}
	conn, err := connectBaiduRootStockBus(ctx)
	if err != nil {
		return errBaiduRootWitnessRefused
	}
	defer conn.Close()
	bus, err := observeBaiduBrokerManager(ctx, conn, syscall.Ucred{Pid: 1})
	if err != nil {
		return errBaiduRootWitnessRefused
	}
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		return errBaiduRootWitnessRefused
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	b := &baiduFixedUnitBroker{c: conn, r: bus.Reader, ctx: ctx, manager: bus.Name, client: bus.Client, serial: bus.LastSerial}
	if !b.locate(pid) || !b.retainedManager() {
		return errBaiduRootWitnessRefused
	}
	raw, ok := b.property(baiduUnitInterface, "InvocationID", "ay", 4)
	if !ok || len(raw) != 20 || binary.LittleEndian.Uint32(raw) != 16 {
		return errBaiduRootWitnessRefused
	}
	var invocation [16]byte
	copy(invocation[:], raw[4:])
	if invocation == ([16]byte{}) {
		return errBaiduRootWitnessRefused
	}
	p := baiduUnitPin{Launcher: path.Join(release.Directory, "happy"), UID: a.UID, GID: a.GID, Invocation: invocation}
	retired := false
	var latest baiduRootStartupObservation
	var serialMu sync.Mutex
	attest := func(q context.Context) (out baiduRootStartupObservation, err error) {
		serialMu.Lock()
		defer serialMu.Unlock()
		if retired || q == nil || q.Err() != nil || ctx.Err() != nil {
			return out, errBaiduRootWitnessRefused
		}
		retired = true
		live, ok := b.readUnit(p, launcherWitness.Actor)
		if !ok || live.Active != "active" || live.Sub != "running" || !b.baiduLoadedCredentialSources() || !b.retainedManager() {
			return out, errBaiduRootWitnessRefused
		}
		dir, e := openBaiduStockCredentialDirectoryMetadata()
		if e != nil {
			return out, errBaiduRootWitnessRefused
		}
		defer dir.Close()
		pin, profile, key, ok := baiduMetadataOnlyRootLeaves(dir, a.UID, a.GID)
		if !ok {
			return out, errBaiduRootWitnessRefused
		}
		m, pm := baiduReadRootProc(1, approved.ManagerSHA)
		l, pl := baiduReadRootProc(pid, a.BinarySHA256)
		z, pz := baiduReadRootProc(uint32(os.Getpid()), "")
		post, pu := b.readUnit(p, launcherWitness.Actor)
		actualPeer, pe := baiduBusPeer(conn)
		linked, le := c.ReadUnit()
		atBoot, be := bootID()
		prod, pre := linuxIdentity(int(product.Fd()))
		laun, lee := linuxIdentity(int(launcher.Fd()))
		if !pm || !pl || !pz || !pu || post != live || pe != nil || actualPeer != (syscall.Ucred{Pid: 1}) || le != nil || digest(linked) != a.UnitSHA256 ||
			be != nil || atBoot != boot || pre != nil || prod != productObject || lee != nil || laun != launcherObject ||
			m != manager || l != launcherWitness || z.MountNSDev != controller.MountNSDev || z.MountNSInode != controller.MountNSInode ||
			!baiduRootProcessStill(mainFD) || !baiduRootProcessStill(managerFD) || !b.baiduLoadedCredentialSources() ||
			!b.retainedManager() || !baiduStillFixedCredentialDirectory(dir, pin, a.UID, a.GID) || ctx.Err() != nil || q.Err() != nil {
			return out, errBaiduRootWitnessRefused
		}
		latest = baiduRootStartupObservation{BootID: boot, ManagerName: bus.Name, ManagerSHA: approved.ManagerSHA, UnitSHA: a.UnitSHA256,
			LauncherSHA: a.HelperSHA256, ProductSHA: a.BinarySHA256, Cgroup: l.Actor.Cgroup,
			UID: a.UID, GID: a.GID, ManagerUID: m.Actor.UID, ManagerPID: 1, MainPID: pid, ManagerStart: m.Actor.Start, MainStart: l.Actor.Start,
			RootMountNS: z.MountNSInode, MainMountNS: l.MountNSInode, Active: post.Active, Sub: post.Sub, Invocation: invocation,
			DirectoryReadOnly: true, Directory: pin, Profile: profile, Key: key}
		retired = false
		return latest, nil
	}
	confirmProduct := func(q context.Context, original baiduRootStartupObservation, ready ProcessTuple) error {
		serialMu.Lock()
		defer serialMu.Unlock()
		if retired || q == nil || q.Err() != nil || ctx.Err() != nil {
			return errBaiduRootWitnessRefused
		}
		// Exactly one final proof, including failure before a wire request.
		retired = true
		if original != latest || original.Invocation != invocation ||
			!baiduRootReadyContinuesStartup(original, ready) || ready.ExeInode != productObject.Inode {
			return errBaiduRootWitnessRefused
		}
		first, one := b.readUnit(p, launcherWitness.Actor)
		executed, ok := baiduReadRootProc(pid, a.BinarySHA256)
		m, managerOK := baiduReadRootProc(1, approved.ManagerSHA)
		second, two := b.readUnit(p, launcherWitness.Actor)
		peer, err := baiduBusPeer(conn)
		actualBoot, e := bootID()
		current, priv := c.ReadUnit()
		if !one || !two || !ok || !managerOK || first != second || first.Active != "active" || first.Sub != "running" ||
			first.Invocation != invocation || executed.Actor != launcherWitness.Actor ||
			executed.MountNSDev != launcherWitness.MountNSDev || executed.MountNSInode != launcherWitness.MountNSInode ||
			!sameObject(executed.Exe, productObject) || m != manager || err != nil || peer != (syscall.Ucred{Pid: 1}) ||
			e != nil || actualBoot != boot || priv != nil || digest(current) != a.UnitSHA256 ||
			!baiduRootProcessStill(mainFD) || !baiduRootProcessStill(managerFD) || !b.retainedManager() ||
			ctx.Err() != nil || q.Err() != nil {
			return errBaiduRootWitnessRefused
		}
		return nil
	}
	defer func() { serialMu.Lock(); retired = true; serialMu.Unlock() }()
	return use(ctx, baiduRootStartupSession{attest, confirmProduct})
}
