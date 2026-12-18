package native

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const baiduFixedUnit = "happy.service"
const baiduFixedUnitObject = "/org/freedesktop/systemd1/unit/happy_2eservice"
const baiduFixedCgroup = "/system.slice/happy.service"
const baiduManagerObject = "/org/freedesktop/systemd1"
const baiduManagerInterface = "org.freedesktop.systemd1.Manager"
const baiduUnitInterface = "org.freedesktop.systemd1.Unit"
const baiduServiceInterface = "org.freedesktop.systemd1.Service"
const baiduProperties = "org.freedesktop.DBus.Properties"

var errBaiduUnitRefused = errors.New("baidu_prestart_unit_refused")

type baiduUnitSelfWitness struct {
	PID, UID, GID uint32
	Start         uint64
	Cgroup        string
}

func baiduBoundedProc(name string) (string, bool) {
	f, e := os.Open(name)
	if e != nil {
		return "", false
	}
	defer f.Close()
	raw, e := io.ReadAll(io.LimitReader(f, 4097))
	return string(raw), e == nil && len(raw) > 0 && len(raw) <= 4096
}

func baiduUnitSelf() (baiduUnitSelfWitness, bool) {
	var w baiduUnitSelfWitness
	stat, ok := baiduBoundedProc("/proc/self/stat")
	end := strings.LastIndexByte(stat, ')')
	pid := os.Getpid()
	if !ok || end < 0 || !strings.HasPrefix(stat, strconv.Itoa(pid)+" (") {
		return w, false
	}
	fields := strings.Fields(stat[end+1:])
	if len(fields) < 20 {
		return w, false
	}
	start, e := strconv.ParseUint(fields[19], 10, 64)
	if e != nil || start == 0 || pid <= 1 {
		return w, false
	}
	raw, ok := baiduBoundedProc("/proc/self/cgroup")
	if !ok || !strings.HasSuffix(raw, "\n") {
		return w, false
	}
	raw = strings.TrimSuffix(raw, "\n")
	if !strings.HasPrefix(raw, "0::/") || strings.ContainsAny(raw, "\x00\r\n") {
		return w, false
	}
	cgroup := raw[3:]
	if path.Clean(cgroup) != cgroup {
		return w, false
	}
	return baiduUnitSelfWitness{PID: uint32(pid), UID: uint32(os.Geteuid()), GID: uint32(os.Getegid()), Start: start, Cgroup: cgroup}, true
}

func baiduUnitWitnessMatches(a, b baiduUnitSelfWitness, cgroup string) bool {
	return a.PID > 1 && a.Start != 0 && a == b && a.Cgroup == cgroup
}

func baiduUnitVariant(raw []byte, sig string, align int) ([]byte, bool) {
	start := len(sig) + 2
	if start > len(raw) || int(raw[0]) != len(sig) || string(raw[1:start-1]) != sig || raw[start-1] != 0 {
		return nil, false
	}
	aligned := baiduDBusAlign(start, align)
	if aligned >= len(raw) || !baiduDBusZero(raw[start:aligned]) {
		return nil, false
	}
	return raw[aligned:], true
}

type baiduUnitCursor struct {
	bytes []byte
	at    int
}

func (p *baiduUnitCursor) align(n int) bool {
	end := baiduDBusAlign(p.at, n)
	if end > len(p.bytes) || !baiduDBusZero(p.bytes[p.at:end]) {
		return false
	}
	p.at = end
	return true
}
func (p *baiduUnitCursor) u() (uint32, bool) {
	if !p.align(4) || p.at+4 > len(p.bytes) {
		return 0, false
	}
	u := binary.LittleEndian.Uint32(p.bytes[p.at : p.at+4])
	p.at += 4
	return u, true
}
func (p *baiduUnitCursor) s() (string, bool) {
	if !p.align(4) {
		return "", false
	}
	text, n, ok := baiduDBusReadString(p.bytes[p.at:])
	if !ok {
		return "", false
	}
	p.at += n
	return text, true
}

// Only the one future approved launcher and its sole fixed subcommand.
// Array/variant alignments are relative to the complete D-Bus message body;
// base is the offset of b relative to that body.
func baiduExactExecStart(b []byte, base int, launcher string, pid uint32) bool {
	if base&3 != 0 || base < 0 || base > 32 {
		return false
	}
	p := baiduUnitCursor{append(make([]byte, base), b...), base}
	declared, ok := p.u()
	if !ok || !p.align(8) || int(declared) != len(p.bytes)-p.at {
		return false
	}
	name, ok := p.s()
	if !ok || name != launcher {
		return false
	}
	args, ok := p.u()
	if !ok || int(args) > len(p.bytes)-p.at {
		return false
	}
	end := p.at + int(args)
	first, a := p.s()
	second, z := p.s()
	if !a || !z || p.at != end || first != launcher || second != "baidu-managed-start" {
		return false
	}
	ignore, ok := p.u()
	if !ok || ignore != 0 || !p.align(8) || p.at+32 > len(p.bytes) {
		return false
	}
	p.at += 32 // four typed timestamps, not authorization evidence
	execPID, ok := p.u()
	if !ok || execPID != pid {
		return false
	}
	_, a = p.u()
	_, z = p.u()
	return a && z && p.at == len(p.bytes)
}

type baiduUnitPin struct {
	Launcher   string
	UID, GID   uint32
	Invocation [16]byte
	StartJob   uint32
}

type baiduInstalledUnit struct {
	PID                 uint32
	Invocation          [16]byte
	Active, Sub, Cgroup string
	Job                 uint32
}

type baiduFixedUnitBroker struct {
	c               *net.UnixConn
	r               *bufio.Reader
	ctx             context.Context
	manager, client string
	serial          uint32
}

func (b *baiduFixedUnitBroker) call(sender, object, iface, method, sig string, body []byte) (baiduDBusWire, bool) {
	if b.ctx.Err() != nil || b.serial == ^uint32(0) {
		return baiduDBusWire{}, false
	}
	b.serial++
	frame := make([]byte, 16)
	frame[0], frame[1], frame[2], frame[3] = 'l', 1, 2, 1
	binary.LittleEndian.PutUint32(frame[4:8], uint32(len(body)))
	binary.LittleEndian.PutUint32(frame[8:12], b.serial)
	put := func(code, t byte, v string) {
		frame = append(baiduDBusPad(frame, 8), code, 1, t, 0)
		if t == 'g' {
			frame = append(append(frame, byte(len(v))), v...)
			frame = append(frame, 0)
		} else {
			frame = baiduDBusString(baiduDBusPad(frame, 4), v)
		}
	}
	put(1, 'o', object)
	put(2, 's', iface)
	put(3, 's', method)
	put(6, 's', sender)
	put(8, 'g', sig)
	binary.LittleEndian.PutUint32(frame[12:16], uint32(len(frame)-16))
	frame = append(baiduDBusPad(frame, 8), body...)
	if n, e := b.c.Write(frame); e != nil || n != len(frame) {
		return baiduDBusWire{}, false
	}
	reply, ok := readBaiduDBusWireFrom(b.r, sender, 2048)
	return reply, ok && reply.kind == 2 && reply.reply == b.serial && reply.destination == b.client
}

// Fixed methods only at the adapter boundary; do not expose call() externally.
func (b *baiduFixedUnitBroker) locate(pid uint32) bool {
	u, ok := b.call(b.manager, baiduManagerObject, baiduManagerInterface, "GetUnit", "s", baiduDBusString(nil, baiduFixedUnit))
	name, n, good := baiduDBusReadString(u.body)
	if !ok || !good || u.signature != "o" || n != len(u.body) || name != baiduFixedUnitObject {
		return false
	}
	u, ok = b.call(b.manager, baiduManagerObject, baiduManagerInterface, "GetUnitByPID", "u", binary.LittleEndian.AppendUint32(nil, pid))
	name, n, good = baiduDBusReadString(u.body)
	return ok && good && u.signature == "o" && n == len(u.body) && name == baiduFixedUnitObject
}
func (b *baiduFixedUnitBroker) retainedManager() bool {
	u, ok := b.call(baiduBusDriver, baiduBusDriverPath, baiduBusDriver, "GetNameOwner", "s", baiduDBusString(nil, baiduBusManagerName))
	n, good := u.text()
	return ok && good && n == b.manager
}
func (b *baiduFixedUnitBroker) property(iface, property, want string, align int) ([]byte, bool) {
	args := baiduDBusString(nil, iface)
	args = baiduDBusString(baiduDBusPad(args, 4), property)
	r, ok := b.call(b.manager, baiduFixedUnitObject, baiduProperties, "Get", "ss", args)
	if !ok || r.signature != "v" {
		return nil, false
	}
	return baiduUnitVariant(r.body, want, align)
}

func (b *baiduFixedUnitBroker) readUnit(p baiduUnitPin, self baiduUnitSelfWitness) (baiduInstalledUnit, bool) {
	var out baiduInstalledUnit
	if !b.locate(self.PID) {
		return out, false
	}
	str := func(iface, key string) (string, bool) {
		raw, ok := b.property(iface, key, "s", 4)
		v, n, valid := baiduDBusReadString(raw)
		return v, ok && valid && n == len(raw)
	}
	num := func(key string) (uint32, bool) {
		raw, ok := b.property(baiduServiceInterface, key, "u", 4)
		if !ok || len(raw) != 4 {
			return 0, false
		}
		return binary.LittleEndian.Uint32(raw), true
	}
	for _, e := range []struct{ iface, field, value string }{
		{baiduUnitInterface, "Id", baiduFixedUnit},
		{baiduUnitInterface, "LoadState", "loaded"},
		{baiduUnitInterface, "FragmentPath", "/etc/systemd/system/happy.service"},
		{baiduServiceInterface, "Type", "exec"},
	} {
		s, ok := str(e.iface, e.field)
		if !ok || s != e.value {
			return out, false
		}
	}
	for _, e := range []struct {
		field    string
		expected uint32
	}{
		{"MainPID", self.PID}, {"ControlPID", 0}, {"UID", self.UID}, {"GID", self.GID},
	} {
		v, ok := num(e.field)
		if !ok || v != e.expected {
			return out, false
		}
	}
	out.PID = self.PID
	var ok bool
	out.Cgroup, ok = str(baiduServiceInterface, "ControlGroup")
	if !ok || out.Cgroup != baiduFixedCgroup {
		return out, false
	}
	out.Active, ok = str(baiduUnitInterface, "ActiveState")
	if !ok {
		return out, false
	}
	out.Sub, ok = str(baiduUnitInterface, "SubState")
	if !ok {
		return out, false
	}
	// Both flags are required, not inferred from a pathname or empty drop-ins.
	for _, field := range []string{"Transient", "NeedDaemonReload"} {
		raw, ok := b.property(baiduUnitInterface, field, "b", 4)
		if !ok || len(raw) != 4 || !baiduDBusZero(raw) {
			return out, false
		}
	}
	drop, ok := b.property(baiduUnitInterface, "DropInPaths", "as", 4)
	if !ok || len(drop) != 4 || !baiduDBusZero(drop) {
		return out, false
	}
	inv, ok := b.property(baiduUnitInterface, "InvocationID", "ay", 4)
	if !ok || len(inv) != 20 || binary.LittleEndian.Uint32(inv) != 16 {
		return out, false
	}
	copy(out.Invocation[:], inv[4:])
	if out.Invocation != p.Invocation {
		return out, false
	}
	raw, ok := b.property(baiduUnitInterface, "Job", "(uo)", 8)
	if !ok || len(raw) < 10 {
		return out, false
	}
	out.Job = binary.LittleEndian.Uint32(raw[:4])
	name, n, ok := baiduDBusReadString(raw[4:])
	if !ok || n != len(raw)-4 {
		return out, false
	}
	switch {
	case out.Active == "active" && out.Sub == "running":
		if out.Job != 0 || name != "/" {
			return out, false
		}
	case out.Active == "activating" && out.Sub == "start":
		if p.StartJob == 0 || out.Job != p.StartJob || name != "/org/freedesktop/systemd1/job/"+strconv.FormatUint(uint64(out.Job), 10) {
			return out, false
		}
	default:
		return out, false
	}
	const execSig = "a(sasbttttuii)"
	raw, ok = b.property(baiduServiceInterface, "ExecStart", execSig, 4)
	return out, ok && baiduExactExecStart(raw, baiduDBusAlign(len(execSig)+2, 4), p.Launcher, self.PID)
}

// The existing inspection API is evidence-only. The internal bootstrap seam
// retains the original authenticated connection; it does not locate or open
// credentials, and no stock service calls it.
func inspectBaiduInstalledUnit(parent context.Context, c *net.UnixConn, peer syscall.Ucred, p baiduUnitPin) (out baiduInstalledUnit, err error) {
	err = withBaiduInstalledUnit(parent, c, peer, p,
		func(_ context.Context, u baiduInstalledUnit, _ func() (baiduInstalledUnit, error)) error {
			out = u
			return nil
		})
	return out, err
}

// use runs only after the original manager and real local process are proved.
// refresh stays on the exact Unix stream, reader, unique name and serial.
// A returning callback has no remaining lease, including on error or panic.
// No reconnect, generic method or credential operation is exposed.
func withBaiduInstalledUnit(parent context.Context, c *net.UnixConn, peer syscall.Ucred, p baiduUnitPin,
	use func(context.Context, baiduInstalledUnit, func() (baiduInstalledUnit, error)) error,
) error {
	if c == nil {
		return errBaiduUnitRefused
	}
	defer c.Close()
	prefix := "/opt/happy/releases/"
	if parent == nil || use == nil || p.UID == 0 || p.GID == 0 || p.Invocation == ([16]byte{}) ||
		!strings.HasPrefix(p.Launcher, prefix) || path.Clean(p.Launcher) != p.Launcher ||
		strings.Count(strings.TrimPrefix(p.Launcher, prefix), "/") != 1 || path.Base(p.Launcher) != "happy-native" {
		return errBaiduUnitRefused
	}
	self, ok := baiduUnitSelf()
	if !ok || self.Cgroup != baiduFixedCgroup || self.UID != p.UID || self.GID != p.GID {
		return errBaiduUnitRefused
	}
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	base, err := observeBaiduBrokerManager(ctx, c, peer)
	if err != nil {
		return errBaiduUnitRefused
	}
	end, _ := ctx.Deadline()
	if c.SetDeadline(end) != nil {
		return errBaiduUnitRefused
	}
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })
	defer stop()

	b := &baiduFixedUnitBroker{c: c, r: base.Reader, ctx: ctx, manager: base.Name, client: base.Client, serial: base.LastSerial}
	var mu sync.Mutex
	var last baiduInstalledUnit
	usable := true
	defer func() {
		mu.Lock()
		usable = false
		mu.Unlock()
	}()
	refresh := func() (baiduInstalledUnit, error) {
		mu.Lock()
		defer mu.Unlock()
		if !usable || ctx.Err() != nil {
			return baiduInstalledUnit{}, errBaiduUnitRefused
		}
		// Any failed check retires the lease rather than trying again.
		usable = false
		kernel, ok := baiduUnitSelf()
		actualPeer, err := baiduBusPeer(c)
		if !ok || !baiduUnitWitnessMatches(self, kernel, baiduFixedCgroup) ||
			err != nil || actualPeer != peer || !b.retainedManager() {
			return baiduInstalledUnit{}, errBaiduUnitRefused
		}
		now, ok := b.readUnit(p, self)
		if !ok || last.Active == "active" && now.Active != "active" || !b.retainedManager() {
			return baiduInstalledUnit{}, errBaiduUnitRefused
		}
		kernel, ok = baiduUnitSelf()
		actualPeer, err = baiduBusPeer(c)
		if !ok || !baiduUnitWitnessMatches(self, kernel, baiduFixedCgroup) ||
			err != nil || actualPeer != peer || ctx.Err() != nil {
			return baiduInstalledUnit{}, errBaiduUnitRefused
		}
		last, usable = now, true
		return now, nil
	}
	if _, err = refresh(); err != nil {
		return errBaiduUnitRefused
	}
	unit, err := refresh()
	if err != nil || use(ctx, unit, refresh) != nil || ctx.Err() != nil {
		return errBaiduUnitRefused
	}
	mu.Lock()
	ok = usable
	usable = false
	mu.Unlock()
	if !ok {
		return errBaiduUnitRefused
	}
	return nil
}
