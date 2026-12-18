package native

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

func baiduUnitTestExec(launcher string, pid uint32, ignore uint32) []byte {
	b := []byte{0, 0, 0, 0, 0, 0, 0, 0}
	text := func(b []byte, v string) []byte {
		return append(append(binary.LittleEndian.AppendUint32(b, uint32(len(v))), v...), 0)
	}
	b = text(b, launcher)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	length := len(b)
	b = append(b, 0, 0, 0, 0)
	start := len(b)
	b = text(b, launcher)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	b = text(b, "baidu-managed-start")
	binary.LittleEndian.PutUint32(b[length:start], uint32(len(b)-start))
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	b = binary.LittleEndian.AppendUint32(b, ignore)
	for len(b)%8 != 0 {
		b = append(b, 0)
	}
	b = append(b, make([]byte, 32)...)
	b = binary.LittleEndian.AppendUint32(b, pid)
	b = append(b, make([]byte, 8)...)
	binary.LittleEndian.PutUint32(b[:4], uint32(len(b)-8))
	return b
}

func TestBaiduInstalledUnitExactExecStruct(t *testing.T) {
	pin := "/opt/happy/releases/fixture-release/happy-native"
	good := baiduUnitTestExec(pin, 79, 0)
	if !baiduExactExecStart(good, 0, pin, 79) {
		t.Fatal("valid fixed command rejected")
	}
	cases := [][]byte{baiduUnitTestExec(pin, 79, 1), baiduUnitTestExec(pin, 80, 0),
		baiduUnitTestExec(pin+"-other", 79, 0), append(append([]byte{}, good...), 0), good[:len(good)-1]}
	for _, b := range cases {
		if baiduExactExecStart(b, 0, pin, 79) {
			t.Fatal("changed command/publication accepted")
		}
	}
}

func TestBaiduInstalledUnitTypedVariants(t *testing.T) {
	wire := func(signature string, value []byte, align int) []byte {
		w := append(append([]byte{byte(len(signature))}, signature...), 0)
		for len(w)%align != 0 {
			w = append(w, 0)
		}
		return append(w, value...)
	}
	buf := wire("ay", append(binary.LittleEndian.AppendUint32(nil, 16), make([]byte, 16)...), 4)
	if b, ok := baiduUnitVariant(buf, "ay", 4); !ok || len(b) != 20 {
		t.Fatal("typed array rejected")
	}
	if _, ok := baiduUnitVariant(buf, "u", 4); ok {
		t.Fatal("foreign variant passed")
	}
	if _, ok := baiduUnitVariant([]byte{1, 'u', 0, 9, 0, 0, 0, 0}, "u", 4); ok {
		t.Fatal("nonzero alignment padding accepted")
	}
	if _, ok := baiduUnitVariant(wire("s", nil, 4), "s", 4); ok {
		t.Fatal("absent typed payload accepted")
	}
}

func TestBaiduInstalledUnitUsesActualKernelSelf(t *testing.T) {
	t.Setenv("MAINPID", "1")
	t.Setenv("INVOCATION_ID", strings.Repeat("a", 32))
	t.Setenv("SYSTEMD_EXEC_PID", "1")
	self, ok := baiduUnitSelf()
	if !ok || self.PID != uint32(os.Getpid()) || self.Start == 0 || self.UID != uint32(os.Geteuid()) || self.GID != uint32(os.Getegid()) {
		t.Fatal("real process witness was not derived from kernel")
	}
	bad := self
	bad.PID = 1
	if baiduUnitWitnessMatches(self, bad, self.Cgroup) {
		t.Fatal("forged pid matched")
	}
	bad = self
	bad.Start++
	if baiduUnitWitnessMatches(self, bad, self.Cgroup) {
		t.Fatal("reused pid matched")
	}
	if baiduUnitWitnessMatches(self, self, "/unit-not-observed.service") {
		t.Fatal("caller cgroup matched")
	}
}

func baiduUnitWireFixture(serial uint32, sender, signature string, body []byte) []byte {
	b := make([]byte, 16)
	b[0], b[1], b[3] = 'l', 2, 1
	binary.LittleEndian.PutUint32(b[4:8], uint32(len(body)))
	binary.LittleEndian.PutUint32(b[8:12], 100+serial)
	appendHeader := func(id, kind byte, s string) {
		for len(b)%8 != 0 {
			b = append(b, 0)
		}
		b = append(b, id, 1, kind, 0)
		switch kind {
		case 'u':
			b = binary.LittleEndian.AppendUint32(b, serial)
		case 'g':
			b = append(append(b, byte(len(s))), s...)
			b = append(b, 0)
		default:
			b = append(append(binary.LittleEndian.AppendUint32(b, uint32(len(s))), s...), 0)
		}
	}
	appendHeader(5, 'u', "")
	appendHeader(6, 's', ":1.2")
	appendHeader(7, 's', sender)
	appendHeader(8, 'g', signature)
	binary.LittleEndian.PutUint32(b[12:16], uint32(len(b)-16))
	for len(b)%8 != 0 {
		b = append(b, 0)
	}
	return append(b, body...)
}

func TestBaiduInstalledUnitOwnedPropertyDialogue(t *testing.T) {
	for _, kind := range []string{"typed", "wrong sender", "pid object", "wrong invocation", "wrong main", "wrong group", "wrong exec", "unexpected reload", "wrong phase", "extra data", "timeout"} {
		t.Run(kind, func(t *testing.T) {
			c, s := baiduOwnedBroker(t, syscall.SOCK_STREAM)
			self, ok := baiduUnitSelf()
			if !ok {
				t.Fatal("missing real proc self")
			}
			p := baiduUnitPin{Launcher: "/opt/happy/releases/fixture-release/happy-native", UID: self.UID, GID: self.GID, Invocation: [16]byte{9}}
			type row struct {
				key, sig string
				align    int
				payload  []byte
			}
			str := func(key, value string) row { return row{key, "s", 4, baiduDBusString(nil, value)} }
			num := func(key string, n uint32) row { return row{key, "u", 4, binary.LittleEndian.AppendUint32(nil, n)} }
			pid := self.PID
			if kind == "wrong main" {
				pid++
			}
			var inv = [16]byte{9}
			if kind == "wrong invocation" {
				inv[0]++
			}
			group := baiduFixedCgroup
			if kind == "wrong group" {
				group += "/unexpected"
			}
			launcher := p.Launcher
			if kind == "wrong exec" {
				launcher += "-not-pinned"
			}
			reload := uint32(0)
			if kind == "unexpected reload" {
				reload = 1
			}
			sub := "running"
			if kind == "wrong phase" {
				sub = "dead"
			}
			props := []row{
				str("Id", baiduFixedUnit), str("LoadState", "loaded"), str("FragmentPath", "/etc/systemd/system/happy.service"), str("Type", "exec"),
				num("MainPID", pid), num("ControlPID", 0), num("UID", self.UID), num("GID", self.GID),
				str("ControlGroup", group), str("ActiveState", "active"), str("SubState", sub),
				{"Transient", "b", 4, make([]byte, 4)}, {"NeedDaemonReload", "b", 4, binary.LittleEndian.AppendUint32(nil, reload)},
				{"DropInPaths", "as", 4, make([]byte, 4)}, {"InvocationID", "ay", 4, append(binary.LittleEndian.AppendUint32(nil, 16), inv[:]...)},
				{"Job", "(uo)", 8, baiduDBusString(make([]byte, 4), "/")},
				{"ExecStart", "a(sasbttttuii)", 4, baiduUnitTestExec(launcher, self.PID, 0)},
			}
			done := make(chan bool, 1)
			go func() {
				exact := false
				defer func() { _ = s.Close(); done <- exact }()
				_ = s.SetDeadline(time.Now().Add(time.Second))
				for i := range len(props) + 2 {
					h := make([]byte, 16)
					if _, e := io.ReadFull(s, h); e != nil {
						return
					}
					serial := binary.LittleEndian.Uint32(h[8:12])
					hn, bn := binary.LittleEndian.Uint32(h[12:16]), binary.LittleEndian.Uint32(h[4:8])
					if serial != uint32(i+6) || hn > 1024 || bn > 256 {
						return
					}
					b := make([]byte, int((hn+7)&^7)+int(bn))
					if _, e := io.ReadFull(s, b); e != nil {
						return
					}
					broker := ":1.7"
					sig := "o"
					var value []byte
					if i < 2 {
						object := baiduFixedUnitObject
						if i == 1 {
							if bn != 4 || binary.LittleEndian.Uint32(b[len(b)-4:]) != self.PID {
								return
							}
							if kind == "pid object" {
								object = "/wrong"
							}
						}
						value = baiduDBusString(nil, object)
					} else {
						prop := props[i-2]
						if !strings.Contains(string(b[len(b)-int(bn):]), prop.key+"\x00") {
							return
						}
						if prop.key == "MainPID" && kind == "timeout" {
							_, _ = io.Copy(io.Discard, s)
							return
						}
						sig = "v"
						value = append(append([]byte{byte(len(prop.sig))}, prop.sig...), 0)
						value = append(baiduDBusPad(value, prop.align), prop.payload...)
						if prop.key == "MainPID" && kind == "extra data" {
							value = append(value, 0)
						}
						if prop.key == "MainPID" && kind == "wrong sender" {
							broker = ":1.8"
						}
					}
					if _, e := s.Write(baiduUnitWireFixture(serial, broker, sig, value)); e != nil {
						return
					}
				}
				exact = true
			}()
			_ = c.SetDeadline(time.Now().Add(100 * time.Millisecond))
			b := &baiduFixedUnitBroker{c: c, r: bufio.NewReader(baiduBusNoDescriptors{c}), ctx: t.Context(), manager: ":1.7", client: ":1.2", serial: 5}
			out, got := b.readUnit(p, self)
			_ = c.Close()
			all := <-done
			if kind == "typed" {
				if !got || !all || out.PID != self.PID || out.Invocation != p.Invocation {
					t.Fatal("fixed fully typed dialogue refused")
				}
			} else if got {
				t.Fatal("bad property dialogue accepted")
			}
		})
	}
}

func TestBaiduInstalledUnitRefusesForeignRealCgroupBeforeBus(t *testing.T) {
	self, ok := baiduUnitSelf()
	if !ok {
		t.Fatal("missing proc witness")
	}
	if self.Cgroup == baiduFixedCgroup {
		t.Skip("requires an isolated fixture outside the product unit")
	}
	c, s := baiduOwnedBroker(t, syscall.SOCK_STREAM)
	pin := baiduUnitPin{Launcher: "/opt/happy/releases/fixture-release/happy-native", UID: self.UID, GID: self.GID, Invocation: [16]byte{1}}
	peer := syscall.Ucred{Pid: int32(os.Getpid()), Uid: self.UID, Gid: self.GID}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if got, e := inspectBaiduInstalledUnit(ctx, c, peer, pin); !errors.Is(e, errBaiduUnitRefused) || got.PID != 0 {
		t.Fatal("foreign cgroup was granted")
	}
	_ = s.SetDeadline(time.Now().Add(50 * time.Millisecond))
	b := make([]byte, 64)
	if n, _ := s.Read(b); n != 0 {
		t.Fatal("foreign cgroup contacted broker")
	}
}
