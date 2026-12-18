package native

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"regexp"
	"syscall"
	"time"
)

const baiduBusDriver = "org.freedesktop.DBus"
const baiduBusDriverPath = "/org/freedesktop/DBus"
const baiduBusManagerName = "org.freedesktop.systemd1"

var errBaiduManagerRefused = errors.New("baidu_prestart_manager_broker_proof_refused")
var baiduDBusUnique = regexp.MustCompile(`^:[0-9]{1,16}\.[0-9]{1,16}$`)

type baiduBrokerManager struct {
	Name       string
	Client     string
	Reader     *bufio.Reader
	LastSerial uint32
}

func baiduDBusAlign(pos, n int) int { return (pos + n - 1) &^ (n - 1) }
func baiduDBusPad(b []byte, n int) []byte {
	return append(b, make([]byte, baiduDBusAlign(len(b), n)-len(b))...)
}
func baiduDBusString(b []byte, value string) []byte {
	b = binary.LittleEndian.AppendUint32(b, uint32(len(value)))
	return append(append(b, value...), 0)
}

// There is no arbitrary destination, interface, operation or interactive flag.
func baiduDBusDriverCall(serial uint32, member, argument string) []byte {
	b := make([]byte, 16)
	b[0], b[1], b[2], b[3] = 'l', 1, 2, 1 // NO_AUTO_START
	binary.LittleEndian.PutUint32(b[8:12], serial)
	put := func(code, sig byte, value string) {
		b = append(baiduDBusPad(b, 8), code, 1, sig, 0)
		if sig == 'g' {
			b = append(append(b, byte(len(value))), value...)
			b = append(b, 0)
			return
		}
		b = baiduDBusString(baiduDBusPad(b, 4), value)
	}
	put(1, 'o', baiduBusDriverPath)
	put(2, 's', baiduBusDriver)
	put(3, 's', member)
	put(6, 's', baiduBusDriver)
	if argument != "" {
		put(8, 'g', "s")
	}
	binary.LittleEndian.PutUint32(b[12:16], uint32(len(b)-16))
	b = baiduDBusPad(b, 8)
	if argument != "" {
		start := len(b)
		b = baiduDBusString(b, argument)
		binary.LittleEndian.PutUint32(b[4:8], uint32(len(b)-start))
	}
	return b
}

type baiduDBusWire struct {
	kind                                                byte
	reply                                               uint32
	sender, destination, path, iface, member, signature string
	body                                                []byte
}

func baiduDBusZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

func baiduDBusReadString(b []byte) (string, int, bool) {
	if len(b) < 5 {
		return "", 0, false
	}
	n := binary.LittleEndian.Uint32(b[:4])
	if n == 0 || n > uint32(len(b)-5) || b[4+n] != 0 {
		return "", 0, false
	}
	raw := b[4 : 4+n]
	for _, c := range raw {
		if c <= 0x20 || c >= 0x7f {
			return "", 0, false
		}
	}
	return string(raw), int(n) + 5, true
}

// These four driver calls need only three bounded variant types. No ancillary
// data can reach this decoder: it consumes the already authenticated reader
// layered over the fail-closed AF_UNIX ancillary filter.
func readBaiduDBusWire(r io.Reader) (baiduDBusWire, bool) {
	return readBaiduDBusWireFrom(r, baiduBusDriver, 256)
}

func readBaiduDBusWireFrom(r io.Reader, sender string, bodyMax uint32) (baiduDBusWire, bool) {
	var out baiduDBusWire
	var fixed [16]byte
	if _, e := io.ReadFull(r, fixed[:]); e != nil || fixed[0] != 'l' || (fixed[1] != 2 && fixed[1] != 4) ||
		fixed[2]&^byte(1) != 0 || fixed[3] != 1 || binary.LittleEndian.Uint32(fixed[8:12]) == 0 {
		return out, false
	}
	nb, nh := binary.LittleEndian.Uint32(fixed[4:8]), binary.LittleEndian.Uint32(fixed[12:16])
	if nb == 0 || nb > bodyMax || nh == 0 || nh > 1024 {
		return out, false
	}
	end := int(nh)
	boundary := baiduDBusAlign(end, 8)
	buf := make([]byte, boundary+int(nb))
	if _, e := io.ReadFull(r, buf); e != nil || !baiduDBusZero(buf[end:boundary]) {
		return out, false
	}
	out.kind, out.body = fixed[1], buf[boundary:]
	seen := uint16(0)
	for at := 0; at < end; {
		next := baiduDBusAlign(at, 8)
		if next+4 > end || !baiduDBusZero(buf[at:next]) {
			return out, false
		}
		code, signature := buf[next], buf[next+2]
		if code < 1 || code > 8 || buf[next+1] != 1 || buf[next+3] != 0 || seen&(1<<code) != 0 {
			return out, false
		}
		seen |= 1 << code
		at = next + 4
		switch code {
		case 5:
			if signature != 'u' || at+4 > end {
				return out, false
			}
			out.reply = binary.LittleEndian.Uint32(buf[at : at+4])
			at += 4
		case 8:
			if signature != 'g' || at+3 > end || buf[at] != 1 || buf[at+2] != 0 {
				return out, false
			}
			out.signature = string(buf[at+1])
			at += 3
		default:
			if (code == 1 && signature != 'o') || (code != 1 && signature != 's') {
				return out, false
			}
			v, n, ok := baiduDBusReadString(buf[at:end])
			if !ok {
				return out, false
			}
			at += n
			switch code {
			case 1:
				out.path = v
			case 2:
				out.iface = v
			case 3:
				out.member = v
			case 6:
				out.destination = v
			case 7:
				out.sender = v
			default:
				return out, false
			}
		}
	}
	seenReply := uint16(1<<5 | 1<<6 | 1<<7 | 1<<8)
	seenWelcome := uint16(1<<1 | 1<<2 | 1<<3 | 1<<6 | 1<<7 | 1<<8)
	return out, out.sender == sender && ((out.kind == 2 && seen == seenReply) || (out.kind == 4 && seen == seenWelcome))
}

func (m baiduDBusWire) text() (string, bool) {
	s, n, ok := baiduDBusReadString(m.body)
	return s, ok && m.signature == "s" && n == len(m.body)
}
func (m baiduDBusWire) number() (uint32, bool) {
	if m.signature != "u" || len(m.body) != 4 {
		return 0, false
	}
	return binary.LittleEndian.Uint32(m.body), true
}

func writeBaiduDBusCall(c io.Writer, serial uint32, member, argument string) bool {
	wire := baiduDBusDriverCall(serial, member, argument)
	n, e := c.Write(wire)
	return e == nil && n == len(wire)
}

func baiduDBusReply(r *bufio.Reader, destination string, serial uint32, allowWelcome bool) (baiduDBusWire, bool) {
	m, ok := readBaiduDBusWire(r)
	if ok && m.kind == 4 && allowWelcome {
		name, good := m.text()
		if !good || m.path != baiduBusDriverPath || m.iface != baiduBusDriver || m.member != "NameAcquired" ||
			m.destination != destination || name != destination {
			return m, false
		}
		m, ok = readBaiduDBusWire(r)
	}
	return m, ok && m.kind == 2 && m.reply == serial && (destination == "" || m.destination == destination)
}

// Only a closed broker query. Root UID/PID 1 and a stable unique name are
// necessary, not sufficient to admit a real active systemd invocation. The
// trusted locator and GetUnit/live-process attestation remain unwired; a
// caller must continue on c and the original Reader, not reconnect by name.
func observeBaiduBrokerManager(parent context.Context, c *net.UnixConn, peer syscall.Ucred) (result baiduBrokerManager, err error) {
	fail := func() (baiduBrokerManager, error) { return baiduBrokerManager{}, errBaiduManagerRefused }
	if c == nil {
		return fail()
	}
	defer func() {
		if err != nil {
			_ = c.Close()
		}
	}()
	if parent == nil {
		return fail()
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	r, e := authenticateBaiduBroker(ctx, c, peer)
	if e != nil {
		return fail()
	}
	deadline, _ := ctx.Deadline()
	if c.SetDeadline(deadline) != nil {
		return fail()
	}
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })
	defer stop()
	call := func(serial uint32, member, arg, to string, allow bool) (baiduDBusWire, bool) {
		if ctx.Err() != nil || !writeBaiduDBusCall(c, serial, member, arg) {
			return baiduDBusWire{}, false
		}
		return baiduDBusReply(r, to, serial, allow)
	}
	h, ok := call(1, "Hello", "", "", false)
	own, valid := h.text()
	if !ok || !valid || !baiduDBusUnique.MatchString(own) || h.destination != own {
		return fail()
	}
	n, ok := call(2, "GetNameOwner", baiduBusManagerName, own, true)
	manager, valid := n.text()
	if !ok || !valid || !baiduDBusUnique.MatchString(manager) || manager == own {
		return fail()
	}
	u, ok := call(3, "GetConnectionUnixUser", manager, own, false)
	uid, valid := u.number()
	if !ok || !valid || uid != 0 {
		return fail()
	}
	p, ok := call(4, "GetConnectionUnixProcessID", manager, own, false)
	pid, valid := p.number()
	if !ok || !valid || pid != 1 {
		return fail()
	}
	n, ok = call(5, "GetNameOwner", baiduBusManagerName, own, false)
	current, valid := n.text()
	if !ok || !valid || current != manager || r.Buffered() != 0 || !stop() || ctx.Err() != nil || c.SetDeadline(time.Time{}) != nil {
		return fail()
	}
	return baiduBrokerManager{Name: manager, Client: own, Reader: r, LastSerial: 5}, nil
}
