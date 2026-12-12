package linuxaddr

import (
	"context"
	"encoding/binary"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	discovery "happy.local/happy/internal/publicipdiscovery"
)

// Binding is the live interface tuple a caller has independently approved.
// A namespace cookie is boot-local. Never silently rebind a stale selection.
type Binding struct {
	NamespaceCookie uint64
	IfIndex         uint32
	Name            string
	Family          discovery.Family
}

type transport interface {
	cookie() (uint64, error)
	name(uint32) (string, error)
	send([]byte) error
	receive(context.Context, []byte) (int, *unix.SockaddrNetlink, int, error)
	close() error
}

type opener func() (transport, uint32, error)

// Snapshot makes a single filtered local route query for an already
// authorized binding. It neither discovers bindings nor grants authority.
// A match at both ends is not proof against delete/recreate of the same
// tuple or address changes after this observation. No unfiltered fallback.
func Snapshot(ctx context.Context, b Binding) (Candidate, error) {
	return snapshot(ctx, b, openRoute)
}

// A timer callback can lag the monotonic deadline under load.
func expired(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return nil
}

func (b Binding) matches(t transport) bool {
	cookie, err := t.cookie()
	if err != nil || cookie != b.NamespaceCookie {
		return false
	}
	name, err := t.name(b.IfIndex)
	return err == nil && name == b.Name
}

func snapshot(ctx context.Context, b Binding, open opener) (result Candidate, err error) {
	if ctx == nil || b.NamespaceCookie == 0 || b.IfIndex == 0 || b.IfIndex > 1<<31-1 ||
		b.Name == "" || len(b.Name) >= unix.IFNAMSIZ || strings.ContainsAny(b.Name, "\x00/: \t\r\n") ||
		(b.Family != discovery.IPv4 && b.Family != discovery.IPv6) {
		return Candidate{}, discovery.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if err := expired(ctx); err != nil {
		return Candidate{}, err
	}
	t, port, err := open()
	if err != nil {
		return Candidate{}, discovery.ErrUnavailable
	}
	defer func() {
		if t.close() != nil {
			result, err = Candidate{}, discovery.ErrUnavailable
		}
		if stop := expired(ctx); stop != nil {
			result, err = Candidate{}, stop
		}
	}()
	if port == 0 || ctx.Err() != nil || !b.matches(t) || ctx.Err() != nil {
		return Candidate{}, discovery.ErrUnavailable
	}
	af := byte(unix.AF_INET)
	if b.Family == discovery.IPv6 {
		af = unix.AF_INET6
	}
	// One request per newly bound, unsubscribed socket. Sequence numbers
	// never recur on this socket.
	const seq = 1
	q := make([]byte, unix.SizeofNlMsghdr+unix.SizeofIfAddrmsg)
	o := binary.NativeEndian
	o.PutUint32(q, uint32(len(q)))
	o.PutUint16(q[4:], unix.RTM_GETADDR)
	o.PutUint16(q[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	o.PutUint32(q[8:], seq)
	o.PutUint32(q[12:], port)
	q[16] = af
	o.PutUint32(q[20:], b.IfIndex)
	if expired(ctx) != nil || t.send(q) != nil {
		return Candidate{}, discovery.ErrUnavailable
	}
	rows, err := readDump(ctx, t, port, seq, b.IfIndex, af)
	if err != nil {
		return Candidate{}, err
	}
	c, err := Select(b.IfIndex, b.Family, rows)
	if err != nil {
		return Candidate{}, err
	}
	if expired(ctx) != nil || !b.matches(t) {
		return Candidate{}, discovery.ErrUnavailable
	}
	return c, nil
}

func readDump(ctx context.Context, t transport, port, seq, index uint32, af byte) ([][]byte, error) {
	const expected = unix.NLM_F_MULTI | unix.NLM_F_DUMP_FILTERED
	const header = unix.SizeofNlMsghdr
	o := binary.NativeEndian
	var rows [][]byte
	buf := make([]byte, 64<<10)
	remaining := 1 << 20
	for count := 0; count < 128 && remaining > 0; count++ {
		if err := expired(ctx); err != nil {
			return nil, err
		}
		n, from, flags, err := t.receive(ctx, buf)
		if err != nil || n <= 0 || n > len(buf) || n > remaining || flags != 0 || from == nil || from.Family != unix.AF_NETLINK || from.Pid != 0 || from.Groups != 0 {
			return nil, discovery.ErrUnavailable
		}
		remaining -= n
		for packet := buf[:n]; len(packet) > 0; {
			if len(packet) < header {
				return nil, discovery.ErrInvalid
			}
			size := int(o.Uint32(packet))
			if size < header || size > len(packet) || size%4 != 0 || o.Uint16(packet[6:]) != expected || o.Uint32(packet[8:]) != seq || o.Uint32(packet[12:]) != port {
				return nil, discovery.ErrInvalid
			}
			payload := packet[header:size]
			switch o.Uint16(packet[4:]) {
			case unix.NLMSG_DONE:
				if size != len(packet) || len(payload) != 4 || o.Uint32(payload) != 0 {
					return nil, discovery.ErrUnavailable
				}
				return rows, nil
			case unix.RTM_NEWADDR:
				if len(rows) >= 4096 || len(payload) < unix.SizeofIfAddrmsg || len(payload) > 4096 || payload[0] != af || o.Uint32(payload[4:]) != index {
					return nil, discovery.ErrInvalid
				}
				rows = append(rows, append([]byte(nil), payload...))
			default:
				return nil, discovery.ErrUnavailable
			}
			packet = packet[size:]
		}
	}
	return nil, discovery.ErrUnavailable
}

type routeFD int

func openRoute() (transport, uint32, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, 0, err
	}
	// Without strict checking older kernels may ignore the ifindex and
	// return every link. Never retry with a broader request.
	if unix.SetsockoptInt(fd, unix.SOL_NETLINK, unix.NETLINK_GET_STRICT_CHK, 1) == nil {
		strict, e := unix.GetsockoptInt(fd, unix.SOL_NETLINK, unix.NETLINK_GET_STRICT_CHK)
		if e == nil && strict == 1 && unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}) == nil {
			addr, e := unix.Getsockname(fd)
			if local, ok := addr.(*unix.SockaddrNetlink); e == nil && ok && local.Family == unix.AF_NETLINK && local.Groups == 0 && local.Pid != 0 {
				return routeFD(fd), local.Pid, nil
			}
		}
	}
	_ = unix.Close(fd)
	return nil, 0, discovery.ErrUnavailable
}

func (fd routeFD) close() error { return unix.Close(int(fd)) }
func (fd routeFD) cookie() (uint64, error) {
	return unix.GetsockoptUint64(int(fd), unix.SOL_SOCKET, unix.SO_NETNS_COOKIE)
}
func (fd routeFD) name(index uint32) (string, error) {
	r, err := unix.NewIfreq("")
	if err != nil {
		return "", err
	}
	r.SetUint32(index)
	if err = unix.IoctlIfreq(int(fd), unix.SIOCGIFNAME, r); err != nil {
		return "", err
	}
	return r.Name(), nil
}
func (fd routeFD) send(b []byte) error {
	return unix.Sendto(int(fd), b, unix.MSG_DONTWAIT, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
}
func (fd routeFD) receive(ctx context.Context, buf []byte) (int, *unix.SockaddrNetlink, int, error) {
	p := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	deadline, _ := ctx.Deadline()
	for ctx.Err() == nil {
		left := time.Until(deadline)
		if left <= 0 {
			return 0, nil, 0, context.DeadlineExceeded
		}
		n, err := unix.Poll(p, min(20, int(left/time.Millisecond)+1))
		if err == unix.EINTR || err == nil && n == 0 {
			continue
		}
		if err != nil || p[0].Revents != unix.POLLIN || ctx.Err() != nil {
			return 0, nil, 0, discovery.ErrUnavailable
		}
		n, _, flags, sender, err := unix.Recvmsg(int(fd), buf, nil, unix.MSG_DONTWAIT)
		if err == unix.EINTR || err == unix.EAGAIN {
			continue
		}
		from, _ := sender.(*unix.SockaddrNetlink)
		return n, from, flags, err
	}
	return 0, nil, 0, ctx.Err()
}
