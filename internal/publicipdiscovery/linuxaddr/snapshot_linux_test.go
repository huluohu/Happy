package linuxaddr

import (
	"context"
	"encoding/binary"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	discovery "happy.local/happy/internal/publicipdiscovery"
)

var testBinding = Binding{NamespaceCookie: 99, IfIndex: 7, Name: "wan0", Family: discovery.IPv6}

type routeFixture struct {
	rows                         [][]byte
	peer                         unix.SockaddrNetlink
	flags                        int
	sent                         []byte
	calls, checks, names, closed int
	change                       string
	cancel                       context.CancelFunc
}

func (f *routeFixture) open() (transport, uint32, error) { f.calls++; return f, 37, nil }
func (f *routeFixture) cookie() (uint64, error) {
	f.checks++
	if f.change == "other namespace" || f.change == "moved" && f.checks == 2 {
		return 101, nil
	}
	return 99, nil
}
func (f *routeFixture) name(i uint32) (string, error) {
	f.names++
	if i != 7 || f.change == "other name" || f.change == "renamed" && f.names == 2 {
		return "wan1", nil
	}
	return "wan0", nil
}
func (f *routeFixture) send(b []byte) error { f.sent = append(f.sent, b...); return nil }
func (f *routeFixture) receive(ctx context.Context, b []byte) (int, *unix.SockaddrNetlink, int, error) {
	if _, ok := ctx.Deadline(); !ok {
		panic("unbounded read")
	}
	if f.change == "timeout" {
		<-ctx.Done()
		return 0, nil, 0, ctx.Err()
	}
	if len(f.rows) == 0 {
		return 0, nil, 0, unix.EIO
	}
	row := f.rows[0]
	f.rows = f.rows[1:]
	if f.change == "cancel" && len(f.rows) == 0 {
		f.cancel()
	}
	copy(b, row)
	return len(row), &f.peer, f.flags, nil
}
func (f *routeFixture) close() error {
	f.closed++
	if f.change == "close failure" {
		return unix.EIO
	}
	return nil
}

func reply(kind uint16, body []byte) []byte {
	b := make([]byte, 16)
	binary.NativeEndian.PutUint32(b, uint32(len(body)+16))
	binary.NativeEndian.PutUint16(b[4:], kind)
	binary.NativeEndian.PutUint16(b[6:], unix.NLM_F_MULTI|unix.NLM_F_DUMP_FILTERED)
	binary.NativeEndian.PutUint32(b[8:], 1)
	binary.NativeEndian.PutUint32(b[12:], 37)
	return append(b, body...)
}
func complete() []byte         { return reply(unix.NLMSG_DONE, word(0)) }
func update(row []byte) []byte { return reply(unix.RTM_NEWADDR, row) }
func fixture(rows ...[]byte) *routeFixture {
	return &routeFixture{rows: rows, peer: unix.SockaddrNetlink{Family: unix.AF_NETLINK}}
}

func TestOneFilteredRequest(t *testing.T) {
	for _, tc := range []struct {
		family discovery.Family
		af     byte
		want   string
		rows   [][]byte
	}{
		{discovery.IPv6, unix.AF_INET6, stable, [][]byte{update(v6(stable, 0)), append(update(v6(other, unix.IFA_F_TEMPORARY)), complete()...)}},
		{discovery.IPv4, unix.AF_INET, "8.8.4.4", [][]byte{update(msg(7, unix.AF_INET, 1, address(unix.IFA_LOCAL, "8.8.4.4"), address(unix.IFA_ADDRESS, "8.8.8.8"))), complete()}},
	} {
		b := testBinding
		b.Family = tc.family
		f := fixture(tc.rows...)
		c, err := snapshot(context.Background(), b, f.open)
		if err != nil || c.Address.String() != tc.want || c.Family != b.Family || c.IfIndex != b.IfIndex || f.calls != 1 || f.checks != 2 || f.names != 2 || f.closed != 1 || len(f.rows) != 0 {
			t.Fatal(c, err, f)
		}
		q := f.sent
		o := binary.NativeEndian
		if len(q) != 24 || o.Uint32(q) != 24 || o.Uint16(q[4:]) != unix.RTM_GETADDR || o.Uint16(q[6:]) != unix.NLM_F_REQUEST|unix.NLM_F_DUMP || o.Uint32(q[8:]) != 1 || o.Uint32(q[12:]) != 37 || q[16] != tc.af || q[17]|q[18]|q[19] != 0 || o.Uint32(q[20:]) != 7 {
			t.Fatalf("unexpected query %x", q)
		}
	}
}

func TestRefuseIncompleteOrUnrelatedDump(t *testing.T) {
	good := update(v6(stable, 0))
	mutate := func(row []byte, pos int) []byte { b := append([]byte(nil), row...); b[pos] ^= 1; return b }
	intr := complete()
	binary.NativeEndian.PutUint16(intr[6:], unix.NLM_F_MULTI|unix.NLM_F_DUMP_FILTERED|unix.NLM_F_DUMP_INTR)
	for name, rows := range map[string][][]byte{
		"missing done": {good}, "interrupted": {good, intr}, "kernel errno": {good, reply(unix.NLMSG_ERROR, word(1))}, "dump errno": {good, reply(unix.NLMSG_DONE, word(1))},
		"no status": {good, reply(unix.NLMSG_DONE, nil)}, "duplicate done": {good, append(complete(), complete()...)},
		"wrong seq": {mutate(good, 8), complete()}, "wrong port": {good, mutate(complete(), 12)},
		"short header": {good, {1}}, "short data": {good[:len(good)-1], complete()},
		"other iface":   {good, update(msg(8, unix.AF_INET6, 0, address(unix.IFA_ADDRESS, other))), complete()},
		"other family":  {good, update(msg(7, unix.AF_INET, 0, address(unix.IFA_LOCAL, "8.8.8.8"))), complete()},
		"two addresses": {good, update(v6(other, 0)), complete()}, "oversize": {good, make([]byte, 65537), complete()},
		"temp only": {update(v6(other, 1)), complete()},
	} {
		t.Run(name, func(t *testing.T) {
			f := fixture(rows...)
			if c, err := snapshot(context.Background(), testBinding, f.open); err == nil || c != (Candidate{}) || f.closed != 1 {
				t.Fatal(c, err, f.closed)
			}
		})
	}
}
func TestRefuseLostBindingSenderAndDeadline(t *testing.T) {
	for _, change := range []string{"other namespace", "moved", "other name", "renamed", "userspace", "multicast", "truncated", "close failure", "cancel", "timeout", "unfiltered", "over budget"} {
		t.Run(change, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			good := update(v6(stable, 0))
			f := fixture(good, complete())
			f.change = change
			f.cancel = cancel
			switch change {
			case "userspace":
				f.peer.Pid = 91
			case "multicast":
				f.peer.Groups = 1
			case "truncated":
				f.flags = unix.MSG_TRUNC
			case "unfiltered":
				binary.NativeEndian.PutUint16(good[6:], unix.NLM_F_MULTI)
			case "over budget":
				for i := 0; i < 128; i++ {
					f.rows = append([][]byte{good}, f.rows...)
				}
			}
			c, err := snapshot(ctx, testBinding, f.open)
			if c != (Candidate{}) || err == nil || f.closed != 1 {
				t.Fatal(c, err, f.closed)
			}
			if change == "other namespace" && f.names != 0 {
				t.Fatal("looked up name in wrong namespace")
			}
			if (change == "other namespace" || change == "other name") && len(f.sent) != 0 {
				t.Fatal("sent before identity check")
			}
			if change == "cancel" && err != context.Canceled || change == "timeout" && err != context.DeadlineExceeded {
				t.Fatal(err)
			}
			if change == "over budget" && len(f.rows) == 0 {
				t.Fatal("read beyond bounded datagrams")
			}
		})
	}
}
func TestInvalidBindingNeverOpens(t *testing.T) {
	for _, change := range []string{"nil", "cancel", "empty", "zero", "index", "family", "name"} {
		b := testBinding
		ctx, cancel := context.WithCancel(context.Background())
		switch change {
		case "nil":
			ctx = nil
		case "cancel":
			cancel()
		case "empty":
			b.Name = ""
		case "zero":
			b.NamespaceCookie = 0
		case "index":
			b.IfIndex = 0
		case "family":
			b.Family = ""
		case "name":
			b.Name = "bad\x00name"
		}
		f := fixture()
		c, err := snapshot(ctx, b, f.open)
		cancel()
		if err == nil || c != (Candidate{}) || f.calls != 0 {
			t.Fatal(change, c, err)
		}
	}
}
