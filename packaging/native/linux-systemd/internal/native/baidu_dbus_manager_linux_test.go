package native

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Independent minimal test writer, with fixture-owned public D-Bus values.
func baiduWireReplyFixture(kind byte, serial uint32, signature byte, value string, number uint32, owner string, fault string) []byte {
	p := make([]byte, 16)
	p[0], p[1], p[3] = 'l', kind, 1
	put := func(b []byte, n uint32) []byte { return binary.LittleEndian.AppendUint32(b, n) }
	str := func(b []byte, v string) []byte { return append(append(put(b, uint32(len(v))), v...), 0) }
	field := func(code, sig byte) {
		for len(p)%8 != 0 {
			p = append(p, 0)
		}
		p = append(p, code, 1, sig, 0)
	}
	if kind == 4 {
		field(1, 'o')
		p = str(p, "/org/freedesktop/DBus")
		field(2, 's')
		p = str(p, "org.freedesktop.DBus")
		field(3, 's')
		p = str(p, "NameAcquired")
	} else if fault != "missing-serial" {
		field(5, 'u')
		want := serial
		if fault == "wrong-serial" {
			want++
		}
		p = put(p, want)
	}
	if fault == "duplicate" {
		field(5, 'u')
		p = put(p, serial)
	}
	field(6, 's')
	if fault == "wrong-destination" {
		owner = ":1.99"
	}
	p = str(p, owner)
	field(7, 's')
	sender := "org.freedesktop.DBus"
	if fault == "wrong-sender" {
		sender = ":1.8"
	}
	p = str(p, sender)
	field(8, 'g')
	p = append(p, 1, signature, 0)
	if fault == "unix-fds" {
		field(9, 'u')
		p = put(p, 1)
	}
	binary.LittleEndian.PutUint32(p[12:16], uint32(len(p)-16))
	for len(p)%8 != 0 {
		p = append(p, 0)
	}
	begin := len(p)
	if signature == 's' {
		p = str(p, value)
	} else {
		p = put(p, number)
	}
	if fault == "data" {
		p = append(p, 9)
	}
	if fault == "size" {
		binary.LittleEndian.PutUint32(p[12:16], 4096)
	}
	binary.LittleEndian.PutUint32(p[4:8], uint32(len(p)-begin))
	binary.LittleEndian.PutUint32(p[8:12], serial+100)
	return p
}

func TestBaiduDBusManagerClosedDialogue(t *testing.T) {
	for _, kind := range []string{"ok", "no-welcome", "wrong-serial", "missing-serial", "duplicate", "wrong-sender", "wrong-destination", "unix-fds", "actual-fds", "data", "size", "wrong-signature", "wrong-uid", "wrong-pid", "manager-changed", "unsolicited", "wrong-welcome", "silence"} {
		t.Run(kind, func(t *testing.T) {
			c, s := baiduOwnedBroker(t, syscall.SOCK_STREAM)
			transcript := make(chan int, 1)
			go baiduManagerFixture(s, kind, transcript)
			ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
			defer cancel()
			peer := syscall.Ucred{Pid: int32(os.Getpid()), Uid: uint32(os.Geteuid()), Gid: uint32(os.Getegid())}
			got, e := observeBaiduBrokerManager(ctx, c, peer)
			_ = c.Close()
			calls := <-transcript
			ok := kind == "ok" || kind == "no-welcome"
			if ok {
				if e != nil || got.Name != ":1.7" || got.Reader == nil || calls != 5 {
					t.Fatalf("legitimate dialogue refused calls=%d error=%v", calls, e)
				}
			} else if !errors.Is(e, errBaiduManagerRefused) || got.Name != "" || got.Reader != nil {
				t.Fatalf("untrusted result: %v calls=%d", e, calls)
			}
		})
	}
}

func baiduManagerFixture(s *net.UnixConn, kind string, done chan<- int) {
	calls := 0
	defer func() { _ = s.Close(); done <- calls }()
	_ = s.SetDeadline(time.Now().Add(time.Second))
	br := bufio.NewReader(s)
	auth, _ := br.ReadString('\n')
	if !strings.HasPrefix(auth, "\x00AUTH EXTERNAL ") {
		return
	}
	io.WriteString(s, "OK 0123456789abcdef0123456789abcdef\r\n")
	begin, _ := br.ReadString('\n')
	if begin != "BEGIN\r\n" {
		return
	}
	for i, member := range []string{"Hello", "GetNameOwner", "GetConnectionUnixUser", "GetConnectionUnixProcessID", "GetNameOwner"} {
		header := make([]byte, 16)
		if _, e := io.ReadFull(br, header); e != nil {
			return
		}
		id := binary.LittleEndian.Uint32(header[8:12])
		hs := binary.LittleEndian.Uint32(header[12:16])
		bs := binary.LittleEndian.Uint32(header[4:8])
		if id != uint32(i+1) || hs > 512 || bs > 200 || string(header[:4]) != "l\x01\x02\x01" {
			return
		}
		frame := make([]byte, int((hs+7)&^7)+int(bs))
		if _, e := io.ReadFull(br, frame); e != nil || !regexp.MustCompile("(?-i)"+member+"\x00").Match(frame) {
			return
		}
		if i >= 1 {
			expect := ":1.7"
			if i == 1 || i == 4 {
				expect = "org.freedesktop.systemd1"
			}
			if string(frame[len(frame)-int(bs)+4:]) != expect+"\x00" {
				return
			}
		}
		calls++
		destination, value, signature, number := ":1.2", ":1.7", byte('s'), uint32(0)
		fault := ""
		if i == 0 {
			value = destination
		}
		if i == 2 || i == 3 {
			signature = 'u'
		}
		if i == 3 {
			number = 1
		}
		if i == 1 {
			switch kind {
			case "silence":
				_, _ = io.Copy(io.Discard, br)
				return
			case "unsolicited":
				s.Write(baiduWireReplyFixture(4, id, 's', destination, 0, destination, ""))
				return
			case "wrong-signature":
				signature = 'u'
			default:
				fault = kind
			}
		}
		if i == 2 && kind == "wrong-uid" {
			number = 1000
		}
		if i == 3 && kind == "wrong-pid" {
			number = 2
		}
		if i == 4 && kind == "manager-changed" {
			value = ":1.8"
		}
		wire := baiduWireReplyFixture(2, id, signature, value, number, destination, fault)
		if i == 1 && kind == "actual-fds" {
			owned, e := os.Open(os.DevNull)
			if e != nil {
				return
			}
			_, _, _ = s.WriteMsgUnix(wire, syscall.UnixRights(int(owned.Fd())), nil)
			_ = owned.Close()
			return
		}
		s.Write(wire)
		if i == 0 && kind != "no-welcome" {
			welcome := destination
			if kind == "wrong-welcome" {
				welcome = ":1.99"
			}
			s.Write(baiduWireReplyFixture(4, id+30, 's', welcome, 0, destination, ""))
		}
	}
}
