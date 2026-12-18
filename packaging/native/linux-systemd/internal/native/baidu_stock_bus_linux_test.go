package native

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func baiduOwnedBroker(t *testing.T, kind int) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	p, err := syscall.Socketpair(syscall.AF_UNIX, kind|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	conns := make([]*net.UnixConn, 2)
	for i, fd := range p {
		f := os.NewFile(uintptr(fd), "owned-bus-peer")
		c, err := net.FileConn(f)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		conns[i] = c.(*net.UnixConn)
		t.Cleanup(func() { c.Close() })
	}
	return conns[0], conns[1]
}

func TestBaiduStockBusKernelCredentialsAndExternalAuth(t *testing.T) {
	for _, tc := range []struct {
		fault     string
		reply     string
		wantBegin bool
	}{
		{"trusted", "OK 0123456789abcdef0123456789abcdef\r\n", true},
		{"wrong PID", "", false},
		{"wrong UID", "", false},
		{"wrong GID", "", false},
		{"no EXTERNAL fallback", "REJECTED DBUS_COOKIE_SHA1 ANONYMOUS\r\n", false},
		{"early body", "OK 0123456789abcdef0123456789abcdef\r\nUNEXPECTED", false},
		{"bad GUID", "OK 0123456789ABCDEF0123456789ABCDEF\r\n", false},
		{"not CRLF", "OK 0123456789abcdef0123456789abcdef\n", false},
		{"oversized", "OK " + strings.Repeat("9", 1000) + "\r\n", false},
		{"ancillary", "OK 0123456789abcdef0123456789abcdef\r\n", false},
		{"truncated ancillary", "OK 0123456789abcdef0123456789abcdef\r\n", false},
		{"silence", "", false},
	} {
		t.Run(tc.fault, func(t *testing.T) {
			client, server := baiduOwnedBroker(t, syscall.SOCK_STREAM)
			expect := syscall.Ucred{Pid: int32(os.Getpid()), Uid: uint32(os.Geteuid()), Gid: uint32(os.Getegid())}
			if peer, e := baiduBusPeer(client); e != nil || peer != expect {
				t.Fatalf("kernel credentials mismatch: %v", e)
			}
			wrong := strings.HasPrefix(tc.fault, "wrong")
			switch tc.fault {
			case "wrong PID":
				expect.Pid++
			case "wrong UID":
				expect.Uid++
			case "wrong GID":
				expect.Gid++
			}
			var rights []byte
			if strings.Contains(tc.fault, "ancillary") {
				owned, err := os.Open(os.DevNull)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { owned.Close() })
				fds := []int{int(owned.Fd())}
				if tc.fault == "truncated ancillary" {
					for i := 0; i < 7; i++ {
						fds = append(fds, int(owned.Fd()))
					}
				}
				rights = syscall.UnixRights(fds...)
			}
			transcript := make(chan []string, 1)
			go func() {
				server.SetDeadline(time.Now().Add(time.Second))
				r := bufio.NewReader(server)
				first, _ := r.ReadString('\n')
				if len(rights) != 0 {
					server.WriteMsgUnix([]byte(tc.reply), rights, nil)
				} else if tc.reply != "" {
					io.WriteString(server, tc.reply)
				}
				after, _ := r.ReadString('\n')
				transcript <- []string{first, after}
			}()
			ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
			defer cancel()
			r, e := authenticateBaiduBroker(ctx, client, expect)
			if (e == nil) != tc.wantBegin || (r != nil) != tc.wantBegin {
				t.Fatalf("authentication result: %v", e)
			}
			if e != nil && !errors.Is(e, errBaiduBusRefused) {
				t.Fatalf("internal result was not redacted: %v", e)
			}
			_ = client.Close()
			got := <-transcript
			want := "\x00AUTH EXTERNAL " + hex.EncodeToString([]byte(strconv.Itoa(os.Geteuid()))) + "\r\n"
			if wrong {
				want = ""
			}
			if got[0] != want || (got[1] == "BEGIN\r\n") != tc.wantBegin || !tc.wantBegin && got[1] != "" {
				t.Fatalf("unexpected bounded transcript: %q", got)
			}
		})
	}
}

func TestBaiduStockBusRejectsUnixDatagramBeforeAuth(t *testing.T) {
	client, server := baiduOwnedBroker(t, syscall.SOCK_DGRAM)
	want := syscall.Ucred{Pid: int32(os.Getpid()), Uid: uint32(os.Geteuid()), Gid: uint32(os.Getegid())}
	server.SetDeadline(time.Now().Add(30 * time.Millisecond))
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	if r, e := authenticateBaiduBroker(ctx, client, want); r != nil || !errors.Is(e, errBaiduBusRefused) {
		t.Fatal("not a stream")
	}
	buf := make([]byte, 64)
	if n, _ := server.Read(buf); n > 0 {
		t.Fatal("non-stream received authentication")
	}
}
