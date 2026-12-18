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
	"syscall"
	"time"
)

var errBaiduBusRefused = errors.New("baidu_prestart_broker_refused")

func baiduBusPeer(c *net.UnixConn) (syscall.Ucred, error) {
	var none syscall.Ucred
	if c == nil {
		return none, errBaiduBusRefused
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return none, errBaiduBusRefused
	}
	var peer *syscall.Ucred
	var sockErr error
	err = raw.Control(func(fd uintptr) {
		var kind int
		kind, sockErr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_TYPE)
		if sockErr != nil || kind != syscall.SOCK_STREAM {
			sockErr = errBaiduBusRefused
			return
		}
		peer, sockErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	if err != nil || sockErr != nil || peer == nil || peer.Pid <= 0 {
		return none, errBaiduBusRefused
	}
	return *peer, nil
}

// D-Bus EXTERNAL auth never negotiates descriptor passing here. Inspect
// ancillary data explicitly rather than accepting a malformed broker response.
// Go's UnixConn.ReadMsgUnix uses MSG_CMSG_CLOEXEC on Linux. Close any kernel-
// delivered descriptors, including the portion of a truncated message.
type baiduBusNoDescriptors struct{ socket *net.UnixConn }

func (c baiduBusNoDescriptors) Read(b []byte) (int, error) {
	// Linux aligns one descriptor's control message; even on platforms where
	// a second descriptor fits the alignment, no received descriptor is kept.
	var control [64]byte
	n, used, flags, _, err := c.socket.ReadMsgUnix(b, control[:syscall.CmsgSpace(4)])
	if used != 0 {
		msgs, _ := syscall.ParseSocketControlMessage(control[:used])
		for _, m := range msgs {
			if m.Header.Level != syscall.SOL_SOCKET || m.Header.Type != syscall.SCM_RIGHTS {
				continue
			}
			rights, _ := syscall.ParseUnixRights(&m)
			for _, fd := range rights {
				_ = syscall.Close(fd)
			}
		}
		return 0, errBaiduBusRefused
	}
	if err != nil || n < 0 || flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 {
		return 0, errBaiduBusRefused
	}
	if n == 0 {
		return 0, io.EOF
	}
	return n, nil
}

// authenticateBaiduBroker takes ownership on failure; on success the caller
// retains this exact Unix stream. The expected tuple must be supplied by a
// future trusted native broker locator, never by a user or environment. This
// authenticates a broker only, not a manager name, unit, invocation or process;
// a future manager adapter must verify those over the same connection.
func authenticateBaiduBroker(ctx context.Context, c *net.UnixConn, expected syscall.Ucred) (reader *bufio.Reader, err error) {
	refuse := func() (*bufio.Reader, error) { return nil, errBaiduBusRefused }
	if c == nil {
		return refuse()
	}
	defer func() {
		if err != nil {
			_ = c.Close()
		}
	}()
	if ctx == nil || ctx.Err() != nil || expected.Pid <= 0 {
		return refuse()
	}
	actual, e := baiduBusPeer(c)
	if e != nil || actual != expected {
		return refuse()
	} // no authentication bytes sent for the wrong peer
	deadline := time.Now().Add(2 * time.Second)
	if end, ok := ctx.Deadline(); ok && end.Before(deadline) {
		deadline = end
	}
	if c.SetDeadline(deadline) != nil {
		return refuse()
	}
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })
	defer stop()
	uid := strconv.Itoa(os.Geteuid())
	auth := []byte("\x00AUTH EXTERNAL " + hex.EncodeToString([]byte(uid)) + "\r\n")
	if n, e := c.Write(auth); e != nil || n != len(auth) {
		return refuse()
	}
	r := bufio.NewReaderSize(baiduBusNoDescriptors{c}, 64)
	line, e := r.ReadSlice('\n')
	if e != nil || len(line) != 37 || string(line[:3]) != "OK " || string(line[35:]) != "\r\n" || r.Buffered() != 0 {
		return refuse()
	}
	for _, b := range line[3:35] {
		if !(b >= '0' && b <= '9' || b >= 'a' && b <= 'f') {
			return refuse()
		}
	}
	again, e := baiduBusPeer(c)
	if e != nil || again != actual || ctx.Err() != nil {
		return refuse()
	}
	begin := []byte("BEGIN\r\n")
	if n, e := c.Write(begin); e != nil || n != len(begin) || !stop() || ctx.Err() != nil || c.SetDeadline(time.Time{}) != nil {
		return refuse()
	}
	return r, nil
}
