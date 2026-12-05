//go:build linux

package filebrowser_test

import (
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func dialPacedDownloadSocket(address string) (net.Conn, error) {
	d := net.Dialer{
		Timeout: time.Second,
		Control: func(_, _ string, socket syscall.RawConn) error {
			// Linux negotiates the receive window at connect time. Shrinking
			// SO_RCVBUF after the handshake can create a long zero-window
			// stall even with read() waiting. Size it before the SYN so the
			// fixture models intentional pacing, not that unrelated stall.
			var set error
			if e := socket.Control(func(fd uintptr) {
				set = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, 1024)
			}); e != nil {
				return e
			}
			return set
		},
	}
	return d.Dial("tcp4", address)
}
