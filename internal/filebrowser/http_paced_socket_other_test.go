//go:build !linux

package filebrowser_test

import (
	"net"
	"time"
)

func dialPacedDownloadSocket(address string) (net.Conn, error) {
	c, e := net.DialTimeout("tcp", address, time.Second)
	if e != nil {
		return nil, e
	}
	if e = c.(*net.TCPConn).SetReadBuffer(1024); e != nil {
		c.Close()
		return nil, e
	}
	return c, nil
}
