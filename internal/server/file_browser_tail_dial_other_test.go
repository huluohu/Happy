//go:build !linux

package server

import (
	"context"
	"net"
)

func dialFileKernelTail(ctx context.Context, address string) (*net.TCPConn, error) {
	c, err := new(net.Dialer).DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	tcp := c.(*net.TCPConn)
	if err := tcp.SetReadBuffer(1024); err != nil {
		tcp.Close()
		return nil, err
	}
	return tcp, nil
}
