//go:build !linux

package dlnaservice

import (
	"errors"
	"net"
)

func listenSSDPUnicast(address *net.UDPAddr, _ bool) (*net.UDPConn, error) {
	return net.ListenUDP("udp4", address)
}

func listenSSDPMulticast(address *net.UDPAddr) (*net.UDPConn, error) {
	conn, err := net.ListenUDP("udp4", address)
	if err != nil {
		return nil, err
	}
	local := conn.LocalAddr().(*net.UDPAddr)
	if !local.IP.Equal(address.IP) || local.Port != address.Port {
		conn.Close()
		return nil, errors.New("dlna_exact_multicast_listener_unavailable")
	}
	return conn, nil
}
