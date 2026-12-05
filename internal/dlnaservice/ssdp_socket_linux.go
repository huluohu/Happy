//go:build linux

package dlnaservice

import (
	"errors"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// The Linux multicast and unicast SSDP sockets share port 1900, but each
// binds only its exact address. net.ListenUDP turns a multicast bind into
// a wildcard; open our explicitly approved IPv4 group at the syscall instead.
func listenSSDPReuseExact(address *net.UDPAddr, multicast bool) (*net.UDPConn, error) {
	if address == nil || address.IP.To4() == nil || address.IP.IsUnspecified() ||
		address.IP.IsMulticast() != multicast || address.Port < 0 || address.Port > 65535 {
		return nil, errors.New("dlna_invalid_ssdp_listener")
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.IPPROTO_UDP)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "dlna-ssdp")
	defer file.Close()
	if err = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
		return nil, err
	}
	sa := &unix.SockaddrInet4{Port: address.Port}
	copy(sa.Addr[:], address.IP.To4())
	if err = unix.Bind(fd, sa); err != nil {
		return nil, err
	}
	pc, err := net.FilePacketConn(file) // owns a distinct descriptor
	if err != nil {
		return nil, err
	}
	udp, ok := pc.(*net.UDPConn)
	if !ok {
		pc.Close()
		return nil, errors.New("dlna_udp_listener_unavailable")
	}
	return udp, nil
}

func listenSSDPUnicast(address *net.UDPAddr, multicast bool) (*net.UDPConn, error) {
	if multicast {
		return listenSSDPReuseExact(address, false)
	}
	return net.ListenUDP("udp4", address)
}

func listenSSDPMulticast(address *net.UDPAddr) (*net.UDPConn, error) {
	return listenSSDPReuseExact(address, true)
}
