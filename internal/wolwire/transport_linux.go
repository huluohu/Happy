//go:build linux

package wolwire

import (
	"net"

	"golang.org/x/sys/unix"
)

func platformInterfaces() (InterfaceInventory, error) {
	return collectInterfaces(net.Interfaces, func(i net.Interface) ([]net.Addr, error) { return i.Addrs() })
}
func openPlatformSocket(target Target, packet [102]byte) (payloadSocket, error) {
	return newNativeSocket(target, packet, socketSystem{
		socket: func() (int, error) {
			return unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, unix.IPPROTO_UDP)
		},
		closeOnExec: unix.CloseOnExec,
		nonblock:    func(fd int) error { return unix.SetNonblock(fd, true) },
		bind:        func(fd int, source [4]byte) error { return unix.Bind(fd, &unix.SockaddrInet4{Addr: source}) },
		broadcast:   func(fd int) error { return unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_BROADCAST, 1) },
		confine: func(_ int, index int, source [4]byte) ([]byte, error) {
			if index < 1 || int64(index) > 2147483647 {
				return nil, errInvalid
			}
			return unix.PktInfo4(&unix.Inet4Pktinfo{Ifindex: int32(index), Spec_dst: source}), nil
		},
		send: func(fd int, packet, control []byte, destination [4]byte, port int) (int, error) {
			return unix.SendmsgN(fd, packet, control, &unix.SockaddrInet4{Addr: destination, Port: port}, unix.MSG_DONTWAIT)
		},
		close: unix.Close,
	})
}
