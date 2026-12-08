//go:build linux

package core

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

// The kernel's gateway is not necessarily the first address in the bridge.
// Consult this process's network namespace; an unavailable or malformed
// snapshot cannot authorize a new outbound request.
func managedComposeHandoffPeer(n netip.Prefix, addr string) bool {
	interfaces, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	local := make([]netip.Addr, 0, len(interfaces))
	for _, a := range interfaces {
		if ip, err := netip.ParsePrefix(a.String()); err == nil {
			local = append(local, ip.Addr().Unmap())
		}
	}
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return false
	}
	defer f.Close()
	return composeHandoffPeerWithinRoutes(n, addr, local, f)
}

func composeHandoffPeerWithinRoutes(n netip.Prefix, addr string, local []netip.Addr, routes io.Reader) bool {
	if !composeHandoffPeerAllowed(n, addr, local) {
		return false
	}
	dest, _ := netip.ParseAddrPort(addr)
	lines := bufio.NewScanner(routes)
	if !lines.Scan() {
		return false
	}
	header := strings.Fields(lines.Text())
	if len(header) != 11 || header[0] != "Iface" || header[1] != "Destination" || header[2] != "Gateway" || header[3] != "Flags" {
		return false
	}
	for count := 0; lines.Scan(); count++ {
		row := strings.Fields(lines.Text())
		if count >= 4096 || len(row) != 11 || len(row[2]) != 8 {
			return false
		}
		gateway, e := strconv.ParseUint(row[2], 16, 32)
		flags, f := strconv.ParseUint(row[3], 16, 32)
		if e != nil || f != nil {
			return false
		}
		const activeGateway = 0x1 | 0x2 // RTF_UP | RTF_GATEWAY
		if flags&activeGateway == activeGateway {
			var ipv4 [4]byte
			binary.NativeEndian.PutUint32(ipv4[:], uint32(gateway))
			if gateway == 0 || netip.AddrFrom4(ipv4) == dest.Addr() {
				return false
			}
		}
	}
	return lines.Err() == nil
}
