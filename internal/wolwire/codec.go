// Package wolwire encodes and confines a single Wake-on-LAN datagram.
// Its pure policy functions confer no authority to send a packet.
package wolwire

import (
	"encoding/hex"
	"errors"
	"strings"
)

var (
	errInvalid              = errors.New("wol_invalid")
	errNetworkBlocked       = errors.New("wol_network_blocked")
	errInterfaceUnavailable = errors.New("wol_interface_unavailable")
	errInterfaceLimit       = errors.New("wol_interface_limit")
	errInterfaceChanged     = errors.New("wol_interface_changed")
	errPlatformUnsupported  = errors.New("wol_platform_unsupported")
	errCancelled            = errors.New("wol_cancelled")
	errDeadline             = errors.New("wol_deadline")
	errPrepareFailed        = errors.New("wol_prepare_failed")
)

func parseMAC(raw string) ([6]byte, bool) {
	var mac [6]byte
	if len(raw) != 17 || (raw[2] != ':' && raw[2] != '-') {
		return mac, false
	}
	delimiter := raw[2]
	for n := range mac {
		if n > 0 && raw[n*3-1] != delimiter {
			return [6]byte{}, false
		}
		if _, err := hex.Decode(mac[n:n+1], []byte(raw[n*3:n*3+2])); err != nil {
			return [6]byte{}, false
		}
	}
	return mac, mac != [6]byte{} && mac[0]&1 == 0
}

// MagicPacket admits only six-octet, nonzero unicast MAC addresses.
func MagicPacket(rawMAC string) ([102]byte, error) {
	var packet [102]byte
	mac, ok := parseMAC(rawMAC)
	if !ok {
		return packet, errInvalid
	}
	for n := 0; n < 6; n++ {
		packet[n] = 0xff
	}
	for n := 6; n < len(packet); n += len(mac) {
		copy(packet[n:], mac[:])
	}
	return packet, nil
}

func canonicalMAC(raw string) (string, bool) {
	mac, ok := parseMAC(raw)
	if !ok {
		return "", false
	}
	parts := make([]string, len(mac))
	for n := range mac {
		parts[n] = hex.EncodeToString(mac[n : n+1])
	}
	return strings.Join(parts, ":"), true
}
