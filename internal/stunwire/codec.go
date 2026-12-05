// Package stunwire implements a bounded unauthenticated STUN Binding subset.
// A valid response is peer-reported data, never proof of NAT reachability/trust.
package stunwire

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"net/netip"
)

const MaxPacket = 2048
const cookie uint32 = 0x2112a442

func problem(code string) error { return errors.New(code) }

type Packet struct {
	Mapped                            netip.AddrPort
	Fingerprint, Integrity, Alternate bool
	ErrorCode                         int
}

func NewRequest() ([]byte, [12]byte, error) {
	var id [12]byte
	if _, e := rand.Read(id[:]); e != nil {
		return nil, id, problem("stun_unavailable")
	}
	b := make([]byte, 28)
	binary.BigEndian.PutUint16(b[:2], 1)
	binary.BigEndian.PutUint16(b[2:4], 8)
	binary.BigEndian.PutUint32(b[4:8], cookie)
	copy(b[8:20], id[:])
	binary.BigEndian.PutUint16(b[20:22], 0x8028)
	binary.BigEndian.PutUint16(b[22:24], 4)
	binary.BigEndian.PutUint32(b[24:], crc32.ChecksumIEEE(b[:20])^0x5354554e)
	return b, id, nil
}
func address(value []byte, id [12]byte, xor bool) (netip.AddrPort, error) {
	if len(value) < 4 {
		return netip.AddrPort{}, problem("stun_protocol")
	}
	family := value[1]
	size := 4
	if family == 2 {
		size = 16
	} else if family != 1 {
		return netip.AddrPort{}, problem("stun_protocol")
	}
	if len(value) != 4+size {
		return netip.AddrPort{}, problem("stun_protocol")
	}
	port := binary.BigEndian.Uint16(value[2:4])
	raw := append([]byte{}, value[4:]...)
	if xor {
		port ^= uint16(cookie >> 16)
		mask := make([]byte, 16)
		binary.BigEndian.PutUint32(mask, cookie)
		copy(mask[4:], id[:])
		for i := range raw {
			raw[i] ^= mask[i]
		}
	}
	ip, ok := netip.AddrFromSlice(raw)
	if !ok || port == 0 || ip.IsUnspecified() || ip.IsMulticast() || ip.Is4In6() || ip == netip.MustParseAddr("255.255.255.255") {
		return netip.AddrPort{}, problem("stun_protocol")
	}
	return netip.AddrPortFrom(ip, port), nil
}
func ParseResponse(b []byte, id [12]byte) (Packet, error) {
	var p Packet
	if len(b) < 20 || len(b) > MaxPacket || b[0]&0xc0 != 0 || binary.BigEndian.Uint32(b[4:8]) != cookie || int(binary.BigEndian.Uint16(b[2:4])) != len(b)-20 || (len(b)-20)%4 != 0 {
		return p, problem("stun_protocol")
	}
	if string(b[8:20]) != string(id[:]) {
		return p, problem("stun_transaction_mismatch")
	}
	kind := binary.BigEndian.Uint16(b[:2])
	if kind != 0x0101 && kind != 0x0111 {
		return p, problem("stun_protocol")
	}
	seen := map[uint16]bool{}
	count := 0
	for offset := 20; offset < len(b); {
		count++
		if count > 32 || len(b)-offset < 4 {
			return Packet{}, problem("stun_protocol")
		}
		typ, length := binary.BigEndian.Uint16(b[offset:offset+2]), int(binary.BigEndian.Uint16(b[offset+2:offset+4]))
		end := offset + 4 + length
		padded := end + (4-length%4)%4
		if end > len(b) || padded > len(b) {
			return Packet{}, problem("stun_protocol")
		}
		value := b[offset+4 : end]
		switch typ {
		case 0x0020, 0x0008, 0x001c, 0x0009, 0x8023, 0x8028:
			if seen[typ] {
				return Packet{}, problem("stun_protocol")
			}
		}
		seen[typ] = true
		switch typ {
		case 0x0020:
			var e error
			p.Mapped, e = address(value, id, true)
			if e != nil {
				return Packet{}, e
			}
		case 0x0001:
			if _, e := address(value, id, false); e != nil {
				return Packet{}, e
			}
		case 0x0008:
			if length != 20 {
				return Packet{}, problem("stun_protocol")
			}
			p.Integrity = true
		case 0x001c:
			if length < 16 || length > 32 || length%4 != 0 {
				return Packet{}, problem("stun_protocol")
			}
			p.Integrity = true
		case 0x0006, 0x0014, 0x0015:
			p.Integrity = true // No credential-bearing value is retained.
		case 0x0009:
			if length < 4 || length > 767 {
				return Packet{}, problem("stun_protocol")
			}
			class := int(value[2] & 7)
			number := int(value[3])
			if class < 3 || class > 6 || number > 99 {
				return Packet{}, problem("stun_protocol")
			}
			p.ErrorCode = class*100 + number
		case 0x000a:
			if length%2 != 0 {
				return Packet{}, problem("stun_protocol")
			}
		case 0x8023:
			if _, e := address(value, id, false); e != nil {
				return Packet{}, e
			}
			p.Alternate = true
		case 0x8028:
			if length != 4 || padded != len(b) || binary.BigEndian.Uint32(value) != crc32.ChecksumIEEE(b[:offset])^0x5354554e {
				return Packet{}, problem("stun_protocol")
			}
			p.Fingerprint = true
		default:
			if typ < 0x8000 {
				return Packet{}, problem("stun_unknown_attribute")
			}
		}
		offset = padded
	}
	if kind == 0x0101 && (!p.Mapped.IsValid() || p.ErrorCode != 0) || kind == 0x0111 && p.ErrorCode == 0 {
		return Packet{}, problem("stun_protocol")
	}
	return p, nil
}
