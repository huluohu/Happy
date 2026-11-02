package core

import "encoding/binary"

// dnsmessage decodes names and bodies; this separate framing check ensures no
// typed body reads bytes outside its declared RDLENGTH or accepts trailing data.
func dnsWireNameEnd(raw []byte, offset, limit int) (int, bool) {
	for labels := 0; labels < 128; labels++ {
		if offset >= limit {
			return 0, false
		}
		n := int(raw[offset])
		if n == 0 {
			return offset + 1, true
		}
		if n&0xc0 == 0xc0 {
			if offset+2 > limit {
				return 0, false
			}
			pointer := int(binary.BigEndian.Uint16(raw[offset:offset+2]) & 0x3fff)
			return offset + 2, pointer >= 12 && pointer < offset
		}
		if n&0xc0 != 0 || n > 63 || offset+1+n > limit {
			return 0, false
		}
		offset += 1 + n
	}
	return 0, false
}
func validDNSWireEnvelope(raw []byte) bool {
	if len(raw) < 12 || len(raw) > 4096 || binary.BigEndian.Uint16(raw[4:6]) != 1 {
		return false
	}
	offset, ok := dnsWireNameEnd(raw, 12, len(raw))
	if !ok || offset+4 > len(raw) {
		return false
	}
	offset += 4
	for section := 6; section <= 10; section += 2 {
		count := int(binary.BigEndian.Uint16(raw[section : section+2]))
		if count > 16 {
			return false
		}
		for index := 0; index < count; index++ {
			offset, ok = dnsWireNameEnd(raw, offset, len(raw))
			if !ok || offset+10 > len(raw) {
				return false
			}
			kind := binary.BigEndian.Uint16(raw[offset : offset+2])
			length := int(binary.BigEndian.Uint16(raw[offset+8 : offset+10]))
			start := offset + 10
			end := start + length
			if end > len(raw) {
				return false
			}
			switch kind {
			case 1:
				if length != 4 {
					return false
				}
			case 28:
				if length != 16 {
					return false
				}
			case 5:
				position, valid := dnsWireNameEnd(raw, start, end)
				if !valid || position != end {
					return false
				}
			case 6:
				position, ok := dnsWireNameEnd(raw, start, end)
				if !ok {
					return false
				}
				position, ok = dnsWireNameEnd(raw, position, end)
				if !ok || position+20 != end {
					return false
				}
			}
			offset = end
		}
	}
	return offset == len(raw)
}
