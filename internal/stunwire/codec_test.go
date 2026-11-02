package stunwire

import (
	"encoding/binary"
	"encoding/hex"
	"hash/crc32"
	"net/netip"
	"testing"
)

// Published independent RFC5769 §2.2/2.3 vectors (IETF Trust code-component
// notice in docs/reference/licenses/IETF-STUN.md). No production credential.
const response4 = "0101003c2112a442b7e7a701bc34d686fa87dfae8022000b7465737420766563746f7220002000080001a147e112a643000800142b91f599fd9e90c38c7489f92af9ba53f06be7d780280004c07d4c96"
const response6 = "010100482112a442b7e7a701bc34d686fa87dfae8022000b7465737420766563746f7220002000140002a1470113a9faa5d3f179bc25f4b5bed2b9d900080014a382954e4be67bf11784c97c8292c275bfe3ed4180280004c8fb0b4c"

func vector(t *testing.T, text string) ([]byte, [12]byte) {
	t.Helper()
	b, e := hex.DecodeString(text)
	if e != nil {
		t.Fatal(e)
	}
	var id [12]byte
	copy(id[:], b[8:20])
	return b, id
}
func TestBindingIndependentRFCIPv4IPv6AndOptionalFingerprint(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{{response4, "192.0.2.1:32853"}, {response6, "[2001:db8:1234:5678:11:2233:4455:6677]:32853"}} {
		b, id := vector(t, tc.raw)
		p, e := ParseResponse(b, id)
		if e != nil || p.Mapped.String() != tc.want || !p.Fingerprint || !p.Integrity {
			t.Fatal(p, e)
		}
	}
}
func TestBindingRequestWireAndStrictResponses(t *testing.T) {
	b, id, e := NewRequest()
	if e != nil || len(b) != 28 || binary.BigEndian.Uint16(b[:2]) != 1 || binary.BigEndian.Uint32(b[4:8]) != 0x2112a442 {
		t.Fatal(b, e)
	}
	again, id2, e := NewRequest()
	if e != nil || id == id2 || string(b) == string(again) {
		t.Fatal("transaction reused")
	}
	raw, tid := vector(t, response4)
	bad := [][]byte{nil, raw[:19], append(append([]byte{}, raw...), 0)}
	for _, index := range []int{0, 3, 4, 8, 31, len(raw) - 1} {
		copyRaw := append([]byte{}, raw...)
		copyRaw[index] ^= 1
		bad = append(bad, copyRaw)
	}
	for i, v := range bad {
		if _, e = ParseResponse(v, tid); e == nil {
			t.Fatal("bad packet accepted", i)
		}
	}
	bare := makeResponse(id, netip.MustParseAddrPort("127.0.0.1:45678"), false)
	p, e := ParseResponse(bare, id)
	if e != nil || p.Mapped.String() != "127.0.0.1:45678" || p.Fingerprint {
		t.Fatal(p, e)
	}
	// Address reserved byte and arbitrary padding are ignored by RFC, not zeros-only.
	bare[24] = 0x42
	if _, e = ParseResponse(bare, id); e != nil {
		t.Fatal("reserved address byte was not ignored", e)
	}
}
func makeResponse(id [12]byte, mapped netip.AddrPort, fingerprint bool) []byte {
	raw := mapped.Addr().AsSlice()
	value := make([]byte, 4+len(raw))
	family := byte(1)
	if mapped.Addr().Is6() {
		family = 2
	}
	value[1] = family
	binary.BigEndian.PutUint16(value[2:4], mapped.Port()^0x2112)
	mask := append([]byte{0x21, 0x12, 0xa4, 0x42}, id[:]...)
	for i := range raw {
		value[4+i] = raw[i] ^ mask[i]
	}
	packet := make([]byte, 24+len(value))
	binary.BigEndian.PutUint16(packet[:2], 0x0101)
	binary.BigEndian.PutUint32(packet[4:8], 0x2112a442)
	copy(packet[8:20], id[:])
	binary.BigEndian.PutUint16(packet[20:22], 0x0020)
	binary.BigEndian.PutUint16(packet[22:24], uint16(len(value)))
	copy(packet[24:], value)
	if fingerprint {
		packet = append(packet, 0x80, 0x28, 0, 4, 0, 0, 0, 0)
	}
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)-20))
	if fingerprint {
		binary.BigEndian.PutUint32(packet[len(packet)-4:], crc32.ChecksumIEEE(packet[:len(packet)-8])^0x5354554e)
	}
	return packet
}

func FuzzParseResponseNeverPanics(f *testing.F) {
	var id [12]byte
	f.Add([]byte{})
	f.Add(makeResponse(id, netip.MustParseAddrPort("127.0.0.1:3478"), true))
	f.Fuzz(func(t *testing.T, b []byte) {
		p, e := ParseResponse(b, id)
		if e == nil && p.ErrorCode == 0 && !p.Mapped.IsValid() {
			t.Fatal("accepted success without address")
		}
	})
}
