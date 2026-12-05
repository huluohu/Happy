package wolwire

import (
	"bytes"
	"testing"
)

func TestMagicPacketExactVectorAndAdmission(t *testing.T) {
	mac := []byte{0x02, 0xab, 0xcd, 0xef, 0x12, 0x34}
	want := append(bytes.Repeat([]byte{0xff}, 6), bytes.Repeat(mac, 16)...)
	for _, raw := range []string{"02:ab:cd:ef:12:34", "02-AB-CD-EF-12-34", "02:AB:CD:EF:12:34"} {
		packet, err := MagicPacket(raw)
		if err != nil || len(packet) != 102 || !bytes.Equal(packet[:], want) {
			t.Fatalf("vector %q: %x %v", raw, packet, err)
		}
	}
	for _, raw := range []string{"", "00:00:00:00:00:00", "01:23:45:67:89:ab", "ff:ff:ff:ff:ff:ff", "02:ab:cd:ef:12:34:56:78", "02:ab:cd:ef:12", "2:ab:cd:ef:12:34", "02:ab-cd:ef:12:34", " 02:ab:cd:ef:12:34", "02:ab:cd:ef:12:34\n", "02：ab：cd：ef：12：34", "02:ab:cd:ef:12:gg", "02abcdEf1234"} {
		packet, err := MagicPacket(raw)
		if err == nil || err.Error() != "wol_invalid" || packet != [102]byte{} {
			t.Fatalf("admitted %q: %x %v", raw, packet, err)
		}
	}
}
