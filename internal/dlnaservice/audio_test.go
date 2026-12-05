package dlnaservice

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"math"
	"testing"
)

// A real, locally generated PCM WAVE, unlike arbitrary transport stress bytes.
func ownedWAV() []byte {
	const samples = 800
	const rate = 8000
	var b bytes.Buffer
	b.WriteString("RIFF")
	binary.Write(&b, binary.LittleEndian, uint32(36+samples*2))
	b.WriteString("WAVEfmt ")
	binary.Write(&b, binary.LittleEndian, uint32(16))
	binary.Write(&b, binary.LittleEndian, uint16(1))
	binary.Write(&b, binary.LittleEndian, uint16(1))
	binary.Write(&b, binary.LittleEndian, uint32(rate))
	binary.Write(&b, binary.LittleEndian, uint32(rate*2))
	binary.Write(&b, binary.LittleEndian, uint16(2))
	binary.Write(&b, binary.LittleEndian, uint16(16))
	b.WriteString("data")
	binary.Write(&b, binary.LittleEndian, uint32(samples*2))
	for i := 0; i < samples; i++ {
		binary.Write(&b, binary.LittleEndian, int16(math.Sin(float64(i)*2*math.Pi*440/rate)*12000))
	}
	return b.Bytes()
}
func TestOwnedPlayablePCMResourceMetadataAndWireBytes(t *testing.T) {
	wav := ownedWAV()
	p, e := Import(context.Background(), DiskOptions{Directory: t.TempDir()}, "owned-wav", []ImportResource{{ID: "tone", Title: "Owned test tone", MIME: "audio/wav", Reader: io.NopCloser(bytes.NewReader(wav))}})
	if e != nil {
		t.Fatal(e)
	}
	defer p.Close()
	snap, _ := p.Snapshot(context.Background())
	digest, _ := Digest(snap)
	s, e := Start(context.Background(), Config{DeviceID: "12345678-1234-1234-1234-123456789abc", FriendlyName: "PCM", ApprovedShareID: snap.ApprovalID, ApprovedDigest: digest}, p)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close(context.Background())
	code, h, body := request(t, "GET", s.Address()+"/media/tone", "", nil)
	if code != 200 || h.Get("Content-Type") != "audio/wav" || !bytes.Equal([]byte(body), wav) {
		t.Fatalf("PCM wire %d %v", code, h)
	}
	if body[:4] != "RIFF" || body[8:12] != "WAVE" || binary.LittleEndian.Uint32([]byte(body)[40:44]) != 1600 {
		t.Fatal("invalid PCM data")
	}
}
