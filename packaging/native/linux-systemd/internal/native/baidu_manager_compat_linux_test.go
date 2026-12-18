package native

import (
	"bufio"
	"encoding/binary"
	"io"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestBaiduManagedCredentialManagerVersionOnOwnedWire(t *testing.T) {
	for _, x := range []struct {
		name, version, shape string
		want                 bool
	}{
		{"255 even with roster", "255", "empty", false},
		{"256 even with roster", "256.9", "empty", false},
		{"257 complete", "257", "empty", true},
		{"later complete", "258.1", "empty", true},
		{"257 missing", "257", "missing", false},
		{"257 wrong type", "257", "wrong", false},
		{"257 nonempty imports", "257", "nonempty", false},
		{"257 malformed version", "257 bogus", "malformed", false},
	} {
		t.Run(x.name, func(t *testing.T) {
			c, s := baiduOwnedBroker(t, syscall.SOCK_STREAM)
			_ = c.SetDeadline(time.Now().Add(time.Second))
			_ = s.SetDeadline(time.Now().Add(time.Second))
			done := make(chan bool, 1)
			go func() {
				complete := false
				defer func() { _ = s.Close(); done <- complete }()
				for i, key := range []string{"Version", "ImportCredentialEx"} {
					h := make([]byte, 16)
					if _, e := io.ReadFull(s, h); e != nil {
						return
					}
					serial := binary.LittleEndian.Uint32(h[8:12])
					head, n := binary.LittleEndian.Uint32(h[12:16]), binary.LittleEndian.Uint32(h[4:8])
					if serial != uint32(6+i) || head > 1024 || n > 256 {
						return
					}
					body := make([]byte, int((head+7)&^7)+int(n))
					if _, e := io.ReadFull(s, body); e != nil || !strings.Contains(string(body), key+"\x00") {
						return
					}
					sig := "s"
					raw := baiduDBusString(nil, x.version)
					if i == 1 {
						sig, raw = "a(ss)", baiduTestRootRoster()
						switch x.shape {
						case "missing":
							complete = true
							return
						case "wrong":
							sig, raw = "as", make([]byte, 4)
						case "nonempty":
							raw = baiduTestRootRoster(baiduProfileLeaf, "not-loaded")
						}
					}
					v := append(append([]byte{byte(len(sig))}, sig...), 0)
					frame := baiduUnitWireFixture(serial, ":1.7", "v", append(baiduDBusPad(v, 4), raw...))
					if _, e := s.Write(frame); e != nil {
						return
					}
					if i == 0 && x.shape == "malformed" {
						// A malformed version must stop before asking about unit credentials.
						var next [1]byte
						n, err := s.Read(next[:])
						complete = n == 0 && err == io.EOF
						return
					}
				}
				complete = true
			}()
			b := baiduFixedUnitBroker{c: c, r: bufio.NewReader(baiduBusNoDescriptors{c}), ctx: t.Context(), manager: ":1.7", client: ":1.2", serial: 5}
			got := b.baiduManager257WithEmptyExtendedImports()
			_ = c.Close()
			if full := <-done; !full || got != x.want {
				t.Fatalf("got %v, want %v, complete %v", got, x.want, full)
			}
		})
	}
}
