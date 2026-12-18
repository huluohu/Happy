//go:build linux

package core

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"testing"
)

func readyFixtureFrame() []byte {
	raw := make([]byte, 8+9*32+4*16)
	copy(raw, "HPV9R001")
	for i := 0; i < 9; i++ {
		raw[8+i*32] = byte(i + 1)
	}
	for i, v := range []uint64{11, 13, 12, 14, 23, 25, 24, 26} {
		binary.BigEndian.PutUint64(raw[8+9*32+8*i:], v)
	}
	return raw
}

type exactReadyPipe struct {
	request *bytes.Reader
	pending []byte
	events  []byte
	refused byte
}

func (p *exactReadyPipe) Read(buf []byte) (int, error) {
	if p.request.Len() != 0 {
		return p.request.Read(buf)
	}
	if len(p.pending) == 0 {
		return 0, io.EOF
	}
	n := copy(buf, p.pending)
	p.pending = p.pending[n:]
	return n, nil
}
func (p *exactReadyPipe) Write(buf []byte) (int, error) {
	p.events = append(p.events, buf[0])
	if buf[0] != 'F' && buf[0] != p.refused {
		p.pending = append([]byte{'A'}, buf[1:33]...)
		if p.refused == 'N' {
			p.pending[1] ^= 1
		}
	}
	return len(buf), nil
}

func TestDockerMountedRestoreReadyPrivateProtocol(t *testing.T) {
	for _, fault := range []byte{0, 'C', 'O', 'X', 'F', 'W', 'N', 'P'} {
		t.Run(fmt.Sprintf("fault-%d", fault), func(t *testing.T) {
			frame := readyFixtureFrame()
			if fault == 'X' {
				copy(frame[8+9*32:8+9*32+16], frame[8+9*32+32:8+9*32+48])
			}
			if fault == 'P' {
				frame = frame[:len(frame)-1]
			}
			p := &exactReadyPipe{request: bytes.NewReader(frame), refused: fault}
			entered := false
			err := serveMountedReadyProtocol(context.Background(), p, p, func(scope mountedReadyScope, current, record func([32]byte) bool) ([32]byte, error) {
				entered = true
				if scope.keys[0] != (coldRestoreRootKey{11, 13}) || scope.keys[2] != (coldRestoreRootKey{23, 25}) || scope.pins[3][0] != 4 {
					t.Fatal("protocol changed two-role identities or completion pin")
				}
				var zero [32]byte
				witness := [32]byte{99}
				if !current(zero) || !record(witness) {
					return zero, errors.New("test refused")
				}
				if fault == 'F' {
					return witness, nil
				}
				if !current(zero) {
					return zero, errors.New("test refused")
				}
				if fault == 'W' {
					return [32]byte{98}, nil
				}
				return witness, nil
			})
			if fault == 0 {
				if err != nil || string(p.events) != "COCF" {
					t.Fatalf("expected exact final fence: %q, %v", p.events, err)
				}
			} else if err == nil || bytes.Contains(p.events, []byte("F")) || ((fault == 'X' || fault == 'P') && entered) {
				t.Fatalf("unauthenticated phase appeared final: %q, %v", p.events, err)
			}
		})
	}
}
