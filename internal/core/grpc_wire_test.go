package core

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strconv"
	"testing"
)

func grpcTestFrame(n int) []byte {
	b := make([]byte, 5+n)
	binary.BigEndian.PutUint32(b[1:5], uint32(n))
	return b
}

type grpcByteReader struct{ io.Reader }

func (r grpcByteReader) Read(p []byte) (int, error) {
	if len(p) > 1 {
		p = p[:1]
	}
	return r.Reader.Read(p)
}

type grpcShortWriter struct{}

func (grpcShortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }
func TestGRPCWireFragmentationAndLimits(t *testing.T) {
	for _, n := range []int{0, 1, 65537, 4 << 20} {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			b := grpcTestFrame(n)
			var out bytes.Buffer
			s, e := grpcCopyMessages(&out, grpcByteReader{bytes.NewReader(b)})
			if e != nil || !bytes.Equal(out.Bytes(), b) || s.Messages != 1 || s.ReadBytes != int64(len(b)) || s.WrittenBytes != int64(len(b)) || s.PartialOutput {
				t.Fatal(s, e)
			}
		})
	}
	for _, tc := range []struct {
		name          string
		b             []byte
		stage         grpcCopyStage
		read, written int64
		partial       bool
	}{
		{"flag", []byte{1, 0, 0, 0, 0}, grpcCopyEnvelope, 5, 0, false},
		{"huge", grpcTestFrame((4 << 20) + 1)[:5], grpcCopyLimit, 5, 0, false},
		{"halfheader", []byte{0, 0}, grpcCopyRead, 2, 0, false},
		{"halfpayload", grpcTestFrame(3)[:6], grpcCopyRead, 6, 6, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			s, e := grpcCopyMessages(&out, bytes.NewReader(tc.b))
			var ce *grpcCopyError
			if !errors.As(e, &ce) || ce.Stage != tc.stage || s.ReadBytes != tc.read || s.WrittenBytes != tc.written || s.PartialOutput != tc.partial {
				t.Fatal(s, e)
			}
			if tc.name == "halfpayload" && !errors.Is(e, io.ErrUnexpectedEOF) {
				t.Fatal(e)
			}
		})
	}
	t.Run("shortwrite", func(t *testing.T) {
		s, e := grpcCopyMessages(grpcShortWriter{}, bytes.NewReader(grpcTestFrame(1)))
		var ce *grpcCopyError
		if !errors.As(e, &ce) || ce.Stage != grpcCopyWrite || s.WrittenBytes != 4 || !s.PartialOutput || !errors.Is(e, io.ErrShortWrite) {
			t.Fatal(s, e)
		}
	})
	for _, count := range []int{1024, 1025} {
		t.Run(strconv.Itoa(count), func(t *testing.T) {
			b := bytes.Repeat(grpcTestFrame(0), count)
			s, e := grpcCopyMessages(io.Discard, bytes.NewReader(b))
			if s.Messages != 1024 || s.WrittenBytes != 5120 || (e != nil) != (count == 1025) {
				t.Fatal(s, e)
			}
		})
	}
	// Four frames fit exactly when final payload accounts for all envelope bytes.
	exact := append(bytes.Repeat(grpcTestFrame(4<<20), 3), grpcTestFrame((4<<20)-20)...)
	for _, extra := range []bool{false, true} {
		b := append([]byte(nil), exact...)
		if extra {
			b = append(b, grpcTestFrame(0)...)
		}
		s, e := grpcCopyMessages(io.Discard, bytes.NewReader(b))
		if s.WrittenBytes != 16<<20 || (e != nil) != extra {
			t.Fatal(s, e)
		}
	}
}

type grpcFaultReader struct {
	data []byte
	err  error
}

func (r *grpcFaultReader) Read(p []byte) (int, error) {
	if len(r.data) > 0 {
		n := copy(p, r.data)
		r.data = r.data[n:]
		return n, nil
	}
	return 0, r.err
}

type grpcFailAfter struct {
	left int
	err  error
}

func (w *grpcFailAfter) Write(p []byte) (int, error) {
	if len(p) <= w.left {
		w.left -= len(p)
		return len(p), nil
	}
	n := w.left
	w.left = 0
	return n, w.err
}
func TestGRPCWireErrorOrigins(t *testing.T) {
	secret := errors.New("sensitive-input-sentinel")
	for _, tc := range []struct {
		name          string
		src           io.Reader
		dst           io.Writer
		stage         grpcCopyStage
		read, written int64
		partial       bool
	}{
		{"source", &grpcFaultReader{grpcTestFrame(3)[:6], secret}, io.Discard, grpcCopyRead, 6, 6, true},
		{"destination", bytes.NewReader(grpcTestFrame(8)), &grpcFailAfter{7, secret}, grpcCopyWrite, 13, 7, true},
		{"boundarysource", &grpcFaultReader{nil, secret}, io.Discard, grpcCopyRead, 0, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, e := grpcCopyMessages(tc.dst, tc.src)
			var ce *grpcCopyError
			if !errors.As(e, &ce) || ce.Stage != tc.stage || !errors.Is(e, secret) || e.Error() != "grpc_protocol_invalid" || s.ReadBytes != tc.read || s.WrittenBytes != tc.written || s.PartialOutput != tc.partial {
				t.Fatal(s, e)
			}
		})
	}
}

func TestGRPCWireTotalOneByteOver(t *testing.T) {
	b := append(bytes.Repeat(grpcTestFrame(4<<20), 3), grpcTestFrame((4<<20)-19)...)
	s, e := grpcCopyMessages(io.Discard, bytes.NewReader(b))
	var ce *grpcCopyError
	if !errors.As(e, &ce) || ce.Stage != grpcCopyLimit || e.Error() != "grpc_resource_exhausted" || s.Messages != 3 || s.ReadBytes != 3*((4<<20)+5)+5 || s.WrittenBytes != 3*((4<<20)+5) || s.PartialOutput {
		t.Fatal(s, e)
	}
}

type grpcFullErrorWriter struct{}

func (grpcFullErrorWriter) Write(p []byte) (int, error) { return len(p), io.ErrClosedPipe }
func TestGRPCWireCompleteWriteError(t *testing.T) {
	s, e := grpcCopyMessages(grpcFullErrorWriter{}, bytes.NewReader(grpcTestFrame(0)))
	var ce *grpcCopyError
	if !errors.As(e, &ce) || ce.Stage != grpcCopyWrite || !errors.Is(e, io.ErrClosedPipe) || s.Messages != 1 || s.PartialOutput || s.WrittenBytes != 5 {
		t.Fatal(s, e)
	}
}

func TestGRPCWireReadFailureSurvivesCleanupWrite(t *testing.T) {
	source := errors.New("source-fault-sentinel")
	for _, tc := range []struct {
		name string
		src  io.Reader
		want error
	}{
		{"truncated_payload", bytes.NewReader(grpcTestFrame(3)[:6]), io.ErrUnexpectedEOF},
		{"source_fault", &grpcFaultReader{grpcTestFrame(3)[:6], source}, source},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, e := grpcCopyMessages(&grpcFailAfter{5, io.ErrClosedPipe}, tc.src)
			var ce *grpcCopyError
			if !errors.As(e, &ce) || ce.Stage != grpcCopyRead || !errors.Is(e, tc.want) || s.ReadBytes != 6 || s.WrittenBytes != 5 || s.Messages != 0 || !s.PartialOutput {
				t.Fatalf("stats=%+v error=%v stage=%v preserved=%v", s, e, ce, errors.Is(e, tc.want))
			}
		})
	}
}
func TestGRPCWireReadWriteSingleErrorControls(t *testing.T) {
	s, e := grpcCopyMessages(io.Discard, bytes.NewReader(grpcTestFrame(3)[:6]))
	var ce *grpcCopyError
	if !errors.As(e, &ce) || ce.Stage != grpcCopyRead || !errors.Is(e, io.ErrUnexpectedEOF) || s.ReadBytes != 6 || s.WrittenBytes != 6 || s.Messages != 0 || !s.PartialOutput {
		t.Fatal(s, e)
	}
	s, e = grpcCopyMessages(&grpcFailAfter{5, io.ErrClosedPipe}, bytes.NewReader(grpcTestFrame(3)))
	if !errors.As(e, &ce) || ce.Stage != grpcCopyWrite || !errors.Is(e, io.ErrClosedPipe) || s.ReadBytes != 8 || s.WrittenBytes != 5 || s.Messages != 0 || !s.PartialOutput {
		t.Fatal(s, e)
	}
}
