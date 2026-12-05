package core

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"math"
	"strconv"
	"time"
)

type grpcCopyStage uint8

const (
	grpcCopyRead grpcCopyStage = iota
	grpcCopyWrite
	grpcCopyEnvelope
	grpcCopyLimit
)

var errGRPCProtocol = errors.New("grpc_protocol_invalid")
var errGRPCLimit = errors.New("grpc_resource_exhausted")

type grpcCopyError struct {
	Stage grpcCopyStage
	Err   error
}

func (e *grpcCopyError) Error() string {
	if e.Stage == grpcCopyLimit {
		return errGRPCLimit.Error()
	}
	return errGRPCProtocol.Error()
}
func (e *grpcCopyError) Unwrap() error { return e.Err }

type grpcCopyStats struct {
	ReadBytes     int64
	WrittenBytes  int64
	Messages      uint32
	PartialOutput bool
}

// grpcCopyMessages owns no resource. In particular, a reader close is not a
// terminal-status signal, and a write failure must retain its origin.
func grpcCopyMessages(dst io.Writer, src io.Reader) (grpcCopyStats, error) {
	return grpcCopyEncodedMessages(dst, src, false)
}

const grpcMessageBytes = 4 << 20
const grpcStreamBytes = 16 << 20

// Preserve negotiated compressed frames without exposing their bytes until the
// single gzip member, checksum and decoded budgets are verified.
func grpcGzipSize(payload []byte, limit int64) (int64, error) {
	if limit < 0 {
		return 0, errGRPCLimit
	}
	b := bytes.NewReader(payload)
	z, err := gzip.NewReader(b)
	if err != nil {
		return 0, errGRPCProtocol
	}
	defer z.Close()
	z.Multistream(false)
	n, err := io.Copy(io.Discard, io.LimitReader(z, limit+1))
	if n > limit {
		return 0, errGRPCLimit
	}
	if err != nil || b.Len() != 0 {
		return 0, errGRPCProtocol
	}
	return n, nil
}

func grpcCopyEncodedMessages(dst io.Writer, src io.Reader, gzipAllowed bool) (s grpcCopyStats, err error) {
	fail := func(stage grpcCopyStage, e error) (grpcCopyStats, error) { return s, &grpcCopyError{stage, e} }
	var header [5]byte
	buf := make([]byte, 32<<10)
	write := func(p []byte) error {
		n, e := dst.Write(p)
		if n < 0 || n > len(p) {
			n = 0
			e = io.ErrShortWrite
		}
		s.WrittenBytes += int64(n)
		if n > 0 {
			s.PartialOutput = true
		}
		if e == nil && n != len(p) {
			e = io.ErrShortWrite
		}
		return e
	}
	var total, decoded int64
	for {
		n, e := io.ReadFull(src, header[:])
		s.ReadBytes += int64(n)
		if e != nil {
			if e == io.EOF && n == 0 {
				return s, nil
			}
			return fail(grpcCopyRead, e)
		}
		if header[0] > 1 || header[0] == 1 && !gzipAllowed {
			return fail(grpcCopyEnvelope, errGRPCProtocol)
		}
		length := int64(header[1])<<24 | int64(header[2])<<16 | int64(header[3])<<8 | int64(header[4])
		if length > grpcMessageBytes || s.Messages >= 1024 || total+5+length > grpcStreamBytes {
			return fail(grpcCopyLimit, errGRPCLimit)
		}
		total += 5 + length
		frameStart := s.WrittenBytes
		writeFailure := func(e error) (grpcCopyStats, error) {
			if s.WrittenBytes-frameStart == 5+length {
				s.Messages++
				s.PartialOutput = false
			}
			return fail(grpcCopyWrite, e)
		}
		if header[0] == 1 {
			payload := make([]byte, length)
			n, e := io.ReadFull(src, payload)
			s.ReadBytes += int64(n)
			if e != nil {
				return fail(grpcCopyRead, e)
			}
			size, e := grpcGzipSize(payload, min(grpcMessageBytes, grpcStreamBytes-decoded-5))
			if e != nil {
				if errors.Is(e, errGRPCLimit) {
					return fail(grpcCopyLimit, e)
				}
				return fail(grpcCopyEnvelope, e)
			}
			decoded += 5 + size
			if e = write(header[:]); e != nil {
				return writeFailure(e)
			}
			if e = write(payload); e != nil {
				return writeFailure(e)
			}
			s.Messages++
			s.PartialOutput = false
			continue
		}
		if decoded+5+length > grpcStreamBytes {
			return fail(grpcCopyLimit, errGRPCLimit)
		}
		decoded += 5 + length
		if e = write(header[:]); e != nil {
			return writeFailure(e)
		}
		for left := length; left > 0; {
			size := int64(len(buf))
			if left < size {
				size = left
			}
			n, e = io.ReadFull(src, buf[:size])
			s.ReadBytes += int64(n)
			if e == io.EOF {
				e = io.ErrUnexpectedEOF
			}
			if n > 0 {
				if we := write(buf[:n]); we != nil {
					// A source failure was observed before this write. Never
					// let a later cleanup pipe close reclassify it as Write.
					if e != nil {
						return fail(grpcCopyRead, e)
					}
					return writeFailure(we)
				}
				left -= int64(n)
			}
			if e != nil {
				return fail(grpcCopyRead, e)
			}
		}
		s.Messages++
		s.PartialOutput = false
	}
}
func grpcTimeout(values []string) (time.Duration, bool, error) {
	if len(values) == 0 {
		return 0, false, nil
	}
	if len(values) != 1 {
		return 0, false, errGRPCProtocol
	}
	v := values[0]
	if len(v) < 2 || len(v) > 9 {
		return 0, false, errGRPCProtocol
	}
	var n int64
	for _, c := range v[:len(v)-1] {
		if c < '0' || c > '9' {
			return 0, false, errGRPCProtocol
		}
		n = n*10 + int64(c-'0')
	}
	units := map[byte]int64{'H': int64(time.Hour), 'M': int64(time.Minute), 'S': int64(time.Second), 'm': int64(time.Millisecond), 'u': int64(time.Microsecond), 'n': 1}
	unit, ok := units[v[len(v)-1]]
	if !ok || n == 0 || n > math.MaxInt64/unit {
		return 0, false, errGRPCProtocol
	}
	return time.Duration(n * unit), true, nil
}
func grpcDeadline(now time.Time, parent context.Context, capSeconds int, values []string) (time.Time, error) {
	if capSeconds < 1 || capSeconds > 300 {
		return time.Time{}, errGRPCProtocol
	}
	d := now.Add(time.Duration(capSeconds) * time.Second)
	duration, ok, e := grpcTimeout(values)
	if e != nil {
		return time.Time{}, e
	}
	if ok {
		candidate := now.Add(duration)
		if candidate.Before(d) {
			d = candidate
		}
	}
	if parent != nil {
		if p, ok := parent.Deadline(); ok && p.Before(d) {
			d = p
		}
	}
	return d, nil
}
func grpcRemainingTimeout(deadline, now time.Time) (string, error) {
	d := deadline.Sub(now)
	if d <= 0 {
		return "", errGRPCProtocol
	}
	for _, u := range []struct {
		d time.Duration
		s string
	}{{1, "n"}, {time.Microsecond, "u"}, {time.Millisecond, "m"}, {time.Second, "S"}, {time.Minute, "M"}, {time.Hour, "H"}} {
		n := d / u.d
		if n > 0 && n <= 99999999 {
			return strconv.FormatInt(int64(n), 10) + u.s, nil
		}
	}
	return "", errGRPCProtocol
}
