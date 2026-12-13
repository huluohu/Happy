//go:build linux

package frpingress

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"golang.org/x/sys/unix"
	"os"
)

func ordinaryPipeSeal(s ordinaryScope, service ordinaryService, version uint64, request [32]byte) [32]byte {
	h := sha256.New()
	_, _ = h.Write([]byte("happy:frp:ordinary-private-retire:request:v1\x00"))
	_, _ = h.Write(s.owner[:])
	_, _ = h.Write(s.boot[:])
	_, _ = h.Write(service[:])
	_, _ = h.Write(request[:])
	var n [16]byte
	binary.BigEndian.PutUint64(n[:8], version)
	binary.BigEndian.PutUint64(n[8:], uint64(s.uid))
	_, _ = h.Write(n[:])
	var result [32]byte
	copy(result[:], h.Sum(nil))
	return result
}

func ordinaryPipeReceipt(seal [32]byte, version uint64) [40]byte {
	var frame [40]byte
	copy(frame[:32], seal[:])
	binary.BigEndian.PutUint64(frame[32:], version)
	return frame
}

// Take ownership of one explicitly assigned inherited descriptor. Keep it
// out of any subsequent exec and allow the deadline-aware os.File poller.
func ordinaryInheritedPipe(fd int, writing bool) (*os.File, error) {
	if fd < 3 {
		return nil, ErrRetirementUnavailable
	}
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	var st unix.Stat_t
	want := unix.O_RDONLY
	if writing {
		want = unix.O_WRONLY
	}
	if err != nil || flags&unix.O_ACCMODE != want || unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFIFO {
		return nil, ErrRetirementUnavailable
	}
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, unix.FD_CLOEXEC); err != nil {
		return nil, ErrRetirementUnavailable
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		return nil, ErrRetirementUnavailable
	}
	return os.NewFile(uintptr(fd), "happy-retire-private"), nil
}

func completeOrdinaryPipe(ctx context.Context, m *ordinaryManager, s ordinaryScope, service ordinaryService, version uint64, request [32]byte, review *ordinaryGenerationReview, expected [32]byte, out *os.File) error {
	receipt, drain, e := m.beginReviewedRetire(ctx, s, service, version, request, review)
	if e != nil {
		return e
	}
	received, e := m.completeRetire(ctx, s, receipt, drain)
	if review != nil && !received.siblingObserved {
		return ErrRetirementUnconfirmed
	}
	if e != nil {
		return e
	}
	if !received.durable || !received.drained || received.request != request || received.scope != s || received.version != version+1 {
		return ErrRetirementUnconfirmed
	}
	response := ordinaryPipeReceipt(expected, received.version)
	n, e := out.Write(response[:])
	if e != nil || n != len(response) {
		return errors.Join(ErrRetirementUnconfirmed, e)
	}
	return nil
}
