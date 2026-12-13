//go:build linux && (happy_managed_stcp_owner || happy_managed_stcp_helper)

package frpingress

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"time"
)

const (
	managedPreview byte = iota + 1
	managedReady
	managedUnavailable
	managedConfirm
)

// Internal v2 framing on the same two inherited pipes. Neither process
// receives a route, service, run identifier or lease from the other side.
// Sequence numbers are local to the pipes, never supplied by the browser.
func managedReviewFrame(base [32]byte, sequence uint64, phase byte) [32]byte {
	h := sha256.New()
	h.Write([]byte("happy:frp:ordinary-private-retire:review:v2\x00"))
	h.Write(base[:])
	var raw [9]byte
	binary.BigEndian.PutUint64(raw[:8], sequence)
	raw[8] = phase
	h.Write(raw[:])
	var seal [32]byte
	copy(seal[:], h.Sum(nil))
	return seal
}

func (r *OwnerManagedFRPRun) previewRetirement(ctx context.Context, request [32]byte) error {
	if r == nil || ctx == nil || r.request != request {
		return ErrRetirementUnavailable
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.previewExpiry = time.Time{}
	if r.used || ctx.Err() != nil || r.owner.Err() != nil || !r.live() || r.previewSequence == ^uint64(0) {
		return ErrRetirementStale
	}
	select {
	case <-r.done:
		return ErrRetirementUnavailable
	default:
	}
	base := ordinaryPipeSeal(r.scope, r.service, r.version, request)
	r.previewSequence++
	frame := managedReviewFrame(base, r.previewSequence, managedPreview)
	at := time.Now()
	deadline := at.Add(3 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	// An incomplete exchange has no trustworthy framing left. Do not retry
	// on the same channels. A complete "not ready" is safe to preview again.
	r.used = true
	defer func() {
		if r.used {
			// Only the private action ends are lost. Keep the listener and
			// both service workers alive; never replay an incomplete frame.
			_ = r.in.Close()
			_ = r.out.Close()
		}
	}()
	if r.in.SetWriteDeadline(deadline) != nil || r.out.SetReadDeadline(deadline) != nil {
		return ErrRetirementUnavailable
	}
	if n, err := r.in.Write(frame[:]); err != nil || n != len(frame) {
		return ErrRetirementUnavailable
	}
	var reply [32]byte
	if _, err := io.ReadFull(r.out, reply[:]); err != nil {
		return ErrRetirementUnavailable
	}
	switch reply {
	case managedReviewFrame(base, r.previewSequence, managedUnavailable):
		r.used = false
		return ErrRetirementStale
	case managedReviewFrame(base, r.previewSequence, managedReady):
		r.used = false
		if ctx.Err() != nil || r.owner.Err() != nil || !r.live() {
			return ErrRetirementStale
		}
		r.previewExpiry = at.Add(time.Minute)
		return nil
	default:
		return ErrRetirementUnavailable
	}
}

// Only the helper can hold this exact review. A replacement B stream on
// the same control must never stand in for the one joined at preview time.
func serveManagedReviewPipe(ctx context.Context, m *ordinaryManager, s ordinaryScope, service ordinaryService, version uint64, request [32]byte, in, out *os.File) error {
	base := ordinaryPipeSeal(s, service, version, request)
	var review *ordinaryGenerationReview
	var expiry time.Time
	var sequence uint64
	for {
		if review != nil && !time.Now().Before(expiry) {
			review = nil
		}
		// Idle listening is not bounded by the lifetime of a review.
		if in.SetReadDeadline(time.Now().Add(time.Second)) != nil {
			return ErrRetirementUnavailable
		}
		var frame [32]byte
		n, err := io.ReadFull(in, frame[:])
		// Even if cancellation preceded the read, consume no command after
		// cancellation and distinguish a quiet pipe from a buffered frame.
		// A closed pipe, a partial frame or any other error is not idle.
		if n == 0 && errors.Is(err, os.ErrDeadlineExceeded) {
			switch ctx.Err() {
			case nil:
				continue
			case context.Canceled:
				return errManagedReviewIdleStop
			default:
				return ErrRetirementUnavailable
			}
		}
		if err != nil || ctx.Err() != nil {
			return ErrRetirementUnavailable
		}
		if sequence != ^uint64(0) && frame == managedReviewFrame(base, sequence+1, managedPreview) {
			sequence++
			review = nil
			m.mu.Lock()
			a := m.authority
			current := m.liveCurrent(ctx, s)
			m.mu.Unlock()
			if current && a != nil {
				review, err = a.reviewPipeTarget(service, version, request)
			}
			phase := managedUnavailable
			if review != nil && err == nil {
				phase = managedReady
				expiry = time.Now().Add(time.Minute)
			}
			reply := managedReviewFrame(base, sequence, phase)
			if out.SetWriteDeadline(time.Now().Add(2*time.Second)) != nil {
				return ErrRetirementUnavailable
			}
			if n, err = out.Write(reply[:]); err != nil || n != len(reply) {
				return ErrRetirementUnavailable
			}
			continue
		}
		if review == nil || frame != managedReviewFrame(base, sequence, managedConfirm) {
			return ErrRetirementStale
		}
		// Final confirmation must end the input. No action on trailing data.
		if in.SetReadDeadline(time.Now().Add(2*time.Second)) != nil {
			return ErrRetirementUnavailable
		}
		var trailing [1]byte
		if n, err = in.Read(trailing[:]); n != 0 || err != io.EOF || !time.Now().Before(expiry) {
			return ErrRetirementStale
		}
		one, cancel := context.WithTimeout(ctx, 45*time.Second)
		defer cancel()
		deadline, _ := one.Deadline()
		if out.SetWriteDeadline(deadline) != nil {
			return ErrRetirementUnavailable
		}
		return completeOrdinaryPipe(one, m, s, service, version, request, review, frame, out)
	}
}
