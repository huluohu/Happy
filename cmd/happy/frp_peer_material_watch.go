package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"os/exec"
	"time"

	"happy.local/happy/internal/core"
)

const frpPeerMaterialWatchInterval = 500 * time.Millisecond

var errFRPPeerMaterialRevoked = errors.New("frp_peer_credentials_revoked")
var errFRPPeerManagedCanceled = errors.New("frp_peer_managed_canceled")

// Hold only keyed comparisons, not another in-memory copy of the material.
// Identical bytes written atomically remain valid; new bytes cannot grant new
// authority or be applied to the staged configuration without a fresh start.
type frpPeerMaterialWatch struct {
	key    [sha256.Size]byte
	pins   map[string][sha256.Size]byte
	folder string
	secret bool
}

func newFRPPeerMaterialWatch(folder string, secret bool, materials map[string][]byte) *frpPeerMaterialWatch {
	w := &frpPeerMaterialWatch{pins: make(map[string][sha256.Size]byte, len(materials)), folder: folder, secret: secret}
	_, _ = rand.Read(w.key[:]) // crypto/rand.Read fills the key or terminates
	for name, raw := range materials {
		w.pins[name] = w.digest(raw)
	}
	return w
}

func (w *frpPeerMaterialWatch) digest(raw []byte) (out [sha256.Size]byte) {
	mac := hmac.New(sha256.New, w.key[:])
	_, _ = mac.Write(raw)
	mac.Sum(out[:0])
	return out
}

func (w *frpPeerMaterialWatch) current() bool {
	materials, err := core.ReadFRPPeerMaterial(w.folder, w.secret)
	if err != nil {
		return false
	}
	defer func() {
		for _, raw := range materials {
			clear(raw)
		}
	}()
	if len(w.pins) != len(materials) {
		return false
	}
	ok := 1
	for name, expected := range w.pins {
		got := w.digest(materials[name])
		ok &= subtle.ConstantTimeCompare(expected[:], got[:])
	}
	return ok == 1
}

// Own the single Wait call on every exit, including revocation, so the
// controller doesn't return until the child and its established sockets end.
func waitFRPPeer(ctx context.Context, child *exec.Cmd, watch *frpPeerMaterialWatch, reporter *frpPeerReporter, observe func(context.Context, int), managed bool) error {
	result := make(chan error, 1)
	go func() { result <- child.Wait() }()
	ticker := time.NewTicker(frpPeerMaterialWatchInterval)
	defer ticker.Stop()
	// The deliberately bounded HTTP observation runs separately so slow target
	// responses cannot delay the existing credential revocation watcher.
	if reporter != nil || observe != nil {
		statusCtx, stopStatus := context.WithCancel(ctx)
		statusDone := make(chan struct{})
		go func() {
			defer close(statusDone)
			reporter.status("running")
			interval := time.NewTicker(time.Second)
			defer interval.Stop()
			for {
				select {
				case <-statusCtx.Done():
					return
				case <-interval.C:
					if observe != nil {
						observe(statusCtx, child.Process.Pid)
					} else {
						reporter.observe(statusCtx)
					}
				}
			}
		}()
		defer func() { stopStatus(); <-statusDone }()
	}
	if managed {
		return waitManagedFRPPeerResult(ctx, result, ticker.C, watch.current, child.Process.Kill, frpPeerKilledBySignal)
	}
	for {
		select {
		case err := <-result:
			if ctx.Err() != nil {
				return nil
			}
			if err != nil {
				return errors.New("frp_peer_stopped_unexpectedly")
			}
			return errors.New("frp_peer_exited_unexpectedly")
		case <-ctx.Done():
			_ = child.Process.Kill()
			<-result
			return nil
		case <-ticker.C:
			if !watch.current() {
				_ = child.Process.Kill()
				<-result
				if ctx.Err() != nil {
					return nil
				}
				return errFRPPeerMaterialRevoked
			}
		}
	}
}

func waitManagedFRPPeerResult(ctx context.Context, result <-chan error, ticks <-chan time.Time, materialCurrent func() bool, kill func() error, killedBySignal func(error) bool) error {
	classifyExit := func(err error) error {
		if err != nil {
			return errors.New("frp_peer_stopped_unexpectedly")
		}
		return errors.New("frp_peer_exited_unexpectedly")
	}
	for {
		select {
		case err := <-result:
			return classifyExit(err)
		case <-ctx.Done():
			// A completed child was not stopped by this request, even when
			// the runtime chooses the cancellation channel first.
			select {
			case err := <-result:
				return classifyExit(err)
			default:
			}
			// Known revoked material takes precedence over manager Stop.
			if !materialCurrent() {
				_ = kill()
				<-result
				return errFRPPeerMaterialRevoked
			}
			stoppedByUs := kill() == nil
			err := <-result
			if stoppedByUs && killedBySignal(err) {
				return errFRPPeerManagedCanceled
			}
			return classifyExit(err)
		case <-ticks:
			if !materialCurrent() {
				_ = kill()
				<-result
				return errFRPPeerMaterialRevoked
			}
		}
	}
}
