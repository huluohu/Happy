//go:build linux

package main

import (
	"context"
	"errors"
	"os"
	"sync/atomic"
	"time"

	"happy.local/happy/internal/core"
	"happy.local/happy/internal/frpingress"
	"happy.local/happy/internal/server"
)

const (
	smbSavedCheckInterval = 500 * time.Millisecond
	smbSavedProofWindow   = 2 * time.Second
	smbSavedExpiryCheck   = 100 * time.Millisecond
)

type smbSavedLease interface {
	Current() bool
	Close()
}

type smbSavedAdmission struct {
	lease   smbSavedLease
	last    atomic.Pointer[time.Time]
	stopped atomic.Bool
}

func (a *smbSavedAdmission) refresh() bool {
	started := time.Now()
	if a.stopped.Load() || !a.lease.Current() || time.Since(started) >= smbSavedProofWindow {
		a.stopped.Store(true)
		return false
	}
	a.last.Store(&started)
	return !a.stopped.Load()
}

func (a *smbSavedAdmission) current() bool {
	last := a.last.Load()
	if last == nil || time.Since(*last) >= smbSavedProofWindow {
		a.stopped.Store(true)
	}
	return !a.stopped.Load()
}

func (a *smbSavedAdmission) revoke(ctx context.Context, r *localSMBRuntime) {
	a.stopped.Store(true)
	if ctx.Err() == nil {
		r.credentialsRevoked.Store(true)
		r.shutdown()
	}
}

// Disk validation can block in the kernel. A distinct, non-I/O expiry
// monitor still closes the socket when its last proof becomes stale.
func (a *smbSavedAdmission) observe(ctx context.Context, r *localSMBRuntime) {
	defer a.lease.Close()
	t := time.NewTicker(smbSavedCheckInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-r.done:
			return
		case <-t.C:
			if !a.refresh() {
				a.revoke(ctx, r)
				return
			}
		}
	}
}
func (a *smbSavedAdmission) expire(ctx context.Context, r *localSMBRuntime) {
	t := time.NewTicker(smbSavedExpiryCheck)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-r.done:
			if !a.current() && ctx.Err() == nil {
				r.credentialsRevoked.Store(true)
			}
			return
		case <-t.C:
			if !a.current() {
				a.revoke(ctx, r)
				return
			}
		}
	}
}

func startNativeSavedSMBRuntime(ctx context.Context, lease smbSavedLease, rows []core.SMBDirectoryMember, user, secret string, port int) (*localSMBRuntime, error) {
	if ctx == nil || lease == nil {
		return nil, errors.New("smb_saved_start_unavailable")
	}
	a := &smbSavedAdmission{lease: lease}
	admission, ok := core.NewNativeSMBAdmission(1, nil, map[string]bool{user: true})
	if !ok {
		lease.Close()
		return nil, errors.New("smb_saved_start_unavailable")
	}
	r, err := startProfileSMBWithGate(ctx, newSMBLocalDirectory(rows), nil, nil, user, secret, port, nil, nil, &admission, false, &smbLoopbackGate{a.refresh, a.current})
	if err != nil {
		lease.Close()
		return nil, err
	}
	r.accountCount = admission.Count()
	go a.expire(ctx, r)
	go a.observe(ctx, r)
	return r, nil
}

type smbEnrolledSavedLease struct {
	smbSavedStartup
	g *core.Gateway
}

func (a smbEnrolledSavedLease) Current() bool {
	return a.g.AuthenticationMode() == "local-account" && a.smbSavedStartup.Current()
}

func prepareNativeSMBSavedStart(path, pin, mediaPin, data, managementPort string) (smbSavedStartup, error) {
	return core.OpenNativeSMBSavedActivation(path, pin, mediaPin, data, managementPort)
}

// Keep the operator's exact prepared named listener and both backends
// reserved even when its workers are stopped. This is only an offline
// port decision: it neither loads peer credentials nor starts workers.
func validateSavedSMBNamedPortReservation(data string, managementPort, smbPort int) error {
	unavailable := errors.New("smb_saved_named_reservation_unavailable")
	root, err := os.OpenRoot(data)
	if err != nil {
		return unavailable
	}
	defer root.Close()
	cfg, err := readNamedFRPManifest(root, managementPort)
	if err != nil {
		return unavailable
	}
	if cfg == nil {
		if !frpingress.NamedRetirementUninitialized(root) {
			return unavailable
		}
		return nil
	}
	if !namedPortsPermit(cfg, smbPort) {
		return errors.New("smb_saved_named_port_conflict")
	}
	return nil
}

func validateSavedSMBOrdinaryPortReservation(manifest string, reserved []int) error {
	raw, err := core.ReadFormalContainerProfileInput(manifest)
	if err != nil {
		return errOrdinaryTCPProfile
	}
	defer clear(raw)
	_, err = parseOrdinaryTCPProfile(raw, reserved)
	return err
}

func configureNativeSMBSavedStart(ctx context.Context, h *server.Server, g *core.Gateway, lease smbSavedStartup) (func(), error) {
	if g == nil || g.AuthenticationMode() != "local-account" {
		lease.Close()
		return nil, errors.New("smb_saved_start_unavailable")
	}
	rows, user, secret, port, err := lease.Snapshot(ctx)
	if err != nil || port != lease.Port() {
		lease.Close()
		return nil, errors.New("smb_saved_start_unavailable")
	}
	r, err := startNativeSavedSMBRuntime(ctx, smbEnrolledSavedLease{lease, g}, rows, user, secret, port)
	if err != nil {
		for i := range rows {
			clear(rows[i].Data)
		}
		return nil, err
	}
	if err = h.ConfigureNativeSMBStatus(r.Status); err != nil {
		r.Close()
		return nil, err
	}
	return r.Close, nil
}
