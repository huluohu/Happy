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

func startNativeSavedSMBRuntime(ctx context.Context, lease smbSavedLease, rows []core.SMBDirectoryMember, user, secret string, port int, dedicated bool, readers []localSMBReader, workspaces ...*localSMBWorkspace) (*localSMBRuntime, error) {
	if ctx == nil || lease == nil {
		return nil, errors.New("smb_saved_start_unavailable")
	}
	a := &smbSavedAdmission{lease: lease}
	assigned := map[string]bool{user: true}
	if len(readers) > core.NativeSMBReaderLimit || !dedicated && len(readers) != 0 {
		lease.Close()
		return nil, errors.New("smb_saved_start_unavailable")
	}
	for _, reader := range readers {
		if assigned[reader.user] {
			lease.Close()
			return nil, errors.New("smb_saved_start_unavailable")
		}
		assigned[reader.user] = true
	}
	var workspace *localSMBWorkspace
	if len(workspaces) != 0 {
		if len(workspaces) != 1 || !dedicated || workspaces[0] == nil {
			lease.Close()
			return nil, errors.New("smb_saved_start_unavailable")
		}
		workspace = workspaces[0]
		for _, role := range [][]localSMBReader{workspace.writers, workspace.readers} {
			for _, account := range role {
				if assigned[account.user] {
					lease.Close()
					return nil, errors.New("smb_saved_start_unavailable")
				}
				assigned[account.user] = true
			}
		}
	}
	admission, ok := core.NewNativeSMBAdmission(1, nil, assigned)
	if !ok {
		lease.Close()
		return nil, errors.New("smb_saved_start_unavailable")
	}
	r, err := startProfileSMBWithGate(ctx, newSMBLocalDirectory(rows), readers, nil, user, secret, port, nil, workspace, &admission, dedicated, &smbLoopbackGate{a.refresh, a.current})
	if err != nil {
		lease.Close()
		return nil, err
	}
	r.accountCount = admission.Count()
	// Only the explicitly consumed V3 saved profile enables this
	// dedicated encrypted loopback source, independent of owner controls.
	r.savedDedicatedLoopback = dedicated
	r.savedWritableWorkspace = workspace != nil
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

func configureNativeSavedSMBControls(h *server.Server, r *localSMBRuntime) error {
	if err := h.ConfigureNativeSMBStatus(r.Status); err != nil {
		return err
	}
	if !r.dedicatedAccountTransports {
		// Existing V2 is still status-only in the saved mode.
		return nil
	}
	if err := h.ConfigureNativeSMBRetirement(r.retireLocalAccount, r.observeRetirement); err != nil {
		return err
	}
	if err := h.ConfigureNativeSMBDataFreeze(r.freezeAccountData, r.observeDataFreeze); err != nil {
		return err
	}
	return h.ConfigureNativeSMBAfterPause(r.retireAfterPause)
}

func configureNativeSMBSavedStart(ctx context.Context, h *server.Server, g *core.Gateway, lease smbSavedStartup) (func(), error) {
	if g == nil || g.AuthenticationMode() != "local-account" {
		lease.Close()
		return nil, errors.New("smb_saved_start_unavailable")
	}
	if bind, ok := lease.(interface{ BindSMBSavedGateway(*core.Gateway) bool }); ok && !bind.BindSMBSavedGateway(g) {
		lease.Close()
		return nil, errors.New("smb_saved_start_unavailable")
	}
	snapshot, err := lease.Snapshot(ctx)
	defer clear(snapshot.Accounts)
	if err != nil || snapshot.Port != lease.Port() || len(snapshot.Accounts) == 0 {
		lease.Close()
		for i := range snapshot.Members {
			clear(snapshot.Members[i].Data)
		}
		return nil, errors.New("smb_saved_start_unavailable")
	}
	main := snapshot.Accounts[0]
	readers := make([]localSMBReader, 0, len(snapshot.Accounts)-1)
	for _, reader := range snapshot.Accounts[1:] {
		readers = append(readers, localSMBReader{reader.Username, reader.Password})
	}
	defer clear(readers)
	var workspaces []*localSMBWorkspace
	if workspace := snapshot.Workspace; workspace != nil {
		defer clear(workspace.Writers)
		defer clear(workspace.Readers)
		root, err := openSMBManagedFolderHeld(workspace.Root)
		if err != nil {
			lease.Close()
			return nil, err
		}
		names := func(group []core.NativeSMBSavedAccount) []localSMBReader {
			list := make([]localSMBReader, 0, len(group))
			for _, a := range group {
				list = append(list, localSMBReader{a.Username, a.Password})
			}
			return list
		}
		workspaces = append(workspaces, &localSMBWorkspace{
			name: workspace.Name, writers: names(workspace.Writers), readers: names(workspace.Readers), store: root,
		})
	}
	r, err := startNativeSavedSMBRuntime(ctx, smbEnrolledSavedLease{lease, g}, snapshot.Members, main.Username, main.Password, snapshot.Port, snapshot.Dedicated, readers, workspaces...)
	if err != nil {
		for _, workspace := range workspaces {
			workspace.close()
		}
		for i := range snapshot.Members {
			clear(snapshot.Members[i].Data)
		}
		return nil, err
	}
	if err = configureNativeSavedSMBControls(h, r); err != nil {
		r.Close()
		return nil, err
	}
	return r.Close, nil
}
