//go:build linux

package core

import (
	"context"
	"crypto/sha256"
	"os"
	"sync"
)

// NativeSMBSavedActivation owns a distinct start-only lease. It cannot create
// or repair a selection, and there is no fallback to a legacy startup.
type NativeSMBSavedActivation struct {
	mu            sync.Mutex
	registry      *NativeSMBSetup
	expected      [sha256.Size]byte
	port          int
	dedicated     bool
	writable      bool
	owner         smbSavedOwner
	g             *Gateway
	used, revoked bool
}

func OpenNativeSMBSavedActivation(path, pin, mediaPin, data, managementPort string) (*NativeSMBSavedActivation, error) {
	if os.Getuid() == 0 || os.Geteuid() != os.Getuid() || os.Getegid() != os.Getgid() {
		return nil, fail("smb_saved_start_unavailable")
	}
	return openNativeSMBSavedActivation(path, pin, mediaPin, data, managementPort)
}

func openNativeSMBSavedActivation(path, pin, mediaPin, data, managementPort string) (*NativeSMBSavedActivation, error) {
	bad := fail("smb_saved_start_unavailable")
	m, err := openNativeSMBSetupRegistry(nil, path, pin, mediaPin, data, managementPort)
	if err != nil {
		return nil, bad
	}
	selection, schema := m.observedSMBSavedSelection()
	if selection == nil {
		m.Close()
		return nil, bad
	}
	return &NativeSMBSavedActivation{registry: m, expected: sha256.Sum256(selection), port: m.port, dedicated: schema == smbSavedDedicatedSchema || schema == smbSavedWritableSchema,
		writable: schema == smbSavedWritableSchema, owner: smbSelectionOwner(selection)}, nil
}

func (m *NativeSMBSetup) observedSMBSavedSelection() ([]byte, int) {
	if !m.current() {
		return nil, 0
	}
	dir, err := siteOpen(m.app, ".")
	if err != nil {
		return nil, 0
	}
	defer dir.Close()
	disk, ok := m.readSelection(dir)
	defer clear(disk.key)
	if !ok {
		return nil, 0
	}
	schema := m.savedSMBSelectionSchema(disk)
	if schema == 0 {
		return nil, 0
	}
	if ok, _ := m.legacyMigrationState(dir, disk, schema, false); !ok {
		return nil, 0
	}
	if schema == smbSavedWritableSchema {
		if archive, ok := m.readWorkspaceArchive(dir); !ok || archive != nil {
			return nil, 0
		}
	}
	return disk.selection, schema
}

func (a *NativeSMBSavedActivation) currentLocked() bool {
	if a.revoked || a.registry == nil {
		return false
	}
	selection, _ := a.registry.observedSMBSavedSelection()
	a.revoked = selection == nil || sha256.Sum256(selection) != a.expected || a.writable && !a.g.savedSMBWritableOwner(a.owner)
	return !a.revoked
}

// Writable saved state remains stopped unless the launcher supplies the
// enrolled Gateway that can still prove the original approving owner.
func (a *NativeSMBSavedActivation) BindSMBSavedGateway(g *Gateway) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.registry == nil || a.used || a.revoked || a.g != nil || g == nil || a.writable && !g.savedSMBWritableOwner(a.owner) {
		return false
	}
	a.g = g
	return true
}
func (a *NativeSMBSavedActivation) Port() int { return a.port }

func (a *NativeSMBSavedActivation) Current() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.currentLocked()
}

func (a *NativeSMBSavedActivation) Snapshot(ctx context.Context) (NativeSMBSavedSnapshot, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	bad := fail("smb_saved_start_unavailable")
	if ctx == nil || ctx.Err() != nil || a.used || !a.currentLocked() {
		return NativeSMBSavedSnapshot{}, bad
	}
	a.used = true
	rows, accounts, err := a.registry.custody.snapshot(ctx)
	if err != nil || ctx.Err() != nil || !a.currentLocked() {
		clearSMBDirectoryEntries(rows)
		clear(accounts)
		a.revoked = true
		return NativeSMBSavedSnapshot{}, bad
	}
	out := NativeSMBSavedSnapshot{Members: rows, Accounts: accounts, Port: a.port, Dedicated: a.dedicated}
	if a.writable {
		var err error
		out.Workspace, err = a.registry.custody.heldWorkspace()
		if err != nil || ctx.Err() != nil || !a.currentLocked() {
			clearSMBDirectoryEntries(rows)
			clear(accounts)
			if out.Workspace != nil {
				out.Workspace.Root.Close()
				clear(out.Workspace.Writers)
				clear(out.Workspace.Readers)
			}
			a.revoked = true
			return NativeSMBSavedSnapshot{}, bad
		}
	}
	return out, nil
}

func (a *NativeSMBSavedActivation) Close() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.revoked = true
	if a.registry != nil {
		a.registry.Close()
		a.registry = nil
	}
}
