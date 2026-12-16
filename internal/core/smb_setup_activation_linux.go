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
	selection := m.observedSMBSavedSelection()
	if selection == nil {
		m.Close()
		return nil, bad
	}
	return &NativeSMBSavedActivation{registry: m, expected: sha256.Sum256(selection), port: m.port}, nil
}

func (m *NativeSMBSetup) observedSMBSavedSelection() []byte {
	if !m.current() {
		return nil
	}
	dir, err := siteOpen(m.app, ".")
	if err != nil {
		return nil
	}
	defer dir.Close()
	disk, ok := m.readSelection(dir)
	defer clear(disk.key)
	if !ok || !m.matchesSMBSavedSelection(disk) {
		return nil
	}
	return disk.selection
}

func (a *NativeSMBSavedActivation) currentLocked() bool {
	if a.revoked || a.registry == nil {
		return false
	}
	selection := a.registry.observedSMBSavedSelection()
	a.revoked = selection == nil || sha256.Sum256(selection) != a.expected
	return !a.revoked
}

func (a *NativeSMBSavedActivation) Port() int { return a.port }

func (a *NativeSMBSavedActivation) Current() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.currentLocked()
}

func (a *NativeSMBSavedActivation) Snapshot(ctx context.Context) ([]SMBDirectoryMember, string, string, int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	bad := fail("smb_saved_start_unavailable")
	if ctx == nil || ctx.Err() != nil || a.used || !a.currentLocked() {
		return nil, "", "", 0, bad
	}
	a.used = true
	rows, user, secret, err := a.registry.custody.snapshot(ctx)
	if err != nil || ctx.Err() != nil || !a.currentLocked() {
		clearSMBDirectoryEntries(rows)
		a.revoked = true
		return nil, "", "", 0, bad
	}
	return rows, user, secret, a.port, nil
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
