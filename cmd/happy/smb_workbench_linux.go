//go:build linux

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
	"happy.local/happy/internal/core"
)

const smbWorkspaceState = "happy-smb-workbench-v1.json"
const smbWorkspaceTemp = ".happy-smb-workbench-pending"
const smbWorkspaceMaxBytes = smbScratchTotalLimit*4/3 + 8192

type smbWorkspaceDisk struct {
	root     *os.Root
	dir      *os.File
	state    os.FileInfo
	poisoned bool
	readOnly bool
}

var errSMBWorkspace = errors.New("smb_workbench_unavailable")

func validSMBWorkspaceState(info os.FileInfo) bool {
	return validSMBWorkspacePrivateFile(info, 2)
}

func validSMBWorkspacePrivateFile(info os.FileInfo, min int64) bool {
	if info == nil || !info.Mode().IsRegular() || info.Mode() != 0600 || info.Size() < min || info.Size() > smbWorkspaceMaxBytes {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Geteuid()) && st.Nlink == 1
}

type smbWorkbenchAccess uint8

const (
	smbWorkbenchWrite smbWorkbenchAccess = iota
	smbWorkbenchReadExclusive
	smbWorkbenchReadPinned
	smbWorkbenchSalvage
)

func openSMBWorkbench(directory string) (*smbScratch, error) {
	return openSMBWorkbenchMode(directory, nil, smbWorkbenchWrite)
}

// The pending-tolerant reader can only be used for a stopped source and an
// independently pinned prior generation. It does not open the pending file.
func openSMBWorkbenchMode(directory string, expected *[sha256.Size]byte, access smbWorkbenchAccess) (*smbScratch, error) {
	salvage := access == smbWorkbenchSalvage
	if (salvage || access == smbWorkbenchReadPinned) && expected == nil {
		return nil, errSMBWorkspace
	}
	root, err := core.OpenSMBPrivateWorkbench(directory)
	if err != nil {
		return nil, errSMBWorkspace
	}
	disk := &smbWorkspaceDisk{root: root, readOnly: access != smbWorkbenchWrite}
	ok := false
	defer func() {
		if !ok {
			disk.Close()
		}
	}()
	lock := unix.LOCK_EX
	if access == smbWorkbenchReadPinned {
		lock = unix.LOCK_SH
	}
	disk.dir, err = root.Open(".")
	if err != nil || unix.Flock(int(disk.dir.Fd()), lock|unix.LOCK_NB) != nil {
		return nil, errSMBWorkspace
	}
	names, err := disk.dir.Readdirnames(3)
	if err != nil && err != io.EOF {
		return nil, errSMBWorkspace
	}
	if salvage {
		if len(names) != 2 || !((names[0] == smbWorkspaceState && names[1] == smbWorkspaceTemp) ||
			(names[1] == smbWorkspaceState && names[0] == smbWorkspaceTemp)) {
			return nil, errSMBWorkspace
		}
		info, err := root.Lstat(smbWorkspaceTemp)
		if err != nil || !validSMBWorkspacePrivateFile(info, 0) {
			return nil, errSMBWorkspace
		}
	} else if len(names) > 1 || len(names) == 1 && names[0] != smbWorkspaceState {
		return nil, errSMBWorkspace
	}
	s := newSMBScratch()
	if len(names) != 0 {
		fi, err := root.Lstat(smbWorkspaceState)
		if err != nil || !validSMBWorkspaceState(fi) {
			return nil, errSMBWorkspace
		}
		f, err := root.Open(smbWorkspaceState)
		if err != nil {
			return nil, errSMBWorkspace
		}
		actual, err := f.Stat()
		if err != nil || !validSMBWorkspaceState(actual) || !os.SameFile(fi, actual) {
			f.Close()
			return nil, errSMBWorkspace
		}
		raw, err := io.ReadAll(io.LimitReader(f, smbWorkspaceMaxBytes+1))
		closeErr := f.Close()
		defer clear(raw)
		if err != nil || closeErr != nil || int64(len(raw)) != actual.Size() {
			return nil, errSMBWorkspace
		}
		entries := map[string][]byte{}
		if json.Unmarshal(raw, &entries) != nil || entries == nil || len(entries) > smbScratchEntries {
			return nil, errSMBWorkspace
		}
		canonical, err := json.Marshal(entries)
		defer clear(canonical)
		if err != nil || !bytes.Equal(canonical, raw) {
			return nil, errSMBWorkspace
		}
		if expected != nil && sha256.Sum256(raw) != *expected {
			for _, data := range entries {
				clear(data)
			}
			return nil, errSMBWorkbenchReviewDigest
		}
		for name, data := range entries {
			key, _, err := scratchKey("/" + name)
			if err != nil || s.rows[key] != nil || len(data) > smbScratchFileLimit || s.size+len(data) > smbScratchTotalLimit {
				return nil, errSMBWorkspace
			}
			s.rows[key] = &smbScratchEntry{name: name, id: s.next, data: data}
			s.next++
			s.size += len(data)
		}
		disk.state = actual
	}
	s.disk = disk
	ok = true
	return s, nil
}

func openSMBWorkbenchReview(directory string, expected *[sha256.Size]byte) (*smbWorkbenchReview, error) {
	access := smbWorkbenchReadExclusive
	if expected != nil {
		access = smbWorkbenchReadPinned
	}
	return readSMBWorkbenchReview(directory, expected, access)
}

func readSMBWorkbenchReview(directory string, expected *[sha256.Size]byte, access smbWorkbenchAccess) (*smbWorkbenchReview, error) {
	workspace, err := openSMBWorkbenchMode(directory, expected, access)
	if err != nil {
		return nil, err
	}
	if workspace.disk.(*smbWorkspaceDisk).state == nil {
		workspace.Close()
		return nil, errSMBWorkspace
	}
	return &smbWorkbenchReview{workspace: workspace}, nil
}

func (d *smbWorkspaceDisk) Close() error {
	if d.dir != nil {
		d.dir.Close()
	}
	return d.root.Close()
}

func (d *smbWorkspaceDisk) Save(entries map[string][]byte) error {
	if d.poisoned || d.readOnly {
		return errSMBWorkspace
	}
	raw, err := json.Marshal(entries)
	defer clear(raw)
	if err != nil || len(raw) > smbWorkspaceMaxBytes {
		return errSMBWorkspace
	}
	temp, err := d.root.OpenFile(smbWorkspaceTemp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return errSMBWorkspace
	}
	linked := true
	defer func() {
		if linked {
			d.root.Remove(smbWorkspaceTemp)
		}
	}()
	n, writeErr := temp.Write(raw)
	syncErr := temp.Sync()
	fi, statErr := temp.Stat()
	closeErr := temp.Close()
	if writeErr != nil || n != len(raw) || syncErr != nil || statErr != nil || closeErr != nil || !validSMBWorkspaceState(fi) {
		return errSMBWorkspace
	}
	if d.state == nil {
		// No initial operation may overwrite any unrecognized material.
		fd := int(d.dir.Fd())
		err = unix.Renameat2(fd, smbWorkspaceTemp, fd, smbWorkspaceState, unix.RENAME_NOREPLACE)
	} else {
		current, currentErr := d.root.Lstat(smbWorkspaceState)
		if currentErr != nil || !validSMBWorkspaceState(current) || !os.SameFile(d.state, current) {
			return errSMBWorkspace
		}
		err = d.root.Rename(smbWorkspaceTemp, smbWorkspaceState)
	}
	if err != nil {
		return errSMBWorkspace
	}
	linked = false
	if d.dir.Sync() != nil {
		// The namespace was changed but confirmation failed. Do not admit
		// further changes from an in-memory view that might now be stale.
		d.poisoned = true
		return errSMBWorkspace
	}
	d.state = fi
	return nil
}

// Copy only canonical, previously confirmed state, under both directory
// locks. The destination is fresh and gets the same fsync/no-replace
// publication as a first workbench mutation. No SMB account is involved.
func copySMBWorkbenchChecked(source, destination string, expected *[sha256.Size]byte) (smbWorkbenchCopyReceipt, error) {
	var none smbWorkbenchCopyReceipt
	access := smbWorkbenchReadExclusive
	if expected != nil {
		access = smbWorkbenchSalvage
	}
	from, err := openSMBWorkbenchMode(source, expected, access)
	if err != nil {
		return none, err
	}
	defer from.Close()
	old := from.disk.(*smbWorkspaceDisk)
	if old.state == nil {
		return none, errSMBWorkspace
	}
	to, err := openSMBWorkbench(destination)
	if err != nil {
		return none, err
	}
	defer to.Close()
	next := to.disk.(*smbWorkspaceDisk)
	if next.state != nil {
		return none, errSMBWorkspace
	}
	entries := make(map[string][]byte, len(from.rows))
	for _, row := range from.rows {
		entries[row.name] = row.data
	}
	raw, err := json.Marshal(entries)
	if err != nil {
		return none, errSMBWorkspace
	}
	defer clear(raw)
	sum := sha256.Sum256(raw)
	if err := next.Save(entries); err != nil {
		if next.poisoned {
			return none, errSMBWorkbenchCopyUnconfirmed
		}
		return none, err
	}
	return smbWorkbenchCopyReceipt{Files: len(entries), Bytes: from.size, SHA256: hex.EncodeToString(sum[:]),
		PendingLeftUntouched: expected != nil}, nil
}
