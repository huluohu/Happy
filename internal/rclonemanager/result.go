package rclonemanager

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
)

// ReadCopyResult is a custody-only read of one exact local copy result.
// IDs and the expected item must come from the core's authenticated receipt,
// never from independently supplied client paths, hashes, or component IDs.
func (m *Manager) ReadCopyResult(ctx context.Context, jobID, planID, digest, destination, name string, size int64, expectedSHA string) ([]byte, error) {
	if !validID(jobID) || !validID(planID) || !validID(destination) || !safeName(name) || size < 0 || size > MaxFileBytes {
		return nil, ErrInvalid
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.ready(); e != nil {
		return nil, e
	}
	if m.active {
		return nil, ErrBusy
	}
	j := m.jobs[jobID]
	if j == nil || j.receipt.Status != "succeeded" || !j.receipt.ResultVerified {
		return nil, ErrInvalid
	}
	p := j.receipt.Plan
	if p.ID != planID || p.Digest != digest || p.Request.Operation != Copy ||
		p.Request.Destination != (ResourceRef{ID: destination}) || ctx.Err() != nil {
		return nil, ErrInvalid
	}
	path, e := m.path(p.Request.Destination)
	if e != nil {
		return nil, ErrInvalid
	}
	root, e := os.OpenRoot(path)
	if e != nil {
		return nil, ErrInvalid
	}
	defer root.Close()
	regular := func(st os.FileInfo) bool {
		return st.Mode().IsRegular() && ownedByProcess(st) && st.Size() == size
	}
	before, e := root.Lstat(name)
	if e != nil || !regular(before) {
		return nil, ErrInvalid
	}
	f, e := root.Open(name)
	if e != nil {
		return nil, ErrInvalid
	}
	defer f.Close()
	opened, e := f.Stat()
	if e != nil || !regular(opened) || !os.SameFile(before, opened) {
		return nil, ErrInvalid
	}
	b, e := io.ReadAll(io.LimitReader(f, size+1))
	current, statErr := root.Lstat(name)
	sum := sha256.Sum256(b)
	if e != nil || statErr != nil || !regular(current) || !os.SameFile(current, opened) ||
		int64(len(b)) != size || hex.EncodeToString(sum[:]) != expectedSHA || ctx.Err() != nil {
		clear(b)
		return nil, ErrInvalid
	}
	return b, nil
}
