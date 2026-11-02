package core

import (
	"crypto/sha256"
	"os"
	"path/filepath"
)

// Private snapshots are configuration/evidence, never independent authorization.
// Every mutation verifies byte continuity, restrictive custody and atomic sync.
type privateSnapshot struct {
	root   *os.Root
	path   string
	hash   [32]byte
	exists bool
	limit  int
}

func openPrivateSnapshot(path string, limit int) (*privateSnapshot, []byte, error) {
	if e := localCheckAncestry(filepath.Dir(path), true); e != nil {
		return nil, nil, e
	}
	root, e := os.OpenRoot(filepath.Dir(path))
	if e != nil {
		return nil, nil, e
	}
	raw, e := localRead(root, filepath.Base(path), limit)
	if e != nil {
		root.Close()
		return nil, nil, e
	}
	return &privateSnapshot{root: root, path: path, hash: sha256.Sum256(raw), exists: raw != nil, limit: limit}, raw, nil
}
func (s *privateSnapshot) close() {
	if s != nil && s.root != nil {
		s.root.Close()
		s.root = nil
	}
}
func (s *privateSnapshot) commit(raw []byte) error {
	if s == nil || s.root == nil || len(raw) > s.limit {
		return fail("storage_failed")
	}
	dir, e := s.root.Open(".")
	if e != nil {
		return e
	}
	info, e := dir.Stat()
	uid, owned := uint64(0), false
	if e == nil {
		uid, owned = localOwner(info)
	}
	safe := e == nil && info.IsDir() && owned && uid == uint64(os.Geteuid()) && info.Mode().Perm()&0022 == 0 && localDescriptorACL(dir)
	dir.Close()
	if !safe {
		return fail("storage_failed")
	}
	previous, e := localRead(s.root, filepath.Base(s.path), s.limit)
	if e != nil {
		return e
	}
	if (previous != nil) != s.exists || s.exists && sha256.Sum256(previous) != s.hash {
		return fail("storage_failed")
	}
	name := ".schedule-" + NewID() + ".tmp"
	f, e := s.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	defer s.root.Remove(name)
	defer f.Close()
	if _, e = f.Write(raw); e == nil {
		e = f.Sync()
	}
	if e == nil {
		e = f.Close()
	}
	if e != nil {
		return e
	}
	if e = s.root.Rename(name, filepath.Base(s.path)); e != nil {
		return e
	}
	dir, e = s.root.Open(".")
	if e != nil {
		return e
	}
	defer dir.Close()
	if e = dir.Sync(); e != nil {
		return e
	}
	s.hash = sha256.Sum256(raw)
	s.exists = true
	return nil
}
