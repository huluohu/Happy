package core

import (
	"bytes"
	"happy.local/happy/internal/iconlibrary"
)

// Reconstructed adapter reuses the existing private snapshot custody,
// continuity, atomic rename and file/directory fsync implementation.
type iconLibraryStorage struct {
	file    *privateSnapshot
	initial []byte
}

func OpenIconLibraryStorage(path string) (iconlibrary.Storage, error) {
	f, raw, e := openPrivateSnapshot(path, iconlibrary.MaxSnapshotBytes)
	if e != nil {
		return nil, e
	}
	return &iconLibraryStorage{file: f, initial: raw}, nil
}
func (s *iconLibraryStorage) Load() ([]byte, error)   { return bytes.Clone(s.initial), nil }
func (s *iconLibraryStorage) Commit(raw []byte) error { return s.file.commit(raw) }
func (s *iconLibraryStorage) Close() error {
	s.file.close()
	clear(s.initial)
	s.initial = nil
	return nil
}
