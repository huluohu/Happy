package core

import (
	"crypto/sha256"
	"path/filepath"

	"happy.local/happy/internal/davsource"
)

// VerifyNativeDAVDeleteBackup checks an independently retained local copy.
// It opens no state store, changes no file and exports no payload bytes.
func VerifyNativeDAVDeleteBackup(path string, expected [32]byte) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fail("dav_source_backup_unavailable")
	}
	data, err := readLocalPrivateInput(path, int(davsource.DefaultNativeDownloadLimit))
	if err != nil {
		return fail("dav_source_backup_unavailable")
	}
	defer clear(data)
	if sha256.Sum256(data) != expected {
		return fail("dav_source_backup_mismatch")
	}
	return nil
}
