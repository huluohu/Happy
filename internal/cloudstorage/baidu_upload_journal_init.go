//go:build linux || darwin

package cloudstorage

import (
	"crypto/rand"
	"encoding/hex"
	"io"
	"os"
)

// InitNewBaiduUploadJournal marks a private, empty directory exactly once.
// It never repairs a partially initialized root or adopts an existing record.
func InitNewBaiduUploadJournal(path string) (BaiduJournalEnrollment, error) {
	refuse := func() (BaiduJournalEnrollment, error) { return BaiduJournalEnrollment{}, ErrBaiduUploadReserved }
	base, err := openDropboxCreateFence(path)
	if err != nil {
		return refuse()
	}
	defer base.root.Close()
	dir, err := base.root.Open(".")
	if err != nil {
		return refuse()
	}
	defer dir.Close()
	entries, err := dir.ReadDir(1)
	if len(entries) != 0 || err != io.EOF {
		return refuse()
	}

	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return refuse()
	}
	identity := hex.EncodeToString(seed[:])
	marker := identity + "\n"
	f, err := base.root.OpenFile(baiduFenceMarker, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return refuse()
	}
	n, writeErr := f.WriteString(marker)
	syncErr := f.Sync()
	closeErr := f.Close()
	// A possibly written marker is retained on failure. Opening with O_EXCL
	// prevents rebuilding the journal after uncertain durable publication.
	if writeErr != nil || n != len(marker) || syncErr != nil || closeErr != nil || dir.Sync() != nil {
		return refuse()
	}

	current := baiduFileFence{dir: path, identity: identity, root: base.root}
	st, b := current.markerValue(baiduFenceMarker)
	fingerprint := baiduFingerprint(st, b)
	if string(b) != marker || fingerprint == "" {
		return refuse()
	}
	return BaiduJournalEnrollment{Directory: path, Identity: identity, Fingerprint: fingerprint}, nil
}
