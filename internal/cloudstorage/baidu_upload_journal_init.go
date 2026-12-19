//go:build linux || darwin

package cloudstorage

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
)

// InitNewBaiduUploadJournal marks a private, empty directory exactly once.
// It never repairs a partially initialized root or adopts an existing record.
func InitNewBaiduUploadJournal(path string) (BaiduJournalEnrollment, error) {
	refuse := func(reason string) (BaiduJournalEnrollment, error) {
		return BaiduJournalEnrollment{}, errors.New("baidu upload journal: " + reason)
	}
	base, err := openDropboxCreateFence(path)
	if err != nil {
		return refuse("use an existing private directory owned by the Happy user, with an absolute path and no symbolic links")
	}
	defer base.root.Close()
	dir, err := base.root.Open(".")
	if err != nil {
		return refuse("cannot open the private journal directory")
	}
	defer dir.Close()
	entries, err := dir.ReadDir(1)
	if len(entries) != 0 {
		return refuse("journal directory is not empty; keep the original records and marker")
	}
	if err != io.EOF {
		return refuse("cannot verify that the journal directory is empty")
	}

	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return refuse("cannot generate a journal identity; no marker was written")
	}
	identity := hex.EncodeToString(seed[:])
	marker := identity + "\n"
	f, err := base.root.OpenFile(baiduFenceMarker, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return refuse("cannot create a new marker without overwriting; leave any existing marker untouched")
	}
	n, writeErr := f.WriteString(marker)
	syncErr := f.Sync()
	closeErr := f.Close()
	// A possibly written marker is retained on failure. Opening with O_EXCL
	// prevents rebuilding the journal after uncertain durable publication.
	if writeErr != nil || n != len(marker) || syncErr != nil || closeErr != nil || dir.Sync() != nil {
		return refuse("marker durability could not be confirmed; leave any marker in place and inspect before retrying")
	}

	current := baiduFileFence{dir: path, identity: identity, root: base.root}
	st, b := current.markerValue(baiduFenceMarker)
	fingerprint := baiduFingerprint(st, b)
	if string(b) != marker || fingerprint == "" {
		return refuse("cannot read back the new marker; leave it in place and inspect before retrying")
	}
	return BaiduJournalEnrollment{Directory: path, Identity: identity, Fingerprint: fingerprint}, nil
}
