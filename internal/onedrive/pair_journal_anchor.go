//go:build linux || darwin

package onedrive

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
)

const pairJournalMarker = "onedrive-pair.identity"

// ScheduledPairJournalFingerprint is used only during explicit local
// provisioning. Never create or adopt a marker on service startup.
func ScheduledPairJournalFingerprint(path string, initialize bool) (string, error) {
	root, e := OpenUploadJournal(path, strings.Repeat("0", 64))
	if e != nil {
		return "", e
	}
	defer root.Close()
	if initialize {
		raw := make([]byte, 32)
		if _, e = rand.Read(raw); e != nil {
			return "", ErrUploadJournal
		}
		defer clear(raw)
		marker, e := root.root.OpenFile(pairJournalMarker, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return "", ErrUploadJournal
		}
		data := hex.EncodeToString(raw) + "\n"
		n, wErr := io.WriteString(marker, data)
		sErr, cErr := marker.Sync(), marker.Close()
		if n != len(data) || wErr != nil || sErr != nil || cErr != nil {
			return "", ErrUploadJournal
		}
		dir, e := root.root.Open(".")
		if e != nil {
			return "", ErrUploadJournal
		}
		sErr, cErr = dir.Sync(), dir.Close()
		if sErr != nil || cErr != nil {
			return "", ErrUploadJournal
		}
	}
	return root.anchorFingerprint()
}

func (j *UploadJournal) anchorFingerprint() (string, error) {
	if j == nil || j.root == nil {
		return "", ErrUploadJournal
	}
	rootInfo, e := j.root.Stat(".")
	if e != nil || !rootInfo.IsDir() || !uploadOwner(rootInfo, 0700) {
		return "", ErrUploadJournal
	}
	visible, e := os.Lstat(j.root.Name())
	if e != nil || !os.SameFile(rootInfo, visible) || !uploadOwner(visible, 0700) {
		return "", ErrUploadJournal
	}
	identity, ok := rootInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return "", ErrUploadJournal
	}
	valid := func(st os.FileInfo) bool {
		if st == nil || !st.Mode().IsRegular() || !uploadOwner(st, 0600) || st.Size() != 65 {
			return false
		}
		v, ok := st.Sys().(*syscall.Stat_t)
		return ok && v.Nlink == 1
	}
	info, e := j.root.Lstat(pairJournalMarker)
	if e != nil || !valid(info) {
		return "", ErrUploadJournal
	}
	f, e := j.root.OpenFile(pairJournalMarker, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if e != nil {
		return "", ErrUploadJournal
	}
	defer f.Close()
	actual, e := f.Stat()
	if e != nil || !valid(actual) || !os.SameFile(info, actual) {
		return "", ErrUploadJournal
	}
	raw, e := io.ReadAll(io.LimitReader(f, 66))
	if e != nil || len(raw) != 65 || raw[64] != '\n' || !journalDigest.Match(raw[:64]) {
		return "", ErrUploadJournal
	}
	// Both the filesystem identity and fresh independent marker participate.
	// Copying old state or the marker itself does not migrate timed-write trust.
	return fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("happy-onedrive-pair-root-v1\x00%d\x00%d\x00%s", identity.Dev, identity.Ino, raw)))), nil
}

func (j *UploadJournal) checkAnchor() bool {
	if j == nil {
		return false
	}
	if j.anchor == "" {
		return true
	}
	actual, e := j.anchorFingerprint()
	return e == nil && actual == j.anchor
}
