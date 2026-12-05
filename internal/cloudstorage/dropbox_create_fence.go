//go:build linux || darwin

package cloudstorage

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

var ErrDropboxCreateFence = errors.New("dropbox upload was not admitted by the durable attempt fence")

type dropboxCreateFence struct{ root *os.Root }

func privateDropboxFenceDir(info fs.FileInfo) bool {
	if info == nil || !info.IsDir() || info.Mode().Perm() != 0700 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return false
	}
	s, ok := info.Sys().(*syscall.Stat_t)
	return ok && s.Uid == uint32(os.Geteuid())
}

func openDropboxCreateFence(dir string) (*dropboxCreateFence, error) {
	canonical, e := filepath.EvalSymlinks(dir)
	if e != nil || !filepath.IsAbs(dir) || dir != filepath.Clean(dir) || canonical != dir {
		return nil, ErrDropboxCreateFence
	}
	before, e := os.Lstat(dir)
	if e != nil || !privateDropboxFenceDir(before) {
		return nil, ErrDropboxCreateFence
	}
	root, e := os.OpenRoot(dir)
	if e != nil {
		return nil, ErrDropboxCreateFence
	}
	fresh, e := root.Stat(".")
	if e != nil || !privateDropboxFenceDir(fresh) || !os.SameFile(fresh, before) {
		root.Close()
		return nil, ErrDropboxCreateFence
	}
	return &dropboxCreateFence{root}, nil
}

// reserve persists before any provider request. The key binds the approved app,
// user, provider folder ID and a conservative filename equivalence class. It is
// independent of bytes so changing local content cannot retry an unknown name.
func (f *dropboxCreateFence) reserve(read, write dropboxAccountGrant, folderID, name string, data []byte, now time.Time) error {
	if f == nil || f.root == nil || !validDropboxWritePair(read, write, now) || !dropboxID.MatchString(folderID) ||
		!safeName(name) || strings.ContainsAny(name, "/\\") || name == "." || name == ".." || len(data) > maxBinary {
		return ErrDropboxCreateFence
	}
	before, e := f.root.Stat(".")
	if e != nil || !privateDropboxFenceDir(before) {
		return ErrDropboxCreateFence
	}
	folded := dropboxFoldName(name)
	key := sha256.Sum256([]byte(strings.Join([]string{"happy-dropbox-create-v1", read.app, read.account, folderID, folded}, "\x00")))
	digest := sha256.Sum256(data)
	b, e := json.Marshal(struct {
		Version int    `json:"version"`
		Size    int    `json:"size"`
		Hash    string `json:"sha256"`
	}{1, len(data), hex.EncodeToString(digest[:])})
	if e != nil {
		return ErrDropboxCreateFence
	}
	h, e := f.root.OpenFile(hex.EncodeToString(key[:])+".attempt", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return ErrDropboxCreateFence
	}
	n, writeErr := h.Write(b)
	syncErr := h.Sync()
	closeErr := h.Close()
	if writeErr != nil || n != len(b) || syncErr != nil || closeErr != nil {
		return ErrDropboxCreateFence
	}
	directory, e := f.root.Open(".")
	if e != nil {
		return ErrDropboxCreateFence
	}
	syncErr = directory.Sync()
	closeErr = directory.Close()
	if syncErr != nil || closeErr != nil {
		return ErrDropboxCreateFence
	}
	return nil
}

func openDropboxBrowserFence(dir string) (dropboxAttemptFence, error) {
	return openDropboxCreateFence(dir)
}
