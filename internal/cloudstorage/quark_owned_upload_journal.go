//go:build linux || darwin

package cloudstorage

import (
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
)

const quarkOwnedJournalMarker = "quark-journal.identity"

type quarkFileJournal struct {
	*ownedAppendJournal
	profile string
}

func openQuarkOwnedJournal(dir, identity, profile string) (quarkUploadJournal, error) {
	if !providerID.MatchString(profile) {
		return nil, ErrScope
	}
	f, err := openDropboxCreateFence(dir)
	if err != nil {
		return nil, ErrScope
	}
	anchor := &baiduFileFence{dir, identity, f.root}
	if !anchor.boundMarker(quarkOwnedJournalMarker) {
		_ = anchor.root.Close()
		return nil, ErrScope
	}
	return &quarkFileJournal{&ownedAppendJournal{anchor, quarkOwnedJournalMarker}, profile}, nil
}

func (j *quarkFileJournal) key(folder, name string) (string, error) {
	if !quarkUploadID(folder) || !reference115ValidName(name) || !j.anchor.boundMarker(j.marker) {
		return "", ErrScope
	}
	return fmt.Sprintf("quark-%x", sha256.Sum256([]byte(strings.Join([]string{"happy-quark-owned-create-v1", j.profile, folder, baiduCompareKey(name)}, "\x00")))), nil
}
func (j *quarkFileJournal) reserve(a quarkUploadIntent) error {
	key, e := j.key(a.Folder, a.Name)
	if e != nil || !a.valid() {
		return ErrScope
	}
	return j.write(key+".attempt", a)
}
func (j *quarkFileJournal) bind(b quarkUploadBinding) error {
	key, e := j.key(b.Intent.Folder, b.Intent.Name)
	var a quarkUploadIntent
	if e != nil || !b.valid() || j.read(key+".attempt", &a) != nil || a != b.Intent {
		return ErrScope
	}
	return j.write(key+".fid", b)
}
func (j *quarkFileJournal) find(folder, name string) (b quarkUploadBinding, e error) {
	key, e := j.key(folder, name)
	var a quarkUploadIntent
	if e != nil || j.read(key+".attempt", &a) != nil || a.Folder != folder || a.Name != name ||
		j.read(key+".fid", &b) != nil || !b.valid() || b.Intent != a {
		return quarkUploadBinding{}, ErrScope
	}
	return b, nil
}

func (j *quarkFileJournal) sameRoot(original os.FileInfo) bool {
	d, e := j.anchor.root.Stat(".")
	return e == nil && os.SameFile(d, original) && j.anchor.boundMarker(j.marker)
}
func (j *quarkFileJournal) close() { _ = j.anchor.root.Close() }

func (j *quarkFileJournal) vacant(a quarkUploadIntent) bool {
	key, e := j.key(a.Folder, a.Name)
	if e != nil || !a.valid() {
		return false
	}
	_, e = j.anchor.root.Lstat(key + ".attempt")
	return os.IsNotExist(e)
}

func (j *quarkFileJournal) finalize(r quarkTerminalReceipt) error {
	key, e := j.key(r.Intent.Folder, r.Intent.Name)
	if e != nil || j.validateTerminal(key, r) != nil {
		return ErrScope
	}
	if known, e := j.terminal(r.Intent); e == nil && known == r {
		return nil
	}
	if e := j.write(key+".terminal", r); e != nil {
		// An exact, independently readable terminal record also makes a
		// repeated read-only check idempotent. Never repair a different row.
		if known, e := j.terminal(r.Intent); e == nil && known == r {
			return nil
		}
		return e
	}
	return nil
}

func (j *quarkFileJournal) validateTerminal(key string, r quarkTerminalReceipt) error {
	var a quarkUploadIntent
	if !r.Intent.valid() || j.read(key+".attempt", &a) != nil || r.Intent != a {
		return ErrScope
	}
	switch r.State {
	case "kept":
		if _, e := j.anchor.root.Lstat(key + ".fid"); r.File != "" || !os.IsNotExist(e) {
			return ErrScope
		}
	case "verified":
		var b quarkUploadBinding
		if j.read(key+".fid", &b) != nil || !b.valid() || b.Intent != a || b.File != r.File {
			return ErrScope
		}
	default:
		return ErrScope
	}
	return nil
}

func (j *quarkFileJournal) terminal(a quarkUploadIntent) (r quarkTerminalReceipt, e error) {
	key, e := j.key(a.Folder, a.Name)
	if e != nil || j.read(key+".terminal", &r) != nil || r.Intent != a || j.validateTerminal(key, r) != nil {
		return quarkTerminalReceipt{}, ErrScope
	}
	return r, nil
}
