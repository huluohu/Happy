//go:build linux || darwin

package cloudstorage

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"syscall"
)

type reference115FileJournal struct {
	anchor               *baiduFileFence
	profile, fingerprint string
}

func openReference115Journal(dir, identity, profile, fingerprint string) (reference115AttemptJournal, error) {
	if !providerID.MatchString(profile) || !ValidBaiduUploadJournalIdentity(fingerprint) {
		return nil, Err115AttemptReserved
	}
	f, e := openDropboxCreateFence(dir)
	if e != nil {
		return nil, Err115AttemptReserved
	}
	j := &reference115FileJournal{&baiduFileFence{dir, identity, f.root}, profile, fingerprint}
	if !j.current() {
		_ = f.root.Close()
		return nil, Err115AttemptReserved
	}
	return j, nil
}

func (j *reference115FileJournal) key(folder, name string) (string, error) {
	if !providerID.MatchString(folder) || !reference115ValidName(name) || !j.current() {
		return "", Err115AttemptReserved
	}
	key := sha256.Sum256([]byte(strings.Join([]string{"happy-115-owned-attempt-v1", j.profile, folder, baiduCompareKey(name)}, "\x00")))
	return fmt.Sprintf("115-%x.attempt", key), nil
}
func (j *reference115FileJournal) reserve(a reference115Attempt) error {
	if !a.valid() {
		return Err115AttemptReserved
	}
	key, e := j.key(a.Folder, a.Name)
	if e != nil {
		return e
	}
	data, e := json.Marshal(a)
	if e != nil {
		return Err115AttemptReserved
	}
	f, e := j.anchor.root.OpenFile(key, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return Err115AttemptReserved
	}
	n, we := f.Write(data)
	se, ce := f.Sync(), f.Close()
	if n != len(data) || we != nil || se != nil || ce != nil {
		return Err115AttemptReserved
	}
	dir, e := j.anchor.root.Open(".")
	if e != nil {
		return Err115AttemptReserved
	}
	se, ce = dir.Sync(), dir.Close()
	if se != nil || ce != nil || !j.current() {
		return Err115AttemptReserved
	}
	return nil
}
func (j *reference115FileJournal) find(folder, name string) (reference115Attempt, error) {
	var out reference115Attempt
	key, e := j.key(folder, name)
	if e != nil {
		return out, e
	}
	valid := func(st os.FileInfo) bool {
		if st == nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || st.Size() <= 0 || st.Size() > 4096 {
			return false
		}
		s, ok := st.Sys().(*syscall.Stat_t)
		return ok && s.Uid == uint32(os.Geteuid()) && s.Nlink == 1
	}
	before, e := j.anchor.root.Lstat(key)
	if e != nil || !valid(before) {
		return out, Err115AttemptReserved
	}
	f, e := j.anchor.root.OpenFile(key, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if e != nil {
		return out, Err115AttemptReserved
	}
	after, e := f.Stat()
	if e != nil || !valid(after) || !os.SameFile(before, after) {
		f.Close()
		return out, Err115AttemptReserved
	}
	if e = readJSON(&http.Response{StatusCode: 200, Body: f}, &out); e != nil || !j.current() || !out.valid() || out.Folder != folder || baiduCompareKey(out.Name) != baiduCompareKey(name) {
		return reference115Attempt{}, Err115AttemptReserved
	}
	return out, nil
}

const reference115Marker = "115-journal.identity"

// Reference115JournalFingerprint is for independently enrolling the original
// private owned-reference journal. It never modifies the selected directory.
func Reference115JournalFingerprint(dir string) (string, error) {
	f, e := openDropboxCreateFence(dir)
	if e != nil {
		return "", Err115AttemptReserved
	}
	defer f.root.Close()
	anchor := &baiduFileFence{dir: dir, root: f.root}
	st, raw := anchor.markerValue(reference115Marker)
	fp := reference115Fingerprint(st, raw)
	if fp == "" {
		return "", Err115AttemptReserved
	}
	return fp, nil
}

func reference115Fingerprint(st *syscall.Stat_t, raw []byte) string {
	if st == nil {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("happy-115-original-dir-v1\x00%d\x00%d\x00%s", st.Dev, st.Ino, raw))))
}

func (j *reference115FileJournal) current() bool {
	st, raw := j.anchor.markerValue(reference115Marker)
	return subtle.ConstantTimeCompare(raw, []byte(j.anchor.identity+"\n")) == 1 &&
		subtle.ConstantTimeCompare([]byte(j.fingerprint), []byte(reference115Fingerprint(st, raw))) == 1
}
