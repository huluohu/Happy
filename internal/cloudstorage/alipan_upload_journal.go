//go:build linux || darwin

package cloudstorage

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
)

const alipanJournalMarker = "alipan-journal.identity"

type alipanFileJournal struct {
	*ownedAppendJournal
	profile, fingerprint string
}

type ownedAppendJournal struct {
	anchor *baiduFileFence
	marker string
}

func openAlipanOwnedJournal(dir, identity, profile string, expected ...string) (alipanOwnedJournal, error) {
	if !providerID.MatchString(profile) || len(expected) > 1 || (len(expected) == 1 && !ValidBaiduUploadJournalIdentity(expected[0])) {
		return nil, ErrScope
	}
	f, e := openDropboxCreateFence(dir)
	if e != nil {
		return nil, ErrScope
	}
	j := &baiduFileFence{dir, identity, f.root}
	fp := ""
	if len(expected) == 1 {
		fp = expected[0]
	}
	journal := &alipanFileJournal{&ownedAppendJournal{j, alipanJournalMarker}, profile, fp}
	if !journal.current() {
		_ = j.root.Close()
		return nil, ErrScope
	}
	return journal, nil
}

func (j *alipanFileJournal) key(drive, parent, name string) (string, error) {
	if !providerID.MatchString(drive) || !providerID.MatchString(parent) || parent == "root" ||
		!reference115ValidName(name) || !j.current() {
		return "", ErrScope
	}
	key := sha256.Sum256([]byte(strings.Join([]string{"happy-alipan-owned-v1", j.profile, drive, parent, baiduCompareKey(name)}, "\x00")))
	return fmt.Sprintf("alipan-%x", key), nil
}

func (j *ownedAppendJournal) write(key string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return ErrInvalid
	}
	h, err := j.anchor.root.OpenFile(key, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return ErrScope
	}
	n, write := h.Write(data)
	sync, close := h.Sync(), h.Close()
	if write != nil || sync != nil || close != nil || n != len(data) {
		return ErrScope
	}
	dir, err := j.anchor.root.Open(".")
	if err != nil {
		return ErrScope
	}
	sync, close = dir.Sync(), dir.Close()
	if sync != nil || close != nil || !j.anchor.boundMarker(j.marker) {
		return ErrScope
	}
	return nil
}

func (j *ownedAppendJournal) read(key string, into any) error {
	valid := func(st os.FileInfo) bool {
		if st == nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || st.Size() <= 0 || st.Size() > 4096 {
			return false
		}
		s, ok := st.Sys().(*syscall.Stat_t)
		return ok && s.Uid == uint32(os.Geteuid()) && s.Nlink == 1
	}
	before, e := j.anchor.root.Lstat(key)
	if e != nil || !valid(before) {
		return ErrScope
	}
	h, e := j.anchor.root.OpenFile(key, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if e != nil {
		return ErrScope
	}
	defer h.Close()
	now, e := h.Stat()
	if e != nil || !valid(now) || !os.SameFile(before, now) {
		return ErrScope
	}
	raw, e := io.ReadAll(io.LimitReader(h, 4097))
	if e != nil || int64(len(raw)) != now.Size() || !j.anchor.boundMarker(j.marker) || json.Unmarshal(raw, into) != nil {
		return ErrScope
	}
	form, e := json.Marshal(into)
	if e != nil || !bytes.Equal(form, raw) {
		return ErrScope
	}
	return nil
}

// Absence must be established for both names on the pinned original
// directory. A dangling link, orphaned binding or lookup failure is not
// evidence of absence. This check never replaces the final O_EXCL reserve.
func (j *alipanFileJournal) unreserved(drive, parent, name string) bool {
	key, err := j.key(drive, parent, name)
	if err != nil {
		return false
	}
	for _, suffix := range []string{".attempt", ".bound", ".settled"} {
		if _, err = j.anchor.root.Lstat(key + suffix); !os.IsNotExist(err) {
			return false
		}
	}
	return j.current()
}

func (j *alipanFileJournal) reserve(a alipanUploadIntent) error {
	key, e := j.key(a.Drive, a.Parent, a.Name)
	if e != nil || !a.valid() {
		return ErrScope
	}
	if e := j.write(key+".attempt", a); e != nil || !j.current() {
		return ErrScope
	}
	return nil
}

func (j *alipanFileJournal) bind(a alipanUploadIntent, owner string, b alipanUploadBinding) error {
	key, e := j.key(a.Drive, a.Parent, a.Name)
	record := alipanBoundReceipt{a, owner, b}
	var intent alipanUploadIntent
	if e != nil || !record.valid() || j.read(key+".attempt", &intent) != nil || intent != a {
		return ErrScope
	}
	if e := j.write(key+".bound", record); e != nil || !j.current() {
		return ErrScope
	}
	return nil
}

func (j *alipanFileJournal) find(drive, parent, owner, name string) (out alipanBoundReceipt, err error) {
	key, e := j.key(drive, parent, name)
	var intent alipanUploadIntent
	if e != nil || j.read(key+".attempt", &intent) != nil || j.read(key+".bound", &out) != nil || !j.current() || !out.valid() ||
		out.Intent != intent || intent.Drive != drive || intent.Parent != parent || intent.Name != name || out.Account != owner {
		return alipanBoundReceipt{}, ErrScope
	}
	return out, nil
}

func (j *alipanFileJournal) resolutionMatches(key string, rec alipanSettledReceipt) bool {
	if !rec.valid() {
		return false
	}
	var intent alipanUploadIntent
	if j.read(key+".attempt", &intent) != nil || intent != rec.Intent {
		return false
	}
	if rec.Existing != "" {
		_, err := j.anchor.root.Lstat(key + ".bound")
		return os.IsNotExist(err) && j.current()
	}
	bound, err := j.find(intent.Drive, intent.Parent, rec.Account, intent.Name)
	return err == nil && bound.Bound == rec.Bound && bound.Intent == intent
}

func (j *alipanFileJournal) settled(drive, parent, owner, name string) (out alipanSettledReceipt, present bool, err error) {
	key, err := j.key(drive, parent, name)
	if err != nil || !providerID.MatchString(owner) {
		return out, false, ErrScope
	}
	if _, err := j.anchor.root.Lstat(key + ".settled"); os.IsNotExist(err) {
		if !j.current() {
			return out, false, ErrScope
		}
		return out, false, nil
	}
	if j.read(key+".settled", &out) != nil || out.Intent.Drive != drive || out.Intent.Parent != parent ||
		out.Intent.Name != name || out.Account != owner || !j.resolutionMatches(key, out) {
		return alipanSettledReceipt{}, false, ErrScope
	}
	return out, true, nil
}

func (j *alipanFileJournal) settle(rec alipanSettledReceipt) error {
	in := rec.Intent
	key, err := j.key(in.Drive, in.Parent, in.Name)
	if err != nil || !j.resolutionMatches(key, rec) {
		return ErrScope
	}
	prior, present, err := j.settled(in.Drive, in.Parent, rec.Account, in.Name)
	if err != nil || (present && prior != rec) {
		return ErrScope
	}
	if !present && j.write(key+".settled", rec) != nil {
		return ErrScope
	}
	after, present, err := j.settled(in.Drive, in.Parent, rec.Account, in.Name)
	if err != nil || !present || after != rec {
		return ErrScope
	}
	return nil
}

// AlipanOwnedJournalFingerprint enrolls the exact retained writer directory.
// It never creates or alters records or the marker.
func AlipanOwnedJournalFingerprint(dir string) (string, error) {
	f, err := openDropboxCreateFence(dir)
	if err != nil {
		return "", ErrScope
	}
	defer f.root.Close()
	a := baiduFileFence{dir: dir, root: f.root}
	st, b := a.markerValue(alipanJournalMarker)
	fp := alipanOwnedFingerprint(st, b)
	if fp == "" {
		return "", ErrScope
	}
	return fp, nil
}

func alipanOwnedFingerprint(st *syscall.Stat_t, b []byte) string {
	if st == nil {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("happy-alipan-original-dir-v1\x00%d\x00%d\x00%s", st.Dev, st.Ino, b))))
}

func (j *alipanFileJournal) current() bool {
	if j.fingerprint == "" {
		return j.anchor.boundMarker(j.marker)
	} // read-only recovery can inspect a snapshot
	st, b := j.anchor.markerValue(j.marker)
	return subtle.ConstantTimeCompare(b, []byte(j.anchor.identity+"\n")) == 1 &&
		subtle.ConstantTimeCompare([]byte(j.fingerprint), []byte(alipanOwnedFingerprint(st, b))) == 1
}
