//go:build linux || darwin

package cloudstorage

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"
)

type baiduFileFence struct {
	dir, identity string
	root          *os.Root
}

const baiduFenceMarker = "baidu-journal.identity"

type pinnedBaiduFence struct {
	*baiduFileFence
	fingerprint string
}

func openBaiduUploadFence(dir, identity string, pins ...string) (baiduUploadFence, error) {
	// Reuse the already verified private-root opener; provider markers and
	// conservative name reservation are separate from Dropbox.
	f, e := openDropboxCreateFence(dir)
	if e != nil {
		return nil, ErrBaiduUploadReserved
	}
	j := &baiduFileFence{dir, identity, f.root}
	if !j.bound() {
		_ = f.root.Close()
		return nil, ErrBaiduUploadReserved
	}
	if len(pins) == 0 {
		return j, nil
	}
	pinned := &pinnedBaiduFence{j, pins[0]}
	if !pinned.bound() {
		_ = f.root.Close()
		return nil, ErrBaiduUploadReserved
	}
	return pinned, nil
}

// Check the identity against the separately retained operator profile, never
// generate, replace or adopt it here. An empty replacement fails on restart.
func (f *baiduFileFence) bound() bool { return f.boundMarker(baiduFenceMarker) }

func (f *baiduFileFence) boundMarker(marker string) bool {
	if !ValidBaiduUploadJournalIdentity(f.identity) {
		return false
	}
	_, raw := f.markerValue(marker)
	return subtle.ConstantTimeCompare(raw, []byte(f.identity+"\n")) == 1
}

func (f *baiduFileFence) markerValue(marker string) (*syscall.Stat_t, []byte) {
	d, e := f.root.Stat(".")
	if e != nil || !privateDropboxFenceDir(d) {
		return nil, nil
	}
	visible, e := os.Lstat(f.dir)
	if e != nil || !os.SameFile(d, visible) || !privateDropboxFenceDir(visible) {
		return nil, nil
	}
	valid := func(st os.FileInfo) bool {
		if st == nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 ||
			st.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || st.Size() != 65 {
			return false
		}
		s, ok := st.Sys().(*syscall.Stat_t)
		return ok && s.Uid == uint32(os.Geteuid()) && s.Nlink == 1
	}
	before, e := f.root.Lstat(marker)
	if e != nil || !valid(before) {
		return nil, nil
	}
	h, e := f.root.OpenFile(marker, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, nil
	}
	defer h.Close()
	after, e := h.Stat()
	if e != nil || !valid(after) || !os.SameFile(before, after) {
		return nil, nil
	}
	b, e := io.ReadAll(io.LimitReader(h, 66))
	root, ok := d.Sys().(*syscall.Stat_t)
	if e != nil || !ok || len(b) != 65 || b[64] != '\n' || !ValidBaiduUploadJournalIdentity(string(b[:64])) {
		return nil, nil
	}
	return root, b
}

// BaiduUploadJournalFingerprint inspects the existing, privately provisioned
// original journal without generating or adopting a marker.
func BaiduUploadJournalFingerprint(dir string) (string, error) {
	base, err := openDropboxCreateFence(dir)
	if err != nil {
		return "", ErrBaiduUploadReserved
	}
	defer base.root.Close()
	f := baiduFileFence{dir: dir, root: base.root}
	st, raw := f.markerValue(baiduFenceMarker)
	hash := baiduFingerprint(st, raw)
	if hash == "" {
		return "", ErrBaiduUploadReserved
	}
	return hash, nil
}

func baiduFingerprint(st *syscall.Stat_t, raw []byte) string {
	if st == nil {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("happy-baidu-original-dir-v1\x00%d\x00%d\x00%s", st.Dev, st.Ino, raw))))
}

func (f *pinnedBaiduFence) bound() bool {
	st, raw := f.baiduFileFence.markerValue(baiduFenceMarker)
	return ValidBaiduUploadJournalIdentity(f.fingerprint) &&
		subtle.ConstantTimeCompare(raw, []byte(f.identity+"\n")) == 1 &&
		subtle.ConstantTimeCompare([]byte(f.fingerprint), []byte(baiduFingerprint(st, raw))) == 1
}

func (f *pinnedBaiduFence) reserveBaidu(app, folder, name, digest string, size int) error {
	if !f.bound() {
		return ErrBaiduUploadReserved
	}
	if e := f.baiduFileFence.reserveBaidu(app, folder, name, digest, size); e != nil {
		return e
	}
	if !f.bound() {
		return ErrBaiduUploadReserved
	}
	return nil
}

func baiduAttemptEntry(app, folder, name string) string {
	key := sha256.Sum256([]byte(strings.Join([]string{"happy-baidu-upload-v1", app, folder, dropboxFoldName(name)}, "\x00")))
	return fmt.Sprintf("baidu-%x.attempt", key)
}

func (f *pinnedBaiduFence) priorExactBaidu(app, folder, name, digest string, size int) bool {
	return f.lookupPriorBaidu(app, folder, name, digest, size) == baiduPriorExact
}

func (f *pinnedBaiduFence) lookupPriorBaidu(app, folder, name, digest string, size int) baiduPriorAttempt {
	if !f.bound() {
		return baiduPriorUnavailable
	}
	got := f.baiduFileFence.lookupPriorBaidu(app, folder, name, digest, size)
	if !f.bound() {
		return baiduPriorUnavailable
	}
	return got
}

// A valid reservation is local evidence only, never proof that a provider
// request was sent, accepted, or created a remote object.
func (f *baiduFileFence) priorExactBaidu(app, folder, name, digest string, size int) bool {
	return f.lookupPriorBaidu(app, folder, name, digest, size) == baiduPriorExact
}

func (f *baiduFileFence) lookupPriorBaidu(app, folder, name, digest string, size int) baiduPriorAttempt {
	if !f.bound() || !validBaiduUploadName(name) {
		return baiduPriorUnavailable
	}
	const recordLimit = 3 + 20 + 1 + 64 + 1 // "v1 ", canonical size, space, SHA-256, newline.
	entry := baiduAttemptEntry(app, folder, name)
	valid := func(st os.FileInfo) bool {
		if st == nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 ||
			st.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || st.Size() <= 0 || st.Size() > recordLimit {
			return false
		}
		sys, ok := st.Sys().(*syscall.Stat_t)
		return ok && sys.Uid == uint32(os.Geteuid()) && sys.Nlink == 1
	}
	same := func(left, right os.FileInfo) bool {
		return valid(right) && os.SameFile(left, right) && left.Size() == right.Size() && left.ModTime().Equal(right.ModTime())
	}
	before, err := f.root.Lstat(entry)
	if errors.Is(err, os.ErrNotExist) {
		if !f.bound() {
			return baiduPriorUnavailable
		}
		_, currentErr := f.root.Lstat(entry)
		if errors.Is(currentErr, os.ErrNotExist) && f.bound() {
			return baiduPriorAbsent
		}
		return baiduPriorUnavailable
	}
	if err != nil || !valid(before) {
		return baiduPriorUnavailable
	}
	h, err := f.root.OpenFile(entry, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return baiduPriorUnavailable
	}
	defer h.Close()
	opened, err := h.Stat()
	if err != nil || !same(before, opened) {
		return baiduPriorUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(h, recordLimit+1))
	visible, statErr := f.root.Lstat(entry)
	if err != nil || statErr != nil || len(raw) > recordLimit || !same(opened, visible) || !f.bound() {
		return baiduPriorUnavailable
	}
	parts := strings.Fields(string(raw))
	if len(parts) != 3 || parts[0] != "v1" {
		return baiduPriorUnavailable
	}
	storedSize, err := strconv.Atoi(parts[1])
	if err != nil || !validBaiduUpload(name, parts[2], storedSize) ||
		string(raw) != fmt.Sprintf("v1 %d %s\n", storedSize, parts[2]) {
		return baiduPriorUnavailable
	}
	if storedSize != size || subtle.ConstantTimeCompare([]byte(parts[2]), []byte(digest)) != 1 {
		return baiduPriorDifferent
	}
	return baiduPriorExact
}

func (f *baiduFileFence) reserveBaidu(app, folder, name, digest string, size int) error {
	if !f.bound() {
		return ErrBaiduUploadReserved
	}
	out, e := f.root.OpenFile(baiduAttemptEntry(app, folder, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return ErrBaiduUploadReserved
	}
	_, we := fmt.Fprintf(out, "v1 %d %s\n", size, digest)
	se, ce := out.Sync(), out.Close()
	if we != nil || se != nil || ce != nil {
		return ErrBaiduUploadReserved
	}
	h, e := f.root.Open(".")
	if e != nil {
		return ErrBaiduUploadReserved
	}
	se, ce = h.Sync(), h.Close()
	if se != nil || ce != nil {
		return ErrBaiduUploadReserved
	}
	return nil
}

func (f *pinnedBaiduFence) historySlot(app, folder string, file BaiduFileDigest) (string, [32]byte, bool) {
	key := baiduAttemptEntry(app, folder, file.Name)
	st, err := f.root.Lstat(key)
	if err != nil || !f.priorExactBaidu(app, folder, file.Name, file.SHA256, file.Size) {
		return "", [32]byte{}, false
	}
	latest, err := f.root.Lstat(key)
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || err != nil || !os.SameFile(st, latest) || !f.bound() {
		return "", [32]byte{}, false
	}
	raw := fmt.Sprintf("happy:pair-slot:1:%s:%d:%d:%s:%d:%s:%s", f.fingerprint, sys.Dev, sys.Ino, key, file.Size, file.SHA256, file.Name)
	return key, sha256.Sum256([]byte(raw)), true
}

func (f *pinnedBaiduFence) historyRead(name string) []byte {
	if !f.bound() {
		return nil
	}
	valid := func(info os.FileInfo) bool {
		st, ok := info.Sys().(*syscall.Stat_t)
		return ok && st.Nlink == 1 && st.Uid == uint32(os.Geteuid()) && info.Mode() == 0600 && info.Size() > 0 && info.Size() <= 160
	}
	before, err := f.root.Lstat(name)
	if err != nil || !valid(before) {
		return nil
	}
	h, err := f.root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil
	}
	defer h.Close()
	info, err := h.Stat()
	if err != nil || !valid(info) || !os.SameFile(before, info) {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(h, 161))
	after, statErr := f.root.Lstat(name)
	if err != nil || statErr != nil || !valid(after) || !os.SameFile(info, after) ||
		len(raw) != int(info.Size()) || info.Size() != after.Size() || !info.ModTime().Equal(after.ModTime()) || !f.bound() {
		return nil
	}
	return raw
}

func (f *pinnedBaiduFence) historyCreate(name string, raw []byte) bool {
	if !f.bound() || len(raw) == 0 || len(raw) > 160 {
		return false
	}
	if key, ok := strings.CutSuffix(name, ".pair-intent"); ok {
		for _, suffix := range []string{".pair-stored", ".pair-ready"} {
			if _, err := f.root.Lstat(key + suffix); !errors.Is(err, os.ErrNotExist) {
				return false
			}
		}
	}
	h, err := f.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return false
	}
	n, err := h.Write(raw)
	se, ce := h.Sync(), h.Close()
	if n != len(raw) || err != nil || se != nil || ce != nil {
		return false
	}
	dir, err := f.root.Open(".")
	if err != nil {
		return false
	}
	se, ce = dir.Sync(), dir.Close()
	return se == nil && ce == nil && subtle.ConstantTimeCompare(raw, f.historyRead(name)) == 1
}

// timedClosureState is a presence test, not a record read. Even a malformed,
// empty, incorrectly permissioned or dangling entry is not an absent close.
// Observe stable ENOENT while the exact pinned journal remains current.
func (f *pinnedBaiduFence) timedClosureState(name string) baiduTimedClosureState {
	return probeBaiduTimedClosure(f.bound, func() error {
		_, err := f.root.Lstat(name)
		return err
	})
}

func probeBaiduTimedClosure(bound func() bool, stat func() error) baiduTimedClosureState {
	for i := 0; i < 2; i++ {
		if !bound() {
			return baiduTimedClosureUnknown
		}
		err := stat()
		if !bound() {
			return baiduTimedClosureUnknown
		}
		if err == nil {
			return baiduTimedClosurePresent
		}
		if !errors.Is(err, os.ErrNotExist) {
			return baiduTimedClosureUnknown
		}
	}
	return baiduTimedClosureAbsent
}
