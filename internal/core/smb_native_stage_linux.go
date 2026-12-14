//go:build linux

package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"

	"golang.org/x/sys/unix"
)

var smbCandidateName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}\.candidate\.json$`)

// StageSuspension stages only the candidate. No caller can choose a parent
// path, overwrite a profile or use the old pin to start the new profile.
func (s *NativeSMBStartup) StageSuspension(p NativeSMBProfile, pin, name, target string, roster NativeSMBAdmission, credentialsCurrent func() bool) error {
	if !p.DedicatedAccountTransports {
		return fail("smb_stage_unavailable")
	}
	candidate := p
	var ok bool
	candidate.SuspendedAccounts, ok = roster.addSuspension(p.Version, p.SuspendedAccounts, target)
	if !ok {
		return fail("smb_stage_unavailable")
	}
	candidate.Version = 2
	return s.stageProfile(p, candidate, pin, name, credentialsCurrent)
}

// StageDedicated only changes the transport model of a distinct candidate.
// The caller must verify the same startup inputs and separately review the
// result. No live service, credential, permission or suspension is modified.
func (s *NativeSMBStartup) StageDedicated(p NativeSMBProfile, pin, name string, credentialsCurrent func() bool) error {
	if p.DedicatedAccountTransports {
		return fail("smb_stage_unavailable")
	}
	candidate := p
	candidate.DedicatedAccountTransports = true
	return s.stageProfile(p, candidate, pin, name, credentialsCurrent)
}

func (s *NativeSMBStartup) stageProfile(p, candidate NativeSMBProfile, pin, name string, credentialsCurrent func() bool) error {
	bad := fail("smb_stage_unavailable")
	if os.Getuid() == 0 || os.Geteuid() != os.Getuid() || os.Getgid() != os.Getegid() ||
		!smbCandidateName.MatchString(name) ||
		!s.MatchesProfileSHA256(pin) || name == filepath.Base(s.path) || credentialsCurrent == nil {
		return bad
	}
	current := func() bool { return credentialsCurrent() && s.Current(p) }
	if !current() {
		return bad
	}
	path := filepath.Join(filepath.Dir(s.path), name)
	if !smbPreviewPath.MatchString(path) {
		return bad
	}
	if _, e := s.parent.Lstat(name); !os.IsNotExist(e) {
		return bad
	}
	raw, e := json.Marshal(candidate)
	defer clear(raw)
	if e != nil || len(raw) > 4096 {
		return bad
	}
	decoded, e := decodeNativeSMBProfile(raw, s.path, s.data, s.managementPort)
	if e != nil || !reflect.DeepEqual(decoded, candidate) {
		return bad
	}

	dir, e := s.parent.Open(".")
	if e != nil {
		return bad
	}
	defer dir.Close()
	st, e := dir.Stat()
	if e != nil || st.Mode() != os.ModeDir|0700 || !localDescriptorACL(dir) {
		return bad
	}
	parent := int(dir.Fd())
	// Use an anonymous inode so interruption or a failed write cannot leave
	// partial names, and no pathname cleanup can touch another owner's file.
	fd, e := unix.Openat(parent, ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0600)
	if e != nil {
		return bad
	}
	tmp := os.NewFile(uintptr(fd), "smb-private-candidate")
	defer tmp.Close()
	var meta unix.Stat_t
	if unix.Fstat(fd, &meta) != nil || meta.Uid != uint32(os.Geteuid()) || meta.Mode&07777 != 0600 || meta.Nlink != 0 || !localDescriptorACL(tmp) {
		return bad
	}
	n, e := tmp.Write(raw)
	if e != nil || n != len(raw) || tmp.Sync() != nil {
		return bad
	}
	check := make([]byte, len(raw))
	defer clear(check)
	if n, e = tmp.ReadAt(check, 0); e != nil || n != len(raw) || !bytes.Equal(check, raw) {
		return bad
	}

	// Linux permits unprivileged O_TMPFILE publication via procfs. Verify
	// this process's descriptor before linking; no replacing rename fallback.
	proc, e := os.Open("/proc/self/fd")
	if e != nil {
		return bad
	}
	defer proc.Close()
	pfd := int(proc.Fd())
	var fs unix.Statfs_t
	var probe unix.Stat_t
	fnum := strconv.Itoa(fd)
	if unix.Fstatfs(pfd, &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC ||
		unix.Fstatat(pfd, fnum, &probe, 0) != nil || probe.Dev != meta.Dev || probe.Ino != meta.Ino || probe.Size != int64(len(raw)) ||
		!current() || unix.Linkat(pfd, fnum, parent, name, unix.AT_SYMLINK_FOLLOW) != nil {
		return bad
	}

	// The name is now visible. Never delete it on uncertain durability,
	// replacement, loss of custody or loss of the receipt.
	uncertain := fail("smb_stage_unconfirmed")
	if dir.Sync() != nil {
		return uncertain
	}
	after, held, e := OpenNativeSMBStartup(path, s.data, s.managementPort)
	if e != nil {
		return uncertain
	}
	defer held.Close()
	created, ce := tmp.Stat()
	named, ne := held.file.Stat()
	if ce != nil || ne != nil || !os.SameFile(created, named) || !reflect.DeepEqual(after, candidate) ||
		held.digest != sha256.Sum256(raw) || !current() || !held.Current(candidate) {
		return uncertain
	}
	return nil
}

// DedicatedCandidateMatches is a stopped operator's comparison, not a grant.
// Bind both still-open private inputs to the exact bytes StageDedicated would
// emit. In particular, a new pin alone cannot approve other profile changes.
func (s *NativeSMBStartup) DedicatedCandidateMatches(original NativeSMBProfile, oldPin string, next *NativeSMBStartup, candidate NativeSMBProfile, newPin string) bool {
	if os.Getuid() == 0 || os.Geteuid() != os.Getuid() || os.Getgid() != os.Getegid() ||
		!s.MatchesProfileSHA256(oldPin) || !next.MatchesProfileSHA256(newPin) ||
		original.DedicatedAccountTransports || oldPin == newPin || s.path == next.path ||
		s.data != next.data || s.managementPort != next.managementPort ||
		filepath.Dir(s.path) != filepath.Dir(next.path) || !smbCandidateName.MatchString(filepath.Base(next.path)) {
		return false
	}
	oldDir, a := s.parent.Stat(".")
	newDir, b := next.parent.Stat(".")
	oldFile, c := s.file.Stat()
	newFile, d := next.file.Stat()
	if a != nil || b != nil || c != nil || d != nil || !os.SameFile(oldDir, newDir) || os.SameFile(oldFile, newFile) {
		return false
	}
	want := original
	want.DedicatedAccountTransports = true
	if !reflect.DeepEqual(want, candidate) {
		return false
	}
	raw, err := json.Marshal(want)
	defer clear(raw)
	return err == nil && sha256.Sum256(raw) == next.digest && s.Current(original) && next.Current(candidate)
}
