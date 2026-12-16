package core

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
)

// NativeSMBStartup retains both objects until final admission. A path or a
// digest alone would accept identical bytes installed by a different owner
// directory. Startup is single-threaded; never publish these handles.
type NativeSMBStartup struct {
	path, data, managementPort string
	parent                     *os.Root
	file                       *os.File
	digest                     [32]byte
}

func (s *NativeSMBStartup) Close() {
	if s == nil {
		return
	}
	if s.file != nil {
		s.file.Close()
		s.file = nil
	}
	if s.parent != nil {
		s.parent.Close()
		s.parent = nil
	}
}

func OpenNativeSMBStartup(path, data, managementPort string) (NativeSMBProfile, *NativeSMBStartup, error) {
	return openNativeSMBStartup(path, data, managementPort, siteOpen)
}

func openNativeSMBStartup(path, data, managementPort string, open func(*os.Root, string) (*os.File, error)) (NativeSMBProfile, *NativeSMBStartup, error) {
	s := &NativeSMBStartup{path: path, data: data, managementPort: managementPort}
	bad := func() (NativeSMBProfile, *NativeSMBStartup, error) {
		s.Close()
		return NativeSMBProfile{}, nil, fail("smb_native_profile_invalid")
	}
	if runtime.GOOS != "linux" || !smbPreviewPath.MatchString(path) || filepath.Clean(path) != path {
		return bad()
	}
	var e error
	s.parent, e = openLocalPrivateInputRoot(filepath.Dir(path))
	if e != nil {
		return bad()
	}
	name := filepath.Base(path)
	s.file, e = open(s.parent, name)
	if e != nil {
		return bad()
	}
	info, e := s.file.Stat()
	if e != nil || !localPrivateFile(s.file, info) || info.Size() > 4096 {
		return bad()
	}
	raw, e := io.ReadAll(io.LimitReader(s.file, 4097))
	defer clear(raw)
	if e != nil || len(raw) > 4096 || int64(len(raw)) != info.Size() {
		return bad()
	}
	p, e := decodeNativeSMBProfile(raw, path, data, managementPort)
	if e != nil {
		return bad()
	}
	s.digest = sha256.Sum256(raw)
	after, e := s.parent.Lstat(name)
	if e != nil || !os.SameFile(info, after) || !localPrivateFile(s.file, after) {
		return bad()
	}
	parent, pe := s.parent.Stat(".")
	named, ne := os.Lstat(filepath.Dir(path))
	if pe != nil || ne != nil || !os.SameFile(parent, named) || named.Mode().Perm() != 0700 {
		return bad()
	}
	return p, s, nil
}

// MatchesProfileSHA256 checks the exact bytes accepted by this still-open
// startup, not a fresh read, a decoded profile or its referenced credentials.
// Current must still verify identity at final admission.
func (s *NativeSMBStartup) MatchesProfileSHA256(expected string) bool {
	return s != nil && s.parent != nil && s.file != nil && hex.EncodeToString(s.digest[:]) == expected
}

// Current reopens through the original validation boundary without adopting
// any replacement. It attests this instant, not future edits or hot reload.
func (s *NativeSMBStartup) Current(expected NativeSMBProfile) bool {
	if s == nil || s.parent == nil || s.file == nil {
		return false
	}
	p, next, e := OpenNativeSMBStartup(s.path, s.data, s.managementPort)
	if e != nil {
		return false
	}
	defer next.Close()
	if next.digest != s.digest || !reflect.DeepEqual(p, expected) {
		return false
	}
	oldDir, a := s.parent.Stat(".")
	nextDir, b := next.parent.Stat(".")
	oldFile, c := s.file.Stat()
	nextFile, d := next.file.Stat()
	return a == nil && b == nil && c == nil && d == nil && os.SameFile(oldDir, nextDir) && os.SameFile(oldFile, nextFile)
}
