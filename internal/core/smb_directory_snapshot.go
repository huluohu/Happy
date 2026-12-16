package core

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"golang.org/x/text/unicode/norm"
)

const smbDirectoryMaxEntries = 64
const smbDirectoryMaxDepth = 8
const smbDirectoryMaxBytes = 16 << 20

type SMBDirectoryMember struct {
	Path      string // slash-separated, rooted inside the virtual SMB share
	Directory bool
	Data      []byte
}

// ReadSMBDirectorySnapshot takes a bounded, owner-private, symlink-free copy.
// After startup the SMB listener cannot address any host filesystem path.
func ReadSMBDirectorySnapshot(source, credential string) ([]SMBDirectoryMember, string, string, error) {
	bad := func() ([]SMBDirectoryMember, string, string, error) {
		return nil, "", "", fail("smb_local_directory_unavailable")
	}
	for _, name := range []string{source, credential} {
		if !smbPreviewPath.MatchString(name) || filepath.Clean(name) != name {
			return bad()
		}
		if canonical, e := filepath.EvalSymlinks(name); e != nil || canonical != name {
			return bad()
		}
	}
	if source == credential || strings.HasPrefix(credential, source+"/") {
		return bad()
	}
	username, password, e := readSMBLocalCredential(credential)
	if e != nil {
		return bad()
	}
	root, e := openLocalPrivateInputRoot(source)
	if e != nil {
		return bad()
	}
	defer root.Close()
	entries, err := readSMBDirectoryEntries(root.Open, root.Lstat, func(name string, limit int, _ os.FileInfo) ([]byte, error) {
		return localRead(root, name, limit)
	}, "")
	if err != nil {
		return bad()
	}
	return entries, username, password, nil
}

// Keep the original bounded directory semantics. The caller chooses whether
// path resolution is legacy private-rooted or pinned to a held Linux mount.
func readSMBDirectoryEntries(open func(string) (*os.File, error), lstat func(string) (os.FileInfo, error), read func(string, int, os.FileInfo) ([]byte, error), reservedRootName string) ([]SMBDirectoryMember, error) {
	entries := []SMBDirectoryMember{}
	used := 0
	scanned := 0
	checked := map[string]bool{}
	var scan func(string, string, int, os.FileInfo) error
	scan = func(dir, wireDir string, depth int, bound os.FileInfo) error {
		failScan := fail("smb_local_directory_unavailable")
		if depth > smbDirectoryMaxDepth {
			return failScan
		}
		f, e := open(dir)
		if e != nil {
			return failScan
		}
		info, e := f.Stat()
		if e != nil || !os.SameFile(bound, info) {
			f.Close()
			return failScan
		}
		uid, owned := localOwner(info)
		if !owned || uid != uint64(os.Geteuid()) || !info.IsDir() || info.Mode().Perm() != 0700 {
			f.Close()
			return failScan
		}
		children, e := f.ReadDir(smbDirectoryMaxEntries - scanned + 1)
		f.Close()
		if e != nil && !errors.Is(e, io.EOF) || len(children) > smbDirectoryMaxEntries-scanned {
			return failScan
		}
		sort.Slice(children, func(i, j int) bool { return children[i].Name() < children[j].Name() })
		for _, child := range children {
			if scanned >= smbDirectoryMaxEntries {
				return failScan
			}
			scanned++
			name := child.Name()
			if dir == "." && reservedRootName != "" && strings.EqualFold(name, reservedRootName) {
				// The held-only setup caller has already verified the
				// exact marker separately. It is never a share entry.
				continue
			}
			rel := filepath.Join(dir, name)
			if name == ".DS_Store" {
				// Opaque Finder metadata is not part of the share. Never open
				// it, follow aliases or relax the overall traversal limit.
				info, err := lstat(rel)
				if err != nil || !info.Mode().IsRegular() || !singleLink(info) {
					return failScan
				}
				uid, owned := localOwner(info)
				if !owned || uid != uint64(os.Geteuid()) {
					return failScan
				}
				continue
			}
			wireName, ok := canonicalSMBDirectoryName(name)
			if !ok {
				return failScan
			}
			wire := wireDir + "/" + wireName
			folded := SMBDirectoryLookupKey(wire)
			if folded == "" || checked[folded] {
				return failScan
			}
			checked[folded] = true
			before, e := lstat(rel)
			if e != nil || before.Mode()&os.ModeSymlink != 0 {
				return failScan
			}
			if before.IsDir() {
				entries = append(entries, SMBDirectoryMember{Path: wire, Directory: true})
				if e = scan(rel, wire, depth+1, before); e != nil {
					return e
				}
			} else {
				capBytes := min(smbLocalSnapshotLimit, smbDirectoryMaxBytes-used)
				if !before.Mode().IsRegular() || before.Size() > int64(capBytes) {
					return failScan
				}
				raw, e := read(rel, capBytes, before)
				after, found := lstat(rel)
				if e != nil || raw == nil || found != nil || !os.SameFile(before, after) || after.Size() != int64(len(raw)) || !after.ModTime().Equal(before.ModTime()) {
					clear(raw)
					return failScan
				}
				used += len(raw)
				entries = append(entries, SMBDirectoryMember{Path: wire, Data: raw})
			}
		}
		return nil
	}
	top, err := lstat(".")
	if err != nil || scan(".", "", 0, top) != nil || len(entries) == 0 {
		clearSMBDirectoryEntries(entries)
		return nil, fail("smb_local_directory_unavailable")
	}
	return entries, nil
}

func clearSMBDirectoryEntries(entries []SMBDirectoryMember) {
	for _, entry := range entries {
		clear(entry.Data)
	}
}

// Allow only common Han and a one-to-one case-mapped subset of Latin-1
// letters. Non-ASCII marks may appear on input only when they compose into
// that repertoire. The physical path is always the original directory entry.
const smbAccentLetters = `a-zA-Z0-9\x{00C0}-\x{00D6}\x{00D8}-\x{00DE}\x{00E0}-\x{00F6}\x{00F8}-\x{00FE}\x{3400}-\x{4DBF}\x{4E00}-\x{9FFF}`

var (
	smbDirectoryRawName  = regexp.MustCompile(`^[` + smbAccentLetters + `][` + smbAccentLetters + `._ \x{0300}-\x{0303}\x{0308}\x{030A}\x{0327}-]{0,127}$`)
	smbDirectoryWireName = regexp.MustCompile(`^[` + smbAccentLetters + `][` + smbAccentLetters + `._ -]{0,63}$`)
)

func canonicalSMBDirectoryName(name string) (string, bool) {
	if len(name) > 384 || !smbDirectoryRawName.MatchString(name) {
		return "", false
	}
	name = norm.NFC.String(name)
	if !smbDirectoryWireName.MatchString(name) || strings.HasSuffix(name, ".") || strings.HasSuffix(name, " ") {
		return "", false
	}
	base := strings.ToUpper(strings.TrimRight(strings.SplitN(name, ".", 2)[0], " "))
	switch base {
	case "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return "", false
	}
	return name, true
}

// SMBDirectoryLookupKey accepts the same bounded spelling as snapshots. An
// invalid spelling never resolves, even if a broader Unicode fold would match.
func SMBDirectoryLookupKey(name string) string {
	if name == "/" {
		return name
	}
	relative, ok := strings.CutPrefix(name, "/")
	if !ok || len(relative) > (smbDirectoryMaxDepth+1)*385 || strings.Count(relative, "/") > smbDirectoryMaxDepth {
		return ""
	}
	parts := strings.Split(relative, "/")
	for i, part := range parts {
		canonical, ok := canonicalSMBDirectoryName(part)
		if !ok {
			return ""
		}
		parts[i] = strings.ToUpper(canonical)
	}
	return "/" + strings.Join(parts, "/")
}
