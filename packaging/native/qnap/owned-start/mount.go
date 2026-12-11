package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

type root struct {
	Path              string
	ID                uint64
	FS, Basis, FSType string
	Dev, Ino          uint64
	Writable, Exact   bool
}
type mount struct {
	FS, At, Backing, FSType string
	Writable                bool
}

var devRE = regexp.MustCompile(`^[0-9]+:[0-9]+$`)

func canonical(v string) bool {
	return strings.HasPrefix(v, "/") && filepath.Clean(v) == v &&
		strings.IndexFunc(v, func(c rune) bool { return c < 32 || c == 127 }) < 0
}
func descends(a, b string) bool {
	return a == b || strings.HasPrefix(a, strings.TrimSuffix(b, "/")+"/")
}
func supportedFS(name string) bool {
	switch name {
	case "ext4", "btrfs", "xfs", "zfs":
		return true
	case "tmpfs":
		return fixtureTmpfs
	default:
		return false
	}
}
func separate(r [3]root) error {
	for i, a := range r {
		if !canonical(a.Path) || a.Path == "/" || !canonical(a.Basis) || a.ID == 0 || !devRE.MatchString(a.FS) || !supportedFS(a.FSType) ||
			(i > 0 && (!a.Exact || !a.Writable)) {
			return errors.New("role must have expected mount and writable durable roots")
		}
		for _, b := range r[:i] {
			if a.ID == b.ID || descends(a.Path, b.Path) || descends(b.Path, a.Path) ||
				a.FS == b.FS && (descends(a.Basis, b.Basis) || descends(b.Basis, a.Basis)) {
				return errors.New("overlapping package, app, or user-file mount identity")
			}
		}
	}
	return nil
}
func unescape(raw string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			b.WriteByte(raw[i])
			continue
		}
		if i+3 >= len(raw) {
			return "", errors.New("invalid mount path escape")
		}
		switch raw[i+1 : i+4] {
		case "040":
			b.WriteByte(' ')
		case "011":
			b.WriteByte('\t')
		case "012":
			b.WriteByte('\n')
		case "134":
			b.WriteByte('\\')
		default:
			return "", errors.New("invalid mount path escape")
		}
		i += 3
	}
	decoded := b.String()
	if !canonical(decoded) {
		return "", errors.New("invalid mount path")
	}
	return decoded, nil
}
func rw(options string) bool {
	vals := strings.Split(options, ",")
	return len(vals) > 0 && vals[0] == "rw"
}
func mounts() (map[uint64]mount, error) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	rows := map[uint64]mount{}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		if len(rows) >= 8192 {
			return nil, errors.New("mount roster too large")
		}
		line := strings.Fields(scanner.Text())
		n := 0
		for n < len(line) && line[n] != "-" {
			n++
		}
		if n < 6 || n+4 != len(line) || !devRE.MatchString(line[2]) {
			return nil, errors.New("invalid mountinfo")
		}
		id, err := strconv.ParseUint(line[0], 10, 64)
		if err != nil || id == 0 {
			return nil, errors.New("invalid mount id")
		}
		if _, ok := rows[id]; ok {
			return nil, errors.New("duplicate mount id")
		}
		b, e1 := unescape(line[3])
		a, e2 := unescape(line[4])
		// Ignore impossible-to-name unrelated mounts, not candidate fd matches.
		if e1 != nil || e2 != nil {
			continue
		}
		rows[id] = mount{FS: line[2], At: a, Backing: b, FSType: line[n+1], Writable: rw(line[5]) && rw(line[n+3])}
	}
	return rows, scanner.Err()
}

const dirFlags = syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC

func openDir(path string) (*os.File, error) {
	if !canonical(path) || path == "/" {
		return nil, errors.New("invalid role path")
	}
	fd, err := syscall.Open("/", dirFlags, 0)
	if err != nil {
		return nil, err
	}
	for _, piece := range strings.Split(path[1:], "/") {
		next, e := syscall.Openat(fd, piece, dirFlags, 0)
		syscall.Close(fd)
		if e != nil {
			return nil, e
		}
		fd = next
	}
	return os.NewFile(uintptr(fd), path), nil
}
func mntFD(f *os.File) (uint64, error) {
	info, err := os.ReadFile(fmt.Sprintf("/proc/self/fdinfo/%d", f.Fd()))
	if err != nil {
		return 0, err
	}
	found := uint64(0)
	for _, line := range strings.Split(string(info), "\n") {
		if val, ok := strings.CutPrefix(line, "mnt_id:"); ok {
			if found != 0 {
				return 0, errors.New("ambiguous mount id")
			}
			found, err = strconv.ParseUint(strings.TrimSpace(val), 10, 64)
			if err != nil || found == 0 {
				return 0, errors.New("invalid fd mount id")
			}
		}
	}
	if found == 0 {
		return 0, errors.New("missing fd mount id")
	}
	return found, nil
}
func observe(f *os.File, path string, mounts map[uint64]mount) (root, error) {
	var st syscall.Stat_t
	if err := syscall.Fstat(int(f.Fd()), &st); err != nil {
		return root{}, err
	}
	id, err := mntFD(f)
	if err != nil {
		return root{}, err
	}
	m, ok := mounts[id]
	if !ok || !descends(path, m.At) {
		return root{}, errors.New("fd mount path absent")
	}
	rel, err := filepath.Rel(m.At, path)
	if err != nil {
		return root{}, err
	}
	return root{Path: path, ID: id, FS: m.FS, FSType: m.FSType, Basis: filepath.Join(m.Backing, rel),
		Dev: uint64(st.Dev), Ino: st.Ino, Writable: m.Writable, Exact: m.At == path}, nil
}
