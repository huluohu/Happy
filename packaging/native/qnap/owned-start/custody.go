package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

type ownerPins struct{ State, Marker, Policy string }

func checkCustody(status string, uid, gid int) error {
	if uid <= 0 || gid <= 0 {
		return errors.New("expected nonroot credential identity")
	}
	checks := map[string]int{"Uid": 4, "Gid": 4, "CapInh": 1, "CapPrm": 1, "CapEff": 1, "CapBnd": 1, "CapAmb": 1, "NoNewPrivs": 1}
	done := map[string]bool{}
	for _, line := range strings.Split(status, "\n") {
		key, value, ok := strings.Cut(line, ":")
		n := checks[key]
		if !ok || n == 0 {
			continue
		}
		fields := strings.Fields(value)
		if done[key] || len(fields) != n {
			return errors.New("ambiguous Linux credential observation")
		}
		done[key] = true
		switch key {
		case "Uid", "Gid":
			expected := strconv.Itoa(uid)
			if key == "Gid" {
				expected = strconv.Itoa(gid)
			}
			for _, v := range fields {
				if v != expected {
					return errors.New("real, effective, saved or filesystem identity differs")
				}
			}
		case "NoNewPrivs":
			if fields[0] != "1" {
				return errors.New("launch guard requires no_new_privs")
			}
		default:
			caps, err := strconv.ParseUint(fields[0], 16, 64)
			if err != nil || len(fields[0]) != 16 || fmt.Sprintf("%016x", caps) != fields[0] {
				return errors.New("invalid Linux capability observation")
			}
			// Bounding capabilities cannot be acquired here: no_new_privs and all
			// inheritable, permitted, effective and ambient capabilities are checked.
			if key != "CapBnd" && caps != 0 {
				return errors.New("package identity has active or retained capabilities")
			}
		}
	}
	if len(done) != len(checks) {
		return errors.New("incomplete Linux credential observation")
	}
	return nil
}
func liveCustody(uid, gid int) error {
	for _, path := range []string{"/proc/self/status", "/proc/thread-self/status"} {
		status, err := os.ReadFile(path)
		if err != nil || len(status) > 32768 {
			return errors.New("Linux credentials not observable")
		}
		if err := checkCustody(string(status), uid, gid); err != nil {
			return err
		}
	}
	return nil
}

type fsStamp struct {
	dev, ino     uint64
	uid, gid     uint32
	mode         uint32
	nlink        uint64
	size         int64
	mtime, ctime syscall.Timespec
	mount        uint64
}

func statStamp(f *os.File) (fsStamp, error) {
	var s syscall.Stat_t
	if err := syscall.Fstat(int(f.Fd()), &s); err != nil {
		return fsStamp{}, err
	}
	id, e := mntFD(f)
	if e != nil {
		return fsStamp{}, e
	}
	return fsStamp{dev: uint64(s.Dev), ino: s.Ino, uid: s.Uid, gid: s.Gid, mode: s.Mode, nlink: uint64(s.Nlink),
		size: s.Size, mtime: s.Mtim, ctime: s.Ctim, mount: id}, nil
}
func unchangedDir(path string, held *os.File, wanted fsStamp) error {
	heldNow, err := statStamp(held)
	if err != nil || heldNow != wanted {
		return errors.New("held owner directory changed")
	}
	ref, err := openDir(path)
	if err != nil {
		return errors.New("named owner directory changed")
	}
	defer ref.Close()
	observed, err := statStamp(ref)
	if err != nil || observed != wanted {
		return errors.New("reopened owner directory differs")
	}
	return nil
}
func absentCritical(directory *os.File) error {
	for _, name := range []string{"access-token", "state.json.identity-pending"} {
		var stat unix.Stat_t
		e := unix.Fstatat(int(directory.Fd()), name, &stat, unix.AT_SYMLINK_NOFOLLOW)
		if e != unix.ENOENT {
			return errors.New("legacy credential or pending owner transition is present or uncertain")
		}
	}
	return nil
}

type pinnedObservation struct {
	name       string
	cap        int64
	hash       string
	descriptor *os.File
	stamp      fsStamp
}

func fStableDigest(fd *os.File, limit int64) (string, fsStamp, error) {
	before, err := statStamp(fd)
	if err != nil {
		return "", fsStamp{}, err
	}
	h, err := hashFD(fd, limit)
	if err != nil {
		return "", fsStamp{}, err
	}
	after, err := statStamp(fd)
	if err != nil || after != before {
		return "", fsStamp{}, errors.New("input changed while digest was read")
	}
	return h, before, nil
}
func withOwnerFiles(path string, dir *os.File, uid int, p ownerPins, invoke func() error) error {
	dirStamp, err := statStamp(dir)
	if err != nil {
		return err
	}
	if err := absentCritical(dir); err != nil {
		return err
	}
	exactMarker := fmt.Sprintf("%x", sha256.Sum256([]byte("happy-identity-required-v1\n")))
	if p.Marker != exactMarker {
		return errors.New("invalid reviewed owner marker")
	}
	ports := []pinnedObservation{
		{name: "state.json.identity-required", cap: 128, hash: p.Marker},
		{name: "state.json", cap: 8 << 20, hash: p.State},
		{name: "password-policy.json", cap: 2 << 20, hash: p.Policy},
	}
	for i := range ports {
		file := &ports[i]
		fd, err := openChild(dir, file.name, 0600, uid)
		if err != nil {
			return fmt.Errorf("missing or unsafe private owner input: %s", file.name)
		}
		defer fd.Close()
		digest, stamp, err := fStableDigest(fd, file.cap)
		if err != nil || digest != file.hash {
			return fmt.Errorf("owner input is not the reviewed artifact: %s", file.name)
		}
		file.descriptor, file.stamp = fd, stamp
	}
	verify := func() error {
		if err := unchangedDir(path, dir, dirStamp); err != nil {
			return err
		}
		if err := absentCritical(dir); err != nil {
			return err
		}
		for _, file := range ports {
			digest, old, err := fStableDigest(file.descriptor, file.cap)
			if err != nil || old != file.stamp || digest != file.hash {
				return fmt.Errorf("held owner input changed: %s", file.name)
			}
			fd, err := openChild(dir, file.name, 0600, uid)
			if err != nil {
				return fmt.Errorf("named owner input changed: %s", file.name)
			}
			digest, named, err := fStableDigest(fd, file.cap)
			fd.Close()
			if err != nil || named != file.stamp || digest != file.hash {
				return fmt.Errorf("reopened owner input differs: %s", file.name)
			}
		}
		return unchangedDir(path, dir, dirStamp)
	}
	if err := verify(); err != nil {
		return err
	}
	// The old Happy inspector has a named-path interface. Keep descriptors and
	// recompare before/after the read; this deliberately cannot authorize a
	// later start or claim an atomic handoff against a concurrent operator.
	readErr := invoke()
	if err := verify(); err != nil {
		return err
	}
	return readErr
}
