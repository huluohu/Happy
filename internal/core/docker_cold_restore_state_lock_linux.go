//go:build linux

package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
)

const restoredStateLockName = "state.json.lock"

type coldRestoreRootKey struct{ device, inode uint64 }

// The restore coordinator must independently verify the exact never-started
// container, approved source and durable import journals, and use a private
// already-written no-replay phase before entering this internal primitive.
// None of these values can be taken from a restored archive or from a lock
// inode which happens to be present. Mount IDs are local to this invocation.
type coldRestoreLockApproval struct {
	sourceIntent, created, imported, container, archive [32]byte
	state, registration, index                          [32]byte
	appID, mediaID                                      string
	original                                            [2]coldRestoreRootKey
}

// publishColdRestoreStateLock is intentionally not a CLI/startup path. The
// cold verifier directly reopens the native V9 store under this same held
// custody, without reacquiring the anonymous lock. Its witness and new inode
// bind to the exact selected transaction. The caller's durable record is only
// an observation before the final fence, never permission to start.
func publishColdRestoreStateLock(ctx context.Context, app, media string, approved coldRestoreLockApproval,
	transactionCurrent func(coldRestoreLockApproval) bool,
	recordObservation func(coldRestoreLockApproval, [32]byte) (func() bool, error)) ([32]byte, error) {
	refused := fail("cold_restore_state_lock_refused")
	if ctx == nil || ctx.Err() != nil || transactionCurrent == nil || recordObservation == nil ||
		os.Getuid() <= 0 || os.Getgid() <= 0 || os.Getuid() != os.Geteuid() || os.Getgid() != os.Getegid() ||
		len(app) > 4096 || len(media) > 4096 || !filepath.IsAbs(app) || !filepath.IsAbs(media) ||
		filepath.Clean(app) != app || filepath.Clean(media) != media || app == "/" || media == "/" ||
		approved.appID == "" || approved.mediaID == "" || approved.appID == approved.mediaID ||
		approved.original[0] == approved.original[1] {
		return [32]byte{}, refused
	}
	for _, original := range approved.original {
		if original.inode == 0 {
			return [32]byte{}, refused
		}
	}
	for _, digest := range [][32]byte{approved.sourceIntent, approved.created, approved.imported, approved.container, approved.archive,
		approved.state, approved.registration, approved.index} {
		if digest == ([32]byte{}) {
			return [32]byte{}, refused
		}
	}

	root, err := openLocalPrivateInputRoot(app)
	if err != nil {
		return [32]byte{}, refused
	}
	defer root.Close()
	if root.Name() != app {
		return [32]byte{}, refused
	}
	dir, err := siteOpen(root, ".")
	if err != nil {
		return [32]byte{}, refused
	}
	defer dir.Close()

	stable := func() bool {
		if ctx.Err() != nil || firstPolicyDataID(dir) != approved.appID || !transactionCurrent(approved) {
			return false
		}
		namedRoot, err := openLocalPrivateInputRoot(app)
		if err != nil {
			return false
		}
		defer namedRoot.Close()
		namedDir, err := siteOpen(namedRoot, ".")
		if err != nil {
			return false
		}
		defer namedDir.Close()
		if namedRoot.Name() != app || firstPolicyDataID(namedDir) != approved.appID {
			return false
		}
		info, err := checkMountedFolderRoot(app, media)
		appInfo, ae := dir.Stat()
		if err != nil || ae != nil || !ownedFolderSeparateDevices(appInfo, info) {
			return false
		}
		files, err := openLocalPrivateInputRoot(media)
		if err != nil {
			return false
		}
		defer files.Close()
		filesDir, err := siteOpen(files, ".")
		if err != nil {
			return false
		}
		defer filesDir.Close()
		held, err := filesDir.Stat()
		var as, ms unix.Stat_t
		if err != nil || files.Name() != media || !os.SameFile(held, info) || firstPolicyDataID(filesDir) != approved.mediaID ||
			unix.Fstat(int(dir.Fd()), &as) != nil || unix.Fstat(int(filesDir.Fd()), &ms) != nil {
			return false
		}
		current := [2]coldRestoreRootKey{{uint64(as.Dev), as.Ino}, {uint64(ms.Dev), ms.Ino}}
		for _, key := range current {
			if key == approved.original[0] || key == approved.original[1] {
				return false
			}
		}
		return ctx.Err() == nil
	}

	reopen := func(ctx context.Context, held *os.Root, published *unix.Stat_t) [32]byte {
		registration := hex.EncodeToString(approved.registration[:])
		opts := &approvedColdMedia{ctx: ctx, registration: registration, index: approved.index,
			state: approved.state, mediaRoot: media}
		opts.exclusive = func(reopened *os.Root) bool {
			heldInfo, he := held.Stat(".")
			namedInfo, ne := reopened.Stat(".")
			if he != nil || ne != nil || held.Name() != reopened.Name() || !os.SameFile(heldInfo, namedInfo) || !stable() {
				return false
			}
			if published == nil {
				_, err := reopened.Lstat(restoredStateLockName)
				return os.IsNotExist(err)
			}
			var lock unix.Stat_t
			return unix.Fstatat(int(dir.Fd()), restoredStateLockName, &lock, unix.AT_SYMLINK_NOFOLLOW) == nil &&
				lock == *published
		}
		raw, err := hex.DecodeString(inspectNativeUpgradeEnrolledMedia(app, registration, opts))
		if err != nil || len(raw) != 32 {
			return [32]byte{}
		}
		return [32]byte(raw)
	}
	var observation [32]byte
	_, _, err = publishUnopenedRestoreLock(ctx, root, dir, stable,
		func(ctx context.Context, held *os.Root) [32]byte { return reopen(ctx, held, nil) },
		func(lock unix.Stat_t, witness [32]byte) (func() bool, error) {
			observation = sha256.Sum256(fmt.Appendf(nil, "docker-cold-restore-lock-v1:%x:%x:%x:%x:%x:%x:%x:%x:%s:%s:%x:%d:%d",
				approved.sourceIntent, approved.created, approved.imported, approved.container, approved.archive,
				approved.state, approved.registration, approved.index, approved.appID, approved.mediaID, witness, lock.Dev, lock.Ino))
			readObservation, err := recordObservation(approved, observation)
			if err != nil || readObservation == nil {
				return nil, err
			}
			// Pin the already written record on both sides of a second
			// real reopen under the same now-named, still-flocked inode.
			return func() bool {
				return readObservation() && reopen(ctx, root, &lock) == witness && readObservation()
			}, nil
		})
	if err != nil {
		return [32]byte{}, err
	}
	return observation, nil
}

// publishUnopenedRestoreLock coordinates with Linux firstStatePublication.
// Taking only the directory gate is insufficient after the filename appears:
// normal startup then opens that filename without taking the directory lock.
// Lock the anonymous file before atomically exposing its name, so there is
// never a visible unlocked inode during the verification/publication window.
func publishUnopenedRestoreLock(ctx context.Context, root *os.Root, dir *os.File,
	scopeCurrent func() bool, verifyCold func(context.Context, *os.Root) [32]byte,
	recordObservation func(unix.Stat_t, [32]byte) (func() bool, error),
) (unix.Stat_t, [32]byte, error) {
	refused := fail("cold_restore_state_lock_refused")
	unconfirmed := fail("cold_restore_state_lock_unconfirmed")
	var empty unix.Stat_t
	if ctx.Err() != nil || unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return empty, [32]byte{}, refused
	}
	defer unix.Flock(int(dir.Fd()), unix.LOCK_UN)
	absent := func() bool {
		_, err := root.Lstat(restoredStateLockName)
		return os.IsNotExist(err)
	}
	live := func() bool { return ctx.Err() == nil && scopeCurrent() }
	if !absent() || !live() {
		return empty, [32]byte{}, refused
	}
	dfd := int(dir.Fd())
	fd, err := unix.Openat(dfd, ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0600)
	if err != nil {
		return empty, [32]byte{}, refused
	}
	staged := os.NewFile(uintptr(fd), "cold-restore-lock-unnamed")
	defer staged.Close()
	if unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil || staged.Sync() != nil {
		return empty, [32]byte{}, refused
	}

	witness := verifyCold(ctx, root)
	if witness == ([32]byte{}) || !live() || !absent() {
		return empty, [32]byte{}, refused
	}
	proc, err := os.Open("/proc/self/fd")
	if err != nil {
		return empty, [32]byte{}, refused
	}
	defer proc.Close()
	pfd, name := int(proc.Fd()), strconv.Itoa(fd)
	var fs unix.Statfs_t
	var held, linked, parent unix.Stat_t
	private := func(st unix.Stat_t, links uint64) bool {
		return uint64(st.Nlink) == links && st.Ino != 0 && st.Size == 0 && st.Dev == parent.Dev &&
			st.Mode == unix.S_IFREG|0600 && st.Uid == uint32(os.Geteuid()) && st.Gid == uint32(os.Getegid())
	}
	if unix.Fstatfs(pfd, &fs) != nil || fs.Type != unix.PROC_SUPER_MAGIC || unix.Fstat(dfd, &parent) != nil ||
		unix.Fstat(fd, &held) != nil || !private(held, 0) || !localDescriptorACL(staged) ||
		unix.Fstatat(pfd, name, &linked, 0) != nil || linked != held || !live() || !absent() {
		return empty, [32]byte{}, refused
	}
	// Once the publish syscall is entered, never infer absence from its
	// outcome, retry, adopt another inode, rename or unlink anything.
	if unix.Linkat(pfd, name, dfd, restoredStateLockName, unix.AT_SYMLINK_FOLLOW) != nil ||
		staged.Sync() != nil || dir.Sync() != nil {
		return empty, [32]byte{}, unconfirmed
	}
	current := func() (unix.Stat_t, bool) {
		var open, named unix.Stat_t
		if unix.Fstat(fd, &open) != nil || !private(open, 1) || open.Dev != held.Dev || open.Ino != held.Ino ||
			unix.Fstatat(dfd, restoredStateLockName, &named, unix.AT_SYMLINK_NOFOLLOW) != nil ||
			open != named || !localDescriptorACL(staged) {
			return empty, false
		}
		return open, true
	}
	first, ok := current()
	if !ok || !live() {
		return empty, [32]byte{}, unconfirmed
	}
	// This may leave a provisional record if the last fence fails, just
	// like losing the result after linking. Never rewrite it or launch.
	readRecord, err := recordObservation(first, witness)
	if err != nil || readRecord == nil || !readRecord() || !live() {
		return empty, [32]byte{}, unconfirmed
	}
	last, ok := current()
	if !ok || first != last {
		return empty, [32]byte{}, unconfirmed
	}
	return last, witness, nil
}
