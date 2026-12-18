package native

import (
	"context"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

// An exact per-invocation pin from a separately verified, fixed-directory
// installer locator. Do not derive it from the directory passed to admit.
// Re-observe this same File before prestart's admission and every refresh.
type baiduCredentialDirPin struct {
	Device, Inode, Mount uint64
	UID, GID, Mode       uint32
}

const baiduStatFSReadonly = 1 // Linux ST_RDONLY, statfs.f_flags

func observeBaiduCredentialDir(f *os.File) (pin baiduCredentialDirPin, readonly bool, ok bool) {
	if f == nil {
		return
	}
	conn, err := f.SyscallConn()
	if err != nil {
		return
	}
	err = conn.Control(func(fd uintptr) {
		var st, after syscall.Stat_t
		var fs syscall.Statfs_t
		if syscall.Fstat(int(fd), &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFDIR ||
			st.Ino == 0 || syscall.Fstatfs(int(fd), &fs) != nil {
			return
		}
		info, valid := baiduBoundedProc("/proc/self/fdinfo/" + strconv.FormatUint(uint64(fd), 10))
		if !valid {
			return
		}
		for _, line := range strings.Split(info, "\n") {
			if !strings.HasPrefix(line, "mnt_id:") {
				continue
			}
			n, err := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "mnt_id:")), 10, 64)
			if err != nil || n == 0 || pin.Mount != 0 {
				pin = baiduCredentialDirPin{}
				return
			}
			pin.Mount = n
		}
		if pin.Mount == 0 || syscall.Fstat(int(fd), &after) != nil || st.Dev != after.Dev ||
			st.Ino != after.Ino || st.Mode != after.Mode || st.Uid != after.Uid || st.Gid != after.Gid {
			return
		}
		pin.Device, pin.Inode, pin.UID, pin.GID, pin.Mode = uint64(st.Dev), uint64(st.Ino), st.Uid, st.Gid, st.Mode&07777
		readonly, ok = fs.Flags&baiduStatFSReadonly != 0, true
	})
	if err != nil || !ok {
		return baiduCredentialDirPin{}, false, false
	}
	return
}

func admitBaiduCredentialDir(f *os.File, expected baiduCredentialDirPin) bool {
	if expected.Inode == 0 || expected.Mount == 0 || (expected.Mode != 0500 && expected.Mode != 0700) {
		return false
	}
	actual, readonly, ok := observeBaiduCredentialDir(f)
	return ok && readonly && actual == expected
}

// The manager and pinned credential-directory checks form one lexical lease.
// The future executor's observation hook must use refresh immediately before
// admitting files and again before execution. This helper never reads a
// credential entry, accepts no arbitrary path and cannot launch anything.
func withBaiduManagedCredentialDir(parent context.Context, c *net.UnixConn, peer syscall.Ucred, unitPin baiduUnitPin,
	directory *os.File, directoryPin baiduCredentialDirPin,
	use func(context.Context, baiduInstalledUnit, func() (baiduInstalledUnit, error)) error,
) error {
	return withBaiduInstalledUnit(parent, c, peer, unitPin,
		func(ctx context.Context, first baiduInstalledUnit, managerRefresh func() (baiduInstalledUnit, error)) error {
			if use == nil || !admitBaiduStockCredentialDir(directory, directoryPin, unitPin.UID, unitPin.GID) {
				return errBaiduUnitRefused
			}
			var mu sync.Mutex
			valid := true
			defer func() {
				mu.Lock()
				valid = false
				mu.Unlock()
			}()
			refresh := func() (baiduInstalledUnit, error) {
				mu.Lock()
				defer mu.Unlock()
				if !valid {
					return baiduInstalledUnit{}, errBaiduUnitRefused
				}
				valid = false
				if !admitBaiduStockCredentialDir(directory, directoryPin, unitPin.UID, unitPin.GID) {
					return baiduInstalledUnit{}, errBaiduUnitRefused
				}
				current, err := managerRefresh()
				if err != nil || !admitBaiduStockCredentialDir(directory, directoryPin, unitPin.UID, unitPin.GID) {
					return baiduInstalledUnit{}, errBaiduUnitRefused
				}
				valid = true
				return current, nil
			}
			if use(ctx, first, refresh) != nil {
				return errBaiduUnitRefused
			}
			_, err := refresh()
			return err
		})
}
