//go:build linux

package native

import (
	"errors"
	"io"
	"os"
	"path"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func cgroupEmpty(group string) (bool, error) {
	root, e := os.OpenRoot("/sys/fs/cgroup")
	if e != nil {
		return false, e
	}
	defer root.Close()
	var verifiedMount uint64
	return observeStoppedCgroup(group, func() (cgroupHierarchy, error) {
		fd, e := root.Open(".")
		if e != nil {
			return cgroupHierarchy{}, e
		}
		defer fd.Close()
		id, e := linuxIdentity(int(fd.Fd()))
		if e != nil {
			return cgroupHierarchy{}, e
		}
		mountID, e := linuxMount(int(fd.Fd()))
		if e != nil {
			return cgroupHierarchy{}, e
		}
		var fs unix.Statfs_t
		if e = unix.Fstatfs(int(fd.Fd()), &fs); e != nil {
			return cgroupHierarchy{}, e
		}
		raw, e := readSmall("/proc/self/mountinfo", 1<<20)
		if e != nil {
			return cgroupHierarchy{}, e
		}
		o, e := cgroupMountInfo(raw, mountID)
		if e != nil {
			return o, e
		}
		o.Filesystem = uint64(fs.Type)
		named, e := os.Lstat("/sys/fs/cgroup")
		if e != nil {
			return o, e
		}
		n, ok := named.Sys().(*syscall.Stat_t)
		o.RootTrusted = ok && named.IsDir() && named.Mode()&os.ModeSymlink == 0 && uint64(n.Dev) == id.Device && n.Ino == id.Inode && id.UID == 0 && id.GID == 0 && id.Mode&0022 == 0
		raw, e = readSmall("/proc/1/cgroup", 64<<10)
		if e != nil {
			return o, e
		}
		o.PID1Membership = string(raw)
		selfNS, e := namespaceInode("/proc/self/ns/cgroup")
		if e != nil {
			return o, e
		}
		initNS, e := namespaceInode("/proc/1/ns/cgroup")
		if e != nil {
			return o, e
		}
		o.SameCgroupNamespace = selfNS == initNS
		verifiedMount = mountID
		return o, nil
	}, func(target string) (bool, error) {
		base := strings.TrimPrefix(target, "/")
		if _, e := root.Lstat(base); errors.Is(e, os.ErrNotExist) {
			return false, errCgroupRootAbsent
		} else if e != nil {
			return false, e
		}
		return readCgroupSubtree(root, base, verifiedMount)
	})
}
func readCgroupSubtree(root *os.Root, base string, mountID uint64) (bool, error) {
	count := 0
	var walk func(string, int) (bool, error)
	walk = func(dir string, depth int) (bool, error) {
		count++
		if depth > 32 || count > 4096 {
			return false, errors.New("cgroup_tree_limit")
		}
		dfd, e := root.Open(dir)
		if e != nil {
			return false, e
		}
		mount, e := linuxMount(int(dfd.Fd()))
		var fs unix.Statfs_t
		se := unix.Fstatfs(int(dfd.Fd()), &fs)
		dfd.Close()
		if e != nil || se != nil || mount != mountID || uint64(fs.Type) != unix.CGROUP2_SUPER_MAGIC {
			return false, errors.New("cgroup_subtree_mount_changed")
		}
		i, e := root.Lstat(dir)
		if e != nil || !i.IsDir() || i.Mode()&os.ModeSymlink != 0 {
			return false, errors.New("cgroup_tree_invalid")
		}
		f, e := root.Open(path.Join(dir, "cgroup.procs"))
		if e != nil {
			return false, e
		}
		b, e := io.ReadAll(io.LimitReader(f, 64<<10+1))
		f.Close()
		if e != nil || len(b) > 64<<10 {
			return false, errors.New("cgroup_unreadable")
		}
		if strings.TrimSpace(string(b)) != "" {
			return false, nil
		}
		d, e := root.Open(dir)
		if e != nil {
			return false, e
		}
		entries, e := d.ReadDir(4097)
		d.Close()
		if e != nil && e != io.EOF {
			return false, e
		}
		if len(entries) > 4096 {
			return false, errors.New("cgroup_entries_limit")
		}
		for _, v := range entries {
			if v.Type()&os.ModeSymlink != 0 {
				return false, errors.New("cgroup_symlink")
			}
			if v.IsDir() {
				empty, e := walk(path.Join(dir, v.Name()), depth+1)
				if e != nil || !empty {
					return false, e
				}
			}
		}
		return true, nil
	}
	return walk(base, 0)
}
