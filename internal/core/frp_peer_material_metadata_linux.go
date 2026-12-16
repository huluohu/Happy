//go:build linux

package core

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

type frpPeerHeldMaterial struct {
	name string
	file *os.File
	info os.FileInfo
}

// FRPOrdinaryMaterialMetadata borrows an already held profile directory.
// It never reads any credential bytes or opens a listener. The caller must
// close it before closing the directory and serialize Current with Close.
type FRPOrdinaryMaterialMetadata struct {
	root  *os.Root
	dir   *os.File
	info  os.FileInfo
	files []frpPeerHeldMaterial
}

func exactFRPPeerMetadata(before, after os.FileInfo) bool {
	if before == nil || after == nil || !os.SameFile(before, after) ||
		before.Mode() != after.Mode() || before.Size() != after.Size() ||
		!before.ModTime().Equal(after.ModTime()) {
		return false
	}
	a, aOK := before.Sys().(*syscall.Stat_t)
	b, bOK := after.Sys().(*syscall.Stat_t)
	return aOK && bOK && a.Uid == b.Uid && a.Gid == b.Gid &&
		a.Nlink == b.Nlink && a.Ctim == b.Ctim
}

// HoldFRPOrdinaryMaterialMetadata checks only the same required regular files,
// metadata, ACL custody and byte bounds used at runtime. The connector will
// still parse and authenticate the actual material as its non-root owner.
func HoldFRPOrdinaryMaterialMetadata(root *os.Root, uid uint64) (*FRPOrdinaryMaterialMetadata, error) {
	bad := fail("frp_peer_credentials_unavailable")
	if root == nil {
		return nil, bad
	}
	dir, err := root.Open(".")
	if err != nil {
		return nil, bad
	}
	m := &FRPOrdinaryMaterialMetadata{root: root, dir: dir}
	failRead := func() (*FRPOrdinaryMaterialMetadata, error) {
		m.Close()
		return nil, bad
	}
	m.info, err = dir.Stat()
	if err != nil {
		return failRead()
	}
	if owner, ok := localOwner(m.info); !ok || owner != uid || !m.info.IsDir() ||
		m.info.Mode().Perm() != 0700 || !localDescriptorACL(dir) {
		return failRead()
	}
	for _, entry := range frpPeerMaterialEntries(false) {
		f, e := root.OpenFile(entry.name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if e != nil {
			return failRead()
		}
		info, e := f.Stat()
		m.files = append(m.files, frpPeerHeldMaterial{entry.name, f, info})
		if e != nil {
			return failRead()
		}
		if owner, ok := localOwner(info); !ok || owner != uid ||
			!info.Mode().IsRegular() || info.Mode().Perm() != 0600 ||
			!singleLink(info) || !localDescriptorACL(f) ||
			info.Size() < 1 || info.Size() > int64(entry.limit) {
			return failRead()
		}
	}
	if !m.Current() {
		return failRead()
	}
	return m, nil
}

func (m *FRPOrdinaryMaterialMetadata) Current() bool {
	if m == nil || m.dir == nil {
		return false
	}
	dir, e := m.dir.Stat()
	named, ne := m.root.Lstat(".")
	if e != nil || ne != nil || !exactFRPPeerMetadata(m.info, dir) ||
		!exactFRPPeerMetadata(m.info, named) || !localDescriptorACL(m.dir) {
		return false
	}
	for _, held := range m.files {
		current, e := held.file.Stat()
		name, ne := m.root.Lstat(held.name)
		if e != nil || ne != nil || !exactFRPPeerMetadata(held.info, current) ||
			!exactFRPPeerMetadata(held.info, name) || !localDescriptorACL(held.file) {
			return false
		}
	}
	return true
}

func (m *FRPOrdinaryMaterialMetadata) Close() {
	if m == nil || m.dir == nil {
		return
	}
	for _, held := range m.files {
		_ = held.file.Close()
	}
	_ = m.dir.Close()
	m.dir = nil
}
