//go:build linux

package core

import (
	"crypto/sha256"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDSMCustodyReadOnly(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires non-root")
	}
	path := filepath.Join(localPrivateDir(t), "operator-tool.py")
	if err := os.WriteFile(path, []byte("# synthetic"), 0600); err != nil {
		t.Fatal(err)
	}
	f, e := os.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if dsmNoAppWrite(f) {
		t.Fatal("package writable source")
	}
	if err := os.Chmod(path, 0400); err != nil {
		t.Fatal(err)
	}
	if !dsmNoAppWrite(f) {
		t.Fatal("explicitly nonwritable source")
	}
	if trusted, ok := dsmSystemFile(path, 0400, 65536); ok {
		trusted.Close()
		t.Fatal("package ownership")
	}
	for _, err := range []error{nil, unix.EPERM, unix.EINVAL, unix.ENOSYS, unix.EOPNOTSUPP} {
		if dsmAccessDenied(nil, err) {
			t.Fatal("uncertain access was accepted")
		}
	}
	if dsmAccessDenied(unix.EACCES, unix.EACCES) || !dsmAccessDenied(nil, unix.EACCES) {
		t.Fatal("ambiguous denials")
	}
}

func TestDSMCustodyLiveRoots(t *testing.T) {
	source := localPrivateDir(t)
	target := localPrivateDir(t)
	store := filepath.Join(source, "private-files-v1")
	if err := os.Mkdir(store, 0700); err != nil {
		t.Fatal(err)
	}
	open := func(path string) *os.File {
		f, e := os.Open(path)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	d := open(store)
	live, ok := dsmMountOf(d)
	if !ok {
		t.Skip("non-reusable mount IDs unavailable")
	}
	scope := MountedFolderMediaReviewScope{MountID: live.mount, Inode: live.inode, DeviceMajor: unix.Major(live.device), DeviceMinor: unix.Minor(live.device)}
	observe := func(path string) DSMRelocationInput {
		f := open(path)
		st, known := dsmMountOf(f)
		id, e := dlnaMountID(f)
		if !known || e != nil {
			t.Fatal("target mount")
		}
		return DSMRelocationInput{staged: f, stagedPath: path, Target: DSMRelocationTarget{Directory: sha256.Sum256([]byte(path)), Device: st.device, Inode: st.inode, MountID: id}}
	}
	in := observe(target)
	read := func() bool { return true }
	if _, _, ok := dsmCompareRoots(d, source, scope, in, read); !ok {
		t.Fatal("distinct root refused")
	}
	for _, alias := range []string{source, store} {
		if _, _, ok := dsmCompareRoots(d, source, scope, observe(alias), func() bool { t.Fatal("aliased content read"); return true }); ok {
			t.Fatal("alias")
		}
	}
	a := dsmMountIdentity{device: 1, inode: 2, mount: 3}
	b := a
	b.mount++
	if a.separate(b) {
		t.Fatal("bind alias under different mount ID")
	}
	wrong := scope
	wrong.MountID++
	if _, _, ok := dsmCompareRoots(d, source, wrong, in, read); ok {
		t.Fatal("wrong store mount")
	}
	if _, _, ok := dsmCompareRoots(d, target, scope, in, read); ok {
		t.Fatal("wrong registered source")
	}
	changed := in
	changed.Target.Inode++
	if _, _, ok := dsmCompareRoots(d, source, scope, changed, read); ok {
		t.Fatal("different target inode")
	}
	if _, _, ok := dsmCompareRoots(d, source, scope, in, func() bool {
		if err := os.Rename(target, target+".moved"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Rename(target+".moved", target) })
		return true
	}); ok {
		t.Fatal("renamed during read")
	}
}

func TestDSMCustodySecondPass(t *testing.T) {
	for _, root := range []bool{false, true} {
		count := 0
		if reviewRelocation(time.Now, func() (relocationSnapshot, bool) {
			count++
			snap := relocationSnapshot{rootInode: 1, stageMount: 2}
			if count == 2 {
				if root {
					snap.rootInode++
				} else {
					snap.stageMount++
				}
			}
			return snap, true
		}, func(r DSMRelocationReview) string { return r.ID }, "exact") || count != 2 {
			t.Fatal("changed source/target")
		}
	}
}
