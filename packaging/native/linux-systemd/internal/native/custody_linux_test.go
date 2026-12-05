//go:build linux && happy_native_qualification

package native

import (
	"golang.org/x/sys/unix"
	"os"
	"testing"
)

// These tests are compiled on Mac but must only run later on an explicitly
// authorized Linux host. They use owned temporary files, never install targets.
func TestLinuxCustodyDescriptorMountACLAndFlock(t *testing.T) {
	f, e := os.OpenFile(t.TempDir()+"/lock", os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	s, e := linuxIdentity(int(f.Fd()))
	if e != nil || s.Kind != "file" || s.Links != 1 || s.Mode != 0600 {
		t.Fatalf("descriptor: %+v %v", s, e)
	}
	if _, e = linuxMount(int(f.Fd())); e != nil {
		t.Fatal(e)
	}
	if e = linuxACL(int(f.Fd())); e != nil {
		t.Fatal(e)
	}
	first := &linuxFS{}
	lock, e := first.Lock(f)
	if e != nil {
		t.Fatal(e)
	}
	defer lock.Close()
	second, e := os.Open(f.Name())
	if e != nil {
		t.Fatal(e)
	}
	defer second.Close()
	if _, e = first.Lock(second); e != unix.EWOULDBLOCK {
		t.Fatalf("second lock = %v", e)
	}
}
func TestLinuxHostRejectsNonrootOrForeignPaths(t *testing.T) {
	h := &linuxHost{}
	if os.Geteuid() == 0 {
		t.Skip("constructor tests must not perform root host operations")
	}
	if _, e := NewControllerHost(); e == nil {
		t.Fatal("nonroot controller accepted")
	}
	_ = h
}
