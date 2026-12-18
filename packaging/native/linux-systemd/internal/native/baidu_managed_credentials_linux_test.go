package native

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestBaiduManagedUnitLeaseRealProcRefusesBeforeIO(t *testing.T) {
	self, ok := baiduUnitSelf()
	if !ok || self.Cgroup == baiduFixedCgroup {
		t.Skip("fixture requires a real cgroup outside the managed unit")
	}
	c, s := baiduOwnedBroker(t, syscall.SOCK_STREAM)
	peer, err := baiduBusPeer(c)
	if err != nil {
		t.Fatal(err)
	}
	pin := baiduUnitPin{
		Launcher: "/opt/happy/releases/fixture/happy-native", UID: self.UID, GID: self.GID,
		Invocation: [16]byte{1},
	}
	if pin.UID == 0 || pin.GID == 0 {
		t.Skip("fixture requires a non-root service actor")
	}
	calls := 0
	err = withBaiduManagedCredentialDir(t.Context(), c, peer, pin, nil, baiduCredentialDirPin{},
		func(context.Context, baiduInstalledUnit, func() (baiduInstalledUnit, error)) error {
			calls++
			return nil
		})
	if !errors.Is(err, errBaiduUnitRefused) || calls != 0 {
		t.Fatal("non-managed kernel witness reached use callback")
	}
	_ = s.SetReadDeadline(time.Now().Add(time.Second))
	if n, err := s.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatalf("expected closed unmodified wire, got %d %v", n, err)
	}
}

func TestBaiduManagedCredentialDirUsesKernelDescriptorAndRequiresReadonly(t *testing.T) {
	original, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer original.Close()
	replacement, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer replacement.Close()
	a, ro, ok := observeBaiduCredentialDir(original)
	b, _, valid := observeBaiduCredentialDir(replacement)
	if !ok || !valid || ro || a.Inode == b.Inode || a.Mount == 0 || a.Mount != b.Mount {
		t.Fatal("isolated descriptor observations do not match the fixture")
	}
	if admitBaiduCredentialDir(original, a) || admitBaiduCredentialDir(replacement, a) ||
		admitBaiduCredentialDir(nil, a) {
		t.Fatal("writable, replaced or absent directory admitted")
	}
	file := filepath.Join(original.Name(), "not-a-directory")
	if err := os.WriteFile(file, []byte("owned test only"), 0400); err != nil {
		t.Fatal(err)
	}
	nonDir, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer nonDir.Close()
	if _, _, ok := observeBaiduCredentialDir(nonDir); ok {
		t.Fatal("regular file accepted as directory")
	}
}
