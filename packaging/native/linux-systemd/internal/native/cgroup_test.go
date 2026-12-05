package native

import (
	"errors"
	"os"
	"testing"
)

func TestStopRequiresUnifiedHierarchyBeforeMissingSubtree(t *testing.T) {
	good := cgroupHierarchy{Filesystem: 0x63677270, MountID: 42, MountRoot: "/", MountPoint: "/sys/fs/cgroup", MountType: "cgroup2", PID1Membership: "0::/init.scope\n", RootTrusted: true, SameCgroupNamespace: true}
	for name, edit := range map[string]func(*cgroupHierarchy){"v1": func(o *cgroupHierarchy) { o.Filesystem = 0x27e0eb; o.MountType = "cgroup" }, "hybrid": func(o *cgroupHierarchy) { o.HasLegacyMount = true }, "hybrid-membership": func(o *cgroupHierarchy) { o.PID1Membership = "0::/init.scope\n1:name=systemd:/init.scope\n" }, "misplaced": func(o *cgroupHierarchy) { o.MountPoint = "/sys/fs/cgroup/unified" }, "subtree-mount": func(o *cgroupHierarchy) { o.MountRoot = "/tenant" }, "unbound": func(o *cgroupHierarchy) { o.MountID = 0 }, "different-namespace": func(o *cgroupHierarchy) { o.SameCgroupNamespace = false }, "untrusted-root": func(o *cgroupHierarchy) { o.RootTrusted = false }} {
		t.Run(name, func(t *testing.T) {
			o := good
			edit(&o)
			called := false
			empty, e := observeStoppedCgroup("", func() (cgroupHierarchy, error) { return o, nil }, func(string) (bool, error) { called = true; return false, os.ErrNotExist })
			if e == nil || empty || called {
				t.Fatalf("unsupported hierarchy accepted or inspected: empty=%v called=%v err=%v", empty, called, e)
			}
		})
	}
	for _, absent := range []bool{false, true} {
		called := false
		empty, e := observeStoppedCgroup("", func() (cgroupHierarchy, error) { return good, nil }, func(target string) (bool, error) {
			called = true
			if target != "/system.slice/happy.service" {
				t.Fatal(target)
			}
			if absent {
				return false, errCgroupRootAbsent
			}
			return true, nil
		})
		if e != nil || !empty || !called {
			t.Fatalf("trusted hierarchy: %v %v", empty, e)
		}
	}
	called := false
	if empty, e := observeStoppedCgroup("", func() (cgroupHierarchy, error) { return good, errors.New("hierarchy unreadable") }, func(string) (bool, error) { called = true; return true, nil }); e == nil || empty || called {
		t.Fatal("unreadable hierarchy bypassed")
	}
	if empty, e := observeStoppedCgroup("", func() (cgroupHierarchy, error) { return good, nil }, func(string) (bool, error) { return false, nil }); e != nil || empty {
		t.Fatal("live subtree treated as empty")
	}
}
func TestStopCgroupMountInfoBindsDescriptor(t *testing.T) {
	raw := []byte("42 25 0:26 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n")
	o, e := cgroupMountInfo(raw, 42)
	if e != nil || o.MountID != 42 || o.MountType != "cgroup2" || o.MountRoot != "/" {
		t.Fatalf("%+v %v", o, e)
	}
	for _, bad := range [][]byte{nil, []byte("broken"), append(append([]byte{}, raw...), raw...)} {
		if _, e := cgroupMountInfo(bad, 42); e == nil {
			t.Fatal("unbound mountinfo accepted")
		}
	}
	if _, e := cgroupMountInfo(raw, 43); e == nil {
		t.Fatal("wrong descriptor mount accepted")
	}
}

func TestStopMissingDescendantIsNotWholeTreeAbsence(t *testing.T) {
	o := cgroupHierarchy{Filesystem: 0x63677270, MountID: 42, MountRoot: "/", MountPoint: "/sys/fs/cgroup", MountType: "cgroup2", PID1Membership: "0::/init.scope\n", RootTrusted: true, SameCgroupNamespace: true}
	empty, e := observeStoppedCgroup("", func() (cgroupHierarchy, error) { return o, nil }, func(string) (bool, error) { return false, os.ErrNotExist })
	if e == nil || empty {
		t.Fatal("unproven descendant disappearance became whole-tree absence")
	}
}
