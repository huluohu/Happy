//go:build linux

package native

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReadinessExecutableOneHashOfSharedPinnedInode(t *testing.T) {
	dir := t.TempDir()
	path, other := filepath.Join(dir, "product"), filepath.Join(dir, "same-bytes")
	for _, name := range []string{path, other} {
		if err := os.WriteFile(name, []byte("exact payload"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	open := func(name string) *os.File {
		f, err := os.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		return f
	}
	named, process, different := open(path), open(path), open(other)
	expected, err := linuxIdentity(int(named.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	want, err := hashFile(process, expected.Size)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name           string
		process        *os.File
		digest         string
		changedPath    string
		filesChanged   bool
		expectedHashes int
		allow          bool
	}{
		{"same inode and content", process, want, "", false, 1, true},
		{"identical bytes different inode", different, want, "", false, 0, false},
		{"digest mismatch", process, digest([]byte("wrong")), "", false, 1, false},
		{"name changed after reading", process, want, "name", false, 1, false},
		{"process re-exec after reading", process, want, "proc", false, 1, false},
		{"metadata changed during hash", process, want, "", true, 1, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reads := 0
			got, e := verifySharedExecutableDigest(named, tc.process, expected, tc.digest, func(f *os.File, n int64) (string, error) {
				reads++
				got, e := hashFile(f, n)
				if tc.filesChanged {
					if err := os.Chmod(path, 0600); err != nil {
						t.Fatal(err)
					}
				}
				return got, e
			}, func() (ObjectIdentity, ObjectIdentity, error) {
				namedNow, processNow := expected, expected
				if tc.changedPath == "name" {
					namedNow.Inode++
				} else if tc.changedPath == "proc" {
					processNow.Inode++
				}
				return namedNow, processNow, nil
			})
			if (e == nil) != tc.allow || reads != tc.expectedHashes || (tc.allow && got != want) {
				t.Fatalf("got %q err=%v hashes=%d", got, e, reads)
			}
		})
	}
}

func TestReadinessFinalManagerObservationIsDistinctFromContradiction(t *testing.T) {
	before := UnitSnapshot{MainPID: 88, ControlGroup: "/system.slice/happy.service", ActiveState: "active", SubState: "running", LoadState: "loaded", FragmentPath: ProductionPaths().Unit, UnitFileState: "disabled"}
	if e := verifyFinalReadinessManager(context.Background(), before, before, nil); e != nil {
		t.Fatal(e)
	}
	stale := before
	stale.MainPID++
	if e := verifyFinalReadinessManager(context.Background(), before, stale, nil); !errors.Is(e, errReadinessManagerChanged) || errors.Is(e, errReadinessManagerUnreadable) {
		t.Fatal(e)
	}
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	opaque := errors.New("manager RPC failed")
	if e := verifyFinalReadinessManager(ctx, before, UnitSnapshot{}, opaque); !errors.Is(e, errReadinessManagerUnreadable) || !errors.Is(e, opaque) || !errors.Is(e, context.DeadlineExceeded) || errors.Is(e, errReadinessManagerChanged) {
		t.Fatal(e)
	}
}

func TestReadinessRejectsUnitOwnershipChangedWithSameRunningPID(t *testing.T) {
	before := UnitSnapshot{MainPID: 88, ControlGroup: "/system.slice/happy.service",
		ActiveState: "active", SubState: "running", LoadState: "loaded",
		FragmentPath: ProductionPaths().Unit, UnitFileState: "disabled"}
	for _, tc := range []struct {
		name   string
		mutate func(*UnitSnapshot)
	}{
		{"masked", func(v *UnitSnapshot) { v.LoadState = "masked" }},
		{"fragment replaced", func(v *UnitSnapshot) { v.FragmentPath = "/run/systemd/system/happy.service" }},
		{"drop-in added", func(v *UnitSnapshot) { v.DropInPaths = []string{"/etc/systemd/system/happy.service.d/external.conf"} }},
		{"trigger added", func(v *UnitSnapshot) { v.Triggers = []string{"other.service"} }},
		{"triggered by added", func(v *UnitSnapshot) { v.TriggeredBy = []string{"happy.timer"} }},
		{"foreign boot link state", func(v *UnitSnapshot) { v.UnitFileState = "static" }},
		{"changed boot link state", func(v *UnitSnapshot) { v.UnitFileState = "enabled" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			after := before
			tc.mutate(&after)
			if e := verifyFinalReadinessManager(context.Background(), before, after, nil); !errors.Is(e, errReadinessManagerChanged) {
				t.Fatalf("same PID must not authorize changed manager ownership: %v", e)
			}
		})
	}
}
