//go:build linux

package native

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRecoveryDirectoryExchangePreservesBothTreesAndNeverSwapsBackOnRetry(t *testing.T) {
	dir := t.TempDir()
	leftParent := filepath.Join(dir, "application-mount-parent")
	rightParent := filepath.Join(dir, "private-recovery")
	for _, name := range []string{leftParent, rightParent} {
		if err := os.Mkdir(name, 0700); err != nil {
			t.Fatal(err)
		}
	}
	a, b := filepath.Join(leftParent, "active"), filepath.Join(rightParent, "prepared")
	for name, data := range map[string]string{a: "newer active data", b: "verified older data"} {
		if err := os.Mkdir(name, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(name, "state.json"), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	activeParent, err := os.Open(leftParent)
	if err != nil {
		t.Fatal(err)
	}
	defer activeParent.Close()
	preparedParent, err := os.Open(rightParent)
	if err != nil {
		t.Fatal(err)
	}
	defer preparedParent.Close()
	snapshot := func(path string) ObjectIdentity {
		f, e := os.Open(path)
		if e != nil {
			t.Fatal(e)
		}
		defer f.Close()
		id, e := linuxIdentity(int(f.Fd()))
		if e != nil {
			t.Fatal(e)
		}
		return id
	}
	check := func(first, second string) {
		t.Helper()
		for name, want := range map[string]string{a: first, b: second} {
			raw, e := os.ReadFile(filepath.Join(name, "state.json"))
			if e != nil || string(raw) != want {
				t.Fatalf("wrong directory contents: %q %v", raw, e)
			}
		}
	}
	active := exchangeDirectoryEndpoint{Parent: activeParent, Name: "active", ParentID: snapshot(leftParent), DirectoryID: snapshot(a)}
	prepared := exchangeDirectoryEndpoint{Parent: preparedParent, Name: "prepared", ParentID: snapshot(rightParent), DirectoryID: snapshot(b)}
	bad := prepared
	bad.DirectoryID.Inode++
	if _, e := exchangeRecoveryDirectories(active, bad); e == nil {
		t.Fatal("a different directory identity should not be exchanged")
	}
	bad = prepared
	bad.Name = "../prepared"
	if _, e := exchangeRecoveryDirectories(active, bad); e == nil {
		t.Fatal("an alternate path should not be accepted as a child")
	}
	if err := os.Symlink(b, filepath.Join(rightParent, "other")); err != nil {
		t.Fatal(err)
	}
	bad.Name = "other"
	if _, e := exchangeRecoveryDirectories(active, bad); e == nil {
		t.Fatal("a link to an otherwise approved directory should not be followed")
	}
	bad = prepared
	bad.ParentID = active.ParentID
	if _, e := exchangeRecoveryDirectories(active, bad); e == nil {
		t.Fatal("mismatched held parent identity should be rejected")
	}
	check("newer active data", "verified older data")
	result, e := exchangeRecoveryDirectories(active, prepared)
	if e != nil || result != recoveryExchangeApplied {
		t.Fatalf("kernel exchange failed: %s %v", result, e)
	}
	check("verified older data", "newer active data")
	result, e = exchangeRecoveryDirectories(active, prepared)
	if e != nil || result != recoveryExchangeAlreadyApplied {
		t.Fatalf("lost receipt led to a second exchange: %s %v", result, e)
	}
	check("verified older data", "newer active data")
}

func TestDetachedRecoveryFilesystemRejectsAnyOtherPathBeforeOpening(t *testing.T) {
	original := &linuxFS{paths: ProductionPaths(), owner: goodOwner(), anchors: map[string]ObjectIdentity{}}
	scoped, err := scopedForwardRecoveryFS(original, "upgrade-example")
	if err != nil || scoped.paths.Data != "/var/lib/happy-native/upgrade-recovery/upgrade-example/application" ||
		original.paths != ProductionPaths() {
		t.Fatalf("bad detached scope: %#v %#v %v", scoped, original, err)
	}
	for _, outside := range []string{original.paths.Data, "/etc/passwd", scoped.paths.Data + "-other"} {
		fd, _, e := scoped.open(outside)
		if fd != -1 || e == nil || e.Error() != "outside_forward_recovery_stage" {
			t.Fatalf("out-of-scope path not refused before opening: %s %d %v", outside, fd, e)
		}
	}
	if _, e := scopedForwardRecoveryFS(original, "../other"); e == nil {
		t.Fatal("an unrecognized transaction must not name the stage")
	}
}
