//go:build ignore

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSyntheticFixtureDirectoryRequiresPrivateMarker(t *testing.T) {
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	root := t.TempDir()
	dir := filepath.Join(root, "happy-m02-acceptance-test")
	must(os.Mkdir(dir, 0700))
	t.Setenv("HAPPY_FIXTURE_PERSIST_DIR", dir)
	if _, _, e := fixtureDirectory(); e == nil {
		t.Fatal("unmarked directory accepted")
	}
	marker := filepath.Join(dir, ".happy-test-only")
	must(os.WriteFile(marker, []byte("happy-m02-synthetic-v1\n"), 0600))
	got, cleanup, e := fixtureDirectory()
	if e != nil || got != dir {
		t.Fatal(got, e)
	}
	cleanup()
	if _, e = os.Stat(dir); e != nil {
		t.Fatal("persistent test state removed")
	}
	must(os.Chmod(dir, 0755))
	if _, _, e = fixtureDirectory(); e == nil {
		t.Fatal("nonprivate dir accepted")
	}
	must(os.Chmod(dir, 0700))
	must(os.Chmod(marker, 0644))
	if _, _, e = fixtureDirectory(); e == nil {
		t.Fatal("nonprivate marker accepted")
	}
	must(os.Chmod(marker, 0600))
	must(os.Remove(marker))
	must(os.Symlink(filepath.Join(root, "missing"), marker))
	if _, _, e = fixtureDirectory(); e == nil {
		t.Fatal("symlink marker accepted")
	}
	t.Setenv("HAPPY_FIXTURE_PERSIST_DIR", root)
	if _, _, e = fixtureDirectory(); e == nil {
		t.Fatal("arbitrary path accepted")
	}
	t.Setenv("HAPPY_FIXTURE_PERSIST_DIR", "")
	temp, remove, e := fixtureDirectory()
	if e != nil {
		t.Fatal(e)
	}
	remove()
	if _, e = os.Stat(temp); !os.IsNotExist(e) {
		t.Fatal("default temporary dir retained", e)
	}
}
func TestPersistentFixtureRejectsMarkedDirectoryOutsideTemp(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	dir, e := os.MkdirTemp(".", "happy-m02-acceptance-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(dir)
	absolute, e := filepath.Abs(dir)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(absolute, ".happy-test-only"), []byte("happy-m02-synthetic-v1\n"), 0600); e != nil {
		t.Fatal(e)
	}
	t.Setenv("HAPPY_FIXTURE_PERSIST_DIR", absolute)
	if _, _, e = fixtureDirectory(); e == nil {
		t.Fatal("marked non-temporary directory accepted")
	}
}
