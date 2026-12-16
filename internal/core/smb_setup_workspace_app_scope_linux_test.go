//go:build linux

package core

import (
	"os"
	"path/filepath"
	"testing"
)

// Exercise the application-root portion of a V4 approval without providing
// a workspace or standing in for its separately checked mount authority.
func TestSMBWritableAppScopeMatchesHeldDirectory(t *testing.T) {
	parent := t.TempDir()
	app, other := filepath.Join(parent, "app"), filepath.Join(parent, "other")
	for _, name := range []string{app, other} {
		if err := os.Mkdir(name, 0700); err != nil {
			t.Fatal(err)
		}
	}
	seen := func(name string) string {
		t.Helper()
		dir, err := os.OpenRoot(name)
		if err != nil {
			t.Fatal(err)
		}
		defer dir.Close()
		m := &NativeSMBSetup{app: dir, appPath: name}
		digest, ok := m.workspaceAppScope()
		if !ok || len(digest) != 64 {
			t.Fatal("private application root has no scope")
		}
		return digest
	}
	original := seen(app)
	if err := os.WriteFile(filepath.Join(app, "ordinary-state"), []byte("owned fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if seen(app) != original {
		t.Fatal("same root did not keep its scope on reopen")
	}
	if seen(other) == original {
		t.Fatal("another application root inherited the scope")
	}
	retained := filepath.Join(parent, "retained-app")
	if err := os.Rename(app, retained); err != nil {
		t.Fatal(err)
	}
	if seen(retained) == original {
		t.Fatal("moving the original inode to a different application path inherited the scope")
	}
	if err := os.Mkdir(app, 0700); err != nil {
		t.Fatal(err)
	}
	if seen(app) == original {
		t.Fatal("a replacement directory at the same application path inherited the scope")
	}
}
