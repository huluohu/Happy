//go:build linux

package core

import (
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"testing"
)

func TestInspectFolderEnrollment(t *testing.T) {
	for mode, want := range map[string]string{
		"empty": "no_registration_observed", "orphan": "pending_stage_present", "symlink": "pending_stage_present",
		"fifo": "pending_stage_present", "registered": "registration_present", "mixed": "conflicting_stage",
		"double-link": "conflicting_stage", "multiple": "conflicting_stage", "busy": "unverified", "missing-lock": "unverified",
		"unsafe-final": "unverified", "new-stage": "unverified", "replaced-lock": "unverified", "stage-changed": "unverified",
	} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			must := func(e error) {
				t.Helper()
				if e != nil {
					t.Fatal(e)
				}
			}
			must(os.Chmod(root, 0700))
			lock := filepath.Join(root, "state.json.lock")
			stage := filepath.Join(root, ".folders-enrollment-private")
			final := filepath.Join(root, ownedFolderRegistrationName)
			write := func(name string) { must(os.WriteFile(name, []byte("opaque private material"), 0600)) }
			if mode != "missing-lock" {
				write(lock)
			}
			var between func()
			switch mode {
			case "orphan":
				write(stage)
			case "multiple":
				write(stage)
				write(stage + "2")
			case "symlink":
				must(os.Symlink("no-such-target", stage))
			case "fifo":
				must(unix.Mkfifo(stage, 0600))
			case "registered":
				write(final)
			case "unsafe-final":
				must(os.Symlink(lock, final))
			case "mixed":
				write(stage)
				write(final)
			case "double-link":
				write(stage)
				must(os.Link(stage, final))
			case "busy":
				f, e := os.Open(lock)
				must(e)
				defer f.Close()
				must(unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB))
			case "new-stage":
				between = func() { write(stage) }
			case "replaced-lock":
				between = func() { must(os.Rename(lock, lock+".old")); write(lock) }
			case "stage-changed":
				write(stage)
				between = func() { must(os.WriteFile(stage, []byte("changed"), 0600)) }
			}
			before, e := os.Stat(root)
			must(e)
			if got := inspectFolderEnrollment(root, between); got != want {
				t.Fatalf("got %q, want %q", got, want)
			}
			if between == nil {
				after, e := os.Stat(root)
				must(e)
				if !sameEnrollmentEntry(before, after) {
					t.Fatal("directory changed during observation")
				}
				if got := InspectFolderEnrollment(root); got != want {
					t.Fatalf("second result %q", got)
				}
			}
			if mode == "missing-lock" {
				if _, e := os.Lstat(lock); !os.IsNotExist(e) {
					t.Fatal("created lock")
				}
			}
		})
	}
}
