//go:build linux

package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
	"happy.local/happy/internal/identity"
)

func TestLinuxFolderRegistrationPublication(t *testing.T) {
	for _, mode := range []string{"move", "legacy-double-link", "symlink", "replaced-lock"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			c, err := OpenLocalIdentity(filepath.Join(dir, "state.json"), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			final := filepath.Join(dir, ownedFolderRegistrationName)
			prior := filepath.Join(dir, ".folders-enrollment-prior")
			old := []byte("prior registration")
			if err := os.WriteFile(prior, old, 0600); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "legacy-double-link":
				err = os.Link(prior, final)
			case "symlink":
				err = os.Symlink(prior, final)
			case "replaced-lock":
				lock := filepath.Join(dir, "state.json.lock")
				if err = os.Rename(lock, lock+".retained"); err != nil {
					t.Fatal(err)
				}
				err = os.WriteFile(lock, nil, 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(fd)
			if _, err = unix.InotifyAddWatch(fd, dir, unix.IN_CREATE|unix.IN_MOVED_TO); err != nil {
				t.Fatal(err)
			}
			raw := []byte("new registration")
			// Ordinary enrollment without a requested receipt must also be protected.
			err = c.publishFolderRegistration(raw, nil)
			if got, e := os.ReadFile(prior); e != nil || !bytes.Equal(got, old) {
				t.Fatal("prior contents changed")
			}
			if mode != "move" {
				if err == nil {
					t.Fatal("accepted invalid publication")
				}
				info, e := os.Lstat(final)
				switch mode {
				case "legacy-double-link":
					src, se := os.Lstat(prior)
					if e != nil || se != nil || !os.SameFile(src, info) || singleLink(info) {
						t.Fatal("legacy registration changed")
					}
				case "symlink":
					if e != nil || info.Mode()&os.ModeSymlink == 0 {
						t.Fatal("symlink changed")
					}
				case "replaced-lock":
					if !os.IsNotExist(e) {
						t.Fatal("published after losing custody")
					}
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			// An interrupted Link+Remove can strand two names. Require a move event
			// for the final entry, not just a single link by the time we reopen it.
			var buf [4096]byte
			n, err := unix.Read(fd, buf[:])
			if err != nil {
				t.Fatal(err)
			}
			moved := false
			for pos := 0; pos+unix.SizeofInotifyEvent <= n; {
				mask := binary.NativeEndian.Uint32(buf[pos+4:])
				size := int(binary.NativeEndian.Uint32(buf[pos+12:]))
				pos += unix.SizeofInotifyEvent
				if size < 0 || size > n-pos {
					t.Fatal("invalid watch event")
				}
				if string(bytes.TrimRight(buf[pos:pos+size], "\x00")) == ownedFolderRegistrationName {
					if mask&unix.IN_MOVED_TO == 0 {
						t.Fatal("non-atomic registration publication")
					}
					moved = true
				}
				pos += size
			}
			if !moved {
				t.Fatal("missing registration move")
			}
		})
	}
}

func TestLinuxFolderRegistrationBeforeMedia(t *testing.T) {
	for _, mode := range []string{"refused", "cancelled", "changed", "replaced", "other-stage", "during-confirm", "success"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			if err := os.Chmod(root, 0700); err != nil {
				t.Fatal(err)
			}
			state := filepath.Join(root, "state.json")
			policy, err := identity.ParsePasswordPolicy([]byte(`{"version":1,"source":"owned staging fixture","license":"CC0","entries":["blocked phrase"]}`))
			if err != nil {
				t.Fatal(err)
			}
			const password = "synthetic native media owner phrase"
			c, err := OpenLocalIdentity(state, policy)
			if err != nil {
				t.Fatal(err)
			}
			pending, err := c.Preview(LocalIdentityDraft{Operation: "initialize", Username: "media-owner", DisplayName: "Fixture owner"}, password)
			if err == nil {
				_, err = c.Execute(pending.ID, true)
			}
			c.Close()
			if err != nil {
				t.Fatal(err)
			}
			input := filepath.Join(root, "owner-input.json")
			if err = os.WriteFile(input, []byte(`{"username":"media-owner","password":"`+password+`"}`), 0600); err != nil {
				t.Fatal(err)
			}
			c, err = OpenLocalIdentity(state, policy)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { c.Close() }()
			media := filepath.Join(root, ownedFolderRootName)
			final := filepath.Join(root, ownedFolderRegistrationName)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			leftover := filepath.Join(root, ".folders-enrollment-incomplete")
			if mode == "during-confirm" {
				err = c.EnrollOwnedFolders(ctx, input, func(LocalFolderEnrollmentPlan) bool {
					if e := os.Symlink("absent", leftover); e != nil {
						t.Fatal(e)
					}
					return true
				})
				if err == nil || err.Error() != "folders_enrollment_existing_or_incomplete" {
					t.Fatal("accepted orphan during confirmation", err)
				}
				if target, e := os.Readlink(leftover); e != nil || target != "absent" {
					t.Fatal("leftover link changed")
				}
				for _, path := range []string{media, final} {
					if _, e := os.Lstat(path); !os.IsNotExist(e) {
						t.Fatal("orphan guard touched media or published")
					}
				}
				return
			}
			var staged string
			var raw []byte
			c.fault = func(point string) error {
				if point != "folders.registration-staged" {
					return nil
				}
				for _, path := range []string{media, final} {
					if _, e := os.Lstat(path); !os.IsNotExist(e) {
						t.Fatal("visible before stage completed")
					}
				}
				names, e := filepath.Glob(filepath.Join(root, ".folders-enrollment-*"))
				if e != nil || len(names) != 1 {
					t.Fatal("missing private stage")
				}
				staged = names[0]
				raw, e = os.ReadFile(staged)
				if e != nil || len(raw) == 0 {
					t.Fatal("empty stage")
				}
				switch mode {
				case "cancelled":
					cancel()
				case "other-stage":
					return os.Mkdir(leftover, 0700)
				case "refused":
					return unix.ENOSPC
				case "changed":
					return os.WriteFile(staged, bytes.Repeat([]byte("x"), len(raw)), 0600)
				case "replaced":
					other := filepath.Join(root, "replacement")
					if e = os.WriteFile(other, raw, 0600); e != nil {
						t.Fatal(e)
					}
					if e = os.Rename(other, staged); e != nil {
						t.Fatal(e)
					}
				}
				return nil
			}
			err = c.EnrollOwnedFolders(ctx, input, func(LocalFolderEnrollmentPlan) bool { return true })
			if staged == "" {
				t.Fatal("no pre-media stage", err)
			}
			if mode == "success" {
				got, e := os.ReadFile(final)
				if err != nil || e != nil || !bytes.Equal(raw, got) {
					t.Fatal("wrong registration", err, e)
				}
				if _, e = os.Stat(filepath.Join(media, privateFileRootName)); e != nil {
					t.Fatal(e)
				}
			} else {
				want := "folders_enrollment_incomplete"
				if mode == "cancelled" {
					want = "folders_enrollment_cancelled"
				}
				if err == nil || err.Error() != want {
					t.Fatalf("got %v, want %s", err, want)
				}
				for _, path := range []string{media, final} {
					if _, e := os.Lstat(path); !os.IsNotExist(e) {
						t.Fatal("failed stage touched media or published")
					}
				}
			}
			if mode == "replaced" {
				if got, e := os.ReadFile(staged); e != nil || !bytes.Equal(got, raw) {
					t.Fatal("replacement removed")
				}
			} else if _, e := os.Lstat(staged); !os.IsNotExist(e) {
				t.Fatal("private stage left behind")
			}
			if mode == "other-stage" {
				if info, e := os.Lstat(leftover); e != nil || !info.IsDir() {
					t.Fatal("other stage lost")
				}
			}
			if mode == "refused" || mode == "replaced" {
				// Reopen under a new lease. A clean refusal is not an orphan;
				// a byte-identical but foreign stage must block a new approval.
				c.Close()
				c, err = OpenLocalIdentity(state, policy)
				if err != nil {
					t.Fatal(err)
				}
				confirmed := false
				e := c.EnrollOwnedFolders(ctx, input, func(LocalFolderEnrollmentPlan) bool {
					confirmed = true
					return true
				})
				if mode == "refused" {
					got, readErr := os.ReadFile(final)
					if e != nil || !confirmed || readErr != nil || len(got) == 0 || bytes.Equal(raw, got) {
						t.Fatal("clean refusal prevented a fresh enrollment", e, readErr)
					}
					if _, e = os.Stat(filepath.Join(media, privateFileRootName)); e != nil {
						t.Fatal(e)
					}
				} else {
					if e == nil || e.Error() != "folders_enrollment_existing_or_incomplete" || confirmed {
						t.Fatal("approved a second registration over a leftover stage", e)
					}
					if got, readErr := os.ReadFile(staged); readErr != nil || !bytes.Equal(got, raw) {
						t.Fatal("reopened orphan changed")
					}
					for _, path := range []string{media, final} {
						if _, e := os.Lstat(path); !os.IsNotExist(e) {
							t.Fatal("retry touched media or published")
						}
					}
				}
			}
		})
	}
}

// Exercise the actual receipt publisher without claiming a physical mount.
func TestLinuxRegistrationRechecksStageAfterMedia(t *testing.T) {
	for _, mode := range []string{"ok", "changed", "lost-lease", "other-stage", "after-publish", "media-refused"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			if err := os.Chmod(root, 0700); err != nil {
				t.Fatal(err)
			}
			c, err := OpenLocalIdentity(filepath.Join(root, "state.json"), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			final := filepath.Join(root, ownedFolderRegistrationName)
			raw := []byte("private fixture binding")
			var receipt string
			called := false
			leftover := filepath.Join(root, ".folders-enrollment-other")
			if mode == "after-publish" {
				c.fault = func(point string) error {
					if point == "folders.registration-published" {
						return os.WriteFile(leftover, raw, 0600)
					}
					return nil
				}
			}
			err = c.publishFolderRegistrationAfter(raw, &receipt, func() error {
				called = true
				if _, e := os.Lstat(final); !os.IsNotExist(e) || receipt != "" {
					t.Fatal("early publication")
				}
				names, e := filepath.Glob(filepath.Join(root, ".folders-enrollment-*"))
				if e != nil || len(names) != 1 {
					t.Fatal("wrong stage count")
				}
				switch mode {
				case "changed":
					if e = os.WriteFile(names[0], bytes.Repeat([]byte("x"), len(raw)), 0600); e != nil {
						t.Fatal(e)
					}
				case "lost-lease":
					lock := filepath.Join(root, "state.json.lock")
					if e = os.Rename(lock, lock+".prior"); e != nil {
						t.Fatal(e)
					}
				case "other-stage":
					return os.WriteFile(leftover, raw, 0600)
				case "media-refused":
					return os.ErrClosed
				}
				return nil
			})
			if !called {
				t.Fatal("did not reach media", err)
			}
			if mode == "ok" {
				got, e := os.ReadFile(final)
				if err != nil || e != nil || !bytes.Equal(got, raw) || receipt != fmt.Sprintf("%x", sha256.Sum256(raw)) {
					t.Fatal("wrong publication", err, e)
				}
			} else if mode == "after-publish" {
				if err == nil || receipt != "" {
					t.Fatal("reported success over a conflicting stage")
				}
				for _, path := range []string{final, leftover} {
					if got, e := os.ReadFile(path); e != nil || !bytes.Equal(got, raw) {
						t.Fatal("altered published binding or foreign stage")
					}
				}
			} else if _, e := os.Lstat(final); err == nil || !os.IsNotExist(e) || receipt != "" {
				t.Fatal("unconfirmed stage published")
			}
		})
	}
}
