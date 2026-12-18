//go:build linux

package core

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestColdRestoreNewStateLockNeverPublishesUnlockedOrAdopts(t *testing.T) {
	coldProof := [32]byte{1}
	for _, fault := range []string{"none", "prior", "unverified", "post-publish", "record-failed", "record-changed"} {
		t.Run(fault, func(t *testing.T) {
			path := localPrivateDir(t)
			name := filepath.Join(path, restoredStateLockName)
			root, err := openLocalPrivateInputRoot(path)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			dir, err := siteOpen(root, ".")
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			if fault == "prior" {
				if err := os.WriteFile(name, []byte("owned original bytes"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			lookups, verified := 0, false
			verify := func(ctx context.Context, candidate *os.Root) [32]byte {
				verified = true
				if candidate != root || ctx.Err() != nil {
					t.Fatal("wrong proof custody")
				}
				if _, err := os.Lstat(name); !os.IsNotExist(err) {
					t.Fatalf("lock visible before verification: %v", err)
				}
				if locked, err := lockState(filepath.Join(path, "state.json")); locked != nil || err == nil || err.Error() != "state_locked" {
					t.Fatalf("first native boot bypassed unpublished lock gate: %v %v", locked, err)
				}
				if fault == "unverified" {
					return [32]byte{}
				}
				return coldProof
			}
			stable := func() bool {
				_, err := os.Lstat(name)
				if os.IsNotExist(err) {
					return true
				}
				if err != nil {
					t.Fatal(err)
				}
				lookups++
				if locked, err := lockState(filepath.Join(path, "state.json")); locked != nil || err == nil || err.Error() != "state_locked" {
					t.Fatalf("visible state lock was not already exclusively held: %v %v", locked, err)
				}
				return fault != "post-publish"
			}
			writes := 0
			record := func(candidate unix.Stat_t, approved [32]byte) (func() bool, error) {
				writes++
				if candidate.Ino == 0 || candidate.Nlink != 1 || approved != coldProof {
					t.Fatal("provisional observation did not bind the named lock and exact verifier")
				}
				if locked, err := lockState(filepath.Join(path, "state.json")); locked != nil || err == nil || err.Error() != "state_locked" {
					t.Fatalf("record writer observed an unlocked file: %v %v", locked, err)
				}
				if fault == "record-failed" {
					return nil, errors.New("owned synthetic receipt loss")
				}
				return func() bool { return writes == 1 && fault != "record-changed" }, nil
			}
			got, proof, err := publishUnopenedRestoreLock(t.Context(), root, dir, stable, verify, record)
			switch fault {
			case "none":
				if !verified || lookups == 0 || writes != 1 || err != nil || proof != coldProof || got.Ino == 0 || got.Size != 0 || got.Nlink != 1 {
					t.Fatalf("normal exact publish failed: %v %d %v %v", verified, lookups, err, proof)
				}
				// The normal native start can acquire the exact durable
				// inode once this helper exits. No reinitialization needed.
				locked, err := lockState(filepath.Join(path, "state.json"))
				if err != nil {
					t.Fatal(err)
				}
				defer locked.Close()
				var after unix.Stat_t
				if unix.Fstat(int(locked.Fd()), &after) != nil || after.Dev != got.Dev || after.Ino != got.Ino {
					t.Fatal("native boot did not see the published inode")
				}
			case "prior":
				prior, readErr := os.ReadFile(name)
				if verified || err == nil || proof != ([32]byte{}) || readErr != nil || string(prior) != "owned original bytes" {
					t.Fatalf("prior inode was adopted or changed: %v %v %q", verified, err, prior)
				}
			case "unverified":
				if !verified || err == nil || proof != ([32]byte{}) {
					t.Fatalf("cold verification failure was not refused: %v %v", verified, err)
				}
				if _, err := os.Lstat(name); !os.IsNotExist(err) {
					t.Fatalf("unverified cold media published a named lock: %v", err)
				}
			case "post-publish", "record-failed", "record-changed":
				if (writes == 1) != (fault != "post-publish") || !verified || lookups == 0 || err == nil ||
					err.Error() != "cold_restore_state_lock_unconfirmed" || proof != ([32]byte{}) {
					t.Fatalf("late loss was not a retained ambiguity: %v %d %v", verified, lookups, err)
				}
				before, err := os.Lstat(name)
				if err != nil {
					t.Fatal("uncertain named result was removed", err)
				}
				// A new attempt may not claim the already-published lock.
				if _, _, err := publishUnopenedRestoreLock(t.Context(), root, dir, func() bool { return true },
					func(context.Context, *os.Root) [32]byte {
						t.Fatal("new attempt reached verification after ambiguous publication")
						return coldProof
					}, record); err == nil {
					t.Fatal("new attempt adopted an ambiguous lock")
				}
				after, err := os.Lstat(name)
				if err != nil || !os.SameFile(before, after) {
					t.Fatal("original uncertain inode was not preserved")
				}
			}
		})
	}
}

func TestColdRestoreStateLockRejectsWithoutExactNewPairAndTransaction(t *testing.T) {
	if os.Getuid() <= 0 || os.Getgid() <= 0 {
		t.Skip("requires owned non-root test identity")
	}
	app, media := localPrivateDir(t), localPrivateDir(t)
	id := func(path string) string {
		t.Helper()
		dir, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer dir.Close()
		value := firstPolicyDataID(dir)
		if value == "" {
			t.Fatal("private new-root fixture did not produce a descriptor identity")
		}
		return value
	}
	a := coldRestoreLockApproval{sourceIntent: [32]byte{1}, created: [32]byte{2}, imported: [32]byte{3},
		container: [32]byte{4}, archive: [32]byte{5}, state: [32]byte{6}, registration: [32]byte{7}, index: [32]byte{8},
		appID: id(app), mediaID: id(media), original: [2]coldRestoreRootKey{{1, 1}, {1, 2}}}
	record := func(coldRestoreLockApproval, [32]byte) (func() bool, error) {
		t.Fatal("unverified pair reached record publication")
		return nil, nil
	}
	stillCurrent := func(got coldRestoreLockApproval) bool { return got == a }
	foreign := a
	foreign.container[0] ^= 1
	drift := a
	drift.imported[0] ^= 1
	for _, authority := range []coldRestoreLockApproval{a, foreign, drift, {created: a.created, appID: a.appID, mediaID: a.mediaID}} {
		// Both directories are intentionally ordinary fixture directories, not
		// separate ext4/XFS mounts or proofs of an unstarted restore.
		if receipt, err := publishColdRestoreStateLock(t.Context(), app, media, authority, stillCurrent, record); err == nil || receipt != ([32]byte{}) {
			t.Fatalf("missing physical proof admitted: %x %v", receipt, err)
		}
		if _, err := os.Lstat(filepath.Join(app, restoredStateLockName)); !os.IsNotExist(err) {
			t.Fatalf("missing physical proof created a lock: %v", err)
		}
	}
}
