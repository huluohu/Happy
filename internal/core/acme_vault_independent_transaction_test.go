package core

import (
	"os"
	"path/filepath"
	"testing"
)

// Existing namespace custody must not be silently rebased by a later planned
// rename. The genuine native file is replaced, not a mocked storage boundary.
func TestIndependentVaultTransactionDoesNotEraseCustodyLoss(t *testing.T) {
	for _, tc := range []struct{ point, name string }{{"pending.after-directory-sync", "vault.json"}, {"object.after-directory-sync", "vault.journal"}} {
		t.Run(tc.name, func(t *testing.T) {
			path, master, b := acmeVaultFixture(t)
			v, e := CreateACMEVault(path, master, b)
			if e != nil {
				t.Fatal(e)
			}
			defer v.Close()
			replaced := false
			v.fault = func(point string) error {
				if point == tc.point && !replaced {
					replaced = true
					vaultReplaceSameBytes(t, filepath.Join(path, tc.name))
				}
				return nil
			}
			ref, e := v.Stage(b, "leaf")
			if !replaced {
				t.Fatal("fault boundary not reached")
			}
			if e == nil || ref.ID != "" {
				t.Fatal("replacement was overwritten and acknowledged as valid custody")
			}
			if _, e = v.Stage(b, "account"); e == nil {
				t.Fatal("custody loss did not fence")
			}
		})
	}
}

func TestIndependentVaultEnrollmentRejectsUnexpectedRecoveryObject(t *testing.T) {
	path, master, b := acmeVaultFixture(t)
	v, e := CreateACMEVault(path, master, b)
	if e != nil {
		t.Fatal(e)
	}
	defer v.Close()
	inserted := false
	v.fault = func(point string) error {
		if point == "recovery-pending.after-directory-sync" && !inserted {
			inserted = true
			f, e := os.OpenFile(filepath.Join(path, "recovery.json"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = f.Write([]byte("unexpected native object")); e != nil {
				t.Fatal(e)
			}
			if e = f.Close(); e != nil {
				t.Fatal(e)
			}
		}
		return nil
	}
	store, e := v.EnableRecoveryStore(b, "independent-installation")
	if !inserted {
		t.Fatal("enrollment boundary not reached")
	}
	if e == nil || store != nil {
		t.Fatal("unexpected recovery object overwritten and enrollment acknowledged")
	}
}

func TestIndependentVaultTransactionDoesNotEraseSameInodeMutation(t *testing.T) {
	for _, tc := range []struct{ point, name string }{{"pending.after-directory-sync", "vault.json"}, {"object.after-directory-sync", "vault.journal"}} {
		t.Run(tc.name, func(t *testing.T) {
			path, master, b := acmeVaultFixture(t)
			v, e := CreateACMEVault(path, master, b)
			if e != nil {
				t.Fatal(e)
			}
			defer v.Close()
			changed := false
			v.fault = func(point string) error {
				if point == tc.point && !changed {
					changed = true
					target := filepath.Join(path, tc.name)
					before, e := os.Lstat(target)
					if e != nil {
						t.Fatal(e)
					}
					if e = os.WriteFile(target, []byte("in-place native mutation"), 0600); e != nil {
						t.Fatal(e)
					}
					after, e := os.Lstat(target)
					if e != nil || !os.SameFile(before, after) {
						t.Fatal("fixture changed inode", e)
					}
				}
				return nil
			}
			ref, e := v.Stage(b, "leaf")
			if !changed {
				t.Fatal("fault boundary not reached")
			}
			if e == nil || ref.ID != "" {
				t.Fatal("same-inode mutation overwritten and stage acknowledged")
			}
		})
	}
}
