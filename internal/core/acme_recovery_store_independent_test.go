package core

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// The existing finite acknowledgement hook alters only owned synthetic state.
// It is not a claim of protection against a malicious same-UID writer.
func TestIndependentRecoveryStoreFinalACKRechecksKeyNamespace(t *testing.T) {
	for _, operation := range []string{"enable", "cas"} {
		for _, mode := range []string{"unchanged", "vault-object", "vault-journal", "authenticated-revoked"} {
			t.Run(operation+"/"+mode, func(t *testing.T) {
				p, m, b := acmeVaultFixture(t)
				v, e := CreateACMEVault(p, m, b)
				if e != nil {
					t.Fatal(e)
				}
				defer v.Close()
				var s *ACMEVaultRecoveryStore
				if operation == "cas" {
					s, e = v.EnableRecoveryStore(b, "installation-1")
					if e != nil {
						t.Fatal(e)
					}
				}
				reached := false
				v.fault = func(at string) error {
					if at != "recovery-committed.after-directory-sync" {
						return nil
					}
					reached = true
					if mode == "unchanged" {
						return nil
					}
					if mode == "authenticated-revoked" {
						return v.writeJournal("revoked", v.raw, v.raw)
					}
					name := "vault.json"
					if mode == "vault-journal" {
						name = "vault.journal"
					}
					return os.WriteFile(filepath.Join(p, name), []byte("owned late key namespace change"), 0600)
				}
				if operation == "enable" {
					s, e = v.EnableRecoveryStore(b, "installation-1")
				} else {
					e = s.CompareAndSwap(context.Background(), "original", acmeVaultHash(nil), []byte("next"))
				}
				if !reached {
					t.Fatal("final acknowledgement barrier not reached")
				}
				if mode == "unchanged" {
					if e != nil {
						t.Fatal("unchanged key namespace rejected", e)
					}
					raw, readErr := s.Load(context.Background(), "original")
					if readErr != nil || (operation == "cas" && string(raw) != "next") {
						t.Fatal("positive control lost committed value", readErr)
					}
					return
				}
				if e == nil {
					t.Error("recovery operation acknowledged after key namespace changed")
				}
				v.life.Lock()
				fenced := v.fenced
				v.life.Unlock()
				if !fenced {
					t.Error("late key namespace change did not fence entire vault")
				}
				if e != nil && operation == "enable" && s != nil {
					t.Error("failed enable returned capability")
				}
			})
		}
	}
}
