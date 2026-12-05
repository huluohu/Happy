package core

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestACMERecoveryStoreUnenrolledConflictGuardBeforeCreate(t *testing.T) {
	p, m, b := acmeVaultFixture(t)
	if e := os.WriteFile(filepath.Join(p, "recovery.json"), []byte("foreign history"), 0600); e != nil {
		t.Fatal(e)
	}
	if v, e := CreateACMEVault(p, m, b); e == nil {
		v.Close()
		t.Fatal("stray history accepted")
	}
	for _, n := range []string{"vault.json", "vault.journal"} {
		if _, e := os.Stat(filepath.Join(p, n)); !os.IsNotExist(e) {
			t.Fatal("created key state before conflict rejection", n, e)
		}
	}
}
func TestACMERecoveryStoreAuthenticatedCorruptionRejected(t *testing.T) {
	for _, mode := range []string{"journal-mac", "ciphertext-with-valid-journal", "identity-with-valid-journal"} {
		t.Run(mode, func(t *testing.T) {
			p, m, b := acmeVaultFixture(t)
			v, e := CreateACMEVault(p, m, b)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = v.EnableRecoveryStore(b, "installation-1"); e != nil {
				t.Fatal(e)
			}
			raw, e := os.ReadFile(filepath.Join(p, "recovery.json"))
			if e != nil {
				t.Fatal(e)
			}
			journal, e := os.ReadFile(filepath.Join(p, "recovery.journal"))
			if e != nil {
				t.Fatal(e)
			}
			if mode == "journal-mac" {
				var j acmeRecoveryJournal
				_ = json.Unmarshal(journal, &j)
				if j.MAC[0] == '0' {
					j.MAC = "1" + j.MAC[1:]
				} else {
					j.MAC = "0" + j.MAC[1:]
				}
				journal, _ = json.Marshal(j)
			} else {
				var obj acmeRecoveryEnvelope
				_ = json.Unmarshal(raw, &obj)
				if mode == "ciphertext-with-valid-journal" {
					obj.Ciphertext[len(obj.Ciphertext)-1] ^= 1
				} else {
					obj.Header.Installation = "foreign-installation"
				}
				raw, _ = json.Marshal(obj)
				journal, e = v.recoveryJournal("committed", nil, raw)
				if e != nil {
					t.Fatal(e)
				}
			}
			v.Close()
			if e = os.WriteFile(filepath.Join(p, "recovery.json"), raw, 0600); e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(filepath.Join(p, "recovery.journal"), journal, 0600); e != nil {
				t.Fatal(e)
			}
			if x, e := OpenACMEVault(p, m, b); e == nil {
				x.Close()
				t.Fatal("authenticated corrupt history accepted", mode)
			}
		})
	}
}
func TestACMERecoveryStoreExistingSignerChecksNamespaceAfterActualSign(t *testing.T) {
	p, m, b := acmeVaultFixture(t)
	v, e := CreateACMEVault(p, m, b)
	if e != nil {
		t.Fatal(e)
	}
	defer v.Close()
	ref, e := v.Stage(b, "account")
	if e != nil {
		t.Fatal(e)
	}
	s, e := v.Lease(b, ref)
	if e != nil {
		t.Fatal(e)
	}
	reached := false
	v.fault = func(at string) error {
		if at == "sign.after" {
			reached = true
			return os.WriteFile(filepath.Join(p, "recovery.json"), []byte("unexpected namespace"), 0600)
		}
		return nil
	}
	h := sha256.Sum256([]byte("owned post-sign gate"))
	sig, e := s.Sign(rand.Reader, h[:], crypto.SHA256)
	if !reached || e == nil || len(sig) != 0 {
		t.Fatal("late namespace ignored after signing", reached, e)
	}
	v.life.Lock()
	fenced := v.fenced
	v.life.Unlock()
	if !fenced {
		t.Fatal("late namespace did not fence")
	}
}

func TestACMERecoveryStoreRejectsOversizeBeforeAllocation(t *testing.T) {
	branch := strings.Repeat(":", 4096)
	digest := strings.Repeat("a", 4096)
	if n := testing.AllocsPerRun(20, func() {
		if acmeRecoveryBranch(branch) {
			panic("oversize branch accepted")
		}
	}); n != 0 {
		t.Errorf("oversize branch allocated before rejection: %g", n)
	}
	if n := testing.AllocsPerRun(20, func() {
		if acmeRecoveryHash(digest) {
			panic("oversize hash accepted")
		}
	}); n != 0 {
		t.Errorf("oversize expected hash allocated before rejection: %g", n)
	}
	if !acmeRecoveryBranch("recovery:"+strings.Repeat("a", 128)+":"+strings.Repeat("b", 128)) || !acmeRecoveryHash(strings.Repeat("a", 64)) {
		t.Fatal("valid maximum boundary rejected")
	}
}
