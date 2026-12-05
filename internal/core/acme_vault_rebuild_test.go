package core

import (
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// Reconstructed regression tests, not recovered copies of the missing review blobs.
func vaultReplaceSameBytes(t *testing.T, path string) {
	t.Helper()
	b, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	temp := path + ".replacement"
	if e = os.WriteFile(temp, b, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(temp, path); e != nil {
		t.Fatal(e)
	}
}
func TestACMEVaultRebuildLateSigningCustody(t *testing.T) {
	for _, name := range []string{"vault.json", "vault.journal", "master"} {
		t.Run(name, func(t *testing.T) {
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
			v.fault = func(point string) error {
				if point == "sign.after" {
					target := filepath.Join(p, name)
					if name == "master" {
						target = m
					}
					vaultReplaceSameBytes(t, target)
				}
				return nil
			}
			h := sha256.Sum256([]byte("late native custody"))
			sig, e := s.Sign(rand.Reader, h[:], crypto.SHA256)
			if e == nil || len(sig) != 0 {
				t.Fatal("signature published after same-bytes inode replacement")
			}
			if _, e = v.Lease(b, ref); e == nil {
				t.Fatal("uncertain signing did not fence vault")
			}
		})
	}
}
func TestACMEVaultRebuildLateStageACK(t *testing.T) {
	for _, name := range []string{"vault.json", "vault.journal", "master"} {
		t.Run(name, func(t *testing.T) {
			p, m, b := acmeVaultFixture(t)
			v, e := CreateACMEVault(p, m, b)
			if e != nil {
				t.Fatal(e)
			}
			defer v.Close()
			v.fault = func(point string) error {
				if point == "committed.after-directory-sync" {
					target := filepath.Join(p, name)
					if name == "master" {
						target = m
					}
					vaultReplaceSameBytes(t, target)
				}
				return nil
			}
			ref, e := v.Stage(b, "leaf")
			if e == nil || ref.ID != "" {
				t.Fatal("stage ACK published after replacement")
			}
			if _, e = v.Stage(b, "account"); e == nil {
				t.Fatal("uncertain ACK did not fence vault")
			}
		})
	}
}
func TestACMEVaultRebuildRevokeCannotLoseToConcurrentClose(t *testing.T) {
	for i := 0; i < 20; i++ {
		p, m, b := acmeVaultFixture(t)
		v, e := CreateACMEVault(p, m, b)
		if e != nil {
			t.Fatal(e)
		}
		ref, e := v.Stage(b, "leaf")
		if e != nil {
			t.Fatal(e)
		}
		s, e := v.Lease(b, ref)
		if e != nil {
			t.Fatal(e)
		}
		entered, release := make(chan struct{}), make(chan struct{})
		v.fault = func(point string) error {
			if point == "sign.after" {
				close(entered)
				<-release
			}
			return nil
		}
		h := sha256.Sum256([]byte("revoke close race"))
		signed := make(chan error, 1)
		go func() { _, e := s.Sign(rand.Reader, h[:], crypto.SHA256); signed <- e }()
		<-entered
		revoked := make(chan error, 1)
		go func() { revoked <- v.Revoke() }()
		deadline := time.Now().Add(time.Second)
		for {
			v.life.Lock()
			closed := v.closed
			v.life.Unlock()
			if closed {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("revoke did not close gate")
			}
			runtime.Gosched()
		}
		closed := make(chan struct{})
		go func() { v.Close(); close(closed) }()
		close(release)
		if e = <-signed; e == nil {
			t.Fatal("revoked signing published")
		}
		if e = <-revoked; e != nil {
			t.Fatal("concurrent Close stole revocation", e)
		}
		<-closed
		if again, e := OpenACMEVault(p, m, b); e == nil {
			again.Close()
			t.Fatal("revocation not durable")
		}
	}
}

func TestACMEVaultRebuildExistingNativeIdentityReplacement(t *testing.T) {
	for _, name := range []string{"vault.json", "vault.journal", "master"} {
		t.Run(name, func(t *testing.T) {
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
			target := filepath.Join(p, name)
			if name == "master" {
				target = m
			}
			vaultReplaceSameBytes(t, target)
			h := sha256.Sum256([]byte("native identity"))
			sig, e := s.Sign(rand.Reader, h[:], crypto.SHA256)
			if e == nil || len(sig) != 0 {
				t.Fatal("same bytes in new native inode retained signing authority")
			}
		})
	}
}
