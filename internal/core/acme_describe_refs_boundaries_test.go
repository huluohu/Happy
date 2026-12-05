package core

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func describeFixture(t *testing.T) (*ACMEVault, ACMEVaultBinding, ACMEVaultRef, ACMEVaultRef) {
	t.Helper()
	p, m, b := acmeVaultFixture(t)
	v, e := CreateACMEVault(p, m, b)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(v.Close)
	a, e := v.Stage(b, "account")
	if e != nil {
		t.Fatal(e)
	}
	l, e := v.Stage(b, "leaf")
	if e != nil {
		t.Fatal(e)
	}
	return v, b, a, l
}
func describeFiles(t *testing.T, v *ACMEVault) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for _, n := range []string{"vault.json", "vault.journal", "recovery.json", "recovery.journal"} {
		b, e := os.ReadFile(filepath.Join(v.path, n))
		if e == nil {
			out[n] = b
		} else if !os.IsNotExist(e) {
			t.Fatal(e)
		}
	}
	return out
}
func TestACMEDescribeRefsStatesNoMutationAndDetachedDER(t *testing.T) {
	v, b, a, l := describeFixture(t)
	signer, e := v.Lease(b, a)
	if e != nil {
		t.Fatal(e)
	}
	for _, state := range []string{"key_only", "enrolled", "restart_locked"} {
		if state == "enrolled" {
			if _, e = v.EnableRecoveryStore(b, "installation-1"); e != nil {
				t.Fatal(e)
			}
		}
		if state == "restart_locked" {
			path, master := v.path, v.masterPath
			v.Close()
			v, e = OpenACMEVault(path, master, b)
			if e != nil {
				t.Fatal(e)
			}
			defer v.Close()
		}
		before := describeFiles(t, v)
		rev, seals, active := v.header.Revision, v.recoverySeals, v.recoveryActive
		v.fault = func(at string) error {
			if !strings.HasPrefix(at, "describe.") {
				return fmt.Errorf("unexpected mutating checkpoint %s", at)
			}
			return nil
		}
		got, e := v.DescribeRefs(context.Background(), b, "installation-1", a, []ACMEVaultRef{l})
		if e != nil {
			t.Fatal(state, e)
		}
		if got.LockState != state || got.VaultID != a.VaultID || got.NativeBinding != b || got.KeySnapshotRevision != rev || got.Account.Ref != a || len(got.Leaves) != 1 || got.Leaves[0].Ref != l {
			t.Fatalf("wrong descriptor %s", state)
		}
		if state == "key_only" && got.RecoveryInstallation != "" || state != "key_only" && got.RecoveryInstallation != "installation-1" {
			t.Fatal("enrollment mismatch")
		}
		for _, pub := range []ACMEVaultPublicRef{got.Account, got.Leaves[0]} {
			k, e := x509.ParsePKIXPublicKey(pub.PublicDER)
			if e != nil || acmeVaultSPKI(k) != pub.Ref.SPKI {
				t.Fatal("invalid public DER", e)
			}
			canonical, _ := x509.MarshalPKIXPublicKey(k)
			if !bytes.Equal(canonical, pub.PublicDER) {
				t.Fatal("noncanonical")
			}
		}
		for _, s := range []string{fmt.Sprintf("%#v", got), fmt.Sprintf("%+v", &got), func() string { x, _ := json.Marshal(got); return string(x) }()} {
			if strings.Contains(s, a.ID) || strings.Contains(s, b.Owner) || strings.Contains(s, v.path) {
				t.Fatal("descriptor formatting leaked native metadata")
			}
		}
		got.Account.PublicDER[0] ^= 1
		got.Leaves[0].PublicDER[0] ^= 1
		got.Leaves[0].Ref.ID = "mutated"
		fresh, e := v.DescribeRefs(context.Background(), b, "installation-1", a, []ACMEVaultRef{l})
		if e != nil || fresh.Leaves[0].Ref != l || fresh.Account.PublicDER[0] != 0x30 {
			t.Fatal("descriptor aliased", e)
		}
		if v.header.Revision != rev || v.recoverySeals != seals || v.recoveryActive != active {
			t.Fatal("description altered permissions/revision")
		}
		after := describeFiles(t, v)
		if len(before) != len(after) {
			t.Fatal("file set changed")
		}
		for n, raw := range before {
			if !bytes.Equal(raw, after[n]) {
				t.Fatal("write during description", n)
			}
		}
		v.fault = nil
		if state != "key_only" {
			if _, e = v.Lease(b, a); e == nil {
				t.Fatal("Lease unlocked")
			}
			if _, e = v.Stage(b, "leaf"); e == nil {
				t.Fatal("Stage unlocked")
			}
			d := sha256.Sum256([]byte("owned"))
			if _, e = signer.Sign(rand.Reader, d[:], crypto.SHA256); e == nil {
				t.Fatal("old Sign unlocked")
			}
		}
		if state == "restart_locked" {
			s, e := v.RecoveryStore(b, "installation-1")
			if e != nil {
				t.Fatal(e)
			}
			if s.CompareAndSwap(context.Background(), "write", acmeVaultHash(nil), []byte("x")) == nil {
				t.Fatal("CAS unlocked")
			}
		}
	}
}
func TestACMEDescribeRefsExactTuple(t *testing.T) {
	v, b, a, l := describeFixture(t)
	if _, e := v.EnableRecoveryStore(b, "installation-1"); e != nil {
		t.Fatal(e)
	}
	for _, field := range []string{"owner", "epoch", "installation", "account-id", "account-vault", "account-purpose", "account-spki", "account-revision", "leaf-id", "leaf-vault", "leaf-purpose", "leaf-spki", "leaf-revision", "duplicate", "empty", "too-many"} {
		t.Run(field, func(t *testing.T) {
			bb, aa, ll, id := b, a, []ACMEVaultRef{l}, "installation-1"
			switch field {
			case "owner":
				bb.Owner = strings.Repeat("f", 64)
			case "epoch":
				bb.Epoch++
			case "installation":
				id = "other"
			case "account-id":
				aa.ID += "x"
			case "account-vault":
				aa.VaultID += "x"
			case "account-purpose":
				aa.Purpose = "leaf"
			case "account-spki":
				aa.SPKI = strings.Repeat("0", 64)
			case "account-revision":
				aa.Revision++
			case "leaf-id":
				ll[0].ID += "x"
			case "leaf-vault":
				ll[0].VaultID += "x"
			case "leaf-purpose":
				ll[0].Purpose = "account"
			case "leaf-spki":
				ll[0].SPKI = strings.Repeat("0", 64)
			case "leaf-revision":
				ll[0].Revision++
			case "duplicate":
				ll = append(ll, l)
			case "empty":
				ll = nil
			case "too-many":
				for len(ll) < 9 {
					ll = append(ll, l)
				}
			}
			got, e := v.DescribeRefs(context.Background(), bb, id, aa, ll)
			if e == nil || got.VaultID != "" || len(got.Leaves) != 0 {
				t.Fatal("inexact tuple returned description")
			}
		})
	}
}
func TestACMEDescribeRefsLateCustody(t *testing.T) {
	for _, mode := range []string{"same-bytes", "chmod", "symlink", "hardlink", "master-same-bytes", "root", "pending", "history-missing", "history-both-missing"} {
		t.Run(mode, func(t *testing.T) {
			v, b, a, l := describeFixture(t)
			if _, e := v.EnableRecoveryStore(b, "installation-1"); e != nil {
				t.Fatal(e)
			}
			v.fault = func(at string) error {
				if at != "describe.after-read" {
					return nil
				}
				file := filepath.Join(v.path, "vault.json")
				raw, e := os.ReadFile(file)
				if e != nil {
					return e
				}
				switch mode {
				case "same-bytes":
					other := file + ".owned"
					if e = os.WriteFile(other, raw, 0600); e == nil {
						e = os.Rename(other, file)
					}
				case "chmod":
					e = os.Chmod(file, 0644)
				case "symlink":
					other := file + ".owned"
					if e = os.Rename(file, other); e == nil {
						e = os.Symlink(other, file)
					}
				case "hardlink":
					e = os.Link(file, file+".owned")
				case "master-same-bytes":
					raw, e = os.ReadFile(v.masterPath)
					if e == nil {
						e = os.WriteFile(v.masterPath+".owned", raw, 0600)
					}
					if e == nil {
						e = os.Rename(v.masterPath+".owned", v.masterPath)
					}
				case "root":
					e = os.Rename(v.path, v.path+".owned")
					if e == nil {
						e = os.Mkdir(v.path, 0700)
					}
				case "pending":
					e = v.writeJournal("pending", v.raw, v.raw)
				case "history-missing":
					e = os.Remove(filepath.Join(v.path, "recovery.json"))
				case "history-both-missing":
					e = os.Remove(filepath.Join(v.path, "recovery.json"))
					if e == nil {
						e = os.Remove(filepath.Join(v.path, "recovery.journal"))
					}
				}
				return e
			}
			got, e := v.DescribeRefs(context.Background(), b, "installation-1", a, []ACMEVaultRef{l})
			if e == nil || got.VaultID != "" || !v.fenced {
				t.Fatal("late custody published", e, v.fenced)
			}
		})
	}
}
func TestACMEDescribeRefsCloseRevokeCancelJoin(t *testing.T) {
	for _, mode := range []string{"close", "revoke", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			v, b, a, l := describeFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			reached, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(release) }) }
			defer unblock()
			v.fault = func(at string) error {
				if at == "describe.after-read" {
					close(reached)
					<-release
				}
				return nil
			}
			type result struct {
				d ACMEVaultDescription
				e error
			}
			done := make(chan result, 1)
			go func() { d, e := v.DescribeRefs(ctx, b, "installation-1", a, []ACMEVaultRef{l}); done <- result{d, e} }()
			select {
			case <-reached:
			case <-time.After(3 * time.Second):
				t.Fatal("description did not reach barrier")
			}
			stopped := make(chan struct{})
			if mode == "cancel" {
				cancel()
				close(stopped)
			} else {
				go func() {
					if mode == "close" {
						v.Close()
					} else {
						_ = v.Revoke()
					}
					close(stopped)
				}()
				deadline := time.Now().Add(3 * time.Second)
				for {
					v.life.Lock()
					closed := v.closed
					v.life.Unlock()
					if closed {
						break
					}
					if time.Now().After(deadline) {
						t.Fatal("close did not mark")
					}
					time.Sleep(time.Millisecond)
				}
				select {
				case <-stopped:
					t.Fatal("close failed to join")
				default:
				}
			}
			unblock()
			select {
			case r := <-done:
				if r.e == nil || r.d.VaultID != "" {
					t.Fatal("late description")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("description hung")
			}
			select {
			case <-stopped:
			case <-time.After(3 * time.Second):
				t.Fatal("closer hung")
			}
		})
	}
}

func TestACMEDescribeRefsUnavailableNeverFallsBack(t *testing.T) {
	for _, mode := range []string{"closed", "revoked", "fenced", "cancelled", "pending", "history-missing", "history-both-missing", "corrupt-key"} {
		t.Run(mode, func(t *testing.T) {
			v, b, a, l := describeFixture(t)
			if _, e := v.EnableRecoveryStore(b, "installation-1"); e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch mode {
			case "closed":
				v.Close()
			case "revoked":
				if e := v.Revoke(); e != nil {
					t.Fatal(e)
				}
			case "fenced":
				v.fence()
			case "cancelled":
				cancel()
			case "pending":
				if e := v.writeJournal("pending", v.raw, v.raw); e != nil {
					t.Fatal(e)
				}
			case "history-missing":
				if e := os.Remove(filepath.Join(v.path, "recovery.json")); e != nil {
					t.Fatal(e)
				}
			case "history-both-missing":
				for _, name := range []string{"recovery.json", "recovery.journal"} {
					if e := os.Remove(filepath.Join(v.path, name)); e != nil {
						t.Fatal(e)
					}
				}
			case "corrupt-key":
				if e := os.WriteFile(filepath.Join(v.path, "vault.json"), []byte("owned corruption"), 0600); e != nil {
					t.Fatal(e)
				}
			}
			got, e := v.DescribeRefs(ctx, b, "installation-1", a, []ACMEVaultRef{l})
			if e == nil || got.VaultID != "" || len(got.Account.PublicDER) > 0 || len(got.Leaves) > 0 {
				t.Fatal("unavailable returned cached metadata")
			}
		})
	}
}
