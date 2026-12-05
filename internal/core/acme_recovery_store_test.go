package core

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestACMERecoveryStoreEnrollmentCASAndRestartLock(t *testing.T) {
	path, master, b := acmeVaultFixture(t)
	v, e := CreateACMEVault(path, master, b)
	if e != nil {
		t.Fatal(e)
	}
	ref, e := v.Stage(b, "account")
	if e != nil {
		t.Fatal(e)
	}
	signer, e := v.Lease(b, ref)
	if e != nil {
		t.Fatal(e)
	}
	digest := sha256.Sum256([]byte("before enrollment"))
	sig, e := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if e != nil {
		t.Fatal(e)
	}
	store, e := v.EnableRecoveryStore(b, "installation-1")
	if e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	empty := acmeVaultHash(nil)
	if e = store.CompareAndSwap(ctx, "operation-1", empty, []byte(`{"original":1}`)); e != nil {
		t.Fatal(e)
	}
	for _, bad := range []struct {
		branch, hash string
		raw          []byte
	}{{"../other", empty, []byte("x")}, {"operation-1", "", []byte("x")}, {"operation-1", strings.Repeat("A", 64), []byte("x")}, {"empty", empty, nil}} {
		if store.CompareAndSwap(ctx, bad.branch, bad.hash, bad.raw) == nil {
			t.Fatal("invalid CAS accepted")
		}
	}
	if store.CompareAndSwap(ctx, "operation-1", empty, []byte("changed")) == nil {
		t.Fatal("stale CAS rebased")
	}
	raw, e := store.Load(ctx, "operation-1")
	if e != nil || string(raw) != `{"original":1}` {
		t.Fatal("load", e)
	}
	raw[0] = 'x'
	again, _ := store.Load(ctx, "operation-1")
	if string(again) != `{"original":1}` {
		t.Fatal("load alias")
	}
	if _, e = signer.Sign(rand.Reader, digest[:], crypto.SHA256); e == nil {
		t.Fatal("old signer bypassed enrollment")
	}
	if !ecdsa.VerifyASN1(signer.Public().(*ecdsa.PublicKey), digest[:], sig) {
		t.Fatal("old public signature changed")
	}
	v.Close()
	reopened, e := OpenACMEVault(path, master, b)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	store, e = reopened.RecoveryStore(b, "installation-1")
	if e != nil {
		t.Fatal(e)
	}
	raw, e = store.Load(ctx, "operation-1")
	if e != nil || string(raw) != `{"original":1}` {
		t.Fatal("actual persisted reopen", e)
	}
	if store.CompareAndSwap(ctx, "new", empty, []byte("new")) == nil {
		t.Fatal("reopen silently enabled CAS")
	}
	if _, e = reopened.Lease(b, ref); e == nil {
		t.Fatal("ordinary lease bypassed restart lock")
	}
	if _, e = reopened.Stage(b, "leaf"); e == nil {
		t.Fatal("restart generated new key")
	}
}
func TestACMERecoveryStoreEnrollmentCannotBeRemovedByHistoryLoss(t *testing.T) {
	for _, remove := range [][]string{{"recovery.json"}, {"recovery.journal"}, {"recovery.json", "recovery.journal"}} {
		t.Run(strings.Join(remove, "+"), func(t *testing.T) {
			p, m, b := acmeVaultFixture(t)
			v, e := CreateACMEVault(p, m, b)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = v.EnableRecoveryStore(b, "installation-1"); e != nil {
				t.Fatal(e)
			}
			v.Close()
			for _, name := range remove {
				if e = os.Remove(filepath.Join(p, name)); e != nil {
					t.Fatal(e)
				}
			}
			if again, e := OpenACMEVault(p, m, b); e == nil {
				again.Close()
				t.Fatal("history loss downgraded to key-only")
			}
		})
	}
}
