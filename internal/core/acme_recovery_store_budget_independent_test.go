package core

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestIndependentRecoverySealBudgetAfterDiscardedCiphertext(t *testing.T) {
	p, m, b := acmeVaultFixture(t)
	v, e := CreateACMEVault(p, m, b)
	if e != nil {
		t.Fatal(e)
	}
	defer v.Close()
	s, e := v.EnableRecoveryStore(b, "installation-1")
	if e != nil {
		t.Fatal(e)
	}
	if v.recoverySeals != 1 {
		t.Fatal("initial encryption omitted from lifetime", v.recoverySeals)
	}
	before := map[string][]byte{}
	for _, n := range []string{"vault.json", "vault.journal", "recovery.json", "recovery.journal"} {
		before[n], e = os.ReadFile(filepath.Join(p, n))
		if e != nil {
			t.Fatal(e)
		}
	}
	v.mu.Lock()
	v.recoverySeals = (uint64(1) << 32) - 2
	v.mu.Unlock()
	called := 0
	v.fault = func(at string) error {
		if at == "recovery.after-seal" {
			called++
			return errors.New("owned discard after actual encryption")
		}
		return nil
	}
	if e = s.CompareAndSwap(context.Background(), "discarded", acmeVaultHash(nil), []byte("discard")); e == nil {
		t.Fatal("discarded encryption acknowledged")
	}
	if called != 1 || v.recoverySeals != (uint64(1)<<32)-1 || v.fenced {
		t.Fatalf("discard did not conservatively consume one usable attempt: calls=%d count=%d fenced=%v", called, v.recoverySeals, v.fenced)
	}
	for n, raw := range before {
		now, err := os.ReadFile(filepath.Join(p, n))
		if err != nil || !bytes.Equal(raw, now) {
			t.Fatal("precommit discard changed durable state", n, err)
		}
	}
	v.fault = func(at string) error {
		if at == "recovery.after-seal" {
			called++
		}
		return nil
	}
	if e = s.CompareAndSwap(context.Background(), "last", acmeVaultHash(nil), []byte("last permitted")); e != nil {
		t.Fatal("last allowed encryption rejected", e)
	}
	if v.recoverySeals != uint64(1)<<32 || called != 2 {
		t.Fatal("incorrect final encryption count", v.recoverySeals, called)
	}
	lastObject, e := os.ReadFile(filepath.Join(p, "recovery.json"))
	if e != nil {
		t.Fatal(e)
	}
	lastJournal, e := os.ReadFile(filepath.Join(p, "recovery.journal"))
	if e != nil {
		t.Fatal(e)
	}
	if e = s.CompareAndSwap(context.Background(), "excess", acmeVaultHash(nil), []byte("excess")); e == nil || e.Error() != "acme_recovery_seal_limit" {
		t.Fatal("exhaustion not exact rejection", e)
	}
	if v.recoverySeals != uint64(1)<<32 || called != 2 {
		t.Fatal("exhausted key reached another Seal", v.recoverySeals, called)
	}
	for n, want := range map[string][]byte{"recovery.json": lastObject, "recovery.journal": lastJournal} {
		got, err := os.ReadFile(filepath.Join(p, n))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatal("exhaustion wrote durable state", n, err)
		}
	}
	v.fault = nil
	got, e := s.Load(context.Background(), "last")
	if e != nil || string(got) != "last permitted" {
		t.Fatal("exhaustion denied authenticated reading", e)
	}
	v.Close()
	w, e := OpenACMEVault(p, m, b)
	if e != nil {
		t.Fatal(e)
	}
	defer w.Close()
	rs, e := w.RecoveryStore(b, "installation-1")
	if e != nil {
		t.Fatal(e)
	}
	if e = rs.CompareAndSwap(context.Background(), "restart", acmeVaultHash(nil), []byte("no reset")); e == nil || w.recoverySeals != 0 {
		t.Fatal("restart reset writable key lifetime", e, w.recoverySeals)
	}
}

func TestIndependentRecoveryFailedEnrollmentCannotResetSealsOrSigner(t *testing.T) {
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
	signer, e := v.Lease(b, ref)
	if e != nil {
		t.Fatal(e)
	}
	digest := sha256.Sum256([]byte("owned existing signer"))
	if _, e = signer.Sign(rand.Reader, digest[:], crypto.SHA256); e != nil {
		t.Fatal("pre-enrollment signer unavailable", e)
	}
	called := 0
	v.fault = func(at string) error {
		if at == "recovery.after-seal" {
			called++
			return errors.New("owned initial encryption acknowledgement failure")
		}
		return nil
	}
	s, e := v.EnableRecoveryStore(b, "installation-1")
	if e == nil || s != nil || called != 1 || v.recoverySeals != 1 || !v.fenced {
		t.Fatal("failed initial encryption lost irreversible guard", e, called, v.recoverySeals, v.fenced)
	}
	v.fault = nil
	if s, e = v.EnableRecoveryStore(b, "installation-1"); e == nil || s != nil || v.recoverySeals != 1 {
		t.Fatal("failed enrollment reset same-key lifetime", e, v.recoverySeals)
	}
	if sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256); err == nil || len(sig) != 0 {
		t.Fatal("old signer escaped failed enrollment fence", err)
	}
	v.Close()
	if w, err := OpenACMEVault(p, m, b); err == nil {
		w.Close()
		t.Fatal("missing initial history reopened writable")
	}
	if w, err := CreateACMEVault(p, m, b); err == nil {
		w.Close()
		t.Fatal("new create claimed irreversible enrollment")
	}
}
