package core

import (
	"context"
	"errors"
	"testing"
)

func TestACMERecoveryStoreSealCancellationDoesNotCommit(t *testing.T) {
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
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	seals := 0
	v.fault = func(at string) error {
		if at == "recovery.after-seal" {
			seals++
			cancel()
		}
		return nil
	}
	e = s.CompareAndSwap(ctx, "operation-1", acmeVaultHash(nil), []byte("owned"))
	if e == nil || seals != 1 {
		t.Fatalf("cancel after actual Seal must reject without commit: err=%v seals=%d", e, seals)
	}
	v.fault = nil
	raw, e := s.Load(context.Background(), "operation-1")
	if e != nil || len(raw) != 0 {
		t.Fatalf("cancelled seal committed: %q %v", raw, e)
	}
}

func TestACMERecoveryStoreSealBudgetCountsEveryAttempt(t *testing.T) {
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
		t.Errorf("initial Seal not counted: %d", v.recoverySeals)
	}
	// Set the private counter just below the production cap; do not perform billions of seals.
	v.recoverySeals = (uint64(1) << 32) - 1
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	v.fault = func(at string) error {
		if at == "recovery.after-seal" {
			cancel()
		}
		return nil
	}
	if e = s.CompareAndSwap(ctx, "operation-1", acmeVaultHash(nil), []byte("owned")); e == nil {
		t.Error("cancelled final permitted seal accepted")
	}
	if v.recoverySeals != uint64(1)<<32 {
		t.Errorf("cancelled Seal not counted: %d", v.recoverySeals)
	}
	v.fault = nil
	if e = s.CompareAndSwap(context.Background(), "other", acmeVaultHash(nil), []byte("owned")); e == nil {
		t.Error("exhausted key performed another Seal")
	}
	v.Close()
	w, e := OpenACMEVault(p, m, b)
	if e != nil {
		t.Fatal(e)
	}
	defer w.Close()
	if _, e = w.EnableRecoveryStore(b, "installation-1"); e == nil {
		t.Fatal("re-enable reset budget")
	}
	rs, e := w.RecoveryStore(b, "installation-1")
	if e != nil {
		t.Fatal(e)
	}
	if e = rs.CompareAndSwap(context.Background(), "restart", acmeVaultHash(nil), []byte("owned")); e == nil {
		t.Fatal("reopen reset permits sealing")
	}
	if w.recoverySeals != 0 {
		t.Fatal("restart performed Seal")
	}
}

func TestACMERecoveryStoreFailedCommitConsumesSeal(t *testing.T) {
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
	v.fault = func(at string) error {
		if at == "recovery-pending.created" {
			return errors.New("owned write failure")
		}
		return nil
	}
	if e = s.CompareAndSwap(context.Background(), "operation-1", acmeVaultHash(nil), []byte("owned")); e == nil {
		t.Fatal("failed write accepted")
	}
	if v.recoverySeals != 2 || !v.fenced {
		t.Fatalf("failed write refunded Seal or escaped fence: count=%d fenced=%v", v.recoverySeals, v.fenced)
	}
	v.fault = nil
	if s.CompareAndSwap(context.Background(), "other", acmeVaultHash(nil), []byte("owned")) == nil || v.recoverySeals != 2 {
		t.Fatal("fenced handle sealed again")
	}
}
