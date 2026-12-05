package filebrowsertest_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	ft "happy.local/happy/internal/filebrowser/filebrowsertest"
)

func claims() ft.Claims {
	return ft.Claims{OwnerID: "owner-a", Epoch: "epoch-a", SessionBinding: "synthetic-session", IdentityVersion: 7, ExpiresAt: time.Date(2026, 11, 9, 21, 0, 0, 0, time.UTC)}
}
func TestFakeAccessRevocationDuringAdmission(t *testing.T) {
	now := time.Date(2026, 11, 9, 20, 0, 0, 0, time.UTC)
	for _, action := range []string{"revoke", "version", "expiry", "close"} {
		t.Run(action, func(t *testing.T) {
			var clock atomic.Int64
			clock.Store(now.UnixNano())
			a := ft.NewAccess(claims(), func() time.Time { return time.Unix(0, clock.Load()).UTC() })
			b := a.PauseAdmission()
			var entered atomic.Int32
			done := make(chan error, 1)
			go func() { done <- a.AdmitMutation(func() error { entered.Add(1); return nil }) }()
			requireReached(t, b)
			switch action {
			case "revoke":
				a.Revoke()
			case "version":
				a.ChangeIdentityVersion(8)
			case "expiry":
				clock.Store(claims().ExpiresAt.UnixNano())
			case "close":
				a.Close()
			}
			b.Release()
			if e := <-done; e == nil {
				t.Fatal("invalid live authority admitted")
			}
			if entered.Load() != 0 || a.Admitted() != 0 {
				t.Fatal("callback entered after invalidation")
			}
			if !errors.Is(a.Check(), context.Canceled) && action != "expiry" {
				t.Fatal("invalidated Check did not cancel")
			}
			select {
			case <-a.Context().Done():
			default:
				t.Fatal("Context remained live")
			}
			if a.OwnerID() != "owner-a" || a.IdentityEpoch() != "epoch-a" || a.SessionBinding() != "synthetic-session" || a.IdentityVersion() != 7 {
				t.Fatal("captured claims changed")
			}
		})
	}
	t.Run("one-callback-no-reentry", func(t *testing.T) {
		a := ft.NewAccess(claims(), func() time.Time { return now })
		defer a.Close()
		injected := errors.New("memory callback error")
		count := 0
		if e := a.AdmitMutation(func() error { count++; return injected }); !errors.Is(e, injected) || count != 1 || a.Admitted() != 1 {
			t.Fatal("callback error/count lost", e)
		}
		if e := a.AdmitMutation(func() error { count++; return nil }); e != nil || count != 2 || a.Admitted() != 2 {
			t.Fatal("admissions not one callback each", e)
		}
		a.Revoke()
		if a.AdmitMutation(func() error { count++; return nil }) == nil || count != 2 {
			t.Fatal("revoked grant reentered")
		}
	})
	t.Run("Check-expires-without-sleep", func(t *testing.T) {
		var clock atomic.Int64
		clock.Store(now.UnixNano())
		a := ft.NewAccess(claims(), func() time.Time { return time.Unix(0, clock.Load()) })
		if e := a.Check(); e != nil {
			t.Fatal(e)
		}
		clock.Store(claims().ExpiresAt.UnixNano())
		if e := a.Check(); !errors.Is(e, context.DeadlineExceeded) {
			t.Fatal("expiry boundary not enforced", e)
		}
		select {
		case <-a.Context().Done():
		default:
			t.Fatal("expiry did not cancel")
		}
	})
	t.Run("claims-detached", func(t *testing.T) {
		c := claims()
		a := ft.NewAccess(c, func() time.Time { return now })
		c.OwnerID = "owner-b"
		c.IdentityVersion = 9
		if a.OwnerID() != "owner-a" || a.IdentityVersion() != 7 {
			t.Fatal("claims alias")
		}
		a.ChangeIdentityVersion(7)
		if e := a.Check(); e != nil {
			t.Fatal("same live version revoked grant", e)
		}
		a.Close()
		a.Close()
	})
	t.Run("invalid-captured-claims", func(t *testing.T) {
		for _, edit := range []func(*ft.Claims){func(c *ft.Claims) { c.OwnerID = "" }, func(c *ft.Claims) { c.Epoch = "" }, func(c *ft.Claims) { c.SessionBinding = "" }, func(c *ft.Claims) { c.ExpiresAt = now }} {
			c := claims()
			edit(&c)
			a := ft.NewAccess(c, func() time.Time { return now })
			if a.Check() == nil || a.AdmitMutation(func() error { t.Fatal("invalid claims admitted"); return nil }) == nil {
				t.Fatal("invalid captured grant")
			}
		}
	})
}

func TestFakeAccessOwnerIsolation(t *testing.T) {
	now := time.Date(2026, 11, 9, 20, 0, 0, 0, time.UTC)
	first, second := claims(), claims()
	second.OwnerID = "owner-b"
	second.Epoch = "epoch-b"
	second.SessionBinding = "other-session"
	a, b := ft.NewAccess(first, func() time.Time { return now }), ft.NewAccess(second, func() time.Time { return now })
	defer a.Close()
	defer b.Close()
	a.Revoke()
	if b.Check() != nil || b.OwnerID() != "owner-b" || b.IdentityEpoch() != "epoch-b" || b.SessionBinding() != "other-session" {
		t.Fatal("grant crossed owner boundaries")
	}
	calls := 0
	if e := b.AdmitMutation(func() error { calls++; return nil }); e != nil || calls != 1 {
		t.Fatal("other owner's revocation leaked", e)
	}
	select {
	case <-b.Context().Done():
		t.Fatal("other owner's context cancelled")
	default:
	}
}
