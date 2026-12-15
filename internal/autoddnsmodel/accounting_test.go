package autoddnsmodel

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestDueConsumptionBudgetAndRollback(t *testing.T) {
	t0 := tm("2026-11-18T00:00:00.000000000Z")
	a, e := NewAccounting(2, 1, t0)
	if e != nil {
		t.Fatal(e)
	}
	b, e := a.ReserveDue(t0.Add(300*time.Second), t0.Add(300*time.Second))
	if e != nil || b.RunSeq != 1 || b.Runs != 1 || b.Writes != 0 {
		t.Fatalf("due not atomically consumed: %#v %v", b, e)
	}
	if a.RunSeq != 0 {
		t.Fatal("input mutated")
	}
	if _, e = b.ReserveDue(b.LastDue, b.LastClock); e == nil {
		t.Fatal("same due replayed")
	}
	if _, e = b.ReserveDue(t0.Add(600*time.Second), b.LastClock.Add(-time.Nanosecond)); e == nil {
		t.Fatal("clock rollback admitted")
	}
	c, e := b.ReserveDue(t0.Add(600*time.Second), t0.Add(600*time.Second))
	if e != nil || c.Runs != 2 || c.Writes != 0 {
		t.Fatal("no-op style run must not consume write budget")
	}
	if _, e = c.ReserveDue(t0.Add(900*time.Second), t0.Add(900*time.Second)); e == nil {
		t.Fatal("run budget exceeded")
	}
	c.RunSeq = MaxCounter
	if _, e = c.ReserveDue(t0.Add(900*time.Second), t0.Add(900*time.Second)); e == nil {
		t.Fatal("run seq wrapped")
	}
}
func TestFenceUnknownPermanentAndSnapshotCopy(t *testing.T) {
	t0 := tm("2026-11-18T00:00:00.000000000Z")
	a, e := NewAccounting(2, 2, t0)
	if e != nil {
		t.Fatal(e)
	}
	a, e = a.ReserveDue(t0.Add(300*time.Second), t0.Add(300*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	f := Fence{Target: strings.Repeat("a", 64), RunID: strings.Repeat("b", 48), Actor: "owner", IntentDigest: strings.Repeat("c", 64), RunSeq: 1, State: "reserved"}
	b, e := a.ReserveFence(f)
	if e != nil || b.Writes != 1 || len(b.Fences) != 1 {
		t.Fatalf("reservation missing: %v", e)
	}
	if len(a.Fences) != 0 {
		t.Fatal("candidate mutated old snapshot")
	}
	c, e := b.MarkUnknown(f.RunID)
	if e != nil || c.Fences[0].State != "unknown" || b.Fences[0].State != "reserved" {
		t.Fatal("unknown transition/immutability wrong")
	}
	if _, e = c.Verified(f.RunID); e == nil {
		t.Fatal("readback washed unknown")
	}
	if _, e = c.ReserveFence(f); e == nil {
		t.Fatal("same target replayed")
	}
	r, e := b.Recover()
	if e != nil || !reflect.DeepEqual(c, r) {
		t.Fatal("recovery did not preserve whole unknown evidence")
	}
	clean, e := b.Verified(f.RunID)
	if e != nil || len(clean.Fences) != 0 || clean.Writes != 1 {
		t.Fatal("verified must release reservation without refund")
	}
	f.Target = strings.Repeat("d", 64)
	if _, e = clean.ReserveFence(f); e == nil {
		t.Fatal("released reservation replayed same run")
	}
	c.Fences[0].Actor = "changed"
	if b.Fences[0].Actor != "owner" {
		t.Fatal("returned slice aliased prior state")
	}
}
func TestFenceLimitCountsReservationsAndUnknown(t *testing.T) {
	t0 := tm("2026-11-18T00:00:00.000000000Z")
	a, e := NewAccounting(2015, 2015, t0)
	if e != nil {
		t.Fatal(e)
	}
	for i := uint64(1); i <= 128; i++ {
		due := t0.Add(time.Duration(i) * 300 * time.Second)
		a, e = a.ReserveDue(due, due)
		if e != nil {
			t.Fatal(e)
		}
		f := Fence{Target: strings.Repeat("0", 60) + fmtHex(i, 4), RunID: strings.Repeat("0", 44) + fmtHex(i, 4), Actor: "owner", IntentDigest: strings.Repeat("f", 64), RunSeq: i, State: "reserved"}
		a, e = a.ReserveFence(f)
		if e != nil {
			t.Fatalf("capacity refused %d %v", i, e)
		}
		if i < 128 {
			a, e = a.MarkUnknown(f.RunID)
			if e != nil {
				t.Fatal(e)
			}
		}
	}
	// 127 unknown + 1 reservation = full, not 127 of 128.
	a, e = a.ReserveDue(t0.Add(129*300*time.Second), t0.Add(129*300*time.Second))
	if e != nil {
		t.Fatal(e)
	}
	f := Fence{Target: strings.Repeat("a", 64), RunID: strings.Repeat("b", 48), Actor: "owner", IntentDigest: strings.Repeat("f", 64), RunSeq: 129, State: "reserved"}
	if _, e = a.ReserveFence(f); e == nil {
		t.Fatal("129th slot admitted")
	}
	r, e := a.Recover()
	if e != nil || len(r.Fences) != 128 {
		t.Fatal("full recovery grew or failed")
	}
	for _, f := range r.Fences {
		if f.State != "unknown" {
			t.Fatal("recovery lost reserved evidence")
		}
	}
}
func fmtHex(n uint64, width int) string {
	const digits = "0123456789abcdef"
	b := make([]byte, width)
	for i := width - 1; i >= 0; i-- {
		b[i] = digits[n&15]
		n >>= 4
	}
	return string(b)
}
