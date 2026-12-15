package autoddnsmodel

import (
	"strings"
	"testing"
	"time"
)

func tm(s string) time.Time {
	v, e := time.Parse(timeLayout, s)
	if e != nil {
		panic(e)
	}
	return v
}

var plan = strings.Repeat("a", 48)

func TestStrictUTCRoundTripAndNanosecond(t *testing.T) {
	for _, s := range []string{"0001-01-01T00:00:00.000000000Z", "9999-12-31T23:59:59.999999999Z", "2026-11-18T00:00:00.000000001Z"} {
		v, e := ParseUTC(s)
		if e != nil || v.Format(timeLayout) != s {
			t.Errorf("canonical UTC rejected %s: %v", s, e)
		}
	}
	for _, s := range []string{"2026-11-18T00:00:00Z", "2026-11-18T00:00:00.000000000+00:00", "0000-01-01T00:00:00.000000000Z", "2026-11-18T00:00:00.1Z"} {
		if _, e := ParseUTC(s); e == nil {
			t.Error("accepted noncanonical UTC")
		}
	}
}
func TestControlClosedAndEscapedDuplicate(t *testing.T) {
	good := `{"planId":"` + plan + `","controlSeq":1,"confirm":"` + plan + `"}`
	q, e := DecodeControl([]byte(good))
	if e != nil || q.ControlSeq != 1 || q.PlanID != plan {
		t.Fatalf("valid control refused: %v", e)
	}
	for _, bad := range []string{strings.Replace(good, `"controlSeq":1`, `"controlSeq":null`, 1), strings.Replace(good, `"controlSeq":1`, `"controlSeq":1.0`, 1), strings.Replace(good, `"controlSeq":1`, `"controlSeq":9007199254740992`, 1), strings.Replace(good, `"controlSeq":1`, `"controlSeq":1,"control\u0053eq":2`, 1), strings.Replace(good, `"controlSeq":1`, `"controlSeq":1,"x":0`, 1), good + `{}`, strings.Replace(good, plan, strings.Repeat("b", 48), 1)} {
		if _, e := DecodeControl([]byte(bad)); e == nil {
			t.Error("accepted invalid control")
		}
	}
}
func TestReceiptBindingNeverCrossesActorOrPlan(t *testing.T) {
	r := ControlReceipt{Actor: "owner-a", PlanID: plan, Seq: 7, Digest: strings.Repeat("d", 64)}
	q := ControlRequest{plan, 7, plan}
	got, e := RecoverControl("owner-a", q, 7, []ControlReceipt{r})
	if e != nil || got != r {
		t.Fatalf("original receipt not recovered: %v", e)
	}
	for _, tc := range []struct {
		actor string
		q     ControlRequest
		rs    []ControlReceipt
	}{{"owner-b", q, []ControlReceipt{r}}, {"owner-a", ControlRequest{strings.Repeat("b", 48), 7, strings.Repeat("b", 48)}, []ControlReceipt{r}}, {"owner-a", q, nil}} {
		got, e := RecoverControl(tc.actor, tc.q, 7, tc.rs)
		if e != ErrExpired || got != (ControlReceipt{}) {
			t.Fatal("missing/private receipt disclosed")
		}
	}
}
func TestDueBudgetStrictUntilAndNoImmediateRun(t *testing.T) {
	a := tm("2026-11-18T00:00:00.000000000Z")
	for _, tc := range []struct {
		d    time.Duration
		want uint64
	}{{7 * 24 * time.Hour, 2015}, {300 * time.Second, 0}, {300*time.Second + time.Nanosecond, 1}, {24 * time.Hour, 287}} {
		n, e := DueBudget(a, a.Add(tc.d), 300)
		if e != nil || n != tc.want {
			t.Errorf("budget duration %v got %d %v want %d", tc.d, n, e, tc.want)
		}
	}
	n, e := NextDue(a, a, a, a.Add(time.Hour), 300)
	if e != nil || !n.Equal(a.Add(300*time.Second)) {
		t.Fatalf("first due not delayed: %v %v", n, e)
	}
	n, e = NextDue(a, a.Add(301*time.Second), a.Add(900*time.Second), a.Add(time.Hour), 300)
	if e != nil || !n.Equal(a.Add(1200*time.Second)) {
		t.Fatal("consumed highwater replayed")
	}
	// The year range must not be implemented through UnixNano or Duration overflow.
	a = tm("0001-01-01T00:00:00.000000000Z")
	end := tm("9999-12-31T23:59:59.999999999Z")
	if _, e = DueBudget(a, end, 300); e == nil {
		t.Fatal("overlong grant accepted")
	}
}
