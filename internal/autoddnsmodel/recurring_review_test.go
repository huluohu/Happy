package autoddnsmodel

import (
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func recurringFixture() (RecurringObservation, RecurringTerms, time.Time) {
	at := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	o := RecurringObservation{
		PasswordOwner: true, Session: &ReviewEpoch{}, Credential: &ReviewEpoch{},
		Actor: "owner", Service: "home", AuthVersion: 1, ConfigVersion: 2, AppliedVersion: 2,
		PolicyVersion: 3, ControlHighWater: 4, SessionUntil: at.Add(10 * time.Minute), ClockFloor: at,
		Target: TargetEvidence{"cloudflare-v1", "home", strings.Repeat("a", 32), strings.Repeat("b", 32), "home.example.com", "A", strings.Repeat("c", 64)},
	}
	return o, RecurringTerms{Source: "ipify-ipv4-v1", IntervalSeconds: 300, Until: at.Add(20 * time.Minute), RunBudget: 3, WriteBudget: 2}, at
}

func approvalFor(v RecurringPreview) RecurringConfirmation {
	return RecurringConfirmation{Control: ControlRequest{PlanID: v.PlanID, ControlSeq: v.ControlSeq, Confirm: v.PlanID},
		Digest: v.Digest, Discovery: true, ContinuingWrites: true, Retention: true}
}

func TestRecurringReviewDecision(t *testing.T) {
	o, terms, at := recurringFixture()
	r, v, err := PrepareRecurringReview(o, terms, at)
	if err != nil || !hex(v.PlanID, 48) || !hex(v.Digest, 64) || v.ControlSeq != 5 ||
		v.Target != o.Target || v.Service != o.Service || v.Terms != terms || v.FirstDue != at.Add(5*time.Minute) ||
		v.Expires != at.Add(2*time.Minute) {
		t.Fatal("missing fixed review", err)
	}
	c := approvalFor(v)
	b, _ := json.Marshal(r)
	if string(b) != "{}" {
		t.Fatal("private observations serialized")
	}
	v.Target.RecordName = "unrelated.example.com"
	v.Terms.WriteBudget++
	if got, err := r.Confirm(o, c, at.Add(time.Minute)); err != nil || got != c.Digest {
		t.Fatal("review lost its immutable copy", err)
	}
	if _, err := r.Confirm(o, c, at.Add(time.Minute)); !errors.Is(err, ErrExpired) {
		t.Fatal("approval replayed")
	}
}

func TestRecurringReviewConsumesStaleChoice(t *testing.T) {
	for _, change := range []func(*RecurringObservation, *RecurringConfirmation, *time.Time){
		func(o *RecurringObservation, _ *RecurringConfirmation, _ *time.Time) { o.PasswordOwner = false },
		func(o *RecurringObservation, _ *RecurringConfirmation, _ *time.Time) { o.Session = &ReviewEpoch{} },
		func(o *RecurringObservation, _ *RecurringConfirmation, _ *time.Time) { o.Credential = &ReviewEpoch{} },
		func(o *RecurringObservation, _ *RecurringConfirmation, _ *time.Time) { o.Actor = "other" },
		func(o *RecurringObservation, _ *RecurringConfirmation, _ *time.Time) { o.AuthVersion++ },
		func(o *RecurringObservation, _ *RecurringConfirmation, _ *time.Time) {
			o.ConfigVersion++
			o.AppliedVersion++
		},
		func(o *RecurringObservation, _ *RecurringConfirmation, _ *time.Time) { o.PolicyVersion++ },
		func(o *RecurringObservation, _ *RecurringConfirmation, _ *time.Time) { o.ControlHighWater++ },
		func(o *RecurringObservation, _ *RecurringConfirmation, _ *time.Time) {
			o.Target.RecordID = strings.Repeat("d", 32)
		},
		func(o *RecurringObservation, _ *RecurringConfirmation, _ *time.Time) {
			o.Target.ConfigDigest = strings.Repeat("d", 64)
		},
		func(o *RecurringObservation, _ *RecurringConfirmation, _ *time.Time) { o.UnknownOrBusy = true },
		func(_ *RecurringObservation, c *RecurringConfirmation, _ *time.Time) { c.Discovery = false },
		func(_ *RecurringObservation, c *RecurringConfirmation, _ *time.Time) { c.ContinuingWrites = false },
		func(_ *RecurringObservation, c *RecurringConfirmation, _ *time.Time) { c.Retention = false },
		func(_ *RecurringObservation, c *RecurringConfirmation, _ *time.Time) {
			c.Digest = strings.Repeat("0", 64)
		},
		func(_ *RecurringObservation, c *RecurringConfirmation, _ *time.Time) { c.Control.ControlSeq++ },
		func(_ *RecurringObservation, c *RecurringConfirmation, _ *time.Time) {
			c.Control.Confirm = strings.Repeat("d", 48)
		},
		func(_ *RecurringObservation, _ *RecurringConfirmation, at *time.Time) { *at = at.Add(-time.Nanosecond) },
		func(_ *RecurringObservation, _ *RecurringConfirmation, at *time.Time) { *at = at.Add(2 * time.Minute) },
	} {
		o, terms, at := recurringFixture()
		r, v, err := PrepareRecurringReview(o, terms, at)
		if err != nil {
			t.Fatal(err)
		}
		now, latest, c := at, o, approvalFor(v)
		change(&latest, &c, &now)
		if got, err := r.Confirm(latest, c, now); err == nil || got != "" {
			t.Fatal("stale or incomplete review accepted")
		}
		if _, err := r.Confirm(o, approvalFor(v), at); !errors.Is(err, ErrExpired) {
			t.Fatal("stale choice revived")
		}
	}
}

func TestRecurringReviewBoundaries(t *testing.T) {
	o, terms, at := recurringFixture()
	for _, bad := range []func(*RecurringObservation, *RecurringTerms){
		func(o *RecurringObservation, _ *RecurringTerms) { o.Session = nil },
		func(o *RecurringObservation, _ *RecurringTerms) { o.Credential = o.Session },
		func(o *RecurringObservation, _ *RecurringTerms) { o.ClockFloor = at.Add(time.Second) },
		func(o *RecurringObservation, _ *RecurringTerms) { o.SessionUntil = at },
		func(o *RecurringObservation, _ *RecurringTerms) { o.AppliedVersion-- },
		func(o *RecurringObservation, _ *RecurringTerms) { o.ControlHighWater = MaxCounter },
		func(o *RecurringObservation, _ *RecurringTerms) { o.Target.Provider = "other" },
		func(o *RecurringObservation, _ *RecurringTerms) { o.Target.RecordName = "noncanonical.EXAMPLE" },
		func(_ *RecurringObservation, q *RecurringTerms) { q.Source = "ipify-ipv6-v1" },
		func(_ *RecurringObservation, q *RecurringTerms) { q.WriteBudget = 0 },
		func(_ *RecurringObservation, q *RecurringTerms) { q.WriteBudget = 4 },
		func(_ *RecurringObservation, q *RecurringTerms) { q.RunBudget = 4 },
		func(_ *RecurringObservation, q *RecurringTerms) { q.RunBudget = 1; q.WriteBudget = 1 },
		func(_ *RecurringObservation, q *RecurringTerms) { q.IntervalSeconds = 299 },
		func(_ *RecurringObservation, q *RecurringTerms) { q.Until = at.Add(7*24*time.Hour + time.Nanosecond) },
	} {
		latest, q := o, terms
		bad(&latest, &q)
		if r, v, err := PrepareRecurringReview(latest, q, at); err == nil || r != (RecurringReview{}) || v != (RecurringPreview{}) {
			t.Fatal("unreviewable plan")
		}
	}
	o.SessionUntil = at.Add(time.Minute)
	o.Target.RecordType = "AAAA"
	terms.Source = "ipify-ipv6-v1"
	terms.RunBudget = 4
	terms.Until = terms.Until.Add(time.Nanosecond)
	r, v, err := PrepareRecurringReview(o, terms, at)
	if err != nil || v.Expires != o.SessionUntil {
		t.Fatal("exclusive horizon or shorter approval expiry", err)
	}
	if _, err = r.Confirm(o, approvalFor(v), v.Expires); !errors.Is(err, ErrExpired) {
		t.Fatal("approval crossed password session")
	}
}

func TestRecurringReviewCopiesShareSingleDecision(t *testing.T) {
	o, q, now := recurringFixture()
	r, v, err := PrepareRecurringReview(o, q, now)
	if err != nil {
		t.Fatal(err)
	}
	c := approvalFor(v)
	var wg sync.WaitGroup
	var accepted atomic.Int32
	for range 12 {
		wg.Add(1)
		go func(copy RecurringReview) {
			defer wg.Done()
			if got, err := copy.Confirm(o, c, now); err == nil && got == c.Digest {
				accepted.Add(1)
			}
		}(r)
	}
	wg.Wait()
	if accepted.Load() != 1 {
		t.Fatalf("accepted %d decisions", accepted.Load())
	}
	var zero RecurringReview
	if _, err := zero.Confirm(o, c, now); !errors.Is(err, ErrExpired) {
		t.Fatal("empty review")
	}
}
