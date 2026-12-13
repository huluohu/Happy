package autoddnsmodel

import (
	"crypto/rand"
	"crypto/sha256"
	hexencoding "encoding/hex"
	"encoding/json"
	"sync/atomic"
	"time"

	"happy.local/happy/internal/ddnscloudflare"
)

// ReviewEpoch is a process-local identity, not an authorization. A controller
// must retain a distinct marker per issued password session and credential
// incarnation. Never derive either from a caller-supplied value or persist it.
type ReviewEpoch struct{ identity byte }

// RecurringObservation is trusted controller input, never an HTTP DTO.
// PasswordOwner means an active, unscoped owner authenticated by local password.
// The controller must resolve the enabled service itself and sample all fields
// under the same lock, including unresolved manual and automatic operations.
type RecurringObservation struct {
	PasswordOwner, UnknownOrBusy               bool
	Session, Credential                        *ReviewEpoch
	Actor, Service                             string
	AuthVersion, ConfigVersion, AppliedVersion uint64
	PolicyVersion, ControlHighWater            uint64
	SessionUntil, ClockFloor                   time.Time
	Target                                     TargetEvidence
}

type RecurringTerms struct {
	Source                                  string
	IntervalSeconds, RunBudget, WriteBudget uint64
	Until                                   time.Time
}

// RecurringPreview describes a proposed new schedule, never renewal or rearm.
// Its anchor and exclusive deadline do not slide when confirmation is delayed.
type RecurringPreview struct {
	PlanID, Digest, Service                  string
	ControlSeq, ConfigVersion, PolicyVersion uint64
	Target                                   TargetEvidence
	Terms                                    RecurringTerms
	Anchor, FirstDue, Expires                time.Time
}

type RecurringConfirmation struct {
	Control                                ControlRequest
	Digest                                 string
	Discovery, ContinuingWrites, Retention bool
}

// A copy shares the same consumption bit. No owner session, provider token,
// record content or address is stored in the exported preview.
type RecurringReview struct{ pending *recurringPending }
type recurringPending struct {
	used        atomic.Bool
	observation RecurringObservation
	shown       RecurringPreview
}

func (o RecurringObservation) current(now time.Time) bool {
	return o.PasswordOwner && !o.UnknownOrBusy && o.Session != nil && o.Credential != nil && o.Session != o.Credential &&
		textField(o.Actor, 128) && textField(o.Service, 128) && o.AuthVersion > 0 &&
		o.ConfigVersion > 0 && o.ConfigVersion == o.AppliedVersion && o.ConfigVersion <= MaxCounter &&
		o.PolicyVersion > 0 && o.PolicyVersion < MaxCounter && o.ControlHighWater < MaxCounter &&
		validTime(now) && validTime(o.ClockFloor) && !now.Before(o.ClockFloor) &&
		validTime(o.SessionUntil) && now.Before(o.SessionUntil) &&
		o.Target.Provider == "cloudflare-v1" && validRef(o.Target.CredentialRef) &&
		hex(o.Target.ConfigDigest, 64) && ddnscloudflare.ValidateRecord(recordOf(o.Target)) == nil
}

// PrepareRecurringReview does not read from a provider or create a timer.
// One-shot checks and historical write budgets are never consent to recurrence.
func PrepareRecurringReview(o RecurringObservation, q RecurringTerms, now time.Time) (RecurringReview, RecurringPreview, error) {
	var empty RecurringPreview
	budget, err := DueBudget(now, q.Until, q.IntervalSeconds)
	source := "ipify-ipv4-v1"
	if o.Target.RecordType == "AAAA" {
		source = "ipify-ipv6-v1"
	}
	if err != nil || !o.current(now) || q.Source != source || q.RunBudget < 2 ||
		q.RunBudget > budget || q.WriteBudget == 0 || q.WriteBudget > q.RunBudget {
		return RecurringReview{}, empty, ErrInvalid
	}
	first, err := NextDue(now, now, now, q.Until, q.IntervalSeconds)
	if err != nil {
		return RecurringReview{}, empty, err
	}
	expires := now.Add(2 * time.Minute)
	if o.SessionUntil.Before(expires) {
		expires = o.SessionUntil
	}
	var nonce [24]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return RecurringReview{}, empty, ErrInvalid
	}
	v := RecurringPreview{PlanID: hexencoding.EncodeToString(nonce[:]), ControlSeq: o.ControlHighWater + 1,
		ConfigVersion: o.ConfigVersion, PolicyVersion: o.PolicyVersion, Service: o.Service, Target: o.Target,
		Terms: q, Anchor: now, FirstDue: first, Expires: expires}
	// The digest is an equality check, not a signature. Include the exact
	// human-reviewed terms and owner generation, not an opaque session handle.
	raw, err := json.Marshal(struct {
		Domain, Actor string
		AuthVersion   uint64
		Preview       RecurringPreview
	}{"happy:ddns:recurring-review:v1", o.Actor, o.AuthVersion, v})
	if err != nil {
		return RecurringReview{}, empty, ErrInvalid
	}
	digest := sha256.Sum256(raw)
	v.Digest = hexencoding.EncodeToString(digest[:])
	return RecurringReview{pending: &recurringPending{observation: o, shown: v}}, v, nil
}

// Confirm consumes a single proposal, including on rejection. The returned
// digest records a matching review only. It is NOT a durable receipt, grant,
// scheduler lease, provider CAS or authority to PATCH. Two different proposals
// can share a control sequence; a future writer must serialize against the
// durable high-water mark and revalidate after persistence, before any I/O.
func (r RecurringReview) Confirm(o RecurringObservation, c RecurringConfirmation, now time.Time) (string, error) {
	p := r.pending
	if p == nil || !p.used.CompareAndSwap(false, true) {
		return "", ErrExpired
	}
	v := p.shown
	if !validTime(now) || now.Before(v.Anchor) || !now.Before(v.Expires) {
		return "", ErrExpired
	}
	if !o.current(now) || o != p.observation || !validRequest(c.Control) || c.Control.PlanID != v.PlanID ||
		c.Control.ControlSeq != v.ControlSeq || c.Digest != v.Digest || !c.Discovery || !c.ContinuingWrites || !c.Retention {
		return "", ErrInvalid
	}
	return v.Digest, nil
}
