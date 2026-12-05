// Package autoddnsmodel contains pure candidate models, not executable authority.
// It performs no I/O and is not wired into the product.
package autoddnsmodel

import (
	"bytes"
	"encoding/json"
	"errors"
	"happy.local/happy/internal/jsonbound"
	"io"
	"time"
	"unicode/utf8"
)

var ErrInvalid = errors.New("auto_model_invalid")
var ErrExpired = errors.New("auto_receipt_expired")

const MaxCounter uint64 = 1<<53 - 1
const timeLayout = "2006-01-02T15:04:05.000000000Z"

type ControlRequest struct {
	PlanID     string `json:"planId"`
	ControlSeq uint64 `json:"controlSeq"`
	Confirm    string `json:"confirm"`
}
type ControlReceipt struct {
	Actor  string
	PlanID string
	Seq    uint64
	Digest string
}

func hex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
func ParseUTC(s string) (time.Time, error) {
	if len(s) != 30 {
		return time.Time{}, ErrInvalid
	}
	v, e := time.Parse(timeLayout, s)
	if e != nil || v.Year() < 1 || v.Year() > 9999 || v.Format(timeLayout) != s {
		return time.Time{}, ErrInvalid
	}
	return v, nil
}
func DecodeControl(b []byte) (ControlRequest, error) {
	var q ControlRequest
	if len(b) > 4096 || !utf8.Valid(b) || !jsonbound.ValidUnicodeEscapes(b) {
		return q, ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(b))
	tok, e := d.Token()
	if e != nil || tok != json.Delim('{') {
		return q, ErrInvalid
	}
	seen := map[string]bool{}
	for d.More() {
		k, e := d.Token()
		if e != nil {
			return ControlRequest{}, ErrInvalid
		}
		key, ok := k.(string)
		if !ok || seen[key] {
			return ControlRequest{}, ErrInvalid
		}
		seen[key] = true
		var raw json.RawMessage
		if d.Decode(&raw) != nil || bytes.Equal(raw, []byte("null")) {
			return ControlRequest{}, ErrInvalid
		}
		switch key {
		case "planId":
			e = json.Unmarshal(raw, &q.PlanID)
		case "controlSeq":
			e = json.Unmarshal(raw, &q.ControlSeq)
		case "confirm":
			e = json.Unmarshal(raw, &q.Confirm)
		default:
			return ControlRequest{}, ErrInvalid
		}
		if e != nil {
			return ControlRequest{}, ErrInvalid
		}
	}
	tok, e = d.Token()
	if e != nil || tok != json.Delim('}') || len(seen) != 3 {
		return ControlRequest{}, ErrInvalid
	}
	if _, e = d.Token(); e != io.EOF {
		return ControlRequest{}, ErrInvalid
	}
	if !validRequest(q) {
		return ControlRequest{}, ErrInvalid
	}
	return q, nil
}
func validRequest(q ControlRequest) bool {
	return hex(q.PlanID, 48) && q.Confirm == q.PlanID && q.ControlSeq > 0 && q.ControlSeq <= MaxCounter
}

// RecoverControl only models binding. It does not authenticate an actor or
// reconstruct operation/target digest relationships, which are a later slice.
func RecoverControl(actor string, q ControlRequest, high uint64, receipts []ControlReceipt) (ControlReceipt, error) {
	if actor == "" || !validRequest(q) || high > MaxCounter {
		return ControlReceipt{}, ErrInvalid
	}
	if q.ControlSeq > high {
		return ControlReceipt{}, ErrExpired
	}
	var found ControlReceipt
	seen := map[uint64]bool{}
	for _, r := range receipts {
		if r.Actor == "" || !hex(r.PlanID, 48) || !hex(r.Digest, 64) || r.Seq == 0 || r.Seq > high || seen[r.Seq] {
			return ControlReceipt{}, ErrInvalid
		}
		seen[r.Seq] = true
		if r.Seq == q.ControlSeq && r.Actor == actor && r.PlanID == q.PlanID {
			found = r
		}
	}
	if found.Actor == "" {
		return ControlReceipt{}, ErrExpired
	}
	return found, nil
}
func validTime(v time.Time) bool {
	return v.Year() >= 1 && v.Year() <= 9999 && v.Location() == time.UTC
}
func grantSpan(anchor, until time.Time, interval uint64) bool {
	return validTime(anchor) && validTime(until) && interval >= 300 && interval <= 86400 && until.After(anchor) && !until.After(anchor.Add(7*24*time.Hour))
}

// NextDue is the rearm/first-due grid calculation, not a scheduler tick.
// Both watermarks are strict lower bounds; time rollback is rejected.
func NextDue(anchor, now, consumed, until time.Time, interval uint64) (time.Time, error) {
	if !grantSpan(anchor, until, interval) || !validTime(now) || !validTime(consumed) || now.Before(anchor) {
		return time.Time{}, ErrInvalid
	}
	lower := now
	if consumed.After(lower) {
		lower = consumed
	}
	if !lower.Before(until) {
		return time.Time{}, ErrExpired
	}
	step := time.Duration(interval) * time.Second
	// lower is now bounded by the <=7-day interval; no large Duration conversion.
	n := int64(1)
	if !lower.Before(anchor) {
		n = int64(lower.Sub(anchor)/step) + 1
	}
	due := anchor.Add(time.Duration(n) * step)
	if !due.Before(until) {
		return time.Time{}, ErrExpired
	}
	return due, nil
}
func DueBudget(anchor, until time.Time, interval uint64) (uint64, error) {
	if !grantSpan(anchor, until, interval) {
		return 0, ErrInvalid
	}
	// Span is <=7 days, and strict due<until preserves the final nanosecond.
	return uint64((until.Sub(anchor) - time.Nanosecond) / (time.Duration(interval) * time.Second)), nil
}
