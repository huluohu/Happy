package autoddnsmodel

import "time"

// Accounting is a pure serial transaction candidate, not a grant, store or
// scheduler. It models one stable slot. Callers must serialize/revalidate
// transactions; returned values confer no I/O permission. Renew/replace and
// multi-slot aggregation are intentionally not modeled by this first slice.
type Accounting struct {
	RunSeq, Runs, Writes, RunBudget, WriteBudget uint64
	LastPreparedSeq                              uint64
	LastDue, LastClock                           time.Time
	Fences                                       []Fence
}

// Fence models the immutable binding index, not the full durable run evidence.
// No product codec may persist this abbreviated index as a substitute for it.
type Fence struct {
	Target, RunID, Actor, IntentDigest string
	RunSeq                             uint64
	State                              string
}

func validFence(f Fence) bool {
	return hex(f.Target, 64) && hex(f.RunID, 48) && f.Actor != "" && hex(f.IntentDigest, 64) && f.RunSeq > 0 && f.RunSeq <= MaxCounter && (f.State == "reserved" || f.State == "unknown")
}
func (a Accounting) valid() bool {
	if a.Runs != a.RunSeq || (a.Writes == 0) != (a.LastPreparedSeq == 0) || a.Writes > a.LastPreparedSeq || a.RunBudget < 1 || a.RunBudget > 2016 || a.WriteBudget < 1 || a.WriteBudget > a.RunBudget || a.Runs > a.RunBudget || a.Writes > a.WriteBudget || a.Writes > a.Runs || a.RunSeq > MaxCounter || a.LastPreparedSeq > a.RunSeq || !validTime(a.LastDue) || !validTime(a.LastClock) || a.LastDue.After(a.LastClock) || len(a.Fences) > 128 || uint64(len(a.Fences)) > a.Writes {
		return false
	}
	targets, ids, seqs := map[string]bool{}, map[string]bool{}, map[uint64]bool{}
	active := 0
	for _, f := range a.Fences {
		if !validFence(f) || f.RunSeq > a.LastPreparedSeq || targets[f.Target] || ids[f.RunID] || seqs[f.RunSeq] {
			return false
		}
		targets[f.Target] = true
		ids[f.RunID] = true
		seqs[f.RunSeq] = true
		if f.State == "reserved" {
			active++
		}
	}
	// Retained prepared runs and the last-prepared watermark are a union.
	// A settled latest run still consumed a write even when its fence is gone.
	minimumWrites := uint64(len(seqs))
	if a.LastPreparedSeq != 0 && !seqs[a.LastPreparedSeq] {
		minimumWrites++
	}
	return active <= 2 && a.Writes >= minimumWrites
}
func cloneAccounting(a Accounting) Accounting { a.Fences = append([]Fence(nil), a.Fences...); return a }
func NewAccounting(runBudget, writeBudget uint64, clock time.Time) (Accounting, error) {
	a := Accounting{RunBudget: runBudget, WriteBudget: writeBudget, LastDue: clock, LastClock: clock}
	if !a.valid() {
		return Accounting{}, ErrInvalid
	}
	return a, nil
}

// ReserveDue assumes the separate grid/window check has selected due. It only
// enforces consumption, time monotonicity and budget; it does not schedule work.
func (a Accounting) ReserveDue(due, now time.Time) (Accounting, error) {
	if !a.valid() || !validTime(due) || !validTime(now) || !due.After(a.LastDue) || due.After(now) || now.Before(a.LastClock) || a.RunSeq == MaxCounter || a.Runs == a.RunBudget {
		return Accounting{}, ErrInvalid
	}
	a = cloneAccounting(a)
	a.RunSeq++
	a.Runs++
	a.LastDue = due
	a.LastClock = now
	return a, nil
}
func (a Accounting) ReserveFence(f Fence) (Accounting, error) {
	if !a.valid() || !validFence(f) || f.State != "reserved" || f.RunSeq != a.RunSeq || f.RunSeq <= a.LastPreparedSeq || a.Writes == a.WriteBudget || len(a.Fences) == 128 {
		return Accounting{}, ErrInvalid
	}
	active := 0
	for _, old := range a.Fences {
		if old.Target == f.Target || old.RunID == f.RunID {
			return Accounting{}, ErrInvalid
		}
		if old.State == "reserved" {
			active++
		}
	}
	if active >= 2 {
		return Accounting{}, ErrInvalid
	}
	a = cloneAccounting(a)
	a.Fences = append(a.Fences, f)
	a.Writes++
	a.LastPreparedSeq = f.RunSeq
	return a, nil
}
func (a Accounting) MarkUnknown(runID string) (Accounting, error) {
	if !a.valid() {
		return Accounting{}, ErrInvalid
	}
	a = cloneAccounting(a)
	for i, f := range a.Fences {
		if f.RunID == runID {
			a.Fences[i].State = "unknown"
			return a, nil
		}
	}
	return Accounting{}, ErrInvalid
}

// Verified is a trusted-input model transition, not proof of a network result.
// Unknown can never be released, even when the caller says the current IP agrees.
func (a Accounting) Verified(runID string) (Accounting, error) {
	if !a.valid() {
		return Accounting{}, ErrInvalid
	}
	a = cloneAccounting(a)
	for i, f := range a.Fences {
		if f.RunID == runID {
			if f.State != "reserved" {
				return Accounting{}, ErrInvalid
			}
			a.Fences = append(a.Fences[:i], a.Fences[i+1:]...)
			return a, nil
		}
	}
	return Accounting{}, ErrInvalid
}

// Recover fences all durable patch reservations, without manufacturing RAM
// pre-send proof. This pure transformation does not read or write a store.
func (a Accounting) Recover() (Accounting, error) {
	if !a.valid() {
		return Accounting{}, ErrInvalid
	}
	a = cloneAccounting(a)
	for i := range a.Fences {
		a.Fences[i].State = "unknown"
	}
	return a, nil
}
