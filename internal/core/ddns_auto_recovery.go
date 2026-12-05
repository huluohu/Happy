package core

import (
	"encoding/json"
	"happy.local/happy/internal/autoddnsmodel"
	"time"
)

// Private inert recovery. Production supplies the existing fileStateWriter while
// still holding the state-file lock, before constructing a Gateway. It never
// creates a grant, worker, provider client, listener or retry authority.
func recoverAutoDNSForOpen(s diskState, now time.Time, writer stateWriter) (diskState, error) {
	if e := validateAutoDNSState(s); e != nil {
		return s, e
	}
	if s.AutoDNS == nil {
		return s, nil
	}
	old, e := decodeAutoDomain(s.AutoDNS)
	if e != nil {
		return s, e
	}
	if len(old.active) == 0 {
		return s, nil
	}
	if writer == nil || old.header.Version == autoddnsmodel.MaxCounter {
		return s, fail("auto_recovery_invalid")
	}
	stamp := now.UTC().Format("2006-01-02T15:04:05.000000000Z")
	at, e := autoddnsmodel.ParseUTC(stamp)
	if e != nil {
		return s, fail("auto_recovery_invalid")
	}
	candidate, e := cloneAutoStateChecked(s)
	if e != nil {
		return s, e
	}
	a := candidate.AutoDNS
	affected := [8]bool{}
	occupied := [256]bool{}
	for i := range occupied {
		occupied[i] = old.runs[i] != nil
	}
	unknownTargets := map[string]bool{}
	for _, f := range old.fences {
		if f != nil && f.State == "unknown" {
			unknownTargets[f.Run.Target.ZoneID+":"+f.Run.Target.RecordID] = true
		}
	}
	persistedClock, _ := autoddnsmodel.ParseUTC(old.header.LastObservedClock)
	clockRollback := at.Before(persistedClock)
	for slot := 256; slot < 258; slot++ {
		r := old.runs[slot]
		if r == nil {
			continue
		}
		policyIndex := -1
		for i, p := range old.policies {
			if p != nil && p.ID == r.PolicyID {
				policyIndex = i
				break
			}
		}
		if policyIndex < 0 {
			return s, fail("auto_recovery_invalid")
		}
		evidence := autoddnsmodel.Evidence{Run: *r}
		fenceIndex := -1
		if r.Phase == "patch_prepared" {
			for i, f := range old.fences {
				if f != nil && f.State == "reserved" && f.Run.ID == r.ID {
					fenceIndex = i
					evidence.Fence = f
					break
				}
			}
			if fenceIndex < 0 {
				return s, fail("auto_recovery_invalid")
			}
		}
		// Preserve the actual sampled time for rollback classification. Do not first
		// raise it to a persisted highwater and erase the reason for cancellation.
		recovered, e := autoddnsmodel.RecoverEvidence(evidence, stamp)
		if e != nil {
			return s, e
		}
		// A clock may be later than this run's phases yet earlier than another
		// persisted safe observation. Keep the actual finish timestamp, but do
		// not erase that global rollback classification.
		if clockRollback {
			recovered.Run.Code = "clock_rollback"
			if recovered.Fence != nil {
				recovered.Fence.Run = recovered.Run
			}
		}
		if recovered.Run.Status == "unknown" {
			if fenceIndex < 0 || recovered.Fence == nil {
				return s, fail("auto_recovery_invalid")
			}
			a.Fences[fenceIndex], e = autoddnsmodel.EncodeFenceSlot(recovered.Fence)
			if e != nil {
				return s, e
			}
			unknownTargets[r.Target.ZoneID+":"+r.Target.RecordID] = true
		} else {
			recent := -1
			for i := policyIndex * 32; i < (policyIndex+1)*32; i++ {
				if !occupied[i] {
					recent = i
					break
				}
			}
			if recent < 0 {
				return s, fail("auto_recovery_capacity")
			}
			a.Runs[recent], e = autoddnsmodel.EncodeRunSlot(&recovered.Run)
			if e != nil {
				return s, e
			}
			occupied[recent] = true
		}
		a.Runs[slot], e = autoddnsmodel.EncodeRunSlot(nil)
		if e != nil {
			return s, e
		}
		affected[policyIndex] = true
	}
	for i, changed := range affected {
		if !changed {
			continue
		}
		p := *old.policies[i]
		previous, _ := autoddnsmodel.ParseUTC(p.Counters.LastObservedClock)
		if at.After(previous) {
			p.Counters.LastObservedClock = stamp
		}
		if p.Condition != "disabled" {
			p.Condition = "needs_rearm"
			p.Code = "auto_needs_rearm"
			if unknownTargets[p.Target.ZoneID+":"+p.Target.RecordID] {
				p.Condition = "blocked_unknown"
				p.Code = "auto_provider_unknown"
			}
		}
		a.Policies[i], e = autoEncodeMeta("policy", p, 8192)
		if e != nil {
			return s, e
		}
	}
	header := old.header
	header.Version++
	previous, _ := autoddnsmodel.ParseUTC(header.LastObservedClock)
	if at.After(previous) {
		header.LastObservedClock = stamp
	}
	a.Header, e = autoEncodeMeta("header", header, 4096)
	if e != nil {
		return s, e
	}
	next, e := decodeAutoDomain(a)
	if e != nil {
		return s, e
	}
	if e = validateAutoTransition(old, next); e != nil {
		return s, e
	}
	if e = validateAutoDNSState(candidate); e != nil {
		return s, e
	}
	before, e := json.Marshal(s)
	if e != nil {
		return s, e
	}
	after, e := json.Marshal(candidate)
	if e != nil {
		return s, e
	}
	if len(after) != len(before) || !autoSameOuter(s, candidate) {
		return s, fail("auto_outer_changed")
	}
	if e = stateCapacity(candidate); e != nil {
		return s, e
	}
	if e = writer.Save(candidate); e != nil {
		return s, fail("outcome_unknown")
	}
	return candidate, nil
}
