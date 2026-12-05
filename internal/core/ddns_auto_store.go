package core

import (
	"bytes"
	"encoding/json"
	"happy.local/happy/internal/autoddnsmodel"
	"reflect"
)

// No public serialization: ACK uncertainty does not invent a DNS outcome.
type autoDNSCommitUncertainty struct{ old, candidate *privateAutoDNS }

func cloneAutoStateChecked(s diskState) (diskState, error) {
	raw, e := json.Marshal(s)
	if e != nil {
		return diskState{}, e
	}
	var out diskState
	if e = json.Unmarshal(raw, &out); e != nil {
		return diskState{}, e
	}
	again, e := json.Marshal(out)
	if e != nil || !bytes.Equal(raw, again) {
		return diskState{}, fail("auto_clone_invalid")
	}
	return out, nil
}
func autoSameOuter(a, b diskState) bool {
	x, e := json.Marshal(a)
	if e != nil {
		return false
	}
	y, e := json.Marshal(b)
	if e != nil {
		return false
	}
	var m, n map[string]json.RawMessage
	if json.Unmarshal(x, &m) != nil || json.Unmarshal(y, &n) != nil {
		return false
	}
	delete(m, "autoDNS")
	delete(n, "autoDNS")
	return reflect.DeepEqual(m, n)
}
func autoStableRun(a, b autoddnsmodel.RunEvidence) bool {
	// An admitted run cannot rewrite the original tuple or previously recorded evidence.
	if a.ID != b.ID || a.PolicyID != b.PolicyID || a.InstanceID != b.InstanceID || a.Revision != b.Revision || a.RunSeq != b.RunSeq || a.Actor != b.Actor || a.Service != b.Service || a.ConfigVersion != b.ConfigVersion || a.DueAt != b.DueAt || a.StartedAt != b.StartedAt || !reflect.DeepEqual(a.Target, b.Target) {
		return false
	}
	if a.Observation != nil && !reflect.DeepEqual(a.Observation, b.Observation) || a.Before != nil && !reflect.DeepEqual(a.Before, b.Before) || a.After != nil && !reflect.DeepEqual(a.After, b.After) || a.IntentDigest != nil && !reflect.DeepEqual(a.IntentDigest, b.IntentDigest) || a.PatchPreparedAt != nil && !reflect.DeepEqual(a.PatchPreparedAt, b.PatchPreparedAt) {
		return false
	}
	rank := map[string]int{"reserved": 0, "observing": 1, "patch_prepared": 2, "terminal": 3}
	if rank[b.Phase] < rank[a.Phase] {
		return false
	}
	// A terminal PATCH outcome requires its own earlier durable prepared image.
	if b.Phase == "terminal" && b.IntentDigest != nil && a.Phase != "patch_prepared" {
		return false
	}
	if a.Phase == "patch_prepared" && b.Status == "cancelled" {
		return false
	}
	return true
}
func validateAutoTransition(old, next autoDomainView) error {
	if old.header.Version == autoddnsmodel.MaxCounter || next.header.Version != old.header.Version+1 {
		return fail("auto_transition_invalid")
	}
	a, _ := autoddnsmodel.ParseUTC(old.header.LastObservedClock)
	b, _ := autoddnsmodel.ParseUTC(next.header.LastObservedClock)
	if b.Before(a) {
		return fail("auto_transition_invalid")
	}
	for id, r := range old.known {
		n, ok := next.known[id]
		if !ok || !reflect.DeepEqual(r, n) {
			return fail("auto_history_changed")
		}
	}
	for id, r := range old.unknown {
		n, ok := next.unknown[id]
		if !ok || !reflect.DeepEqual(r, n) {
			return fail("auto_history_changed")
		}
	}
	for id, r := range old.active {
		n, ok := next.active[id]
		if !ok {
			n, ok = next.known[id]
		}
		if !ok {
			n, ok = next.unknown[id]
		}
		if !ok || !autoStableRun(r, n) {
			return fail("auto_transition_invalid")
		}
	}
	// Installation may read an existing valid snapshot; later transactions cannot
	// fabricate completed history or start after the durable reservation boundary.
	for id := range next.known {
		if _, known := old.known[id]; !known {
			if _, active := old.active[id]; !active {
				return fail("auto_transition_invalid")
			}
		}
	}
	for id := range next.unknown {
		if _, unknown := old.unknown[id]; !unknown {
			if _, active := old.active[id]; !active {
				return fail("auto_transition_invalid")
			}
		}
	}
	for id, r := range next.active {
		if _, active := old.active[id]; !active && r.Phase != "reserved" {
			return fail("auto_transition_invalid")
		}
	}
	for i, p := range old.policies {
		if p == nil {
			continue
		}
		q := next.policies[i]
		if q == nil {
			return fail("auto_history_changed")
		}
		pc, qc := *p, *q
		pc.Counters = autoDNSCounters{}
		qc.Counters = autoDNSCounters{}
		pc.Condition = ""
		qc.Condition = ""
		pc.Code = ""
		qc.Code = ""
		if !reflect.DeepEqual(pc, qc) {
			return fail("auto_transition_invalid")
		}
		x, y := p.Counters, q.Counters
		if y.LastRunSeq < x.LastRunSeq || y.LastPreparedSeq < x.LastPreparedSeq || y.RunsTotal < x.RunsTotal || y.WritesTotal < x.WritesTotal || y.RunBudget != x.RunBudget || y.WriteBudget != x.WriteBudget {
			return fail("auto_transition_invalid")
		}
		tx, _ := autoddnsmodel.ParseUTC(x.LastObservedClock)
		ty, _ := autoddnsmodel.ParseUTC(y.LastObservedClock)
		dx, _ := autoddnsmodel.ParseUTC(x.LastConsumedDueUTC)
		dy, _ := autoddnsmodel.ParseUTC(y.LastConsumedDueUTC)
		if ty.Before(tx) || dy.Before(dx) {
			return fail("auto_transition_invalid")
		}
	}
	return nil
}

// Caller holds g.mu. Only private tests/next reviewed controller can call this;
// it is not an owner/grant issuance API, and does not schedule network work.
func (g *Gateway) commitAutoReplacementLocked(a *privateAutoDNS) (*autoDNSCommitUncertainty, error) {
	if g.closed || g.state.WriteBlocked || g.state.Identity == nil || a == nil {
		return nil, fail("auto_commit_unavailable")
	}
	current, e := cloneAutoStateChecked(g.state)
	if e != nil {
		return nil, e
	}
	raw, e := json.Marshal(a)
	if e != nil {
		return nil, e
	}
	var copyAuto privateAutoDNS
	if e = json.Unmarshal(raw, &copyAuto); e != nil {
		return nil, e
	}
	nextView, e := decodeAutoDomain(&copyAuto)
	if e != nil {
		return nil, e
	}
	// current is already a checked deep copy of g.state. The outer value is
	// read-only below; only this scalar schema and the independently decoded
	// AutoDNS pointer are replaced. Do not repeat the entire private envelope
	// roundtrip, and do not mutate shared nested outer fields here.
	candidate := current
	candidate.AutoDNS = &copyAuto
	installing := current.AutoDNS == nil
	if installing {
		if current.Schema != 35 || nextView.header.Version != 1 {
			return nil, fail("auto_transition_invalid")
		}
		candidate.Schema = 36
	} else {
		oldView, e := decodeAutoDomain(current.AutoDNS)
		if e != nil {
			return nil, e
		}
		if e = validateAutoTransition(oldView, nextView); e != nil {
			return nil, e
		}
	}
	if e = validateAutoDNSState(candidate); e != nil {
		return nil, e
	}
	if e = stateCapacity(candidate); e != nil {
		return nil, e
	}
	before, e := json.Marshal(current)
	if e != nil {
		return nil, e
	}
	after, e := json.Marshal(candidate)
	if e != nil {
		return nil, e
	}
	if !installing && (!autoSameOuter(current, candidate) || len(after) > len(before)) {
		return nil, fail("auto_outer_changed")
	}
	if e = g.writer.Save(candidate); e != nil {
		g.state.WriteBlocked = true
		return &autoDNSCommitUncertainty{old: current.AutoDNS, candidate: candidate.AutoDNS}, fail("outcome_unknown")
	}
	g.state = candidate
	return nil, nil
}
