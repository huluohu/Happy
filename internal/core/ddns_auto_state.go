package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/autoddnsmodel"
	"happy.local/happy/internal/ddnscloudflare"
	"happy.local/happy/internal/jsonbound"
	"reflect"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const autoDNSSchema = 36
const autoHeaderSlotBytes = 4096
const autoPolicySlotBytes = 8192
const autoSummarySlotBytes = 4096
const autoControlSlotBytes = 4096

// Entirely private and inert. Never embedded in public State or Spec.
type privateAutoDNS struct {
	Format          int               `json:"format"`
	Header          json.RawMessage   `json:"header"`
	Policies        []json.RawMessage `json:"policies"`
	Runs            []json.RawMessage `json:"runs"`
	Fences          []json.RawMessage `json:"fences"`
	Summaries       []json.RawMessage `json:"summaries"`
	ControlReceipts []json.RawMessage `json:"controlReceipts"`
}
type autoDNSHeader struct {
	Version                 uint64 `json:"version"`
	LastCommittedControlSeq uint64 `json:"lastCommittedControlSeq"`
	LastObservedClock       string `json:"lastObservedClock"`
}
type autoDNSCounters struct {
	LastRunSeq         uint64 `json:"lastRunSeq"`
	LastPreparedSeq    uint64 `json:"lastPreparedSeq"`
	RunsTotal          uint64 `json:"runsTotal"`
	WritesTotal        uint64 `json:"writesTotal"`
	LastConsumedDueUTC string `json:"lastConsumedDueUTC"`
	LastObservedClock  string `json:"lastObservedClock"`
	RunBaseline        uint64 `json:"runBaseline"`
	WriteBaseline      uint64 `json:"writeBaseline"`
	RunBudget          uint64 `json:"runBudget"`
	WriteBudget        uint64 `json:"writeBudget"`
}
type autoDNSPolicy struct {
	ID              string                       `json:"id"`
	InstanceID      string                       `json:"instanceId"`
	Revision        uint64                       `json:"revision"`
	Name            string                       `json:"name"`
	Actor           string                       `json:"actor"`
	Service         string                       `json:"service"`
	Target          autoddnsmodel.TargetEvidence `json:"target"`
	Source          string                       `json:"source"`
	IntervalSeconds uint64                       `json:"intervalSeconds"`
	AnchorUTC       string                       `json:"anchorUTC"`
	Until           string                       `json:"until"`
	DesiredEnabled  bool                         `json:"desiredEnabled"`
	Condition       string                       `json:"condition"`
	Code            string                       `json:"code"`
	Grant           json.RawMessage              `json:"grant"`
	Counters        autoDNSCounters              `json:"counters"`
	StopEvidence    json.RawMessage              `json:"stopEvidence"`
}
type autoMetaWire struct {
	Format  int             `json:"format"`
	Kind    string          `json:"kind"`
	Record  json.RawMessage `json:"record"`
	Padding string          `json:"padding"`
}

func autoHex(s string, n int) bool {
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
func autoText(s string, n int) bool {
	if s == "" || len(s) > n || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
func autoNull(b []byte) bool { return len(b) == 0 || bytes.Equal(bytes.TrimSpace(b), []byte("null")) }
func autoExact(raw []byte, fields []string, out any) error {
	if !utf8.Valid(raw) || !jsonbound.ValidUnicodeEscapes(raw) {
		return fail("auto_state_invalid")
	}
	allowed := map[string]bool{}
	for _, f := range fields {
		allowed[f] = true
	}
	if strictObject(raw, allowed, out) != nil {
		return fail("auto_state_invalid")
	}
	var seen map[string]json.RawMessage
	if json.Unmarshal(raw, &seen) != nil || len(seen) != len(fields) {
		return fail("auto_state_invalid")
	}
	return nil
}
func autoEncodeMeta(kind string, record any, width int) (json.RawMessage, error) {
	raw, e := json.Marshal(record)
	if e != nil {
		return nil, e
	}
	w := autoMetaWire{1, kind, raw, ""}
	b, e := json.Marshal(w)
	if e != nil || len(b) > width {
		return nil, fail("auto_slot_capacity")
	}
	w.Padding = strings.Repeat(" ", width-len(b))
	b, e = json.Marshal(w)
	if e != nil || len(b) != width {
		return nil, fail("auto_slot_capacity")
	}
	return b, nil
}
func autoDecodeMeta(raw []byte, kind string, width int, out any) error {
	if len(raw) != width {
		return fail("auto_state_invalid")
	}
	var w autoMetaWire
	if autoExact(raw, []string{"format", "kind", "record", "padding"}, &w) != nil || w.Format != 1 || w.Kind != kind {
		return fail("auto_state_invalid")
	}
	for _, c := range w.Padding {
		if c != ' ' {
			return fail("auto_state_invalid")
		}
	}
	if json.Unmarshal(w.Record, out) != nil {
		return fail("auto_state_invalid")
	}
	canonical, e := autoEncodeMeta(kind, out, width)
	if e != nil || !bytes.Equal(canonical, raw) {
		return fail("auto_state_invalid")
	}
	return nil
}
func (a *privateAutoDNS) UnmarshalJSON(raw []byte) error {
	type plain privateAutoDNS
	var next plain
	if autoExact(raw, []string{"format", "header", "policies", "runs", "fences", "summaries", "controlReceipts"}, &next) != nil {
		return fail("auto_state_invalid")
	}
	candidate := privateAutoDNS(next)
	if _, e := decodeAutoDomain(&candidate); e != nil {
		return e
	}
	*a = candidate
	return nil
}

type autoDomainView struct {
	header                 autoDNSHeader
	policies               [8]*autoDNSPolicy
	runs                   [258]*autoddnsmodel.RunEvidence
	fences                 [128]*autoddnsmodel.FullFence
	known, unknown, active map[string]autoddnsmodel.RunEvidence
}

func validAutoPolicy(p *autoDNSPolicy) bool {
	if p == nil {
		return true
	}
	c := p.Counters
	if !autoHex(p.ID, 48) || !autoHex(p.InstanceID, 48) || p.Revision == 0 || p.Revision > autoddnsmodel.MaxCounter || !autoText(p.Name, 32) || !autoText(p.Actor, 128) || !autoText(p.Service, 128) || p.DesiredEnabled || !autoNull(p.Grant) || !autoNull(p.StopEvidence) {
		return false
	}
	for _, b := range []byte(p.Name) {
		if b < 32 || b > 126 {
			return false
		}
	}
	allowed := map[string]string{"needs_rearm": "auto_needs_rearm", "disabled": "auto_disabled", "blocked_unknown": "auto_provider_unknown"}
	if allowed[p.Condition] != p.Code || p.Code == "" {
		return false
	}
	target := p.Target
	if target.Provider != "cloudflare-v1" || !validCloudflareDNSCredentialRef(target.CredentialRef) || !autoHex(target.ConfigDigest, 64) || ddnscloudflare.ValidateRecord(ddnscloudflare.Record{ZoneID: target.ZoneID, RecordID: target.RecordID, Name: target.RecordName, Type: target.RecordType}) != nil {
		return false
	}
	source := "ipify-ipv4-v1"
	if target.RecordType == "AAAA" {
		source = "ipify-ipv6-v1"
	}
	if p.Source != source || p.IntervalSeconds < 300 || p.IntervalSeconds > 86400 {
		return false
	}
	anchor, e := autoddnsmodel.ParseUTC(p.AnchorUTC)
	if e != nil {
		return false
	}
	until, e := autoddnsmodel.ParseUTC(p.Until)
	if e != nil || !until.After(anchor) || until.After(anchor.Add(7*24*time.Hour)) {
		return false
	}
	due, e := autoddnsmodel.ParseUTC(c.LastConsumedDueUTC)
	if e != nil {
		return false
	}
	clock, e := autoddnsmodel.ParseUTC(c.LastObservedClock)
	if e != nil || due.After(clock) {
		return false
	}
	return c.RunBaseline == 0 && c.WriteBaseline == 0 && c.LastRunSeq == c.RunsTotal && c.RunsTotal <= autoddnsmodel.MaxCounter && c.WritesTotal <= c.RunsTotal && c.LastPreparedSeq <= c.LastRunSeq && c.RunBudget >= 1 && c.RunBudget <= 2016 && c.WriteBudget >= 1 && c.WriteBudget <= c.RunBudget && c.RunsTotal <= c.RunBudget && c.WritesTotal <= c.WriteBudget
}
func decodeAutoDomain(a *privateAutoDNS) (autoDomainView, error) {
	v := autoDomainView{known: map[string]autoddnsmodel.RunEvidence{}, unknown: map[string]autoddnsmodel.RunEvidence{}, active: map[string]autoddnsmodel.RunEvidence{}}
	bad := func() (autoDomainView, error) { return autoDomainView{}, fail("auto_state_invalid") }
	if a == nil || a.Format != 1 || len(a.Policies) != 8 || len(a.Runs) != 258 || len(a.Fences) != 128 || len(a.Summaries) != 8 || len(a.ControlReceipts) != 64 {
		return bad()
	}
	if autoDecodeMeta(a.Header, "header", 4096, &v.header) != nil || v.header.Version == 0 || v.header.Version > autoddnsmodel.MaxCounter || v.header.LastCommittedControlSeq != 0 {
		return bad()
	}
	globalClock, e := autoddnsmodel.ParseUTC(v.header.LastObservedClock)
	if e != nil {
		return bad()
	}
	index := map[string]int{}
	for i := range a.Policies {
		var p *autoDNSPolicy
		if autoDecodeMeta(a.Policies[i], "policy", 8192, &p) != nil || !validAutoPolicy(p) {
			return bad()
		}
		v.policies[i] = p
		if p != nil {
			if _, ok := index[p.ID]; ok {
				return bad()
			}
			index[p.ID] = i
			clock, _ := autoddnsmodel.ParseUTC(p.Counters.LastObservedClock)
			if clock.After(globalClock) {
				return bad()
			}
		}
		var nilRecord any
		if autoDecodeMeta(a.Summaries[i], "summary", 4096, &nilRecord) != nil || nilRecord != nil {
			return bad()
		}
	}
	for _, raw := range a.ControlReceipts {
		var record any
		if autoDecodeMeta(raw, "control", 4096, &record) != nil || record != nil {
			return bad()
		}
	}
	// Authoritative records live once: known in recent slots, running in active,
	// unknown entirely inside its permanent full fence. Prepared reservations duplicate active exactly.
	all := map[string]autoddnsmodel.RunEvidence{}
	seqs := map[string]bool{}
	recentCounts := [8]int{}
	activeCounts := [8]int{}
	add := func(r autoddnsmodel.RunEvidence) bool {
		idx, ok := index[r.PolicyID]
		if !ok {
			return false
		}
		p := v.policies[idx]
		if r.RunSeq > p.Counters.LastRunSeq {
			return false
		}
		key := fmt.Sprintf("%s:%d", r.PolicyID, r.RunSeq)
		if _, ok := all[r.ID]; ok || seqs[key] {
			return false
		}
		all[r.ID] = r
		seqs[key] = true
		return true
	}
	for i, raw := range a.Runs {
		r, e := autoddnsmodel.DecodeRunSlot(raw)
		if e != nil {
			return bad()
		}
		v.runs[i] = r
		if r == nil {
			continue
		}
		if !add(*r) {
			return bad()
		}
		idx := index[r.PolicyID]
		if i < 256 {
			if i/32 != idx || r.Phase != "terminal" || r.Status == "unknown" {
				return bad()
			}
			v.known[r.ID] = *r
			recentCounts[idx]++
		} else {
			if r.Phase == "terminal" || r.Status != "running" {
				return bad()
			}
			v.active[r.ID] = *r
			activeCounts[idx]++
		}
	}
	targets := map[string]bool{}
	reserved := map[string]bool{}
	for i, raw := range a.Fences {
		f, e := autoddnsmodel.DecodeFenceSlot(raw)
		if e != nil {
			return bad()
		}
		v.fences[i] = f
		if f == nil {
			continue
		}
		key := f.Run.Target.ZoneID + ":" + f.Run.Target.RecordID
		if targets[key] {
			return bad()
		}
		targets[key] = true
		if f.State == "reserved" {
			r, ok := v.active[f.Run.ID]
			if !ok || r.Phase != "patch_prepared" || reserved[r.ID] || !reflect.DeepEqual(r, f.Run) {
				return bad()
			}
			reserved[r.ID] = true
		} else {
			if !add(f.Run) {
				return bad()
			}
			v.unknown[f.Run.ID] = f.Run
		}
	}
	activeTargets := map[string]bool{}
	for id, r := range v.active {
		if (r.Phase == "patch_prepared") != reserved[id] {
			return bad()
		}
		key := r.Target.ZoneID + ":" + r.Target.RecordID
		if activeTargets[key] || (r.Phase != "patch_prepared" && targets[key]) {
			return bad()
		}
		activeTargets[key] = true
	}
	counts, writes, maxSeq, maxPrepared := [8]uint64{}, [8]uint64{}, [8]uint64{}, [8]uint64{}
	for _, r := range all {
		idx := index[r.PolicyID]
		p := v.policies[idx]
		counts[idx]++
		if r.RunSeq > maxSeq[idx] {
			maxSeq[idx] = r.RunSeq
		}
		if r.IntentDigest != nil {
			writes[idx]++
			if r.RunSeq > maxPrepared[idx] {
				maxPrepared[idx] = r.RunSeq
			}
		}
		due, _ := autoddnsmodel.ParseUTC(r.DueAt)
		last, _ := autoddnsmodel.ParseUTC(p.Counters.LastConsumedDueUTC)
		if due.After(last) {
			return bad()
		}
		clock, _ := autoddnsmodel.ParseUTC(p.Counters.LastObservedClock)
		times := []string{r.StartedAt}
		if r.Observation != nil {
			times = append(times, r.Observation.ObservedAt)
		}
		if r.PatchPreparedAt != nil {
			times = append(times, *r.PatchPreparedAt)
		}
		if r.FinishedAt != nil {
			times = append(times, *r.FinishedAt)
		}
		for _, value := range times {
			at, err := autoddnsmodel.ParseUTC(value)
			if err != nil || at.After(clock) {
				return bad()
			}
		}
		// Historical instances remain self-contained; current instance must match exact scope.
		if r.InstanceID == p.InstanceID && (r.Revision != p.Revision || r.Actor != p.Actor || r.Service != p.Service || !reflect.DeepEqual(r.Target, p.Target)) {
			return bad()
		}
	}
	for i, p := range v.policies {
		if p == nil {
			continue
		}
		c := p.Counters
		if recentCounts[i]+activeCounts[i] > 32 || counts[i] != c.RunsTotal || writes[i] != c.WritesTotal || maxSeq[i] != c.LastRunSeq || maxPrepared[i] != c.LastPreparedSeq {
			return bad()
		}
	}
	return v, nil
}
func validateAutoDNSState(s diskState) error {
	if s.AutoDNS == nil {
		if s.Schema == autoDNSSchema {
			return fail("auto_state_invalid")
		}
		return nil
	}
	if s.Schema != autoDNSSchema || s.Identity == nil {
		return fail("auto_state_invalid")
	}
	v, e := decodeAutoDomain(s.AutoDNS)
	if e != nil {
		return e
	}
	// Existing manual unresolved targets cannot be admitted into this private
	// snapshot's active/fence domain. This does not wire the future reverse
	// manual-admission hook or authorize an automatic worker.
	targets := map[string]bool{}
	for _, r := range v.active {
		targets[r.Target.ZoneID+":"+r.Target.RecordID] = true
	}
	for _, f := range v.fences {
		if f != nil {
			targets[f.Run.Target.ZoneID+":"+f.Run.Target.RecordID] = true
		}
	}
	for _, j := range s.Jobs {
		if j.CloudflareDNS != nil && (j.Status == "running" || j.Status == "unknown") && targets[j.CloudflareDNS.ZoneID+":"+j.CloudflareDNS.RecordID] {
			return fail("auto_state_invalid")
		}
	}
	return nil
}
