package core

import (
	"bytes"
	"encoding/json"
	"happy.local/happy/internal/autoddnsmodel"
	"os"
	"strings"
	"testing"
	"time"
)

func autoPStr(s string) *string { return &s }
func autoPopulated(t *testing.T, g *Gateway, prepared bool) (*privateAutoDNS, autoDNSPolicy, autoddnsmodel.RunEvidence, autoddnsmodel.RunEvidence) {
	t.Helper()
	p, e := g.AuthenticateIdentity("auto-owner", localSyntheticPassword, "storage-populated")
	if e != nil {
		t.Fatal(e)
	}
	a := autoFixtureDomain(t)
	base, _ := autoddnsmodel.ParseUTC(autoFixtureClock)
	stamp := func(v time.Time) string { return v.UTC().Format("2006-01-02T15:04:05.000000000Z") }
	target := autoddnsmodel.TargetEvidence{Provider: "cloudflare-v1", CredentialRef: "home", ZoneID: strings.Repeat("a", 32), RecordID: strings.Repeat("b", 32), RecordName: "home.example", RecordType: "A", ConfigDigest: strings.Repeat("c", 64)}
	policy := autoDNSPolicy{ID: strings.Repeat("1", 48), InstanceID: strings.Repeat("2", 48), Revision: 1, Name: "Owned policy", Actor: p.Actor, Service: "owned-auto", Target: target, Source: "ipify-ipv4-v1", IntervalSeconds: 300, AnchorUTC: autoFixtureClock, Until: stamp(base.Add(24 * time.Hour)), Condition: "needs_rearm", Code: "auto_needs_rearm", Counters: autoDNSCounters{LastRunSeq: 2, LastPreparedSeq: 2, RunsTotal: 2, WritesTotal: 2, LastConsumedDueUTC: stamp(base.Add(600 * time.Second)), LastObservedClock: stamp(base.Add(600*time.Second + 4*time.Nanosecond)), RunBudget: 10, WriteBudget: 10}}
	mk := func(n uint64) autoddnsmodel.RunEvidence {
		due := base.Add(time.Duration(n) * 300 * time.Second)
		r := autoddnsmodel.RunEvidence{ID: strings.Repeat(string(rune('3'+n)), 48), PolicyID: policy.ID, InstanceID: policy.InstanceID, Revision: 1, RunSeq: n, Actor: p.Actor, Service: policy.Service, ConfigVersion: 1, DueAt: stamp(due), StartedAt: stamp(due.Add(time.Nanosecond)), FinishedAt: autoPStr(stamp(due.Add(4 * time.Nanosecond))), PatchPreparedAt: autoPStr(stamp(due.Add(3 * time.Nanosecond))), Phase: "terminal", Status: "unknown", Code: "auto_provider_unknown", Target: target, Observation: &autoddnsmodel.ObservationEvidence{Source: policy.Source, Family: "ipv4", Address: "8.8.8.8", ObservedAt: stamp(due.Add(2 * time.Nanosecond))}, Before: autoPStr("1.1.1.1"), After: autoPStr("8.8.8.8")}
		return r
	}
	known := mk(1)
	known.InstanceID = strings.Repeat("f", 48)
	known.Service = "old-owned-auto"
	known.Target.RecordID = strings.Repeat("d", 32)
	known.Status = "succeeded"
	known.Code = "auto_verified"
	d, e := autoddnsmodel.IntentDigestFor(known)
	if e != nil {
		t.Fatal(e)
	}
	known.IntentDigest = autoPStr(d)
	current := mk(2)
	if prepared {
		current.Phase = "patch_prepared"
		current.Status = "running"
		current.Code = "auto_patch_prepared"
		current.FinishedAt = nil
	}
	d, e = autoddnsmodel.IntentDigestFor(current)
	if e != nil {
		t.Fatal(e)
	}
	current.IntentDigest = autoPStr(d)
	a.Runs[0], e = autoddnsmodel.EncodeRunSlot(&known)
	if e != nil {
		t.Fatal(e)
	}
	state := "unknown"
	if prepared {
		state = "reserved"
		a.Runs[256], e = autoddnsmodel.EncodeRunSlot(&current)
		if e != nil {
			t.Fatal(e)
		}
	}
	a.Fences[0], e = autoddnsmodel.EncodeFenceSlot(&autoddnsmodel.FullFence{State: state, Run: current})
	if e != nil {
		t.Fatal(e)
	}
	a.Policies[0] = autoFixtureMeta(t, "policy", policy, 8192)
	a.Header = autoFixtureMeta(t, "header", autoDNSHeader{1, 0, policy.Counters.LastObservedClock}, 4096)
	return a, policy, known, current
}
func autoCopySlots(a *privateAutoDNS) *privateAutoDNS {
	b := *a
	b.Policies = append([]json.RawMessage(nil), a.Policies...)
	b.Runs = append([]json.RawMessage(nil), a.Runs...)
	b.Fences = append([]json.RawMessage(nil), a.Fences...)
	b.Summaries = append([]json.RawMessage(nil), a.Summaries...)
	b.ControlReceipts = append([]json.RawMessage(nil), a.ControlReceipts...)
	return &b
}
func autoTerminalCandidate(t *testing.T, a *privateAutoDNS, p autoDNSPolicy, r autoddnsmodel.RunEvidence) *privateAutoDNS {
	t.Helper()
	b := autoCopySlots(a)
	r.Phase = "terminal"
	r.Status = "succeeded"
	r.Code = "auto_verified"
	r.FinishedAt = autoPStr(p.Counters.LastObservedClock)
	var e error
	b.Runs[1], e = autoddnsmodel.EncodeRunSlot(&r)
	if e != nil {
		t.Fatal(e)
	}
	b.Runs[256], _ = autoddnsmodel.EncodeRunSlot(nil)
	b.Fences[0], _ = autoddnsmodel.EncodeFenceSlot(nil)
	b.Header = autoFixtureMeta(t, "header", autoDNSHeader{2, 0, p.Counters.LastObservedClock}, 4096)
	return b
}
func TestAutoDNSPopulatedActualStorePhaseAndOuterCapacity(t *testing.T) {
	g, path := autoFormalGateway(t)
	a, p, known, prepared := autoPopulated(t, g, true)
	if _, e := g.commitAutoReplacementLocked(a); e != nil {
		t.Fatal("fullprepared install", e)
	}
	before, e := cloneAutoStateChecked(g.state)
	if e != nil {
		t.Fatal(e)
	}
	rawBefore, _ := json.Marshal(before)
	next := autoTerminalCandidate(t, a, p, prepared)
	if _, e := g.commitAutoReplacementLocked(next); e != nil {
		t.Fatal("actualterminal commit", e)
	}
	got, e := load(path)
	if e != nil {
		t.Fatal(e)
	}
	rawAfter, _ := json.Marshal(got)
	if len(rawAfter) != len(rawBefore) || !autoSameOuter(before, got) {
		t.Fatal("actualidentity envelope changed outside fixedauto domain", len(rawBefore), len(rawAfter))
	}
	v, e := decodeAutoDomain(got.AutoDNS)
	if e != nil || len(v.known) != 2 || len(v.active) != 0 || len(v.unknown) != 0 {
		t.Fatal("terminal evidence not preserved", e)
	}
	b1, _ := json.Marshal(v.known[known.ID])
	b2, _ := json.Marshal(known)
	if !bytes.Equal(b1, b2) {
		t.Fatal("older known mutated")
	}
	// Caller replacement slots must never alias the published private state.
	publishedHeader := append([]byte(nil), g.state.AutoDNS.Header...)
	next.Header[0] ^= 1
	if !bytes.Equal(publishedHeader, g.state.AutoDNS.Header) {
		t.Fatal("replacement aliases published state")
	}
	t.Logf("ACTUAL_POPULATED_DISK_BYTES=%d", len(rawAfter))
	for _, raw := range got.AutoDNS.Runs {
		if len(raw) != 4096 {
			t.Fatal("realstate changed RunSlot width")
		}
	}
}
func TestAutoDNSPopulatedStrictFeatureAndNullBoundaries(t *testing.T) {
	g, _ := autoFormalGateway(t)
	a, p, _, _ := autoPopulated(t, g, false)
	s := g.state
	s.Schema = 36
	s.AutoDNS = a
	if e := validateAutoDNSState(s); e != nil {
		t.Fatal("validunknown state rejected", e)
	}
	for _, kind := range []string{"grant", "stop", "summary", "control", "seq", "pair", "duplicateRun"} {
		t.Run(kind, func(t *testing.T) {
			b := autoCopySlots(a)
			q := p
			switch kind {
			case "grant":
				q.Grant = json.RawMessage(`{}`)
				b.Policies[0] = autoFixtureMeta(t, "policy", q, 8192)
			case "stop":
				q.StopEvidence = json.RawMessage(`{}`)
				b.Policies[0] = autoFixtureMeta(t, "policy", q, 8192)
			case "summary":
				b.Summaries[0] = autoFixtureMeta(t, "summary", map[string]int{"x": 1}, 4096)
			case "control":
				b.ControlReceipts[0] = autoFixtureMeta(t, "control", map[string]int{"x": 1}, 4096)
			case "seq":
				b.Header = autoFixtureMeta(t, "header", autoDNSHeader{1, 1, p.Counters.LastObservedClock}, 4096)
			case "pair":
				b.Fences[0], _ = autoddnsmodel.EncodeFenceSlot(nil)
			case "duplicateRun":
				b.Runs[1] = b.Runs[0]
			}
			bad := s
			bad.AutoDNS = b
			if validateAutoDNSState(bad) == nil {
				t.Fatal("invalidprivate relationship accepted")
			}
		})
	}
	for _, tc := range []struct {
		schema int
		domain *privateAutoDNS
	}{{35, a}, {36, nil}} {
		bad := s
		bad.Schema = tc.schema
		bad.AutoDNS = tc.domain
		raw, _ := json.Marshal(bad)
		var out diskState
		if json.Unmarshal(raw, &out) == nil {
			t.Fatal("feature relationship accepted")
		}
	}
	raw, _ := json.Marshal(s)
	for _, bad := range [][]byte{bytes.Replace(raw, []byte(`"autoDNS":{`), []byte(`"autoDNS":null,"autoDNS":{`), 1), bytes.Replace(raw, []byte(`"autoDNS":{`), []byte(`"autoDDNS":{`), 1)} {
		var out diskState
		if json.Unmarshal(bad, &out) == nil {
			t.Fatal("duplicate/alias private domain accepted")
		}
	}
}

type autoCountWriter struct {
	base  stateWriter
	calls int
}

func (w *autoCountWriter) Save(s diskState) error { w.calls++; return w.base.Save(s) }
func TestAutoDNSPopulatedKnownUnknownHistoryCannotBeRewritten(t *testing.T) {
	g, _ := autoFormalGateway(t)
	a, p, known, unknown := autoPopulated(t, g, false)
	if _, e := g.commitAutoReplacementLocked(a); e != nil {
		t.Fatal(e)
	}
	spy := &autoCountWriter{base: g.writer}
	g.writer = spy
	for _, kind := range []string{"known", "unknown"} {
		b := autoCopySlots(a)
		b.Header = autoFixtureMeta(t, "header", autoDNSHeader{2, 0, p.Counters.LastObservedClock}, 4096)
		if kind == "known" {
			r := known
			r.Actor = "rewritten-history"
			d, _ := autoddnsmodel.IntentDigestFor(r)
			r.IntentDigest = &d
			b.Runs[0], _ = autoddnsmodel.EncodeRunSlot(&r)
		} else {
			r := unknown
			r.Code = "authority_revoked"
			b.Fences[0], _ = autoddnsmodel.EncodeFenceSlot(&autoddnsmodel.FullFence{State: "unknown", Run: r})
		}
		if _, e := g.commitAutoReplacementLocked(b); e == nil {
			t.Fatal("history rewrite admitted", kind)
		}
	}
	if spy.calls != 0 || g.state.WriteBlocked {
		t.Fatal("rejectedcandidate wrote state or inventeduncertainty")
	}
}
func TestAutoDNSPopulatedLostACKPreservesKnownAndDiskTruth(t *testing.T) {
	for _, after := range []bool{false, true} {
		t.Run(map[bool]string{false: "before", true: "after"}[after], func(t *testing.T) {
			g, path := autoFormalGateway(t)
			a, p, known, r := autoPopulated(t, g, true)
			if _, e := g.commitAutoReplacementLocked(a); e != nil {
				t.Fatal(e)
			}
			fw := &autoFailWriter{base: fileStateWriter{path}, after: after}
			g.writer = fw
			next := autoTerminalCandidate(t, a, p, r)
			u, e := g.commitAutoReplacementLocked(next)
			if e == nil || u == nil || fw.calls != 1 || !g.state.WriteBlocked {
				t.Fatal("ACKloss notblocked exactlyonce", e)
			}
			ram, e := decodeAutoDomain(g.state.AutoDNS)
			if e != nil || len(ram.active) != 1 || len(ram.known) != 1 || ram.known[known.ID].Status != "succeeded" {
				t.Fatal("failure rewrote oldknown or fabricated unknown", e)
			}
			disk, e := load(path)
			if e != nil {
				t.Fatal(e)
			}
			v, e := decodeAutoDomain(disk.AutoDNS)
			if e != nil {
				t.Fatal(e)
			}
			want := 1
			if after {
				want = 2
			}
			if len(v.known) != want || len(v.unknown) != 0 {
				t.Fatal("actualfiletruth not retained", after, len(v.known))
			}
			oldHeader := append([]byte(nil), g.state.AutoDNS.Header...)
			candidateHeader := append([]byte(nil), u.candidate.Header...)
			inputHeader := append([]byte(nil), next.Header...)
			u.old.Header[0] ^= 1
			if !bytes.Equal(oldHeader, g.state.AutoDNS.Header) || !bytes.Equal(candidateHeader, u.candidate.Header) {
				t.Fatal("uncertainty old aliases live or candidate")
			}
			u.candidate.Header[0] ^= 1
			if !bytes.Equal(inputHeader, next.Header) || !bytes.Equal(oldHeader, g.state.AutoDNS.Header) {
				t.Fatal("uncertainty candidate aliases caller or live")
			}
		})
	}
}
func TestAutoDNSStorageActualNearCapacityRejectsBeforeWriter(t *testing.T) {
	g, path := autoFormalGateway(t)
	if g.state.Runtime == nil {
		g.state.Runtime = map[string]string{}
	}
	g.state.Runtime["owned-capacity-fixture"] = strings.Repeat("x", 7<<20)
	if e := g.writer.Save(g.state); e != nil {
		t.Fatal(e)
	}
	before, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	// Establish the large old image itself is still a legal readable state.
	if _, e := load(path); e != nil {
		t.Fatal("large legal baseline load", e)
	}
	if _, e := cloneAutoStateChecked(g.state); e != nil {
		t.Fatal("large legal baseline clone", e)
	}
	spy := &autoCountWriter{base: g.writer}
	g.writer = spy
	if _, e = g.commitAutoReplacementLocked(autoFixtureDomain(t)); e == nil || e.Error() != "storage_limit" {
		t.Fatal("expected actual envelope capacity refusal", e)
	}
	after, e := os.ReadFile(path)
	if e != nil || !bytes.Equal(before, after) || spy.calls != 0 || g.state.WriteBlocked {
		t.Fatal("capacity refusal altered state", e)
	}
}
