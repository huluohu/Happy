package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/autoddnsmodel"
	"testing"
	"time"
)

func independentRecoveryFilled(t *testing.T, g *Gateway, fullFence bool) (diskState, time.Time) {
	t.Helper()
	_, template, _, seed := autoPopulated(t, g, true)
	a := autoFixtureDomain(t)
	base, _ := autoddnsmodel.ParseUTC(autoFixtureClock)
	stamp := func(v time.Time) string { return v.UTC().Format("2006-01-02T15:04:05.000000000Z") }
	policies, n := 1, 32
	if fullFence {
		policies, n = 8, 16
	}
	clock := stamp(base.Add(time.Duration(n)*300*time.Second + 4*time.Nanosecond))
	for i := 0; i < policies; i++ {
		p := template
		p.ID = fmt.Sprintf("%048x", i+100)
		p.InstanceID = fmt.Sprintf("%048x", i+200)
		p.Target.RecordID = fmt.Sprintf("%032x", 1000+i*n+n)
		p.Counters = autoDNSCounters{LastRunSeq: uint64(n), LastPreparedSeq: uint64(n), RunsTotal: uint64(n), WritesTotal: uint64(n), LastConsumedDueUTC: stamp(base.Add(time.Duration(n) * 300 * time.Second)), LastObservedClock: clock, RunBudget: 200, WriteBudget: 32}
		if !fullFence {
			p.Condition = "disabled"
			p.Code = "auto_disabled"
			p.Counters.WritesTotal = 31
			p.Counters.LastPreparedSeq = 31
		}
		for j := 1; j <= n; j++ {
			r := seed
			r.ID = fmt.Sprintf("%048x", 10000+i*n+j)
			r.PolicyID = p.ID
			r.InstanceID = p.InstanceID
			r.Target = p.Target
			r.RunSeq = uint64(j)
			due := base.Add(time.Duration(j) * 300 * time.Second)
			r.DueAt = stamp(due)
			r.StartedAt = stamp(due.Add(time.Nanosecond))
			r.PatchPreparedAt = autoPStr(stamp(due.Add(3 * time.Nanosecond)))
			r.FinishedAt = autoPStr(stamp(due.Add(4 * time.Nanosecond)))
			o := *seed.Observation
			o.ObservedAt = stamp(due.Add(2 * time.Nanosecond))
			r.Observation = &o
			r.Phase = "terminal"
			r.Status = "succeeded"
			r.Code = "auto_verified"
			if fullFence {
				r.Target.RecordID = fmt.Sprintf("%032x", 1000+i*n+j)
				if j != n {
					r.InstanceID = fmt.Sprintf("%048x", i*n+j+900)
				}
				r.Status = "unknown"
				r.Code = "auto_provider_unknown"
			}
			active := (fullFence && i == 7 && j == 16) || (!fullFence && j == 32)
			if active {
				r.FinishedAt = nil
				r.Status = "running"
				if fullFence {
					r.Phase = "patch_prepared"
					r.Code = "auto_patch_prepared"
				} else {
					r.Phase = "observing"
					r.Code = "auto_observing"
					r.PatchPreparedAt = nil
					r.Observation = nil
					r.Before = nil
					r.After = nil
					r.IntentDigest = nil
				}
			}
			if r.PatchPreparedAt != nil {
				d, e := autoddnsmodel.IntentDigestFor(r)
				if e != nil {
					t.Fatal(e)
				}
				r.IntentDigest = autoPStr(d)
			}
			var e error
			if fullFence {
				state := "unknown"
				if active {
					state = "reserved"
					a.Runs[256], e = autoddnsmodel.EncodeRunSlot(&r)
					if e != nil {
						t.Fatal(e)
					}
				}
				a.Fences[i*n+j-1], e = autoddnsmodel.EncodeFenceSlot(&autoddnsmodel.FullFence{State: state, Run: r})
			} else {
				idx := j - 1
				if active {
					idx = 256
				}
				a.Runs[idx], e = autoddnsmodel.EncodeRunSlot(&r)
			}
			if e != nil {
				t.Fatal(e)
			}
		}
		a.Policies[i] = autoFixtureMeta(t, "policy", p, 8192)
	}
	a.Header = autoFixtureMeta(t, "header", autoDNSHeader{1, 0, clock}, 4096)
	s := g.state
	s.Schema = 36
	s.AutoDNS = a
	if e := validateAutoDNSState(s); e != nil {
		t.Fatal("filled legal baseline", e)
	}
	return s, base.Add(time.Duration(n)*300*time.Second + time.Hour)
}
func TestIndependentAutoRecoveryFullSlotsAndIdempotence(t *testing.T) {
	for _, full := range []bool{true, false} {
		t.Run(map[bool]string{true: "128-fences", false: "31-known-plus-GET"}[full], func(t *testing.T) {
			g, path := autoFormalGateway(t)
			s, now := independentRecoveryFilled(t, g, full)
			old, e := decodeAutoDomain(s.AutoDNS)
			if e != nil {
				t.Fatal(e)
			}
			if !full { // A 32nd retained known plus the existing GET is invalid, never evicted.
				extra := old.known[fmt.Sprintf("%048x", 10001)]
				extra.ID = fmt.Sprintf("%048x", 999999)
				extra.RunSeq = 33
				d, err := autoddnsmodel.IntentDigestFor(extra)
				if err != nil {
					t.Fatal(err)
				}
				extra.IntentDigest = autoPStr(d)
				saved := s.AutoDNS.Runs[31]
				s.AutoDNS.Runs[31], err = autoddnsmodel.EncodeRunSlot(&extra)
				if err != nil {
					t.Fatal(err)
				}
				blocked := &autoCountWriter{base: fileStateWriter{path}}
				if _, err = recoverAutoDNSForOpen(s, now, blocked); err == nil || blocked.calls != 0 {
					t.Fatal("32 retained plus active must reject without eviction/save")
				}
				s.AutoDNS.Runs[31] = saved
			}
			before, _ := json.Marshal(s)
			w := &autoCountWriter{base: fileStateWriter{path}}
			out, e := recoverAutoDNSForOpen(s, now, w)
			if e != nil || w.calls != 1 {
				t.Fatal("bounded recovery failed", e, w.calls)
			}
			v, e := decodeAutoDomain(out.AutoDNS)
			if e != nil || len(v.active) != 0 {
				t.Fatal(e)
			}
			after, _ := json.Marshal(out)
			if len(before) != len(after) || !autoSameOuter(s, out) {
				t.Fatal("actual envelope growth/change")
			}
			for id, r := range old.known {
				b, _ := json.Marshal(r)
				c, _ := json.Marshal(v.known[id])
				if !bytes.Equal(b, c) {
					t.Fatal("old known changed")
				}
			}
			for id, r := range old.unknown {
				b, _ := json.Marshal(r)
				c, _ := json.Marshal(v.unknown[id])
				if !bytes.Equal(b, c) {
					t.Fatal("old unknown changed")
				}
			}
			if full {
				if len(v.unknown) != 128 || v.policies[7].Condition != "blocked_unknown" {
					t.Fatal("full fence lost/condition")
				}
			} else {
				if len(v.known) != 32 || v.policies[0].Condition != "disabled" {
					t.Fatal("GET fill/disabled lost")
				}
			}
			b, _ := json.Marshal(out.AutoDNS)
			again, e := recoverAutoDNSForOpen(out, now.Add(-time.Nanosecond), w)
			c, _ := json.Marshal(again.AutoDNS)
			if e != nil || w.calls != 1 || !bytes.Equal(b, c) {
				t.Fatal("repeat backward-time recovery wrote/changed")
			}
		})
	}
}
func TestIndependentAutoRecoveryVersionLimitAndOneNanosecond(t *testing.T) {
	g, path := autoFormalGateway(t)
	a, p, _, r := autoPopulated(t, g, true)
	s := g.state
	s.Schema = 36
	s.AutoDNS = a
	a.Header = autoFixtureMeta(t, "header", autoDNSHeader{autoddnsmodel.MaxCounter, 0, p.Counters.LastObservedClock}, 4096)
	now, _ := autoddnsmodel.ParseUTC(p.Counters.LastObservedClock)
	w := &autoCountWriter{base: fileStateWriter{path}}
	if _, e := recoverAutoDNSForOpen(s, now, w); e == nil || w.calls != 0 {
		t.Fatal("version exhaustion did not refuse before save")
	}
	a.Header = autoFixtureMeta(t, "header", autoDNSHeader{1, 0, p.Counters.LastObservedClock}, 4096)
	out, e := recoverAutoDNSForOpen(s, now.Add(-time.Nanosecond), w)
	if e != nil {
		t.Fatal(e)
	}
	v, e := decodeAutoDomain(out.AutoDNS)
	if e != nil || v.unknown[r.ID].Code != "clock_rollback" || w.calls != 1 {
		t.Fatal("1ns persisted highwater rollback lost", e)
	}
	empty := autoFixtureDomain(t)
	empty.Header = autoFixtureMeta(t, "header", autoDNSHeader{autoddnsmodel.MaxCounter, 0, autoFixtureClock}, 4096)
	s.AutoDNS = empty
	b, _ := json.Marshal(empty)
	unchanged, e := recoverAutoDNSForOpen(s, now, w)
	c, _ := json.Marshal(unchanged.AutoDNS)
	if e != nil || w.calls != 1 || !bytes.Equal(b, c) {
		t.Fatal("inactive max-version replayed or failed", e)
	}
}
func TestIndependentAutoRecoveryHistoricalTargetDoesNotBlockReplacement(t *testing.T) {
	g, path := autoFormalGateway(t)
	a, p, _, r := autoPopulated(t, g, true)
	p.InstanceID = fmt.Sprintf("%048x", 987654)
	p.Target.RecordID = fmt.Sprintf("%032x", 987654)
	a.Policies[0] = autoFixtureMeta(t, "policy", p, 8192)
	s := g.state
	s.Schema = 36
	s.AutoDNS = a
	if e := validateAutoDNSState(s); e != nil {
		t.Fatal("legal retained historical instance", e)
	}
	now, _ := autoddnsmodel.ParseUTC(p.Counters.LastObservedClock)
	out, e := recoverAutoDNSForOpen(s, now, &autoCountWriter{base: fileStateWriter{path}})
	if e != nil {
		t.Fatal(e)
	}
	v, e := decodeAutoDomain(out.AutoDNS)
	if e != nil || v.policies[0].Condition != "needs_rearm" || v.unknown[r.ID].Target.RecordID != r.Target.RecordID {
		t.Fatal("historical unknown relabeled current target", e)
	}
}
