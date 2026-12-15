package core

import (
	"testing"
	"time"
)

func TestAutoDNSDueAdmissionOneDurableSlotNoReplay(t *testing.T) {
	g, p, probe, q, t0 := autoPreviewFixture(t)
	review, err := g.prepareAutoDDNSRearm(p, q.ID, q.InstanceID, q.Revision)
	if err != nil {
		t.Fatal(err)
	}
	due, err := g.confirmAutoDDNSRearm(p, review)
	if err != nil {
		t.Fatal(err)
	}
	if reserved, err := g.reserveAutoDDNSDue(p, q.ID); err != nil || reserved != nil {
		t.Fatal("early tick", reserved, err)
	}
	setSchedulerClock(g, due)
	reserved, err := g.reserveAutoDDNSDue(p, q.ID)
	if err != nil || reserved == nil {
		t.Fatal("exact due", reserved, err)
	}
	if reserved.run.DueAt != due.Format(autoDDNSUTCLayout) || reserved.run.RunSeq != 1 || reserved.run.Target != q.Target {
		t.Fatal("wrong immutable run", reserved)
	}
	if reserved, err = g.reserveAutoDDNSDue(p, q.ID); reserved != nil || err == nil {
		t.Fatal("same slot was admitted twice", reserved, err)
	}
	path := g.path
	g.Close()
	fresh, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	view, err := decodeAutoDomain(fresh.state.AutoDNS)
	if err != nil || len(view.active) != 0 || len(view.known) != 1 || view.policies[0].Counters.RunsTotal != 1 || view.policies[0].Counters.WritesTotal != 0 || view.policies[0].Counters.LastConsumedDueUTC != due.Format(autoDDNSUTCLayout) {
		t.Fatal("lost consumed slot or replayable after reopen", err)
	}
	setSchedulerClock(fresh, t0.Add(21*time.Minute))
	if reserved, err = fresh.reserveAutoDDNSDue(p, q.ID); reserved != nil || err == nil {
		t.Fatal("old authority reused after reopen")
	}
	if reads, writes := probe.counts(); reads != 0 || writes != 0 {
		t.Fatal("provider work escaped reservation", reads, writes)
	}
}

func TestAutoDNSDueAdmissionLateOrUnknownNeverReplays(t *testing.T) {
	for _, tc := range []string{"missed", "lost_before", "lost_after"} {
		t.Run(tc, func(t *testing.T) {
			g, p, probe, q, _ := autoPreviewFixture(t)
			review, err := g.prepareAutoDDNSRearm(p, q.ID, q.InstanceID, q.Revision)
			if err != nil {
				t.Fatal(err)
			}
			due, err := g.confirmAutoDDNSRearm(p, review)
			if err != nil {
				t.Fatal(err)
			}
			var writer *autoFailWriter
			initial := due
			if tc == "missed" {
				initial = due.Add(5 * time.Second)
			} else {
				writer = &autoFailWriter{base: fileStateWriter{g.path}, after: tc == "lost_after"}
			}
			g.mu.Lock()
			g.now = func() time.Time { return initial }
			if writer != nil {
				g.writer = writer
			}
			g.mu.Unlock()
			if r, err := g.reserveAutoDDNSDue(p, q.ID); r != nil || err == nil {
				t.Fatal("unsafe admission", r, err)
			}
			setSchedulerClock(g, due)
			if r, err := g.reserveAutoDDNSDue(p, q.ID); r != nil || err == nil {
				t.Fatal("unsafe retry after missed or uncertain", r, err)
			}
			if writer != nil && writer.calls != 1 {
				t.Fatal(writer.calls)
			}
			if reads, writes := probe.counts(); reads != 0 || writes != 0 {
				t.Fatal(reads, writes)
			}
		})
	}
}
