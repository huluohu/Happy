package core

import (
	"errors"
	"testing"
	"time"
)

type delayedAutoReadReservationAck struct {
	base         stateWriter
	sample       *time.Time
	after        time.Time
	failTerminal bool
	calls        int
}

func (w *delayedAutoReadReservationAck) Save(s diskState) error {
	w.calls++
	if w.calls == 2 && w.failTerminal {
		return errors.New("synthetic terminal save before ACK")
	}
	if e := w.base.Save(s); e != nil {
		return e
	}
	if w.calls == 1 {
		*w.sample = w.after
	}
	return nil
}

func TestAutoDNSLateReadReservationAckSettlesWithoutAuthority(t *testing.T) {
	for _, mode := range []string{"exact-deadline", "rollback", "owner-expired", "settlement-uncertain"} {
		t.Run(mode, func(t *testing.T) {
			g, p, probe, q, _ := autoPreviewFixture(t)
			review, e := g.prepareAutoDDNSRearm(p, q.ID, q.InstanceID, q.Revision)
			if e != nil {
				t.Fatal(e)
			}
			due, e := g.confirmAutoDDNSRearm(p, review)
			if e != nil {
				t.Fatal(e)
			}
			sample := due
			after := due.Add(autoDDNSFirstWindow)
			if mode == "rollback" {
				after = due.Add(-time.Nanosecond)
			}
			g.mu.Lock()
			if mode == "owner-expired" {
				p.authority.expires = after
			}
			g.now = func() time.Time { return sample }
			writer := &delayedAutoReadReservationAck{base: fileStateWriter{g.path}, sample: &sample, after: after, failTerminal: mode == "settlement-uncertain"}
			g.writer = writer
			g.mu.Unlock()
			if token, e := g.reserveAutoDDNSDue(p, q.ID); e == nil || token != nil {
				t.Fatal("late ACK minted a read", token, e)
			}
			view, e := decodeAutoDomain(g.state.AutoDNS)
			if e != nil {
				t.Fatal(e)
			}
			if view.policies[0].Counters.LastConsumedDueUTC != due.Format(autoDDNSUTCLayout) || view.policies[0].Counters.RunsTotal != 1 || view.policies[0].Counters.WritesTotal != 0 {
				t.Fatal("consumed slot or budgets changed")
			}
			g.mu.Lock()
			fenced := g.cloudflareDNSUnresolvedLocked(q.Target.ZoneID, q.Target.RecordID)
			g.mu.Unlock()
			switch mode {
			case "exact-deadline":
				if writer.calls != 2 || len(view.active) != 0 || len(view.known) != 1 || fenced || g.state.WriteBlocked {
					t.Fatal("known never-dispatched read blocked the record")
				}
				if view.header.LastObservedClock != after.Format(autoDDNSUTCLayout) {
					t.Fatal("ACK clock was not persisted")
				}
				for _, r := range view.known {
					if r.Code != "interrupted" || r.FinishedAt == nil || *r.FinishedAt != after.Format(autoDDNSUTCLayout) || r.IntentDigest != nil {
						t.Fatal(r)
					}
				}
			case "rollback", "owner-expired":
				if writer.calls != 1 || len(view.active) != 1 || !fenced || view.header.LastObservedClock != due.Format(autoDDNSUTCLayout) {
					t.Fatal("clock rollback cleared fencing/highwater")
				}
			case "settlement-uncertain":
				if writer.calls != 2 || len(view.active) != 1 || !fenced || !g.state.WriteBlocked {
					t.Fatal("terminal save uncertainty lost fence")
				}
			}
			if token, e := g.reserveAutoDDNSDue(p, q.ID); e == nil || token != nil {
				t.Fatal("late schedule replayed")
			}
			if reads, writes := probe.counts(); reads != 0 || writes != 0 {
				t.Fatal("late ACK performed provider I/O", reads, writes)
			}
		})
	}
}
