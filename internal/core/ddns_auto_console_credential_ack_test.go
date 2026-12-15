package core

import (
	"testing"
	"time"

	"happy.local/happy/internal/autoddnsmodel"
)

type ddnsCloseCredentialOnSave struct {
	base        stateWriter
	credentials *CloudflareDNSCredentials
	saves       int
}

func (w *ddnsCloseCredentialOnSave) Save(s diskState) error {
	w.saves++
	if err := w.base.Save(s); err != nil {
		return err
	}
	w.credentials.Close()
	return nil
}

func TestDDNSConsoleClosedCredentialCannotArmDuringConfirmation(t *testing.T) {
	for _, mode := range []string{"before-confirm", "after-known-ack"} {
		t.Run(mode, func(t *testing.T) {
			g, p, probe := autoManualFixture(t)
			now, _ := autoddnsmodel.ParseUTC(autoFixtureClock)
			setSchedulerClock(g, now)
			timers := 0
			g.autoDNSConsoleTestTimer = func(_ time.Duration, run func()) *time.Timer {
				timers++
				return time.AfterFunc(time.Hour, func() {})
			}
			q, e := g.PrepareDDNSCheck(p, "cloud-home")
			if e != nil {
				t.Fatal(e)
			}
			prior := g.state.AutoDNS
			input := g.cloudflareDNS.credentials
			writer := &ddnsCloseCredentialOnSave{base: g.writer, credentials: input}
			if mode == "before-confirm" {
				input.Close()
			}
			g.writer = writer
			if got, e := g.EnableDDNSCheck(p, q.ID, q.ID); e == nil {
				t.Fatal("review armed after exact credential closed", got)
			}
			if timers != 0 || g.autoDNSConsoleTimer != nil {
				t.Fatal("stale credential created a timer")
			}
			for _, l := range g.autoDNSRearmLeases {
				if l != nil {
					t.Fatal("stale credential created a lease")
				}
			}
			if mode == "before-confirm" {
				if writer.saves != 0 || g.state.AutoDNS != prior {
					t.Fatal("unavailable credential changed durable scheduler state")
				}
			} else if writer.saves != 1 || g.state.AutoDNS == prior || g.state.WriteBlocked {
				t.Fatal("known ACK was lost, misrepresented, or retried")
			}
			if _, e = g.EnableDDNSCheck(p, q.ID, q.ID); e == nil {
				t.Fatal("stale review replayed")
			}
			if r, w := probe.counts(); r != 0 || w != 0 {
				t.Fatal("stale review contacted provider", r, w)
			}
		})
	}
}

type ddnsAdvanceClockOnSave struct {
	base    stateWriter
	advance func()
	saves   int
}

func (w *ddnsAdvanceClockOnSave) Save(s diskState) error {
	w.saves++
	if err := w.base.Save(s); err != nil {
		return err
	}
	w.advance()
	return nil
}

func TestDDNSConsoleExpiredReviewCannotArmAfterKnownAcknowledgement(t *testing.T) {
	g, p, probe := autoManualFixture(t)
	made, _ := autoddnsmodel.ParseUTC(autoFixtureClock)
	now := made
	g.mu.Lock()
	g.now = func() time.Time { return now }
	g.mu.Unlock()
	timers := 0
	g.autoDNSConsoleTestTimer = func(_ time.Duration, _ func()) *time.Timer {
		timers++
		return time.AfterFunc(time.Hour, func() {})
	}
	review, err := g.PrepareDDNSCheck(p, "cloud-home")
	if err != nil {
		t.Fatal(err)
	}
	prior := g.state.AutoDNS
	w := &ddnsAdvanceClockOnSave{base: g.writer, advance: func() { now = made.Add(time.Minute) }}
	g.writer = w
	if got, err := g.EnableDDNSCheck(p, review.ID, review.ID); err == nil {
		t.Error("expired confirmation armed after persistence", got)
	}
	if w.saves != 1 || g.state.AutoDNS == prior || g.state.WriteBlocked {
		t.Fatal("known durable acknowledgement was lost, rewritten or marked unknown")
	}
	if timers != 0 || g.autoDNSConsoleTimer != nil {
		t.Fatal("expired review scheduled a timer", timers)
	}
	for _, l := range g.autoDNSRearmLeases {
		if l != nil {
			t.Fatal("expired review left a dispatch lease")
		}
	}
	if _, err := g.EnableDDNSCheck(p, review.ID, review.ID); err == nil {
		t.Fatal("expired confirmation was replayable")
	}
	if reads, writes := probe.counts(); reads != 0 || writes != 0 {
		t.Fatal("expired review contacted provider", reads, writes)
	}
}
