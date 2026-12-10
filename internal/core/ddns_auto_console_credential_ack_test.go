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
			g.now = func() time.Time { return now }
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
