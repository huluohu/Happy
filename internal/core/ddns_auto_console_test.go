package core

import (
	"testing"
	"time"

	"happy.local/happy/internal/autoddnsmodel"
)

func TestDDNSConsoleOperatorEnableStatusOwnedNoWrite(t *testing.T) {
	g, p, owned := autoManualFixture(t)
	now, e := autoddnsmodel.ParseUTC(autoFixtureClock)
	if e != nil {
		t.Fatal(e)
	}
	g.now = func() time.Time { return now }
	if initial, e := g.DDNSReadOnlyStatus(p, "cloud-home"); e != nil || initial.State != "idle" {
		t.Fatal(initial, e)
	}
	reviewed, e := g.PrepareDDNSCheck(p, "cloud-home")
	if e != nil || reviewed.Name != "home.example" || reviewed.Type != "A" || reviewed.Service != "cloud-home" {
		t.Fatal(reviewed, e)
	}
	if reads, writes := owned.counts(); reads != 0 || writes != 0 {
		t.Fatal("preview contacted provider")
	}
	if _, e = g.EnableDDNSCheck(p, reviewed.ID, "mismatch"); e == nil {
		t.Fatal("review not required")
	}
	// Inject only the test clock and owned resolver; the same actual native
	// timer invokes the same reservation, observing ACK and provider code.
	due := now.Add(2 * time.Second)
	wall := time.Now()
	g.now = func() time.Time { return now.Add(time.Since(wall)) }
	g.mu.Lock()
	g.autoDNSConsoleReview.due = due
	g.autoDNSConsoleReview.public.DueUTC = due.Format(autoDDNSUTCLayout)
	g.autoDNSConsoleTestSource = &autoDNSDiscoveryFixture{address: "8.8.8.8"}
	g.mu.Unlock()
	owned.current = "1.1.1.1"
	enabled, e := g.EnableDDNSCheck(p, reviewed.ID, reviewed.ID)
	if e != nil || enabled.State != "scheduled_read_only" {
		t.Fatal(enabled, e)
	}
	if _, e = g.EnableDDNSCheck(p, reviewed.ID, reviewed.ID); e == nil {
		t.Fatal("review replay")
	}
	until := time.Now().Add(6 * time.Second)
	for {
		status, e := g.DDNSReadOnlyStatus(p, "cloud-home")
		if e != nil {
			t.Fatal(e)
		}
		if status.State == "manual_review_required" {
			break
		}
		if time.Now().After(until) {
			t.Fatal("owned scheduler did not settle", status)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if reads, writes := owned.counts(); reads != 1 || writes != 0 {
		t.Fatal(reads, writes)
	}
	if _, e = g.PrepareDDNSCheck(Principal{}, "cloud-home"); e == nil {
		t.Fatal("anonymous prepare worked")
	}
	back := g.path
	g.Close()
	cold, e := Open(back)
	if e != nil {
		t.Fatal(e)
	}
	defer cold.Close()
	if cold.autoDNSConsoleTimer != nil {
		t.Fatal("reopened timer")
	}
}

// A configuration change before exact confirmation cannot start even a
// read-only timer, and an ambiguous install must not send discovery or GET.
func TestDDNSConsoleOperatorStaleOrLostEnable(t *testing.T) {
	for _, mode := range []string{"stale", "lost"} {
		t.Run(mode, func(t *testing.T) {
			g, p, owned := autoManualFixture(t)
			now, _ := autoddnsmodel.ParseUTC(autoFixtureClock)
			g.now = func() time.Time { return now }
			reviewed, e := g.PrepareDDNSCheck(p, "cloud-home")
			if e != nil {
				t.Fatal(e)
			}
			if mode == "stale" {
				g.mu.Lock()
				g.state.Version++
				g.mu.Unlock()
			} else {
				g.writer = &autoFailWriter{base: fileStateWriter{g.path}, after: true}
			}
			if _, e = g.EnableDDNSCheck(p, reviewed.ID, reviewed.ID); e == nil {
				t.Fatal("unsafe enable")
			}
			if g.autoDNSConsoleTimer != nil {
				t.Fatal("timer allocated after denied enable")
			}
			if r, w := owned.counts(); r != 0 || w != 0 {
				t.Fatal(r, w)
			}
		})
	}
}
