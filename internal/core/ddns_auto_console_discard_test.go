package core

import (
	"bytes"
	"os"
	"testing"
	"time"

	"happy.local/happy/internal/autoddnsmodel"
)

func TestDDNSConsoleDiscardExactBeforeEnable(t *testing.T) {
	g, p, probe := autoManualFixture(t)
	initial, _ := autoddnsmodel.ParseUTC(autoFixtureClock)
	g.now = func() time.Time { return initial }
	a, e := g.PrepareDDNSCheck(p, "cloud-home")
	if e != nil {
		t.Fatal(e)
	}
	before, e := os.ReadFile(g.path)
	if e != nil {
		t.Fatal(e)
	}
	alt, e := g.AuthenticateIdentity("auto-owner", localSyntheticPassword, "another-discard-owner")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.IssueManagementSession(alt); e != nil {
		t.Fatal(e)
	}
	if _, e = g.DiscardDDNSCheckReview(alt, a.Service, a.ID, a.DueUTC); e == nil {
		t.Fatal("another issued owner session discarded the review")
	}
	if _, e = g.DiscardDDNSCheckReview(p, a.Service, a.ID, initial.Format(autoDDNSUTCLayout)); e == nil {
		t.Fatal("wrong displayed due discarded the review")
	}
	first, e := g.DiscardDDNSCheckReview(p, a.Service, a.ID, a.DueUTC)
	if e != nil || !first.Discarded || first.ID != a.ID {
		t.Fatal(first, e)
	}
	if _, e = g.EnableDDNSCheck(p, a.ID, a.ID); e == nil {
		t.Fatal("discarded review still enrolls")
	}
	b, e := g.PrepareDDNSCheck(p, "cloud-home")
	if e != nil {
		t.Fatal(e)
	}
	repeat, e := g.DiscardDDNSCheckReview(p, a.Service, a.ID, a.DueUTC)
	if e != nil || repeat != first {
		t.Fatal("not the same discard receipt", repeat, e)
	}
	if g.autoDNSConsoleReview == nil || g.autoDNSConsoleReview.public.ID != b.ID || g.autoDNSConsoleTimer != nil {
		t.Fatal("old discard affected new review")
	}
	after, e := os.ReadFile(g.path)
	if e != nil || !bytes.Equal(before, after) {
		t.Fatal("discard touched durable state", e)
	}
	if r, w := probe.counts(); r != 0 || w != 0 {
		t.Fatal("discard performed provider I/O", r, w)
	}
}

func TestDDNSConsoleDiscardCannotCancelAnEnabledCheck(t *testing.T) {
	g, p, probe := autoManualFixture(t)
	sample, _ := autoddnsmodel.ParseUTC(autoFixtureClock)
	g.now = func() time.Time { return sample }
	r, e := g.PrepareDDNSCheck(p, "cloud-home")
	if e != nil {
		t.Fatal(e)
	}
	enabled, e := g.EnableDDNSCheck(p, r.ID, r.ID)
	if e != nil || enabled.State != "scheduled_read_only" {
		t.Fatal(enabled, e)
	}
	if got, e := g.DiscardDDNSCheckReview(p, r.Service, r.ID, r.DueUTC); e == nil || e.Error() != "auto_check_review_already_enabled" || got.Discarded {
		t.Fatal("admitted check misreported discarded", got, e)
	}
	status, e := g.DDNSReadOnlyStatus(p, r.Service)
	if e != nil || status != enabled {
		t.Fatal("status changed by rejected discard", status, e)
	}
	cancelled, e := g.CancelDDNSCheck(p, r.Service, r.ID, r.DueUTC)
	if e != nil || cancelled.State != "cancelled_before_read" {
		t.Fatal(cancelled, e)
	}
	if reads, writes := probe.counts(); reads != 0 || writes != 0 {
		t.Fatal(reads, writes)
	}
}
