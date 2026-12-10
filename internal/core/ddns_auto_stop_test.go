package core

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"
)

func TestAutoDNSOwnerStopExactDurableAndNoProviderWork(t *testing.T) {
	g, p, probe, q, t0 := autoPreviewFixture(t)
	path := g.path
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		principal Principal
		instance  string
		revision  uint64
	}{
		{Principal{}, q.InstanceID, q.Revision},
		{p, strings.Repeat("e", 48), q.Revision},
		{p, q.InstanceID, q.Revision + 1},
	} {
		if err := g.retireAutoDDNSRearm(c.principal, q.ID, c.instance, c.revision); err == nil {
			t.Fatal("stale/foreign stop accepted")
		}
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("rejected controls changed state", err)
	}
	// Stop may remove the available rearm option even when enabling would be
	// refused for clock rollback. It must never lower the durable high water.
	if err := observeClockForTest(g, t0.Add(30*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := g.retireAutoDDNSRearm(p, q.ID, q.InstanceID, q.Revision); err != nil {
		t.Fatal("exact remove-only stop failed across rollback", err)
	}
	view, err := decodeAutoDomain(g.state.AutoDNS)
	if err != nil || view.policies[0].Condition != "disabled" || view.policies[0].DesiredEnabled ||
		view.policies[0].Counters != q.Counters || view.header.Version != 3 ||
		view.header.LastObservedClock != t0.Add(30*time.Minute).Format("2006-01-02T15:04:05.000000000Z") {
		t.Fatalf("unexpected durable stop %+v %+v %v", view.policies[0], view.header, err)
	}
	if err := g.retireAutoDDNSRearm(p, q.ID, q.InstanceID, q.Revision); err != nil {
		t.Fatal("exact second stop was not an idempotent read", err)
	}
	again, err := decodeAutoDomain(g.state.AutoDNS)
	if err != nil || again.header != view.header {
		t.Fatal("repeat spent a control revision", err)
	}
	g.Close()
	reopen, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopen.Close()
	reopen.now = func() time.Time { return t0.Add(31 * time.Minute) }
	active, err := reopen.AuthenticateIdentity("auto-owner", localSyntheticPassword, "cold-stop")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = reopen.IssueManagementSession(active); err != nil {
		t.Fatal(err)
	}
	if _, err = reopen.previewAutoDDNSRearm(active, q.ID, q.InstanceID, q.Revision); err == nil {
		t.Fatal("stopped policy became reviewable after cold reopen")
	}
	if reads, writes := probe.counts(); reads != 0 || writes != 0 {
		t.Fatal("remove-only stop contacted provider", reads, writes)
	}
}

func TestAutoDNSOwnerStopLostACKNeverReplays(t *testing.T) {
	for _, c := range []struct {
		name    string
		applied bool
	}{{"lost_before_write", false}, {"lost_after_write", true}} {
		t.Run(c.name, func(t *testing.T) {
			g, p, probe, q, _ := autoPreviewFixture(t)
			fault := &autoFailWriter{base: fileStateWriter{g.path}, after: c.applied}
			g.writer = fault
			if err := g.retireAutoDDNSRearm(p, q.ID, q.InstanceID, q.Revision); err == nil || err.Error() != "outcome_unknown" {
				t.Fatal("lost write acknowledgement was not unknown", err)
			}
			if err := g.retireAutoDDNSRearm(p, q.ID, q.InstanceID, q.Revision); err == nil || fault.calls != 1 {
				t.Fatal("uncertain stop was retried", err, fault.calls)
			}
			path := g.path
			g.Close()
			reopen, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer reopen.Close()
			view, err := decodeAutoDomain(reopen.state.AutoDNS)
			want := "needs_rearm"
			if c.applied {
				want = "disabled"
			}
			if err != nil || view.policies[0].Condition != want {
				t.Fatal("wrong persisted state after unknown", view.policies[0], err)
			}
			if reads, writes := probe.counts(); reads != 0 || writes != 0 {
				t.Fatal("uncertain stop contacted provider", reads, writes)
			}
		})
	}
}
