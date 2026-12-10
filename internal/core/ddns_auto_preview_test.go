package core

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"

	"happy.local/happy/internal/autoddnsmodel"
)

func autoPreviewFixture(t *testing.T) (*Gateway, Principal, *cloudflareOperationProbe, autoDNSPolicy, time.Time) {
	t.Helper()
	g, p, probe := autoManualFixture(t)
	now, err := autoddnsmodel.ParseUTC(autoFixtureClock)
	if err != nil {
		t.Fatal(err)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	spec := g.state.Services[0]
	c := spec.CloudflareDNS
	q := autoDNSPolicy{ID: strings.Repeat("1", 48), InstanceID: strings.Repeat("2", 48), Revision: 1, Name: "Owned review", Actor: p.Actor, Service: spec.Name,
		Target: autoddnsmodel.TargetEvidence{Provider: c.Provider, CredentialRef: c.CredentialRef, ZoneID: c.ZoneID, RecordID: c.RecordID, RecordType: c.RecordType, RecordName: c.RecordName, ConfigDigest: digest(spec)},
		Source: "ipify-ipv4-v1", IntervalSeconds: 300, AnchorUTC: autoFixtureClock, Until: now.Add(time.Hour).Format("2006-01-02T15:04:05.000000000Z"),
		Condition: "needs_rearm", Code: "auto_needs_rearm", Counters: autoDNSCounters{RunBudget: 5, WriteBudget: 3, LastConsumedDueUTC: autoFixtureClock, LastObservedClock: autoFixtureClock}}
	a := autoFixtureDomain(t)
	a.Policies[0] = autoFixtureMeta(t, "policy", q, autoPolicySlotBytes)
	if _, err = g.commitAutoReplacementLocked(a); err != nil {
		t.Fatal(err)
	}
	g.now = func() time.Time { return now.Add(17 * time.Minute) }
	return g, p, probe, q, now
}

func TestAutoDNSRearmPreviewExactOwnerAndNoDispatch(t *testing.T) {
	g, p, probe, q, t0 := autoPreviewFixture(t)
	before, err := os.ReadFile(g.path)
	if err != nil {
		t.Fatal(err)
	}
	review, err := g.previewAutoDDNSRearm(p, q.ID, q.InstanceID, q.Revision)
	if err != nil || !review.firstFuture.Equal(t0.Add(20*time.Minute)) {
		t.Fatalf("reviewed future grid point: %+v %v", review, err)
	}
	for _, tc := range []struct {
		p Principal
		i string
		v uint64
	}{{p, q.InstanceID, 2}, {p, strings.Repeat("f", 48), 1}, {Principal{}, q.InstanceID, 1}} {
		if got, err := g.previewAutoDDNSRearm(tc.p, q.ID, tc.i, tc.v); err == nil || !got.firstFuture.IsZero() {
			t.Fatal("unbound/stale policy or unissued caller got preview")
		}
	}
	post, err := os.ReadFile(g.path)
	if err != nil || !bytes.Equal(before, post) {
		t.Fatal("preview changed durable state", err)
	}
	if reads, writes := probe.counts(); reads != 0 || writes != 0 {
		t.Fatalf("preview dispatched provider work: %d/%d", reads, writes)
	}
}

func TestAutoDNSRearmPreviewRefusesStaleConfiguredTargetAndLeaseBoundary(t *testing.T) {
	g, p, probe, q, t0 := autoPreviewFixture(t)
	check := func() error {
		_, err := g.previewAutoDDNSRearm(p, q.ID, q.InstanceID, q.Revision)
		return err
	}
	g.mu.Lock()
	original := g.state.Services[0]
	g.state.Services[0] = copySpec(original)
	g.state.Services[0].CloudflareDNS.Content = "192.0.2.84"
	g.mu.Unlock()
	if err := check(); err == nil {
		t.Fatal("config digest drift preserves exact target identity but must retire preview")
	}
	g.mu.Lock()
	g.state.Services[0] = original
	g.now = func() time.Time { return t0.Add(20 * time.Minute) }
	g.mu.Unlock()
	next, err := g.previewAutoDDNSRearm(p, q.ID, q.InstanceID, q.Revision)
	if err != nil || !next.firstFuture.Equal(t0.Add(25*time.Minute)) {
		t.Fatal("reused exact-current grid boundary", next, err)
	}
	g.mu.Lock()
	p.authority.expires = next.firstFuture
	g.mu.Unlock()
	if err := check(); err == nil {
		t.Fatal("scheduled preview used an instant at authority expiry")
	}
	if reads, writes := probe.counts(); reads != 0 || writes != 0 {
		t.Fatalf("preview dispatched provider work: %d/%d", reads, writes)
	}
}

func TestAutoDNSRearmPreviewColdRollbackAndLostACK(t *testing.T) {
	g, p, _, q, t0 := autoPreviewFixture(t)
	fault := &autoFailWriter{base: fileStateWriter{g.path}, after: true}
	g.mu.Lock()
	g.writer = fault
	err := g.commitAutoClockObservationLocked(t0.Add(30 * time.Minute))
	g.mu.Unlock()
	if err == nil || err.Error() != "outcome_unknown" {
		t.Fatal("lost ACK premise", err)
	}
	if _, err := g.previewAutoDDNSRearm(p, q.ID, q.InstanceID, q.Revision); err == nil || fault.calls != 1 {
		t.Fatal("preview bypassed uncertainty or retried", err)
	}
	path := g.path
	g.Close()
	fresh, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	fresh.now = func() time.Time { return t0.Add(25 * time.Minute) }
	if _, err := fresh.previewAutoDDNSRearm(p, q.ID, q.InstanceID, q.Revision); err == nil {
		t.Fatal("old session survived cold reopen")
	}
	next, err := fresh.AuthenticateIdentity("auto-owner", localSyntheticPassword, "fresh-preview")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = fresh.IssueManagementSession(next); err != nil {
		t.Fatal(err)
	}
	if _, err = fresh.previewAutoDDNSRearm(next, q.ID, q.InstanceID, q.Revision); err == nil || err.Error() != "auto_clock_rollback" {
		t.Fatal("durable attempted high water not recovered", err)
	}
}
