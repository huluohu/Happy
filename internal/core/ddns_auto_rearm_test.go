package core

import (
	"os"
	"testing"
	"time"
)

func TestAutoDNSReviewedRearmProcessLocalAndNoDispatch(t *testing.T) {
	g, p, probe, q, t0 := autoPreviewFixture(t)
	review, err := g.prepareAutoDDNSRearm(p, q.ID, q.InstanceID, q.Revision)
	if err != nil {
		t.Fatal(err)
	}
	next, err := g.confirmAutoDDNSRearm(p, review)
	if err != nil || !next.Equal(t0.Add(20*time.Minute)) {
		t.Fatal(next, err)
	}
	if _, err = g.confirmAutoDDNSRearm(p, review); err == nil {
		t.Fatal("review reusable")
	}
	if got, err := g.checkAutoDDNSRearm(p, q.ID); err != nil || !got.Equal(next) {
		t.Fatal(got, err)
	}
	g.now = func() time.Time { return t0.Add(20 * time.Minute) }
	if at, err := g.checkAutoDDNSRearm(p, q.ID); err != nil || !at.Equal(next) {
		t.Fatal("exact due envelope lost", at, err)
	}
	path := g.path
	g.Close()
	fresh, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	fresh.now = func() time.Time { return t0.Add(18 * time.Minute) }
	owner, err := fresh.AuthenticateIdentity("auto-owner", localSyntheticPassword, "fresh-rearm")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = fresh.IssueManagementSession(owner); err != nil {
		t.Fatal(err)
	}
	if _, err = fresh.checkAutoDDNSRearm(owner, q.ID); err == nil {
		t.Fatal("restart revived lease")
	}
	if reads, writes := probe.counts(); reads != 0 || writes != 0 {
		t.Fatal("provider traffic", reads, writes)
	}
}

func TestAutoDNSReviewedRearmDriftAndAmbiguousSave(t *testing.T) {
	for _, tc := range []string{"stale-target", "elapsed-grid", "ack-loss", "explicit-stop", "rollback"} {
		t.Run(tc, func(t *testing.T) {
			g, p, probe, q, t0 := autoPreviewFixture(t)
			review, err := g.prepareAutoDDNSRearm(p, q.ID, q.InstanceID, q.Revision)
			if err != nil {
				t.Fatal(err)
			}
			var fault *autoFailWriter
			switch tc {
			case "stale-target":
				g.mu.Lock()
				g.state.Services[0] = copySpec(g.state.Services[0])
				g.state.Services[0].CloudflareDNS.Content = "192.0.2.84"
				g.mu.Unlock()
			case "elapsed-grid":
				g.now = func() time.Time { return t0.Add(20 * time.Minute) }
			case "ack-loss":
				fault = &autoFailWriter{base: fileStateWriter{g.path}, after: true}
				g.writer = fault
			case "explicit-stop":
				if err = g.retireAutoDDNSRearm(p, q.ID, q.InstanceID, q.Revision); err != nil {
					t.Fatal(err)
				}
			case "rollback":
				g.now = func() time.Time { return t0.Add(16 * time.Minute) }
			}
			before, err := os.ReadFile(g.path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = g.confirmAutoDDNSRearm(p, review); err == nil {
				t.Fatal("unsafe confirmation", tc)
			}
			after, err := os.ReadFile(g.path)
			if err != nil {
				t.Fatal(err)
			}
			if tc != "ack-loss" && string(before) != string(after) {
				t.Fatal("rejected action wrote storage")
			}
			if fault != nil && fault.calls != 1 {
				t.Fatal("ambiguous save should not retry", fault.calls)
			}
			if _, err = g.checkAutoDDNSRearm(p, q.ID); err == nil {
				t.Fatal("rejected confirmation left lease")
			}
			if reads, writes := probe.counts(); reads != 0 || writes != 0 {
				t.Fatal(reads, writes)
			}
		})
	}
}
