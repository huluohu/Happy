package core

import (
	"testing"
)

func TestIndependentCloudflareConfigCannotEnterFixturePreview(t *testing.T) {
	g, p := profileGateway(t)
	if _, e := g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	s := cloudflareConfigSpec()
	plan, e := g.Preview(p, s)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, plan.ID, "independent-cloud-config"); e != nil {
		t.Fatal(e)
	}
	beforeJobs, beforeVersion := len(g.state.Jobs), g.state.Version
	review, e := g.PreviewDDNSFixture(p, s.Name)
	if e == nil {
		t.Fatalf("Cloudflare configuration entered fixture execution family: id=%s operation=%s hasFixture=%v", review.ID, review.Operation, review.After.DDNS != nil)
	}
	if len(g.state.Jobs) != beforeJobs || g.state.Version != beforeVersion {
		t.Fatal("rejected family mutated state")
	}
}

func TestIndependentCloudflareOwnerBeforeAndAfterPrimitive(t *testing.T) {
	g, p := profileGateway(t)
	if _, e := g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	s := cloudflareConfigSpec()
	plan, e := g.Preview(p, s)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, plan.ID, "independent-cloud-base"); e != nil {
		t.Fatal(e)
	}
	q, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "independent-unissued")
	if e != nil {
		t.Fatal(e)
	}
	replacement := fixtureSpec("127.0.0.1:18889")
	replacement.Name = s.Name
	disabled := copySpec(s)
	disabled.Enabled = false
	copied := copySpec(s)
	copied.Name = "cloud-copy"
	copied.CloudflareDNS.RecordID = "cccccccccccccccccccccccccccccccc"
	for _, after := range []Spec{replacement, disabled, copied} {
		if _, e := g.Preview(q, after); e == nil {
			t.Fatal("unissued authority previewed protected before/after")
		}
		g.mu.Lock()
		forged := Plan{ID: NewID(), Actor: q.Actor, Session: q.Session, After: after, Version: g.state.Version}
		_, e := g.executePlanLocked(q, forged, "independent-key", q.Actor+":independent-key")
		g.mu.Unlock()
		if e == nil || (e.Error() != "unauthorized" && e.Error() != "forbidden") {
			t.Fatalf("lowest mutation primitive did not enforce issued owner: %v", e)
		}
	}
}
