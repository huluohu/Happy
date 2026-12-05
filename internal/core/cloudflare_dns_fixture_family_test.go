package core

import (
	"errors"
	"testing"
)

type cloudflareFamilyStopWriter struct{ calls int }

func (w *cloudflareFamilyStopWriter) Save(diskState) error {
	w.calls++
	return errors.New("synthetic-stop-before-any-provider")
}
func TestCloudflareDNSFixtureFamilyBeforeDurableAdmission(t *testing.T) {
	g, p := profileGateway(t)
	if _, e := g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	s := cloudflareConfigSpec()
	plan, e := g.Preview(p, s)
	if e != nil {
		t.Fatal(e)
	}
	// Fault injection models an old/misclassified RAM plan. Never allow its
	// writer to succeed: the original nil-DDNS path cannot run or reach network.
	g.mu.Lock()
	old := g.plans[plan.ID]
	old.Operation = ddnsSyncOperation
	g.plans[plan.ID] = old
	w := &cloudflareFamilyStopWriter{}
	g.writer = w
	g.mu.Unlock()
	_, e = g.Execute(p, plan.ID, "family-execute")
	if e == nil || e.Error() != "ddns_unavailable" || w.calls != 0 {
		t.Fatalf("family gate not before durable admission: code=%v saves=%d", e, w.calls)
	}
}

func TestCloudflareDNSFixtureVerificationRemainsIsolated(t *testing.T) {
	g, p := profileGateway(t)
	if _, e := g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	s := cloudflareConfigSpec()
	plan, e := g.Preview(p, s)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, plan.ID, "family-config"); e != nil {
		t.Fatal(e)
	}
	// Historical malformed fixture tag must not reinterpret a real-provider spec.
	j := Job{Operation: ddnsSyncOperation, Service: s.Name, PlanID: NewID(), ID: NewID(), Actor: p.Actor, Digest: digest(s), Status: "unknown", Code: "interrupted", Version: g.state.Version, At: g.now()}
	g.mu.Lock()
	g.state.Jobs = append(g.state.Jobs, j)
	audits := len(g.state.Audit)
	version := g.state.Version
	g.mu.Unlock()
	if _, e = g.VerifyDDNSFixture(p, j.ID); e == nil {
		t.Fatal("fixture verification accepted real-provider target")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.state.Jobs[len(g.state.Jobs)-1].Status != "unknown" || len(g.state.Audit) != audits || g.state.Version != version {
		t.Fatal("verification changed unknown/state")
	}
}
