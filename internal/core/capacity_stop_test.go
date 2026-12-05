package core

import (
	"fmt"
	"net"
	"testing"
	"time"
)

// These regressions catch capacity admission treating an enabled-to-disabled
// replacement as a new service or an ordinary history-producing edit. They use
// the existing real store/listener fixtures without changing storage checks.
func capacityStopApply(t *testing.T, g *Gateway, p Principal, s Spec, key string) {
	t.Helper()
	plan, err := g.Preview(p, s)
	if err != nil {
		t.Fatal("fixture preview", err)
	}
	job, err := g.Execute(p, plan.ID, key)
	if err != nil || job.Status != "succeeded" {
		t.Fatal("fixture execute", job.Status, err)
	}
}

func capacityStopAssertClosed(t *testing.T, address string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", address, time.Second)
	if err == nil {
		conn.Close()
		t.Fatal("approved disable left the listener accepting connections")
	}
}

func capacityStopFillSnapshots(t *testing.T, g *Gateway, p Principal, s Spec, count int) {
	t.Helper()
	for len(g.state.Snapshots) < count {
		capacityStopApply(t, g, p, s, fmt.Sprintf("capacity-history-%d", len(g.state.Snapshots)))
	}
}

func TestCapacityStopAtServiceLimit(t *testing.T) {
	g := openTest(t)
	s := spec(t)
	capacityStopApply(t, g, owner, s, "capacity-start")

	// Isolate service count from snapshot count with a valid synthetic saved
	// configuration. Append disabled fixture services; retain all real history.
	// Reopening through Open proves the production loader accepts this state.
	path := g.path
	next := clone(g.state)
	for i := 1; i < 128; i++ {
		disabled := s
		disabled.Name = fmt.Sprintf("capacity-disabled-%03d", i)
		disabled.Enabled = false
		next.Services = append(next.Services, disabled)
	}
	if err := validateServices(next.Services); err != nil {
		t.Fatal("invalid synthetic service-count fixture", err)
	}
	g.Close()
	if err := save(path, next); err != nil {
		t.Fatal(err)
	}
	var err error
	g, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.Close)
	if len(g.state.Services) != 128 || len(g.state.Snapshots) != 1 {
		t.Fatal("service-count boundary is not isolated")
	}
	assertEcho(t, s.Listen)
	s.Enabled = false
	plan, err := g.Preview(owner, s)
	if err != nil {
		assertEcho(t, s.Listen)
		t.Fatalf("disable preview at 128 services and 1 snapshot: %v; enabled listener still forwards real bytes", err)
	}
	job, err := g.Execute(owner, plan.ID, "capacity-stop-service-limit")
	if err != nil || job.Status != "succeeded" {
		t.Fatal("disable execute at service limit", job.Status, err)
	}
	capacityStopAssertClosed(t, s.Listen)
}

func TestCapacityStopAtSnapshotLimit(t *testing.T) {
	g := openTest(t)
	s := spec(t)
	capacityStopApply(t, g, owner, s, "capacity-start")
	capacityStopFillSnapshots(t, g, owner, s, 128)
	if len(g.state.Services) != 1 || len(g.state.Snapshots) != 128 {
		t.Fatal("snapshot boundary is not isolated")
	}
	assertEcho(t, s.Listen)
	s.Enabled = false
	plan, err := g.Preview(owner, s)
	if err != nil {
		assertEcho(t, s.Listen)
		t.Fatalf("disable preview at 128 snapshots and 1 service: %v; enabled listener still forwards real bytes", err)
	}
	job, err := g.Execute(owner, plan.ID, "capacity-stop-snapshot-limit")
	if err != nil || job.Status != "succeeded" {
		t.Fatal("disable execute at snapshot limit", job.Status, err)
	}
	capacityStopAssertClosed(t, s.Listen)
}

func TestCapacityStopAfterPreviewRace(t *testing.T) {
	g := openTest(t)
	s := spec(t)
	capacityStopApply(t, g, owner, s, "capacity-start")
	capacityStopFillSnapshots(t, g, owner, s, 127)
	disabled := s
	disabled.Enabled = false
	stop, err := g.Preview(owner, disabled)
	if err != nil {
		t.Fatal("stop preview below snapshot limit", err)
	}
	// A second real approved edit wins the race and fills the remaining slot.
	// The earlier stop is now stale and must not bypass version binding.
	capacityStopApply(t, g, owner, s, "capacity-racing-edit")
	before := clone(g.state)
	_, err = g.Execute(owner, stop.ID, "capacity-racing-stop")
	if err == nil {
		t.Fatal("stale approval unexpectedly executed")
	}
	t.Logf("valid stop preview at version=%d, snapshots=127; intervening edit reached version=%d, snapshots=%d; Execute returned %v", stop.Version, g.state.Version, len(g.state.Snapshots), err)
	if g.state.Version != before.Version || len(g.state.Jobs) != len(before.Jobs) || len(g.state.Snapshots) != len(before.Snapshots) || len(g.state.Keys) != len(before.Keys) {
		t.Fatal("rejected stale stop changed durable state")
	}
	assertEcho(t, s.Listen)
	// Stale approvals require fresh review. Capacity must not prevent that
	// review from stopping the still-enabled service.
	fresh, err := g.Preview(owner, disabled)
	if err != nil {
		assertEcho(t, s.Listen)
		t.Fatalf("fresh disable preview after snapshot race: %v; rejected Execute wrote no receipt and listener still forwards real bytes", err)
	}
	job, err := g.Execute(owner, fresh.ID, "capacity-fresh-stop")
	if err != nil || job.Status != "succeeded" {
		t.Fatal("fresh disable execute", job.Status, err)
	}
	capacityStopAssertClosed(t, s.Listen)
}

func TestCapacityStopProtectedAtSnapshotLimit(t *testing.T) {
	// Preserve the exact enrolled identity / protected TLS / business-auth
	// lifecycle fixture. An unsupported custody check is a setup failure, not
	// permission to substitute a weaker protected fixture.
	v := newVisitorReturnGatewayFixture(t, "single")
	res, body := v.call(t, "GET", "/site/private.txt", nil)
	visitorTLSStatus(t, res, body, 401, "required")
	padding := spec(t)
	padding.Name, padding.Enabled = "capacity-history-padding", false
	capacityStopFillSnapshots(t, v.g, v.p, padding, 128)
	disabled := copySpec(v.s)
	disabled.Enabled = false
	plan, err := v.g.Preview(v.p, disabled)
	if err != nil {
		res, body = v.call(t, "GET", "/site/private.txt", nil)
		visitorTLSStatus(t, res, body, 401, "required")
		t.Fatalf("protected disable preview at 128 snapshots: %v; protected listener still answers authenticated TLS requests", err)
	}
	job, err := v.g.Execute(v.p, plan.ID, "capacity-protected-stop")
	if err != nil || job.Status != "succeeded" {
		t.Fatal("protected disable execute", job.Status, err)
	}
	capacityStopAssertClosed(t, v.s.Listen)
}
