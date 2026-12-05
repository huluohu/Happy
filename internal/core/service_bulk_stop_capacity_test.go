package core

import (
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

// This is an actual 128-item worker/listener/persistence chain, not the Task0
// count-only model. Initial history is explicitly synthetic and passed through
// production save/Open; every ensuing stop/history/Job is actual batch output.
func TestBulkStopActual128ReservedTransitions(t *testing.T) {
	original, _ := bulkIssuedFixture(t)
	path := original.path
	seed := clone(original.state)
	original.Close()
	target := echo(t)
	var reservations []net.Listener
	defer func() {
		for _, l := range reservations {
			l.Close()
		}
	}()
	names := make([]string, 128)
	for i := 0; i < 128; i++ {
		l, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		reservations = append(reservations, l)
		names[i] = fmt.Sprintf("bulk-%03d", i)
		seed.Services = append(seed.Services, Spec{Name: names[i], Kind: "tcp", Listen: l.Addr().String(), Target: target, Enabled: true, TCPMaxConnections: 2, TCPIdleSeconds: 3})
	}
	seed.Version = 128
	seed.AppliedVersion = 128
	seed.Snapshots = nil
	for i := 0; i < 128; i++ {
		seed.Snapshots = append(seed.Snapshots, ConfigSnapshot{Version: uint64(i), Services: append([]Spec(nil), seed.Services...)})
	}
	if e := save(path, seed); e != nil {
		t.Fatal(e)
	}
	for _, l := range reservations {
		l.Close()
	}
	reservations = nil
	g, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	p, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "actual-128")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	for _, s := range seed.Services {
		c, e := net.DialTimeout("tcp4", s.Listen, time.Second)
		if e != nil {
			t.Fatal(s.Name, e)
		}
		c.SetDeadline(time.Now().Add(time.Second))
		if _, e = c.Write([]byte("x")); e != nil {
			c.Close()
			t.Fatal(e)
		}
		var b [1]byte
		if _, e = io.ReadFull(c, b[:]); e != nil || b[0] != 'x' {
			c.Close()
			t.Fatal("real initial listener", e)
		}
		c.Close()
	}
	started := time.Now()
	review, e := g.PreviewBulkStop(p, names, g.state.Version)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.StartBulkStop(p, review.BatchID, review.Digest, true); e != nil {
		t.Fatal(e)
	}
	timeout := time.NewTimer(31 * time.Minute)
	defer timeout.Stop()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var status BulkStopStatus
	lastReported := uint64(128)
	for {
		select {
		case <-timeout.C:
			t.Fatal("128 worker did not finish within execution+join budget")
		case <-ticker.C:
		}
		g.mu.Lock()
		status = copyBulkStatus(g.bulkStops[review.BatchID].status)
		g.mu.Unlock()
		if status.ExpectedVersion >= lastReported+16 {
			lastReported = status.ExpectedVersion
			t.Logf("actual128 completed=%d elapsed=%s", status.ExpectedVersion-128, time.Since(started))
		}
		if status.State != "running" {
			break
		}
	}
	t.Logf("actual128 terminal=%s completed=%d elapsed=%s", status.State, status.ExpectedVersion-128, time.Since(started))
	if status.State != "completed" || status.ExpectedVersion != 256 {
		t.Fatal("128 batch did not fully complete; deadline/partial is not a pass", status.State, status.ExpectedVersion)
	}
	g.mu.Lock()
	if len(g.state.Snapshots) != 256 || len(g.state.Jobs) != 128 || len(g.state.Keys) != 128 || !configurationHistoryValid(g.state) {
		g.mu.Unlock()
		t.Fatal("full retained chain invalid")
	}
	for _, s := range g.state.Services {
		if s.Enabled {
			g.mu.Unlock()
			t.Fatal("still enabled")
		}
	}
	g.mu.Unlock()
	for _, s := range seed.Services {
		capacityStopAssertClosed(t, s.Listen)
	}
	bulkFixture(t, g, "actual128-complete")
	g.Close()
	reopened, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	if !configurationHistoryValid(reopened.state) || reopened.state.Version != 256 {
		t.Fatal("full chain not durable")
	}
}
