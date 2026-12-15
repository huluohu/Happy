package core

import (
	"bytes"
	"encoding/json"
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
	// Occupy every ordinary slot, preserving a full-width image at the
	// reserve boundary. Earlier synthetic history need not repeat all 128
	// services on each write to exercise the live reserved transitions.
	seed.Snapshots = []ConfigSnapshot{{Version: 0, Services: []Spec{}}}
	for i := 1; i < 127; i++ {
		seed.Snapshots = append(seed.Snapshots, ConfigSnapshot{Version: uint64(i), Services: []Spec{copySpec(seed.Services[i-1])}})
	}
	seed.Snapshots = append(seed.Snapshots, ConfigSnapshot{Version: 127, Services: append([]Spec(nil), seed.Services...)})
	ordinary, e := json.Marshal(seed.Snapshots)
	if e != nil {
		t.Fatal(e)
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
	// The reviewed private indexes are available before the worker disposes
	// of its items; Job.Key itself is deliberately absent from disk JSON.
	indexes := make([]string, len(names))
	g.mu.Lock()
	batch := g.bulkStops[review.BatchID]
	if batch == nil || batch.owner.Actor != p.Actor || len(batch.items) != len(indexes) {
		g.mu.Unlock()
		t.Fatal("missing exact prepared bulk state")
	}
	for i, item := range batch.items {
		if item.before.Name != names[i] || item.key == "" {
			g.mu.Unlock()
			t.Fatal("invalid prepared private child index", i)
		}
		indexes[i] = batch.owner.Actor + ":" + item.key
	}
	g.mu.Unlock()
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
	if status.State != "completed" || status.ExpectedVersion != 256 || len(status.Items) != 128 || len(review.Items) != 128 {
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
	for i, item := range status.Items {
		if item.JobID == "" || g.state.Keys[indexes[i]] != item.JobID {
			g.mu.Unlock()
			t.Fatal("live private child index mismatch", i)
		}
	}
	// The final job still has its in-process key. Earlier jobs may already
	// have been normalized by subsequent whole-state JSON snapshots.
	last := g.state.Jobs[len(g.state.Jobs)-1]
	if last.ID != status.Items[len(indexes)-1].JobID || last.Key == "" ||
		last.Actor+":"+last.Key != indexes[len(indexes)-1] {
		g.mu.Unlock()
		t.Fatal("latest job's in-process key does not match its private index")
	}
	retained, e := json.Marshal(g.state.Snapshots[:128])
	g.mu.Unlock()
	if e != nil || !bytes.Equal(retained, ordinary) {
		t.Fatal("reserved worker changed ordinary history", e)
	}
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
	reopened.mu.Lock()
	defer reopened.mu.Unlock()
	if !configurationHistoryValid(reopened.state) || reopened.state.Version != 256 ||
		len(reopened.state.Snapshots) != 256 || len(reopened.state.Snapshots[128].Services) != 128 ||
		len(reopened.state.Jobs) != 128 || len(reopened.state.Keys) != 128 || len(reopened.forwards) != 0 ||
		len(reopened.bulkStops) != 0 {
		t.Fatal("full chain not durable or work resumed after restart")
	}
	retained, e = json.Marshal(reopened.state.Snapshots[:128])
	if e != nil || !bytes.Equal(retained, ordinary) {
		t.Fatal("cold reopen changed ordinary history", e)
	}
	jobsByID := make(map[string]Job, len(reopened.state.Jobs))
	for _, j := range reopened.state.Jobs {
		if _, exists := jobsByID[j.ID]; j.ID == "" || exists {
			t.Fatal("invalid or duplicate durable job identity")
		}
		jobsByID[j.ID] = j
	}
	for i, item := range status.Items {
		approved := review.Items[i]
		if item.Name != names[i] || item.ChildPlanID != approved.ChildPlanID {
			t.Fatal("live child is not the exact reviewed child", i)
		}
		if item.State != "succeeded" || item.Version != uint64(129+i) {
			t.Fatal("live child did not succeed at the expected version", i)
		}
		j, ok := jobsByID[item.JobID]
		if !ok {
			t.Fatal("exact child job is missing after reopen", i)
		}
		delete(jobsByID, item.JobID)
		if j.PlanID != item.ChildPlanID || j.Service != item.Name || j.Actor != p.Actor || j.Digest != approved.AfterDigest {
			t.Fatal("durable job binding differs from the reviewed child", i)
		}
		if j.Version != item.Version || j.Status != "succeeded" || j.Code != item.Code {
			t.Fatal("durable child result differs from the live result", i)
		}
		if j.Key != "" {
			t.Fatal("private job key appeared on the decoded job", i)
		}
		if reopened.state.Keys[indexes[i]] != item.JobID {
			t.Fatal("durable private child index mismatch", i)
		}
	}
	if len(jobsByID) != 0 {
		t.Fatal("durable jobs were not bijectively matched to reviewed children")
	}
	// Still check the old dense history shape and byte ceiling once. This
	// detached read-only model neither changes disk nor replaces any live stop.
	dense := reopened.state
	dense.Snapshots = append([]ConfigSnapshot(nil), dense.Snapshots...)
	for i := 0; i < 127; i++ {
		dense.Snapshots[i].Services = seed.Services
	}
	if !configurationHistoryValid(dense) {
		t.Fatal("dense ordinary history at the full reserve boundary is invalid")
	}
	if e = stateCapacity(dense); e != nil {
		t.Fatal("dense ordinary history no longer fits at the full reserve boundary", e)
	}
}
