package core

import (
	"bytes"
	"context"
	"encoding/json"
	"happy.local/happy/internal/ddnscloudflare"
	"os"
	"sync"
	"testing"
	"time"
)

// Ordinary (non-race) execution preserves the original 2s provider deadline.
// It is separately selected from the admission race suite.
func TestIndependentAutoManualRunningRejectsDurableAuto(t *testing.T) {
	g, p, probe := autoManualFixture(t)
	a, _, _, _ := autoPopulated(t, g, false)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(release) })
	probe.update = func(ctx context.Context, r ddnscloudflare.Record, content string) (ddnscloudflare.Snapshot, error) {
		close(entered)
		select {
		case <-release:
			return ddnscloudflare.Snapshot{Record: r, Content: content}, nil
		case <-ctx.Done():
			return ddnscloudflare.Snapshot{}, ctx.Err()
		}
	}
	review, e := g.PreviewCloudflareDNS(context.Background(), p, "cloud-home", true)
	if e != nil {
		t.Fatal(e)
	}
	j, e := g.ExecuteCloudflareDNS(context.Background(), p, review.ID, "independent-running", review.ID)
	if e != nil {
		t.Fatal(e)
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("PATCH not entered")
	}
	before, e := os.ReadFile(g.path)
	if e != nil {
		t.Fatal(e)
	}
	var durable diskState
	if e = json.Unmarshal(before, &durable); e != nil {
		t.Fatal(e)
	}
	found := false
	for _, old := range durable.Jobs {
		if old.ID == j.ID && old.Status == "running" {
			found = true
		}
	}
	if !found {
		t.Fatal("provider effect preceded durable running")
	}
	g.mu.Lock()
	original, _ := json.Marshal(g.state)
	_, e = g.commitAutoReplacementLocked(a)
	after, _ := json.Marshal(g.state)
	g.mu.Unlock()
	if e == nil {
		t.Fatal("auto domain accepted conflicting running manual")
	}
	if !bytes.Equal(original, after) {
		t.Fatal("refused auto commit changed RAM")
	}
	disk, e := os.ReadFile(g.path)
	if e != nil || !bytes.Equal(before, disk) {
		t.Fatal("refused auto commit changed disk", e)
	}
	once.Do(func() { close(release) })
	g.cloudflareDNS.workers.Wait()
	receipt, e := g.CloudflareDNSReceipt(p, review.ID, "independent-running")
	if e != nil || receipt.Status != "succeeded" {
		t.Fatal("manual completion", receipt.Status, e)
	}
	if r, w := probe.counts(); r != 1 || w != 1 {
		t.Fatal("unexpected provider count", r, w)
	}
}
