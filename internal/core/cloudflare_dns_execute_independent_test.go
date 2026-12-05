package core

import (
	"context"
	"errors"
	"happy.local/happy/internal/ddnscloudflare"
	"sync"
	"testing"
	"time"
)

func TestIndependentCloudflareReviewExpiresDuringDurableSave(t *testing.T) {
	g, p, probe := cloudflareOperationFixture(t)
	review, e := g.PreviewCloudflareDNS(context.Background(), p, "cloud-home", true)
	if e != nil {
		t.Fatal(e)
	}
	// Isolate approval expiry from the longer-lived issued authority.
	if !p.authority.expires.After(review.Expires.Add(time.Second)) {
		t.Fatal("fixture authority too short")
	}
	g.writer = cloudflareAdmissionHookWriter{g.path, func() { g.now = func() time.Time { return review.Expires.Add(time.Nanosecond) } }}
	_, e = g.ExecuteCloudflareDNS(context.Background(), p, review.ID, "expired-review-save", review.ID)
	g.Close()
	if e == nil {
		t.Error("approval expired during Save but admission returned success")
	}
	if _, w := probe.counts(); w != 0 {
		t.Errorf("expired approval sent %d PATCH", w)
	}
}

type independentTerminalWriter struct {
	path  string
	after bool
}

func (w independentTerminalWriter) Save(s diskState) error {
	terminal := false
	for _, j := range s.Jobs {
		if j.Operation == cloudflareDNSUpdateOperation && j.Status != "running" {
			terminal = true
		}
	}
	if !terminal || w.after {
		if e := (fileStateWriter{w.path}).Save(s); e != nil {
			return e
		}
	}
	if terminal {
		return errors.New("synthetic-terminal-ack-loss")
	}
	return nil
}
func TestIndependentCloudflareTerminalPersistenceUnknown(t *testing.T) {
	for _, after := range []bool{false, true} {
		t.Run(map[bool]string{false: "before", true: "ack-loss"}[after], func(t *testing.T) {
			g, p, probe := cloudflareOperationFixture(t)
			review, e := g.PreviewCloudflareDNS(context.Background(), p, "cloud-home", true)
			if e != nil {
				t.Fatal(e)
			}
			probe.update = func(ctx context.Context, r ddnscloudflare.Record, c string) (ddnscloudflare.Snapshot, error) {
				return ddnscloudflare.Snapshot{Record: r, Content: c}, nil
			}
			g.writer = independentTerminalWriter{g.path, after}
			j, e := g.ExecuteCloudflareDNS(context.Background(), p, review.ID, "terminal-save", review.ID)
			if e != nil {
				t.Fatal(e)
			}
			limit := time.Now().Add(time.Second)
			for time.Now().Before(limit) {
				g.mu.Lock()
				for _, saved := range g.state.Jobs {
					if saved.ID == j.ID {
						j = cloneJob(saved)
					}
				}
				g.mu.Unlock()
				if j.Status != "running" {
					break
				}
				time.Sleep(time.Millisecond)
			}
			if j.Status != "unknown" || j.Code != "persistence_uncertain" {
				t.Fatal("uncertain terminal misreported", j.Status, j.Code)
			}
			g.mu.Lock()
			blocked := g.state.WriteBlocked
			valid := validateCloudflareDNSEvidenceState(g.state)
			g.mu.Unlock()
			if !blocked || valid != nil {
				t.Fatal("RAM evidence not closed", blocked, valid)
			}
			path := g.path
			g.Close()
			reopened, e := Open(path)
			if e != nil {
				t.Fatal(e)
			}
			defer reopened.Close()
			if _, w := probe.counts(); w != 1 {
				t.Fatal("unexpected PATCH count", w)
			}
			for _, saved := range reopened.state.Jobs {
				if saved.ID == j.ID {
					expected := "unknown"
					if after {
						expected = "succeeded"
					}
					if saved.Status != expected {
						t.Fatal("disk truth changed", saved.Status)
					}
					return
				}
			}
			t.Fatal("lost durable execution")
		})
	}
}
func TestIndependentCloudflareConcurrentKeysAndCloseJoin(t *testing.T) {
	g, p, probe := cloudflareOperationFixture(t)
	review, e := g.PreviewCloudflareDNS(context.Background(), p, "cloud-home", true)
	if e != nil {
		t.Fatal(e)
	}
	entered := make(chan struct{})
	cancelled := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	probe.update = func(ctx context.Context, r ddnscloudflare.Record, c string) (ddnscloudflare.Snapshot, error) {
		once.Do(func() { close(entered) })
		<-ctx.Done()
		close(cancelled)
		<-release
		return ddnscloudflare.Snapshot{}, ctx.Err()
	}
	results := make(chan error, 2)
	for _, key := range []string{"concurrent-one", "concurrent-two"} {
		go func(k string) {
			_, err := g.ExecuteCloudflareDNS(context.Background(), p, review.ID, k, review.ID)
			results <- err
		}(key)
	}
	successes := 0
	for i := 0; i < 2; i++ {
		if <-results == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatal("approval not single use", successes)
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("missing provider call")
	}
	done := make(chan struct{})
	go func() { g.Close(); close(done) }()
	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("Close failed cancel")
	}
	select {
	case <-done:
		close(release)
		t.Fatal("Close returned before active provider joined")
	default:
	}
	close(release)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Close failed join")
	}
	if _, w := probe.counts(); w != 1 {
		t.Fatal("multiple PATCH", w)
	}
}

func TestIndependentCloudflareUnknownFenceNewServiceName(t *testing.T) {
	g, p, probe := cloudflareOperationFixture(t)
	review, e := g.PreviewCloudflareDNS(context.Background(), p, "cloud-home", true)
	if e != nil {
		t.Fatal(e)
	}
	j, e := g.ExecuteCloudflareDNS(context.Background(), p, review.ID, "unknown-original", review.ID)
	if e != nil {
		t.Fatal(e)
	}
	until := time.Now().Add(time.Second)
	for time.Now().Before(until) {
		j, e = g.CloudflareDNSReceipt(p, review.ID, "unknown-original")
		if e != nil {
			t.Fatal(e)
		}
		if j.Status != "running" {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if j.Status != "unknown" {
		t.Fatal("missing unknown")
	}
	spec := cloudflareConfigSpec()
	spec.Name = "renamed-cloud-home"
	_, e = g.Preview(p, spec)
	if e == nil || e.Error() != "cloudflare_dns_target_conflict" {
		t.Fatal("new service name did not preserve unique target guard", e)
	}
	if _, e = g.Execute(p, j.PlanID, "unknown-original"); e == nil || e.Error() != "typed_operation_required" {
		t.Fatal("generic returned typed receipt", e)
	}
	if _, e = g.VerifyDDNSFixture(p, j.ID); e == nil {
		t.Fatal("fixture verification accepted Cloudflare job")
	}
	if r, w := probe.counts(); r != 1 || w != 1 {
		t.Fatal("fence or alternate route performed IO", r, w)
	}
}
