package core

import (
	"context"
	"errors"
	"happy.local/happy/internal/ddnscloudflare"
	"testing"
	"time"
)

func TestCloudflareDNSExecutePersistsBeforeOnePatch(t *testing.T) {
	g, p, probe := cloudflareOperationFixture(t)
	review, e := g.PreviewCloudflareDNS(context.Background(), p, "cloud-home", true)
	if e != nil {
		t.Fatal(e)
	}
	observed := make(chan error, 1)
	probe.update = func(ctx context.Context, r ddnscloudflare.Record, content string) (ddnscloudflare.Snapshot, error) {
		disk, e := load(g.path)
		if e == nil {
			found := false
			for _, j := range disk.Jobs {
				if j.Operation == cloudflareDNSUpdateOperation && j.PlanID == review.ID {
					found = j.Status == "running" && j.CloudflareDNS != nil
				}
			}
			if !found {
				e = errors.New("missing durable running before PATCH")
			}
		}
		observed <- e
		return ddnscloudflare.Snapshot{Record: r, Content: content}, nil
	}
	admitted, e := g.ExecuteCloudflareDNS(context.Background(), p, review.ID, "first-update", review.ID)
	if e != nil {
		t.Fatal("explicit execute", e)
	}
	if admitted.Status != "running" || admitted.Version != review.Version {
		t.Fatal("wrong admission receipt")
	}
	select {
	case e := <-observed:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("PATCH absent")
	}
	limit := time.Now().Add(time.Second)
	var done Job
	for time.Now().Before(limit) {
		done, e = g.CloudflareDNSReceipt(p, review.ID, "first-update")
		if e != nil {
			t.Fatal(e)
		}
		if done.Status != "running" {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if done.Status != "succeeded" || done.Code != "ddns_provider_response_verified" || done.ID != admitted.ID {
		t.Fatal("terminal receipt not verified")
	}
	recovered, e := g.ExecuteCloudflareDNS(context.Background(), p, review.ID, "first-update", review.ID)
	if e != nil || recovered.ID != done.ID {
		t.Fatal("same tuple not recoverable", e)
	}
	if _, e = g.ExecuteCloudflareDNS(context.Background(), p, review.ID, "different-key", review.ID); e == nil {
		t.Fatal("consumed review replayed")
	}
	if r, w := probe.counts(); r != 1 || w != 1 {
		t.Fatal("unexpected external calls", r, w)
	}
	if g.state.Version != review.Version {
		t.Fatal("external operation changed config version")
	}
}

type cloudflareAdmissionFailWriter struct {
	path  string
	after bool
}

func (w cloudflareAdmissionFailWriter) Save(s diskState) error {
	if w.after {
		if e := (fileStateWriter{w.path}).Save(s); e != nil {
			return e
		}
	}
	return errors.New("synthetic-ack-failure")
}
func TestCloudflareDNSAdmissionWriteFailureNeverPatches(t *testing.T) {
	for _, after := range []bool{false, true} {
		t.Run(map[bool]string{false: "before-write", true: "after-durable-ack-loss"}[after], func(t *testing.T) {
			g, p, probe := cloudflareOperationFixture(t)
			review, e := g.PreviewCloudflareDNS(context.Background(), p, "cloud-home", true)
			if e != nil {
				t.Fatal(e)
			}
			g.writer = cloudflareAdmissionFailWriter{g.path, after}
			if _, e = g.ExecuteCloudflareDNS(context.Background(), p, review.ID, "uncertain-admission", review.ID); e == nil {
				t.Fatal("failed Save reported accepted")
			}
			if _, w := probe.counts(); w != 0 {
				t.Fatal("PATCH before durable ACK")
			}
			if !g.state.WriteBlocked {
				t.Fatal("uncertain writer not fenced")
			}
			if _, e = g.ExecuteCloudflareDNS(context.Background(), p, review.ID, "new-key", review.ID); e == nil {
				t.Fatal("failed admission rearmed")
			}
			path := g.path
			g.Close()
			if after {
				reopened, e := Open(path)
				if e != nil {
					t.Fatal(e)
				}
				defer reopened.Close()
				found := false
				for _, j := range reopened.state.Jobs {
					if j.PlanID == review.ID {
						found = j.Status == "unknown" && j.Code == "interrupted"
					}
				}
				if !found {
					t.Fatal("ACK-lost running not recovered unknown")
				}
			}
		})
	}
}

type cloudflareAdmissionHookWriter struct {
	path string
	hook func()
}

func (w cloudflareAdmissionHookWriter) Save(s diskState) error {
	if e := (fileStateWriter{w.path}).Save(s); e != nil {
		return e
	}
	w.hook()
	return nil
}
func TestCloudflareDNSSaveCancellationPreventsFirstPatch(t *testing.T) {
	g, p, probe := cloudflareOperationFixture(t)
	review, e := g.PreviewCloudflareDNS(context.Background(), p, "cloud-home", true)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	g.writer = cloudflareAdmissionHookWriter{g.path, cancel}
	if _, e = g.ExecuteCloudflareDNS(ctx, p, review.ID, "cancel-during-save", review.ID); e == nil {
		t.Fatal("cancelled admission accepted")
	}
	if _, w := probe.counts(); w != 0 {
		t.Fatal("PATCH after cancellation during Save")
	}
}
func TestCloudflareDNSAcceptedJobOutlivesRequest(t *testing.T) {
	g, p, probe := cloudflareOperationFixture(t)
	review, e := g.PreviewCloudflareDNS(context.Background(), p, "cloud-home", true)
	if e != nil {
		t.Fatal(e)
	}
	requestEnded := make(chan struct{})
	probe.update = func(ctx context.Context, r ddnscloudflare.Record, content string) (ddnscloudflare.Snapshot, error) {
		select {
		case <-requestEnded:
		case <-ctx.Done():
			return ddnscloudflare.Snapshot{}, ctx.Err()
		}
		if ctx.Err() != nil {
			return ddnscloudflare.Snapshot{}, ctx.Err()
		}
		return ddnscloudflare.Snapshot{Record: r, Content: content}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	j, e := g.ExecuteCloudflareDNS(ctx, p, review.ID, "request-ends", review.ID)
	if e != nil {
		t.Fatal(e)
	}
	cancel()
	close(requestEnded)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		j, e = g.CloudflareDNSReceipt(p, review.ID, "request-ends")
		if e != nil {
			t.Fatal(e)
		}
		if j.Status != "running" {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if j.Status != "succeeded" {
		t.Fatal("accepted job incorrectly inherited HTTP cancellation")
	}
}
func TestCloudflareDNSGenericExecuteCannotReadProviderReceipt(t *testing.T) {
	g, p, probe := cloudflareOperationFixture(t)
	evidence := cloudflareEvidenceFixture()
	j := evidence.Jobs[0]
	j.Actor = p.Actor
	j.Version = g.state.Version
	j.Digest = cloudflareDNSIntentDigest(j.Service, j.Version, j.CloudflareDNS)
	a := evidence.Audit[0]
	a.Actor = j.Actor
	a.Digest = j.Digest
	g.state.Jobs = append(g.state.Jobs, j)
	g.state.Audit = append(g.state.Audit, a)
	g.state.Keys[p.Actor+":provider-receipt"] = j.ID
	if _, e := g.Execute(p, j.PlanID, "provider-receipt"); e == nil || e.Error() != "typed_operation_required" {
		t.Fatal("generic receipt recovery bypassed typed operation", e)
	}
	if r, w := probe.counts(); r != 0 || w != 0 {
		t.Fatal("receipt touched provider")
	}
}

func TestCloudflareDNSExecuteRejectsBeforeAdmission(t *testing.T) {
	g, p, probe := cloudflareOperationFixture(t)
	review, e := g.PreviewCloudflareDNS(context.Background(), p, "cloud-home", true)
	if e != nil {
		t.Fatal(e)
	}
	count := len(g.state.Jobs)
	other, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "second-cf-session")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.IssueManagementSession(other); e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteCloudflareDNS(context.Background(), other, review.ID, "other-session", review.ID); e == nil {
		t.Fatal("cross-session admission")
	}
	forged := Principal{Role: "owner", Actor: p.Actor, Session: p.Session}
	if _, e = g.ExecuteCloudflareDNS(context.Background(), forged, review.ID, "forged-owner", review.ID); e == nil {
		t.Fatal("unissued admission")
	}
	if _, e = g.ExecuteCloudflareDNS(context.Background(), p, review.ID, "wrong-confirm", "yes"); e == nil {
		t.Fatal("nonexact confirm")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e = g.ExecuteCloudflareDNS(ctx, p, review.ID, "cancelled-owner", review.ID); e == nil {
		t.Fatal("cancelled request")
	}
	if _, e = g.ExecuteCloudflareDNS(context.Background(), p, review.ID, "cloud-config", review.ID); e == nil {
		t.Fatal("cross-operation key reuse")
	}
	if len(g.state.Jobs) != count {
		t.Fatal("denial persisted an execution")
	}
	if _, w := probe.counts(); w != 0 {
		t.Fatal("denial PATCH")
	}
	if _, ok := g.plans[review.ID]; !ok {
		t.Fatal("invalid request consumed valid review")
	}
}
func TestCloudflareDNSExpiryDuringSavePreventsFirstPatch(t *testing.T) {
	g, p, probe := cloudflareOperationFixture(t)
	review, e := g.PreviewCloudflareDNS(context.Background(), p, "cloud-home", true)
	if e != nil {
		t.Fatal(e)
	}
	expires := time.Now().Add(120 * time.Millisecond)
	p.authority.expires = expires
	g.writer = cloudflareAdmissionHookWriter{g.path, func() {
		if wait := time.Until(expires) + 5*time.Millisecond; wait > 0 {
			time.Sleep(wait)
		}
	}}
	if _, e = g.ExecuteCloudflareDNS(context.Background(), p, review.ID, "expiry-during-save", review.ID); e == nil {
		t.Fatal("expired authority accepted")
	}
	if _, w := probe.counts(); w != 0 {
		t.Fatal("late PATCH after Save")
	}
	found := false
	for _, j := range g.state.Jobs {
		if j.PlanID == review.ID {
			found = j.Status == "unknown"
		}
	}
	if !found {
		t.Fatal("durable expired admission lost unknown evidence")
	}
}
func TestCloudflareDNSRevocationCancelsActivePatch(t *testing.T) {
	g, p, probe := cloudflareOperationFixture(t)
	review, e := g.PreviewCloudflareDNS(context.Background(), p, "cloud-home", true)
	if e != nil {
		t.Fatal(e)
	}
	entered := make(chan struct{})
	cancelled := make(chan struct{})
	probe.update = func(ctx context.Context, r ddnscloudflare.Record, c string) (ddnscloudflare.Snapshot, error) {
		close(entered)
		<-ctx.Done()
		close(cancelled)
		return ddnscloudflare.Snapshot{}, ctx.Err()
	}
	j, e := g.ExecuteCloudflareDNS(context.Background(), p, review.ID, "revoke-active", review.ID)
	if e != nil {
		t.Fatal(e)
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("PATCH not entered")
	}
	g.RevokeAccountSession(p)
	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("revocation failed to cancel provider")
	}
	g.Close()
	for _, saved := range g.state.Jobs {
		if saved.ID == j.ID {
			if saved.Status != "unknown" {
				t.Fatal("cancelled write claimed success")
			}
			return
		}
	}
	t.Fatal("lost execution")
}
func TestCloudflareDNSUnknownTargetSurvivesCredentialAliasChange(t *testing.T) {
	g, p, probe := cloudflareOperationFixture(t)
	review, e := g.PreviewCloudflareDNS(context.Background(), p, "cloud-home", true)
	if e != nil {
		t.Fatal(e)
	}
	j, e := g.ExecuteCloudflareDNS(context.Background(), p, review.ID, "lost-provider-response", review.ID)
	if e != nil {
		t.Fatal(e)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		j, e = g.CloudflareDNSReceipt(p, review.ID, "lost-provider-response")
		if e != nil {
			t.Fatal(e)
		}
		if j.Status != "running" {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if j.Status != "unknown" {
		t.Fatal("failed provider outcome not unknown")
	}
	spec := cloudflareConfigSpec()
	spec.CloudflareDNS.CredentialRef = "other-alias"
	plan, e := g.Preview(p, spec)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, plan.ID, "change-ref-only"); e != nil {
		t.Fatal(e)
	}
	if _, e = g.PreviewCloudflareDNS(context.Background(), p, "cloud-home", true); e == nil || e.Error() != "cloudflare_dns_unknown_fenced" {
		t.Fatal("alias bypassed historical target fence", e)
	}
	if r, w := probe.counts(); r != 1 || w != 1 {
		t.Fatal("unknown replayed or implicit GET", r, w)
	}
}

func TestCloudflareDNSClockRollbackDuringSaveRetiresReview(t *testing.T) {
	g, p, _ := cloudflareOperationFixture(t)
	review, e := g.PreviewCloudflareDNS(context.Background(), p, "cloud-home", true)
	if e != nil {
		t.Fatal(e)
	}
	before := g.now()
	g.writer = cloudflareAdmissionHookWriter{g.path, func() { g.now = func() time.Time { return before.Add(-time.Second) } }}
	if _, e = g.ExecuteCloudflareDNS(context.Background(), p, review.ID, "rollback-during-save", review.ID); e == nil {
		t.Fatal("clock rollback during Save preserved old review authority")
	}
}
