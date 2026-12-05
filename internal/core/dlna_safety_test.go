package core

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func waitDLNAInactive(t *testing.T, g *Gateway, name string) {
	t.Helper()
	until := time.Now().Add(3 * time.Second)
	for time.Now().Before(until) {
		g.mu.Lock()
		_, active := g.dlna.active[name]
		g.mu.Unlock()
		if !active {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("DLNA runtime not reclaimed")
}
func TestDLNADurableIntentFailureNeverExposesAndFinalUncertaintyRevokes(t *testing.T) {
	for _, point := range []int{1, 2} {
		for _, after := range []bool{false, true} {
			t.Run(strings.Join([]string{map[int]string{1: "pending", 2: "final"}[point], map[bool]string{false: "before", true: "after"}[after]}, "-"), func(t *testing.T) {
				g, p, s := fileLiveGateway(t)
				selection := dlnaOwnedFixture(t, g, p, s)
				draft := dlnaDraft(t, selection)
				review, e := g.PreviewDLNA(context.Background(), p, draft)
				if e != nil {
					t.Fatal(e)
				}
				g.writer = &failingWriter{path: g.path, at: point, after: after}
				job, e := g.ExecuteDLNA(p, review.ID, review.Digest, "dlna-save-failure")
				if point == 1 && e == nil {
					t.Fatal("uncertain pending admitted")
				}
				if point == 2 && e != nil {
					t.Fatal(e)
				}
				waitDLNAInactive(t, g, draft.Name)
				g.mu.Lock()
				blocked := g.state.WriteBlocked
				unknown := false
				for _, j := range g.state.Jobs {
					if j.PlanID == review.ID && j.Status == "unknown" && j.Code == "persistence_uncertain" {
						unknown = true
					}
				}
				g.mu.Unlock()
				if !blocked || !unknown {
					t.Fatalf("uncertain state not fenced %+v %v", job, e)
				}
				listener, e := net.Listen("tcp4", draft.Config.HTTPListen)
				if e != nil {
					t.Fatal("uncertain listener remained", e)
				}
				listener.Close()
				path := g.path
				g.Close()
				reopened, e := Open(path)
				if e != nil {
					t.Fatal(e)
				}
				defer reopened.Close()
				listener, e = net.Listen("tcp4", draft.Config.HTTPListen)
				if e != nil {
					t.Fatal("restart exposed uncertain listener", e)
				}
				listener.Close()
			})
		}
	}
}
func TestDLNAConcurrentIdempotencyAndLogoutReclaim(t *testing.T) {
	g, p, s := fileLiveGateway(t)
	selection := dlnaOwnedFixture(t, g, p, s)
	draft := dlnaDraft(t, selection)
	review, e := g.PreviewDLNA(context.Background(), p, draft)
	if e != nil {
		t.Fatal(e)
	}
	jobs := make(chan Job, 8)
	errs := make(chan error, 8)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			j, e := g.ExecuteDLNA(p, review.ID, review.Digest, "dlna-idempotent")
			if e != nil {
				errs <- e
			} else {
				jobs <- j
			}
		}()
	}
	wg.Wait()
	close(jobs)
	close(errs)
	for e := range errs {
		t.Error(e)
	}
	id := ""
	count := 0
	for j := range jobs {
		count++
		if id == "" {
			id = j.ID
		}
		if j.ID != id {
			t.Fatal("duplicate intent")
		}
	}
	if count != 8 {
		t.Fatal("idempotent callers lost result", count)
	}
	dlnaWait(t, g, p, draft.Name, "listening")
	g.RevokeAccountSession(p)
	waitDLNAInactive(t, g, draft.Name)
	l, e := net.Listen("tcp4", draft.Config.HTTPListen)
	if e != nil {
		t.Fatal("logout listener leaked", e)
	}
	l.Close()
}
func TestDLNASchemaAndClosedReceiptConfigBoundaries(t *testing.T) {
	g, p, s := fileLiveGateway(t)
	selection := dlnaOwnedFixture(t, g, p, s)
	draft := dlnaDraft(t, selection)
	review, e := g.PreviewDLNA(context.Background(), p, draft)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteDLNA(p, review.ID, review.Digest, "dlna-codec-start"); e != nil {
		t.Fatal(e)
	}
	dlnaWait(t, g, p, draft.Name, "listening")
	g.mu.Lock()
	raw, e := json.Marshal(g.state)
	g.mu.Unlock()
	if e != nil {
		t.Fatal(e)
	}
	for _, bad := range []string{strings.Replace(string(raw), `"schema":24`, `"schema":20`, 1), strings.Replace(string(raw), `"dlna":`, `"DLNA":`, 1), strings.Replace(string(raw), `"HTTPListen":`, `"httplisten":`, 1), strings.Replace(string(raw), `"operation":"dlna.start"`, `"Operation":"dlna.start"`, 1), strings.Replace(string(raw), `"operation":"dlna.start"`, `"operation":"dlna.start","operation":"dlna.start"`, 1)} {
		var out diskState
		if json.Unmarshal([]byte(bad), &out) == nil {
			t.Fatal("closed DLNA state bypass accepted")
		}
		if _, e = localDecodeState([]byte(bad)); e == nil {
			t.Fatal("private reader accepted bypass")
		}
	}
	public, e := g.PublicState(p)
	if e != nil {
		t.Fatal(e)
	}
	typed := false
	for _, job := range public.Jobs {
		if job.PlanID == review.ID {
			if job.Operation != dlnaStartOperation {
				t.Fatal("public receipt lost DLNA operation", job.Operation)
			}
			typed = true
		}
	}
	if !typed {
		t.Fatal("typed public job missing")
	}
	b, _ := json.Marshal(public)
	if strings.Contains(string(b), selection.FileID) || strings.Contains(string(b), selection.SHA256) {
		t.Fatal("opaque resource leaked into generic public state")
	}
	if rawDisk, e := os.ReadFile(g.path); e != nil || !strings.Contains(string(rawDisk), `"schema":24`) {
		t.Fatal("schema floor not durable", e)
	}
}

func TestDLNADetachedReceiptNeedsCurrentExactActorNotExecutionKey(t *testing.T) {
	g, p, otherAccount := accessGateway(t)
	job := Job{ID: strings.Repeat("a", 48), PlanID: strings.Repeat("b", 48), Digest: strings.Repeat("c", 64), Actor: p.Actor, Operation: dlnaStartOperation, Service: "original", Status: "succeeded", Version: 1, At: time.Now().UTC()}
	g.mu.Lock()
	g.state.Jobs = append(g.state.Jobs, job)
	g.mu.Unlock()
	g.RevokeAccountSession(p)
	fresh, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "detached-fresh-session")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.DLNAReadReceipt(p, job.PlanID, job.Digest); e == nil {
		t.Fatal("revoked session read receipt")
	}
	got, e := g.DLNAReadReceipt(fresh, job.PlanID, job.Digest)
	if e != nil || got.ID != job.ID {
		t.Fatal("fresh exact owner cannot read without key", got, e)
	}
	other, e := g.AuthenticateIdentity(otherAccount.Username, "synthetic persistent identity fixture", "detached-other-session")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.DLNAReadReceipt(other, job.PlanID, job.Digest); e == nil {
		t.Fatal("different valid owner inherited receipt")
	}
	if _, e = g.DLNAReadReceipt(fresh, job.PlanID, strings.Repeat("d", 64)); e == nil {
		t.Fatal("wrong digest read")
	}
	if _, e = g.ExecuteDLNA(fresh, job.PlanID, job.Digest, "invented-detached-key"); e == nil {
		t.Fatal("detached receipt reconstructed executable approval")
	}
	g.mu.Lock()
	g.state.Jobs = append(g.state.Jobs, job)
	g.mu.Unlock()
	if _, e = g.DLNAReadReceipt(fresh, job.PlanID, job.Digest); e == nil {
		t.Fatal("ambiguous duplicate receipt admitted")
	}
}
