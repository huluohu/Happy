package core

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"happy.local/happy/internal/identity"
	"happy.local/happy/internal/waf"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func wafTestPolicy() waf.Policy {
	return waf.Policy{Version: "coraza-typed-v1", Mode: "enforce", Rules: []waf.Rule{{ID: 1001, Phase: 2, Variable: "ARGS", Operator: "detectSQLi"}}, MaxRequestBytes: 65536, MaxResponseBytes: 65536, MaxHeaderBytes: 8192, MaxConcurrent: 4, TimeoutMillis: 1000}
}
func wafGatewayFixture(t *testing.T) (*Gateway, Principal, Spec, *atomic.Int32) {
	t.Helper()
	g, p := grpcGatewayFixture(t)
	calls := new(atomic.Int32)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "safe")
	}))
	t.Cleanup(up.Close)
	s := Spec{Name: "protected-http", Kind: "http", Listen: freeAddress(t), Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true}
	grpcGatewayApply(t, g, p, s, "create-waf-http")
	return g, p, s, calls
}
func wafApply(t *testing.T, g *Gateway, p Principal, s Spec, policy waf.Policy, key string) Job {
	t.Helper()
	stage, e := g.StageWAF(context.Background(), p, WAFStageDraft{Service: s.Name, Version: g.state.Version, Policy: policy})
	if e != nil {
		t.Fatal("stage", e)
	}
	plan, e := g.PreviewWAF(context.Background(), p, WAFDraft{Service: s.Name, Version: g.state.Version, StageID: stage.ID, Enabled: true})
	if e != nil {
		t.Fatal("preview", e)
	}
	if _, e = g.Execute(p, plan.ID, "generic-"+key); e == nil {
		t.Fatal("generic execute accepted WAF plan")
	}
	job, e := g.ExecuteWAF(p, plan.ID, key)
	if e != nil || job.Status != "succeeded" {
		t.Fatal("execute", job, e)
	}
	return job
}
func wafHTTPStatus(t *testing.T, s Spec, query string) int {
	t.Helper()
	resp, e := http.Get("http://" + s.Listen + query)
	if e != nil {
		t.Fatal(e)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode
}
func TestWAFGatewayApprovedEngineRollbackAndReopen(t *testing.T) {
	g, p, s, calls := wafGatewayFixture(t)
	first := wafApply(t, g, p, s, wafTestPolicy(), "enable-waf")
	if status := wafHTTPStatus(t, s, "/?q=1%20OR%201%3D1--"); status != 403 || calls.Load() != 0 {
		t.Fatal("real WAF not before upstream", status, calls.Load())
	}
	detect := wafTestPolicy()
	detect.Mode = "detect"
	wafApply(t, g, p, s, detect, "detect-waf")
	if status := wafHTTPStatus(t, s, "/?q=1%20OR%201%3D1--"); status != 200 || calls.Load() != 1 {
		t.Fatal("detect blocked upstream", status, calls.Load())
	}
	plan, e := g.PreviewWAF(context.Background(), p, WAFDraft{Service: s.Name, Version: g.state.Version, RollbackRevision: first.Version, Enabled: true})
	if e != nil {
		t.Fatal("rollback preview", e)
	}
	if job, e := g.ExecuteWAF(p, plan.ID, "rollback-waf"); e != nil || job.Status != "succeeded" {
		t.Fatal(job, e)
	}
	if status := wafHTTPStatus(t, s, "/?q=1%20OR%201%3D1--"); status != 403 {
		t.Fatal("historical policy not recompiled/enforced", status)
	}
	raw, e := os.ReadFile(g.path)
	if e != nil || !strings.Contains(string(raw), "wafBindings") {
		t.Fatal("WAF version store not persisted", e)
	}
	public, e := g.PublicState(p)
	if e != nil {
		t.Fatal(e)
	}
	b, _ := json.Marshal(public)
	if strings.Contains(string(b), "wafBindings") {
		t.Fatal("private rules leaked through generic state")
	}
	path := g.path
	g.Close()
	reopened, e := Open(path)
	if e != nil {
		t.Fatal("reopen", e)
	}
	defer reopened.Close()
	fresh, e := reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "waf-restart-fresh")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = reopened.IssueManagementSession(fresh); e != nil {
		t.Fatal(e)
	}
	view, e := reopened.ReadWAF(fresh, s.Name)
	if e != nil || view.Status != "restart_locked" || !view.RestartLocked || reopened.forwards[s.Name] != nil {
		t.Fatal("restart silently restored WAF-managed listener", view, e)
	}
	wafApply(t, reopened, fresh, s, wafTestPolicy(), "explicit-restore-waf")
	if status := wafHTTPStatus(t, s, "/?q=1%20OR%201%3D1--"); status != 403 {
		t.Fatal("fresh restore approval failed", status)
	}
}
func TestWAFGatewayStageOwnerAndBindingFailClosed(t *testing.T) {
	g, p, s, _ := wafGatewayFixture(t)
	wafApply(t, g, p, s, wafTestPolicy(), "initial-waf")
	changed := s
	changed.Target = freeAddress(t)
	if _, e := g.Preview(p, changed); e == nil {
		t.Fatal("live WAF service binding changed")
	}
	s.Enabled = false
	grpcGatewayApply(t, g, p, s, "stop-bound-http")
	changed = s
	changed.Target = freeAddress(t)
	grpcGatewayApply(t, g, p, changed, "edit-stopped-bound-http")
	changed.Enabled = true
	if _, e := g.Preview(p, changed); e == nil {
		t.Fatal("stale binding enabled without new WAF approval")
	}
	stage, e := g.StageWAF(context.Background(), p, WAFStageDraft{Service: s.Name, Version: g.state.Version, Policy: wafTestPolicy()})
	if e != nil {
		t.Fatal(e)
	}
	plan, e := g.PreviewWAF(context.Background(), p, WAFDraft{Service: s.Name, Version: g.state.Version, StageID: stage.ID, Enabled: true})
	if e != nil {
		t.Fatal(e)
	}
	if e = g.CancelWAF(p, plan.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteWAF(p, plan.ID, "canceled-waf"); e == nil {
		t.Fatal("canceled approval executed")
	}
}

func TestWAFGatewayViewAndRetainedHistory(t *testing.T) {
	g, p, s, _ := wafGatewayFixture(t)
	for i := 0; i < 10; i++ {
		wafApply(t, g, p, s, wafTestPolicy(), "history-"+strings.Repeat("x", i+1))
	}
	view, e := g.ReadWAF(p, s.Name)
	if e != nil || len(view.Versions) != 8 || view.Digest == "" {
		t.Fatal("bounded privileged version store", view, e)
	}
	if _, e = g.ReadWAF(Principal{Role: "owner", Actor: p.Actor, Session: p.Session}, s.Name); e == nil {
		t.Fatal("unissued read")
	}
	b, _ := wafStateBinding(g.state, s.Name)
	if b.Versions[0].Revision == 2 {
		t.Fatal("old history not evicted")
	}
}

func TestWAFPrivateStateRejectsDowngradeAndCorruption(t *testing.T) {
	g, p, s, _ := wafGatewayFixture(t)
	wafApply(t, g, p, s, wafTestPolicy(), "strict-state-waf")
	raw, e := json.Marshal(g.state)
	if e != nil {
		t.Fatal(e)
	}
	var doc map[string]json.RawMessage
	json.Unmarshal(raw, &doc)
	cases := map[string][]byte{}
	missing := map[string]json.RawMessage{}
	for k, v := range doc {
		missing[k] = v
	}
	delete(missing, "wafBindings")
	cases["missing-container"], _ = json.Marshal(missing)
	cases["engine-version"] = []byte(strings.Replace(string(raw), `"engine":"coraza-v3.8.1"`, `"engine":"coraza-v3.0.0"`, 1))
	cases["alias-binding"] = []byte(strings.Replace(string(raw), `"specDigest":`, `"SpecDigest":`, 1))
	cases["missing-enabled"] = []byte(strings.Replace(string(raw), `"enabled":true,"pending":false,`, `"pending":false,`, 1))
	for name, b := range cases {
		t.Run(name, func(t *testing.T) {
			var state diskState
			if e := json.Unmarshal(b, &state); e == nil {
				t.Fatal("unsafe private state accepted")
			}
		})
	}
}

type wafSaveHook func(diskState) error

func (f wafSaveHook) Save(s diskState) error { return f(s) }
func TestWAFGatewayUncertainWritesDoNotRestoreUnfilteredService(t *testing.T) {
	for _, disable := range []bool{false, true} {
		for at := 1; at <= 3; at++ {
			t.Run(fmt.Sprintf("disable=%v/save=%d", disable, at), func(t *testing.T) {
				g, p, s, calls := wafGatewayFixture(t)
				if disable {
					wafApply(t, g, p, s, wafTestPolicy(), "before-disable")
				}
				var draft WAFDraft
				draft.Service = s.Name
				draft.Version = g.state.Version
				draft.Enabled = !disable
				if !disable {
					stage, e := g.StageWAF(context.Background(), p, WAFStageDraft{Service: s.Name, Version: draft.Version, Policy: wafTestPolicy()})
					if e != nil {
						t.Fatal(e)
					}
					draft.StageID = stage.ID
				}
				plan, e := g.PreviewWAF(context.Background(), p, draft)
				if e != nil {
					t.Fatal(e)
				}
				base := g.writer
				n := 0
				g.writer = wafSaveHook(func(state diskState) error {
					n++
					if e := base.Save(state); e != nil {
						return e
					}
					if n == at {
						return errors.New("synthetic uncertain durable write")
					}
					return nil
				})
				if _, e = g.ExecuteWAF(p, plan.ID, "uncertain-waf-change"); e == nil || e.Error() != "outcome_unknown" {
					t.Fatal(e)
				}
				if g.forwards[s.Name] != nil || !g.state.WriteBlocked {
					t.Fatal("uncertain runtime retained")
				}
				path := g.path
				g.Close()
				reopened, e := Open(path)
				if e != nil {
					t.Fatal(e)
				}
				defer reopened.Close()
				if at <= 3 {
					resp, e := (&http.Client{Timeout: time.Second}).Get("http://" + s.Listen + "/?q=benign")
					if e == nil {
						io.Copy(io.Discard, resp.Body)
						resp.Body.Close()
						if resp.StatusCode < 400 {
							t.Fatal("uncertain pending intent reopened unfiltered", resp.StatusCode)
						}
					}
					if calls.Load() != 0 {
						t.Fatal("uncertain reopen reached upstream")
					}
					fresh, e := reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "uncertain-restore-owner")
					if e != nil {
						t.Fatal(e)
					}
					if _, e = reopened.IssueManagementSession(fresh); e != nil {
						t.Fatal(e)
					}
					wafApply(t, reopened, fresh, s, wafTestPolicy(), "fresh-after-uncertain")
					if code := wafHTTPStatus(t, s, "/?q=1%20OR%201%3D1--"); code != 403 {
						t.Fatal("pending recovery not complete", code)
					}

				}
			})
		}
	}
}
func TestWAFGatewayAuthorityRecheckedAtEverySaveBoundary(t *testing.T) {
	for at := 1; at <= 3; at++ {
		t.Run(fmt.Sprint(at), func(t *testing.T) {
			g, p, s, _ := wafGatewayFixture(t)
			stage, e := g.StageWAF(context.Background(), p, WAFStageDraft{Service: s.Name, Version: g.state.Version, Policy: wafTestPolicy()})
			if e != nil {
				t.Fatal(e)
			}
			plan, e := g.PreviewWAF(context.Background(), p, WAFDraft{Service: s.Name, Version: g.state.Version, StageID: stage.ID, Enabled: true})
			if e != nil {
				t.Fatal(e)
			}
			base := g.writer
			n := 0
			g.writer = wafSaveHook(func(state diskState) error {
				n++
				e := base.Save(state)
				if n == at {
					g.now = func() time.Time { return plan.Expires.Add(time.Second) }
				}
				return e
			})
			if j, e := g.ExecuteWAF(p, plan.ID, "expire-waf-save"); e == nil || j.Status == "succeeded" {
				t.Fatal("expired authority finalized", j, e)
			}
			if g.forwards[s.Name] != nil {
				t.Fatal("expired policy runtime retained")
			}
			path := g.path
			g.Close()
			reopened, e := Open(path)
			if e != nil {
				t.Fatal(e)
			}
			defer reopened.Close()
			resp, e := (&http.Client{Timeout: time.Second}).Get("http://" + s.Listen + "/?q=benign")
			if e == nil {
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode < 400 {
					t.Fatal("expired durable terminal reopened active service")
				}
			}
		})
	}
}

func TestWAFGatewayExistingAuthAndCORSRunBeforeEngine(t *testing.T) {
	g, p := credentialGateway(t)
	if _, e := g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	var calls atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "owned")
	}))
	defer up.Close()
	cert, key := frontendSyntheticMaterial(t)
	cp, e := g.PreviewPublicCertificate(p, "server-cert", string(cert), true)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, cp.ID, "waf-auth-public-cert"); e != nil {
		t.Fatal(e)
	}
	s := Spec{Name: "waf-auth-cors", Kind: "http", Listen: freeAddress(t), Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true, HTTPCORS: &HTTPCORSPolicy{Origins: []string{"https://client.test"}, Methods: []string{"GET"}}}
	_, port, _ := net.SplitHostPort(s.Listen)
	s.HTTPHost = net.JoinHostPort("business.test", port)
	grpcGatewayApply(t, g, p, s, "waf-auth-base-http")
	frontendApprove(t, g, p, s, key)
	s, _ = wafService(g.state, s.Name)
	s.Enabled = false
	grpcGatewayApply(t, g, p, s, "stop-before-business-auth")
	s.Enabled = true
	s.HTTPAuth = &BusinessAuthPolicy{Version: "rebuild-v1", Mode: "basic"}
	st, e := g.StageBusinessAuth(p, s.Name, "visitor", "correct horse synthetic business password")
	if e != nil {
		t.Fatal(e)
	}
	pl, e := g.PreviewBusinessAuth(p, s, st.ID)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, pl.ID, "waf-create-with-basic"); e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(cert)
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "business.test", MinVersion: tls.VersionTLS12}, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", s.Listen)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
	policy := wafTestPolicy()
	policy.Rules = []waf.Rule{{ID: 1001, Phase: 1, Variable: "REQUEST_URI", Operator: "contains", Pattern: "attack"}}
	wafApply(t, g, p, s, policy, "waf-auth-cors-enable")
	get := func(method string, auth bool, preflight bool) int {
		req, _ := http.NewRequest(method, "https://"+s.HTTPHost+"/attack", nil)
		req.Header.Set("Origin", "https://client.test")
		if auth {
			req.SetBasicAuth("visitor", "correct horse synthetic business password")
		}
		if preflight {
			req.Header.Set("Access-Control-Request-Method", "GET")
		}
		resp, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := get("GET", false, false); code != 401 {
		t.Fatal("auth not before WAF", code)
	}
	if code := get("OPTIONS", true, true); code != 204 {
		t.Fatal("CORS preflight not before WAF", code)
	}
	if code := get("GET", true, false); code != 403 {
		t.Fatal("authorized request bypassed WAF", code)
	}
	view, e := g.ReadWAF(p, s.Name)
	if e != nil || view.Requests != 1 || calls.Load() != 0 {
		t.Fatal("local gates invoked engine/upstream", view, e, calls.Load())
	}
}
func TestWAFGatewayReplacementCancelsOwnedInFlightUpstream(t *testing.T) {
	g, p := grpcGatewayFixture(t)
	entered := make(chan struct{})
	canceled := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { close(entered); <-r.Context().Done(); close(canceled) }))
	defer up.Close()
	s := Spec{Name: "waf-cancel", Kind: "http", Listen: freeAddress(t), Target: strings.TrimPrefix(up.URL, "http://"), Enabled: true}
	grpcGatewayApply(t, g, p, s, "waf-create-cancel")
	policy := wafTestPolicy()
	policy.TimeoutMillis = 5000
	wafApply(t, g, p, s, policy, "waf-first-cancel")
	done := make(chan struct{})
	go func() {
		defer close(done)
		resp, e := (&http.Client{Timeout: 3 * time.Second}).Get("http://" + s.Listen + "/slow")
		if e == nil {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("owned upstream not entered")
	}
	policy.Mode = "detect"
	wafApply(t, g, p, s, policy, "waf-replace-cancel")
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("old engine failed to cancel owned upstream")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("old handler failed to join")
	}
}

func TestWAFGatewayIssuedScopedAuthorityAndCurrentRollbackBinding(t *testing.T) {
	g, p, s, _ := wafGatewayFixture(t)
	first := wafApply(t, g, p, s, wafTestPolicy(), "waf-before-scope")
	verifier, e := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash("synthetic waf scoped account secret")
	if e != nil {
		t.Fatal(e)
	}
	for _, role := range []string{"owner", "viewer"} {
		if e = g.applyIdentity(p.Actor, g.state.Identity.Version(), identity.Change{Operation: "create", Account: identity.Account{Username: "waf-" + role, DisplayName: "WAF scoped " + role, Role: role, Scoped: true, ServiceNames: []string{s.Name}}, Verifier: verifier}); e != nil {
			t.Fatal(e)
		}
	}
	scoped, e := g.AuthenticateIdentity("waf-owner", "synthetic waf scoped account secret", "waf-scoped-owner")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.IssueManagementSession(scoped); e != nil {
		t.Fatal(e)
	}
	viewer, e := g.AuthenticateIdentity("waf-viewer", "synthetic waf scoped account secret", "waf-scoped-viewer")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.IssueManagementSession(viewer); e != nil {
		t.Fatal(e)
	}
	if _, e = g.ReadWAF(viewer, s.Name); e == nil {
		t.Fatal("viewer read private policies")
	}
	if _, e = g.StageWAF(context.Background(), scoped, WAFStageDraft{Service: "outside-scope", Version: g.state.Version, Policy: wafTestPolicy()}); e == nil {
		t.Fatal("scoped owner staged another service")
	}
	stage, e := g.StageWAF(context.Background(), scoped, WAFStageDraft{Service: s.Name, Version: g.state.Version, Policy: wafTestPolicy()})
	if e != nil {
		t.Fatal("scoped positive control", e)
	}
	if _, e = g.PreviewWAF(context.Background(), p, WAFDraft{Service: s.Name, Version: g.state.Version, StageID: stage.ID, Enabled: true}); e == nil {
		t.Fatal("owner borrowed another issued authority's stage")
	}
	oldDigest := wafSpecDigest(s)
	s.Enabled = false
	grpcGatewayApply(t, g, p, s, "stop-before-waf-rollback")
	s.Target = freeAddress(t)
	grpcGatewayApply(t, g, p, s, "retarget-before-waf-rollback")
	plan, e := g.PreviewWAF(context.Background(), p, WAFDraft{Service: s.Name, Version: g.state.Version, Enabled: true, RollbackRevision: first.Version})
	if e != nil {
		t.Fatal(e)
	}
	if plan.WAF.SpecDigest == oldDigest || plan.WAF.SpecDigest != wafSpecDigest(s) || plan.After.Target != s.Target {
		t.Fatal("rollback restored historical authority/target", plan.WAF)
	}
	// Published history must be detached from this public read projection.
	view, e := g.ReadWAF(p, s.Name)
	if e != nil {
		t.Fatal(e)
	}
	view.Versions[0].Policy.Rules[0].Operator = "exec"
	again, e := g.ReadWAF(p, s.Name)
	if e != nil || again.Versions[0].Policy.Rules[0].Operator != "detectSQLi" {
		t.Fatal("view mutated persisted policy")
	}
}
func TestWAFPrivateStateRequiresExactJobBinding(t *testing.T) {
	g, p, s, _ := wafGatewayFixture(t)
	wafApply(t, g, p, s, wafTestPolicy(), "binding-job")
	for _, kind := range []string{"missing-job", "wrong-job", "wrong-digest", "running-terminal"} {
		t.Run(kind, func(t *testing.T) {
			state := clone(g.state)
			b := &state.WAF.Bindings[0]
			switch kind {
			case "missing-job":
				state.Jobs = state.Jobs[:len(state.Jobs)-1]
			case "wrong-job":
				b.JobID = state.Jobs[0].ID
			case "wrong-digest":
				state.Jobs[len(state.Jobs)-1].Digest = strings.Repeat("0", 64)
			case "running-terminal":
				state.Jobs[len(state.Jobs)-1].Status = "running"
			}
			raw, _ := json.Marshal(state)
			var result diskState
			if e := json.Unmarshal(raw, &result); e == nil {
				t.Fatal("unbound WAF terminal accepted")
			}
		})
	}
}

func TestWAFConfirmedDisableAlsoNeedsFreshRestartApproval(t *testing.T) {
	g, p, s, _ := wafGatewayFixture(t)
	wafApply(t, g, p, s, wafTestPolicy(), "waf-enable-before-disable")
	plan, e := g.PreviewWAF(context.Background(), p, WAFDraft{Service: s.Name, Version: g.state.Version, Enabled: false})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteWAF(p, plan.ID, "waf-confirm-disable"); e != nil {
		t.Fatal(e)
	}
	if code := wafHTTPStatus(t, s, "/"); code != 200 {
		t.Fatal(code)
	}
	path := g.path
	g.Close()
	reopened, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	fresh, e := reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "waf-disabled-fresh")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = reopened.IssueManagementSession(fresh); e != nil {
		t.Fatal(e)
	}
	view, e := reopened.ReadWAF(fresh, s.Name)
	if e != nil || view.Status != "restart_locked" || view.Enabled || !view.RestartLocked || reopened.forwards[s.Name] != nil {
		t.Fatal("disabled profile hid restart lock", view, e)
	}
	if _, e = reopened.ExecuteWAF(fresh, plan.ID, "waf-confirm-disable"); e == nil {
		t.Fatal("old key looked like a recovery action")
	}
	restore, e := reopened.PreviewWAF(context.Background(), fresh, WAFDraft{Service: s.Name, Version: view.Version, Enabled: false})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = reopened.ExecuteWAF(fresh, restore.ID, "waf-explicit-disabled-restore"); e != nil {
		t.Fatal(e)
	}
	if code := wafHTTPStatus(t, s, "/"); code != 200 {
		t.Fatal("fresh disabled restore unavailable", code)
	}
}
func TestWAFLedgerBoundsAndDescriptorCustody(t *testing.T) {
	g, p, s, _ := wafGatewayFixture(t)
	for i := 0; i < wafLedgerServiceLimit; i++ {
		wafApply(t, g, p, s, wafTestPolicy(), fmt.Sprintf("bounded-ledger-%d", i))
	}
	before, _ := os.ReadFile(g.path + ".waf-intents")
	if _, e := g.StageWAF(context.Background(), p, WAFStageDraft{Service: s.Name, Version: g.state.Version, Policy: wafTestPolicy()}); e == nil {
		t.Fatal("ledger exhaustion admitted a new change")
	}
	after, _ := os.ReadFile(g.path + ".waf-intents")
	if string(before) != string(after) {
		t.Fatal("ledger evidence was compacted/GCed")
	}
	g2, p2, s2, _ := wafGatewayFixture(t)
	wafApply(t, g2, p2, s2, wafTestPolicy(), "custody-first")
	stage, e := g2.StageWAF(context.Background(), p2, WAFStageDraft{Service: s2.Name, Version: g2.state.Version, Policy: wafTestPolicy()})
	if e != nil {
		t.Fatal(e)
	}
	plan, e := g2.PreviewWAF(context.Background(), p2, WAFDraft{Service: s2.Name, Version: g2.state.Version, StageID: stage.ID, Enabled: true})
	if e != nil {
		t.Fatal(e)
	}
	name := g2.path + ".waf-intents"
	raw, _ := os.ReadFile(name)
	if e = os.Rename(name, name+".replaced"); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(name, raw, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = g2.ExecuteWAF(p2, plan.ID, "must-not-adopt-replacement"); e == nil || g2.forwards[s2.Name] != nil {
		t.Fatal("reopened/re-adopted a replacement path", e)
	}
}
func TestWAFLedgerDeletedAliasedAndCrossInstanceArtifactsFailClosed(t *testing.T) {
	g, p, s, _ := wafGatewayFixture(t)
	wafApply(t, g, p, s, wafTestPolicy(), "ledger-artifact")
	path := g.path
	state := clone(g.state)
	raw, _ := os.ReadFile(path + ".waf-intents")
	g.Close()
	for _, kind := range []string{"deleted", "aliased", "wrong-policy", "epoch", "world-readable", "truncated", "cross-path"} {
		t.Run(kind, func(t *testing.T) {
			os.Remove(path + ".waf-intents")
			value := append([]byte{}, raw...)
			mode := os.FileMode(0600)
			switch kind {
			case "deleted":
			case "aliased":
				value = []byte(strings.Replace(string(value), `"jobId":`, `"JobID":`, 1))
			case "wrong-policy":
				value = []byte(strings.Replace(string(value), `"policyDigest":"`, `"policyDigest":"0`, 1))
			case "epoch":
				value = []byte(strings.Replace(string(value), `"identityEpoch":"`, `"identityEpoch":"other-`, 1))
			case "world-readable":
				mode = 0644
			case "truncated":
				value = value[:len(value)-1]
			case "cross-path":
				other := filepath.Join(t.TempDir(), "state.json")
				os.WriteFile(other+".waf-intents", value, 0600)
				if ledger, e := loadWAFLedger(other, state); e == nil {
					if ledger != nil && ledger.file != nil {
						ledger.file.Close()
					}
					t.Fatal("cross-instance artifact adopted")
				}
				return
			}
			if kind != "deleted" {
				if e := os.WriteFile(path+".waf-intents", value, mode); e != nil {
					t.Fatal(e)
				}
			}
			if ledger, e := loadWAFLedger(path, state); e == nil {
				if ledger != nil && ledger.file != nil {
					ledger.file.Close()
				}
				t.Fatal("unsafe ledger adopted")
			}
		})
	}
}

func TestWAFLedgerDurableAcceptanceFailureOrExpiryDoesNotAdoptOnRestart(t *testing.T) {
	for _, kind := range []string{"after-sync-error", "expires-during-sync"} {
		t.Run(kind, func(t *testing.T) {
			g, p, s, calls := wafGatewayFixture(t)
			stage, e := g.StageWAF(context.Background(), p, WAFStageDraft{Service: s.Name, Version: g.state.Version, Policy: wafTestPolicy()})
			if e != nil {
				t.Fatal(e)
			}
			plan, e := g.PreviewWAF(context.Background(), p, WAFDraft{Service: s.Name, Version: g.state.Version, StageID: stage.ID, Enabled: true})
			if e != nil {
				t.Fatal(e)
			}
			g.wafLedgerSync = func(f *os.File) error {
				if e := f.Sync(); e != nil {
					return e
				}
				if kind == "after-sync-error" {
					return errors.New("synthetic uncertain accepted ledger sync")
				}
				g.now = func() time.Time { return plan.Expires.Add(time.Second) }
				return nil
			}
			if _, e = g.ExecuteWAF(p, plan.ID, "ledger-boundary"); e == nil {
				t.Fatal("uncertain ledger mutation reported success")
			}
			path := g.path
			g.Close()
			reopened, e := Open(path)
			if e != nil {
				t.Fatal(e)
			}
			defer reopened.Close()
			resp, e := (&http.Client{Timeout: time.Second}).Get("http://" + s.Listen + "/")
			if e == nil {
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode < 400 {
					t.Fatal("ledger intent adopted as live authority")
				}
			}
			if calls.Load() != 0 {
				t.Fatal("unfiltered upstream reached")
			}
			fresh, e := reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "ledger-boundary-new-owner")
			if e != nil {
				t.Fatal(e)
			}
			if _, e = reopened.IssueManagementSession(fresh); e != nil {
				t.Fatal(e)
			}
			view, e := reopened.ReadWAF(fresh, s.Name)
			if e != nil || view.Status != "unknown" || !view.RestartLocked {
				t.Fatal(view, e)
			}
			wafApply(t, reopened, fresh, s, wafTestPolicy(), "ledger-boundary-fresh-restore")
			if code := wafHTTPStatus(t, s, "/?q=1%20OR%201%3D1--"); code != 403 {
				t.Fatal("fresh complete recovery unavailable", code)
			}
		})
	}
}

func TestWAFLedgerOrphanIsDenyOnlyNotInstanceWideFailure(t *testing.T) {
	g, p, s, _ := wafGatewayFixture(t)
	oldJob := wafApply(t, g, p, s, wafTestPolicy(), "orphan-first")
	path := g.path
	state := clone(g.state)
	state.Services = []Spec{}
	state.WAF.Bindings = []wafBinding{}
	g.Close()
	// No service-delete API exists in this baseline. This is the private artifact
	// boundary a future approved delete must produce; it cannot erase the ledger.
	ledger, e := loadWAFLedger(path, state)
	if e != nil {
		t.Fatal("deny-only orphan rejected whole store", e)
	}
	ledger.file.Close()
	if e = save(path, state); e != nil {
		t.Fatal(e)
	}
	reopened, e := Open(path)
	if e != nil {
		t.Fatal("orphan bricked gateway", e)
	}
	defer reopened.Close()
	fresh, e := reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "orphan-owner")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = reopened.IssueManagementSession(fresh); e != nil {
		t.Fatal(e)
	}
	view, e := reopened.ReadWAF(fresh, s.Name)
	if e != nil || view.Status != "orphan_locked" || !view.RestartLocked {
		t.Fatal(view, e)
	}
	if _, e = reopened.Preview(fresh, s); e == nil {
		t.Fatal("orphan granted enabled same-name adoption")
	}
	if _, e = reopened.StageWAF(context.Background(), p, WAFStageDraft{Service: s.Name, Version: reopened.state.Version, Policy: wafTestPolicy()}); e == nil {
		t.Fatal("old instance authority revived")
	}
	if _, e = reopened.ExecuteWAF(fresh, oldJob.PlanID, "orphan-first"); e == nil {
		t.Fatal("old Job/key revived orphan authority")
	}

	s.Enabled = false
	grpcGatewayApply(t, reopened, fresh, s, "orphan-recreate-stopped")
	wafApply(t, reopened, fresh, s, wafTestPolicy(), "orphan-fresh-rebind")
	s.Enabled = true
	grpcGatewayApply(t, reopened, fresh, s, "orphan-enable-after-rebind")
	if code := wafHTTPStatus(t, s, "/?q=1%20OR%201%3D1--"); code != 403 {
		t.Fatal("same-name rebuilt service lacked fresh engine", code)
	}
}

func TestWAFRestorePreparationFailureClosesOwnedCandidate(t *testing.T) {
	g, p, s, _ := wafGatewayFixture(t)
	wafApply(t, g, p, s, wafTestPolicy(), "candidate-before-restart")
	path := g.path
	g.Close()
	occupied, e := net.Listen("tcp4", s.Listen)
	if e != nil {
		t.Fatal(e)
	}
	defer occupied.Close()
	reopened, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	fresh, e := reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "failed-listen-restore-owner")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = reopened.IssueManagementSession(fresh); e != nil {
		t.Fatal(e)
	}
	stage, e := reopened.StageWAF(context.Background(), fresh, WAFStageDraft{Service: s.Name, Version: reopened.state.Version, Policy: wafTestPolicy()})
	if e != nil {
		t.Fatal(e)
	}
	candidate := reopened.wafStages[stage.ID].engine
	plan, e := reopened.PreviewWAF(context.Background(), fresh, WAFDraft{Service: s.Name, Version: reopened.state.Version, StageID: stage.ID, Enabled: true})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = reopened.ExecuteWAF(fresh, plan.ID, "failed-listen-restore"); e == nil {
		t.Fatal("occupied listener restored")
	}
	tx, _, e := candidate.Begin(context.Background(), httptest.NewRequest("GET", "http://business.test/", nil), nil)
	if tx != nil {
		tx.Close()
	}
	if e != waf.ErrEngine {
		candidate.Close()
		t.Fatal("failed pre-attach preparation leaked owned engine", e)
	}
}

func TestWAFDisableTerminalBarrierNeverPublishesUnfilteredTraffic(t *testing.T) {
	for _, kind := range []string{"after-write-error", "expires-during-save"} {
		t.Run(kind, func(t *testing.T) {
			g, p, s, calls := wafGatewayFixture(t)
			wafApply(t, g, p, s, wafTestPolicy(), "disable-barrier-protected")
			plan, e := g.PreviewWAF(context.Background(), p, WAFDraft{Service: s.Name, Version: g.state.Version, Enabled: false})
			if e != nil {
				t.Fatal(e)
			}
			entered := make(chan struct{})
			release := make(chan struct{})
			released := false
			defer func() {
				if !released {
					close(release)
				}
			}()
			base := g.writer
			n := 0
			g.writer = wafSaveHook(func(state diskState) error {
				n++
				if n == 3 {
					close(entered)
					<-release
				}
				if e := base.Save(state); e != nil {
					return e
				}
				if n == 3 {
					if kind == "after-write-error" {
						return errors.New("synthetic terminal ACK uncertainty")
					}
					g.now = func() time.Time { return plan.Expires.Add(time.Second) }
				}
				return nil
			})
			done := make(chan error, 1)
			go func() { _, e := g.ExecuteWAF(p, plan.ID, "disable-at-terminal-barrier"); done <- e }()
			select {
			case <-entered:
			case <-time.After(2 * time.Second):
				t.Fatal("terminal save barrier not reached")
			}
			resp, e := (&http.Client{Timeout: time.Second}).Get("http://" + s.Listen + "/?q=1%20OR%201%3D1--")
			if e != nil {
				t.Fatal(e)
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode != 403 && resp.StatusCode != 503 {
				t.Error("disable published before terminal+authority", resp.StatusCode)
			}
			if calls.Load() != 0 {
				t.Error("pending disable bypassed real engine", calls.Load())
			}
			close(release)
			released = true
			select {
			case e := <-done:
				if e == nil {
					t.Fatal("terminal failure/expiry reported success")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("mutation did not finish")
			}
		})
	}
}
func TestWAFForwardCloseWaitNeverDowngradesToUnfiltered(t *testing.T) {
	g, p, s, calls := wafGatewayFixture(t)
	wafApply(t, g, p, s, wafTestPolicy(), "close-window-protected")
	f := g.forwards[s.Name]
	prior := f.waf.Load()
	lease, _, e := prior.engine.Begin(context.Background(), httptest.NewRequest("GET", "http://business.test/lease", nil), nil)
	if e != nil {
		t.Fatal(e)
	}
	done := make(chan struct{})
	go func() { f.close(); close(done) }()
	defer func() {
		lease.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("close did not join lease")
		}
	}()
	until := time.Now().Add(time.Second)
	for f.waf.Load() == prior && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	if f.waf.Load() == prior {
		t.Fatal("close did not start")
	}
	resp, e := (&http.Client{Timeout: time.Second}).Get("http://" + s.Listen + "/benign")
	if e == nil {
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 503 {
			t.Error("closing forward became unfiltered", resp.StatusCode)
		}
	}
	if calls.Load() != 0 {
		t.Error("closing forward reached real upstream", calls.Load())
	}
}
