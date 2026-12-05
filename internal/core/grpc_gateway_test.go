package core

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"happy.local/happy/internal/identity"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// The actual identity installation and issued authority are prerequisites, not
// hand-built Principal/state substitutes. Removing Gateway wiring fails Preview.
func TestGRPCGatewayApprovedLifecycle(t *testing.T) {
	g, p := grpcGatewayFixture(t)
	target, root, accepts := grpcGatewayUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Trailer", "Grpc-Status")
		for i := 0; i < 2; i++ {
			b := make([]byte, 8)
			if _, e := io.ReadFull(r.Body, b); e != nil {
				t.Error(e)
				return
			}
			w.Write(b)
			http.NewResponseController(w).Flush()
		}
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Grpc-Status", "0")
	}))
	s := grpcTestSpec(t, target, root)
	plan, e := g.Preview(p, s)
	if e != nil {
		t.Fatal("default-disabled Preview", e)
	}
	j, e := g.Execute(p, plan.ID, "grpc-create")
	if e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	s.Enabled = true
	plan, e = g.Preview(p, s)
	if e != nil {
		t.Fatal(e)
	}
	j, e = g.Execute(p, plan.ID, "grpc-enable")
	if e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	if accepts.Load() != 0 {
		t.Fatal("configuration preflight connected", accepts.Load())
	}
	cc := grpcTestConn(t, s.Listen)
	pr, pw := io.Pipe()
	defer pr.Close()
	defer pw.Close()
	ch := grpcTestAsyncRequest(t, cc, s.Listen, "/S/M", pr)
	one := grpcRuntimeFrame("one")
	if _, e = pw.Write(one); e != nil {
		t.Fatal(e)
	}
	resp := grpcTestAwaitResponse(t, ch)
	grpcTestReadFrame(t, resp.Body, one)
	if _, e = pw.Write(one); e != nil {
		t.Fatal(e)
	}
	grpcTestReadFrame(t, resp.Body, one)
	pw.Close()
	if _, e = io.Copy(io.Discard, resp.Body); e != nil || resp.Trailer.Get("Grpc-Status") != "0" {
		t.Fatal("bidi terminal", e, resp.Trailer)
	}
	s.Enabled = false
	plan, e = g.Preview(p, s)
	if e != nil {
		t.Fatal(e)
	}
	j, e = g.Execute(p, plan.ID, "grpc-stop")
	if e != nil || j.Status != "succeeded" {
		t.Fatal(j, e)
	}
	if accepts.Load() != 1 {
		t.Fatal("RPC dial count", accepts.Load())
	}
	path := g.path
	g.Close()
	reopened, e := Open(path)
	if e != nil {
		t.Fatal("reopen", e)
	}
	defer reopened.Close()
	if accepts.Load() != 1 {
		t.Fatal("reopen dialed")
	}
	if len(reopened.state.Services) != 1 || digest(reopened.state.Services[0]) != digest(s) {
		t.Fatal("policy lost")
	}
}

func TestGRPCGatewayRejectsUnissuedAuthority(t *testing.T) {
	g, p := textGateway(t)
	s := grpcTestSpec(t, "127.0.0.1:21001", "")
	if _, e := g.Preview(p, s); e == nil {
		t.Fatal("unissued password proof granted grpc configuration")
	}
	if _, e := g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	plan, e := g.Preview(p, s)
	if e != nil {
		t.Fatal(e)
	}
	g.mu.Lock()
	p.authority.issued = false
	g.mu.Unlock()
	if _, e = g.Execute(p, plan.ID, "grpc-unissued-execute"); e == nil {
		t.Fatal("Execute failed to recheck issued session")
	}
}

func grpcGatewayFixture(t *testing.T) (*Gateway, Principal) {
	t.Helper()
	g, p := textGateway(t)
	if _, e := g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	return g, p
}
func grpcGatewayApply(t *testing.T, g *Gateway, p Principal, s Spec, key string) (Plan, Job) {
	t.Helper()
	plan, e := g.Preview(p, s)
	if e != nil {
		t.Fatal("preview", e)
	}
	j, e := g.Execute(p, plan.ID, key)
	if e != nil || j.Status != "succeeded" {
		t.Fatal("execute", j, e)
	}
	if plan.Operation != "" || j.Operation != "" || plan.Digest != digest(s) || j.Digest != plan.Digest || j.Version != plan.Version+1 {
		t.Fatal("approval/job binding", plan, j)
	}
	if len(g.state.Audit) == 0 || g.state.Audit[len(g.state.Audit)-1].Action != serviceKind(s)+".configure" {
		t.Fatal("audit action")
	}
	got, e := g.Execute(p, plan.ID, key)
	if e != nil || got.ID != j.ID || got.Digest != j.Digest {
		t.Fatal("receipt", got, e)
	}
	if s.Kind == "grpc" {
		grpcCapturePublic(t, g, p, "last-success", plan, j)
	}
	return plan, j
}

type grpcGatewayCountingListener struct {
	net.Listener
	accepts *atomic.Int32
}

func (l grpcGatewayCountingListener) Accept() (net.Conn, error) {
	c, e := l.Listener.Accept()
	if e == nil {
		l.accepts.Add(1)
	}
	return c, e
}
func grpcGatewayUpstream(t *testing.T, h http.Handler) (string, string, *atomic.Int32) {
	t.Helper()
	cert, root := grpcTestCert(t, false)
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	count := new(atomic.Int32)
	tl := tls.NewListener(grpcGatewayCountingListener{l, count}, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}})
	protocols := new(http.Protocols)
	protocols.SetHTTP2(true)
	srv := &http.Server{Protocols: protocols, Handler: h}
	done := make(chan struct{})
	go func() { defer close(done); srv.Serve(tl) }()
	t.Cleanup(func() { srv.Close(); <-done })
	return l.Addr().String(), root, count
}

func TestGRPCGatewayAuthorityAndPolicyChanges(t *testing.T) {
	t.Run("bootstrap", func(t *testing.T) {
		g := openTest(t)
		_, e := g.Preview(owner, grpcTestSpec(t, "127.0.0.1:21001", ""))
		code(t, e, "identity_uninitialized")
	})
	g, p := grpcGatewayFixture(t)
	s := grpcTestSpec(t, "127.0.0.1:21001", "")
	s.Enabled = true
	grpcGatewayApply(t, g, p, s, "authority-enable")
	for name, edit := range map[string]func(*Spec){"target": func(s *Spec) { s.Target = "127.0.0.1:21002" }, "listen": func(s *Spec) { s.Listen = grpcTestSpec(t, "127.0.0.1:21001", "").Listen }, "seconds": func(s *Spec) { s.GRPC.MaxRPCSeconds++ }, "concurrent": func(s *Spec) { s.GRPC.MaxConcurrentRPCs-- }, "name": func(s *Spec) { s.GRPC.ServerName = "other.local" }, "kind": func(s *Spec) { s.Kind = "tcp"; s.GRPC = nil }} {
		t.Run(name, func(t *testing.T) {
			changed := copySpec(s)
			edit(&changed)
			_, e := g.Preview(p, changed)
			code(t, e, "grpc_change_requires_stop")
		})
	}
	stopped := copySpec(s)
	stopped.Enabled = false
	grpcGatewayApply(t, g, p, stopped, "authority-stop")
	tcp := copySpec(stopped)
	tcp.Kind = "tcp"
	tcp.GRPC = nil
	tcp.Enabled = false
	grpcGatewayApply(t, g, p, tcp, "authority-tcp")
	// A real ordinary TCP listener precedes the reverse kind transition.
	target, _, _ := grpcGatewayUpstream(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	tcp.Target = target
	tcp.Enabled = true
	grpcGatewayApply(t, g, p, tcp, "authority-tcp-enable")
	changed := copySpec(s)
	changed.Target = target
	_, e := g.Preview(p, changed)
	code(t, e, "grpc_change_requires_stop")
	tcp.Enabled = false
	grpcGatewayApply(t, g, p, tcp, "authority-tcp-stop")
	// A config change invalidates the earlier exact approval even without an identity change.
	pending, e := g.Preview(p, stopped)
	if e != nil {
		t.Fatal(e)
	}
	other := grpcTestSpec(t, "127.0.0.1:21001", "")
	other.Name = "other"
	grpcGatewayApply(t, g, p, other, "authority-other")
	_, e = g.Execute(p, pending.ID, "authority-stale-config")
	code(t, e, "config_conflict")
	pending, e = g.Preview(p, stopped)
	if e != nil {
		t.Fatal(e)
	}
	account := g.state.Identity.Accounts()[0]
	if e = g.applyIdentity(p.Actor, g.state.Identity.Version(), identity.Change{Operation: "update", TargetID: account.ID, Account: identity.Account{Username: account.Username, DisplayName: "Changed", Role: "owner"}}); e != nil {
		t.Fatal(e)
	}
	_, e = g.Execute(p, pending.ID, "authority-stale-book")
	code(t, e, "unauthorized")
	p, e = g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "authority-refreshed")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	for _, a := range []identity.Account{{Username: "viewer", DisplayName: "Viewer", Role: "viewer"}, {Username: "scoped", DisplayName: "Scoped", Role: "owner", Scoped: true, ServiceNames: []string{"other"}}} {
		v, e := identity.NewPasswords(func(string) (bool, error) { return false, nil }).Hash("synthetic persistent identity fixture")
		if e != nil {
			t.Fatal(e)
		}
		if e = g.applyIdentity(p.Actor, g.state.Identity.Version(), identity.Change{Operation: "create", Account: a, Verifier: v}); e != nil {
			t.Fatal(e)
		}
		q, e := g.AuthenticateIdentity(a.Username, "synthetic persistent identity fixture", "grpc-"+a.Username)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = g.IssueManagementSession(q); e != nil {
			t.Fatal(e)
		}
		if _, e = g.Preview(q, stopped); e == nil {
			t.Fatal("role/scope accepted", a.Username)
		}
	}
	grpcGatewayApply(t, g, p, s, "authority-reenable")
	pending, e = g.Preview(p, stopped)
	if e != nil {
		t.Fatal(e)
	}
	g.RevokeAccountSession(p)
	if _, e = g.Preview(p, stopped); e == nil {
		t.Fatal("revoked session preview")
	}
	if _, e = g.Execute(p, pending.ID, "revoked-execute"); e == nil {
		t.Fatal("revoked session execute")
	}
	if !g.forwards[s.Name].healthy() {
		t.Fatal("logout stopped committed listener")
	}
}

func TestGRPCGatewayGraphAndConflict(t *testing.T) {
	g, p := grpcGatewayFixture(t)
	target, root, accepts := grpcGatewayUpstream(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	s := grpcTestSpec(t, target, root)
	s.Enabled = true
	direct := copySpec(s)
	direct.Target = fmt.Sprintf("127.0.0.1:%d", g.managementPort)
	_, e := g.Preview(p, direct)
	code(t, e, "network_management_port_reserved")
	// TCP intermediary is harmless first; later changes must revalidate every root.
	hop := Spec{Name: "hop", Kind: "tcp", Listen: grpcTestSpec(t, target, root).Listen, Target: target, Enabled: true}
	grpcGatewayApply(t, g, p, hop, "graph-hop")
	s.Target = hop.Listen
	grpcGatewayApply(t, g, p, s, "graph-grpc")
	before := accepts.Load()
	danger := hop
	danger.Target = direct.Target
	_, e = g.Preview(p, danger)
	code(t, e, "network_management_port_reserved")
	cycle := hop
	cycle.Target = s.Listen
	_, e = g.Preview(p, cycle)
	code(t, e, "forward_cycle")
	conflict := textSpecFixture()
	conflict.Name = "conflict"
	conflict.Listen = s.Listen
	conflict.Enabled = true
	_, e = g.Preview(p, conflict)
	code(t, e, "listen_conflict")
	if accepts.Load() != before {
		t.Fatal("rejected graph dialed upstream")
	}
	// Existing intermediary already leads to management when the new gRPC root appears.
	s.Enabled = false
	grpcGatewayApply(t, g, p, s, "graph-stop")
	danger.Enabled = false
	grpcGatewayApply(t, g, p, danger, "graph-disabled-hop")
	danger.Enabled = true
	// ordinary TCP itself preserves its existing policy (management reachability is guarded at gRPC root).
	g.mu.Lock()
	candidate := configServices(g.state.Services, danger)
	candidate = configServices(candidate, func() Spec { s.Enabled = true; return s }())
	e = validatePrivateManagementChains(candidate, g.managementPort)
	g.mu.Unlock()
	code(t, e, "network_management_port_reserved")
	// Frontend TLS reservation must stay exclusive even when its listener is not serving.
}

func TestGRPCGatewayStopCapacityAndUncertain(t *testing.T) {
	t.Run("reserved-exact-stop", func(t *testing.T) {
		g, p := grpcGatewayFixture(t)
		s := grpcTestSpec(t, "127.0.0.1:21001", "")
		s.Enabled = true
		grpcGatewayApply(t, g, p, s, "capacity-enable")
		// Fill the real ordinary history through 127 additional approved commits.
		for i := 1; i < ordinarySnapshotLimit; i++ {
			grpcGatewayApply(t, g, p, s, fmt.Sprintf("capacity-%d", i))
		}
		changed := copySpec(s)
		changed.Enabled = false
		changed.GRPC.MaxRPCSeconds++
		_, e := g.Preview(p, changed)
		code(t, e, "capacity")
		s.Enabled = false
		plan, j := grpcGatewayApply(t, g, p, s, "capacity-exact-stop")
		if len(g.state.Snapshots) != 129 || plan.Operation != "" || j.Operation != "" || g.runtime[s.Name] != "stopped" || len(g.connectionBudget) != 0 {
			t.Fatal("reserved stop broken")
		}
		if _, e = load(g.path); e != nil {
			t.Fatal("reserved image unreadable", e)
		}
	})
	for at := 1; at <= 3; at++ {
		t.Run(fmt.Sprintf("save-%d", at), func(t *testing.T) {
			g, p := grpcGatewayFixture(t)
			target, root := grpcTestUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/grpc")
				w.Write(grpcRuntimeFrame("one"))
				http.NewResponseController(w).Flush()
				io.Copy(io.Discard, r.Body)
			}))
			s := grpcTestSpec(t, target, root)
			s.Enabled = true
			_, original := grpcGatewayApply(t, g, p, s, "unknown-original")
			rt := g.forwards[s.Name].grpc
			cc := grpcTestConn(t, s.Listen)
			pr, pw := io.Pipe()
			defer pw.Close()
			defer pr.Close()
			resp := grpcTestAwaitResponse(t, grpcTestAsyncRequest(t, cc, s.Listen, "/S/M", pr))
			grpcWait(t, func() bool { rt.mu.Lock(); defer rt.mu.Unlock(); return len(rt.calls) == 1 })
			plan, e := g.Preview(p, s)
			if e != nil {
				t.Fatal(e)
			}
			fault := &failingWriter{path: g.path, at: at, after: true}
			g.writer = fault
			done := make(chan error, 1)
			go func() { _, e := g.Execute(p, plan.ID, "unknown-new"); done <- e }()
			select {
			case e = <-done:
				code(t, e, "outcome_unknown")
			case <-time.After(3 * time.Second):
				t.Fatal("unknown fence deadlocked")
			}
			resp.Body.Close()
			if rt.healthy() || len(g.connectionBudget) != 0 || g.runtime[s.Name] != "failed" || !g.state.WriteBlocked || fault.calls != at {
				t.Fatal("uncertainty not fenced")
			}
			if _, e = g.Execute(p, plan.ID, "unknown-new"); e == nil {
				t.Fatal("uncertain retry accepted")
			}
			if fault.calls != at {
				t.Fatal("automatic retry wrote")
			}
			path := g.path
			g.Close()
			reopened, e := Open(path)
			if e != nil {
				t.Fatal(e)
			}
			defer reopened.Close()
			q, e := reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "unknown-reopened")
			if e != nil {
				t.Fatal(e)
			}
			if _, e = reopened.IssueManagementSession(q); e != nil {
				t.Fatal(e)
			}
			got, e := reopened.Execute(q, original.PlanID, "unknown-original")
			if e != nil || got.ID != original.ID || got.Status != "succeeded" {
				t.Fatal("old owner receipt lost", got, e)
			}
			got, e = reopened.Execute(q, plan.ID, "unknown-new")
			if e != nil {
				t.Fatal("uncertain persisted receipt", e)
			}
			grpcCapturePublic(t, reopened, q, fmt.Sprintf("reopened-uncertain-%d", at), plan, got)
			if at < 3 && got.Status != "unknown" || at == 3 && got.Status != "succeeded" {
				t.Fatal("reopen guessed persisted receipt", got)
			}
		})
	}
}

func grpcCaptureImage(t *testing.T, g *Gateway, name string) {
	t.Helper()
	dir := os.Getenv("GRPC_FIXTURE_DIR")
	if dir == "" {
		return
	}
	if e := os.MkdirAll(dir, 0700); e != nil {
		t.Fatal(e)
	}
	for _, suffix := range []string{"", ".identity-required"} {
		b, e := os.ReadFile(g.path + suffix)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(dir, name+".json"+suffix), b, 0600); e != nil {
			t.Fatal(e)
		}
	}
}
func TestGRPCPersistedCurrentAndHistory(t *testing.T) {
	g, p := grpcGatewayFixture(t)
	control := textSpecFixture()
	control.Listen = grpcTestSpec(t, "127.0.0.1:21001", "").Listen
	grpcGatewayApply(t, g, p, control, "persist-control")
	grpcCaptureImage(t, g, "no-grpc-control")
	s := grpcTestSpec(t, "127.0.0.1:21001", "")
	grpcGatewayApply(t, g, p, s, "persist-disabled")
	grpcCaptureImage(t, g, "disabled-grpc")
	s.Enabled = true
	grpcGatewayApply(t, g, p, s, "persist-enabled")
	grpcCaptureImage(t, g, "current-grpc")
	grpcCapturePublic(t, g, p, "public-current", g.plans[g.state.Jobs[len(g.state.Jobs)-1].PlanID], g.state.Jobs[len(g.state.Jobs)-1])
	if g.state.Schema != 20 {
		t.Fatal("feature schema", g.state.Schema)
	}
	path := g.path
	g.Close()
	reopened, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	g = reopened
	defer g.Close()
	p, e = g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "persist-reopen")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	if digest(g.state.Services[1]) != digest(s) || g.runtime[s.Name] != "listening" {
		t.Fatal("reopened policy/runtime")
	}
	s.Enabled = false
	grpcGatewayApply(t, g, p, s, "persist-stop")
	s.Kind = "tcp"
	s.GRPC = nil
	grpcGatewayApply(t, g, p, s, "persist-replace")
	grpcCaptureImage(t, g, "history-only-grpc")
	history := false
	for _, snap := range g.state.Snapshots {
		for _, old := range snap.Services {
			if old.Kind == "grpc" {
				history = true
				if old.GRPC == nil {
					t.Fatal("history lost policy")
				}
			}
		}
	}
	if !history {
		t.Fatal("no grpc history")
	}
	g.Close()
	last, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer last.Close()
	if last.state.Schema != 20 || last.state.Services[1].Kind != "tcp" {
		t.Fatal("history reopen")
	}
	public, e := last.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "projection")
	if e != nil {
		t.Fatal(e)
	}
	state, e := last.PublicState(public)
	if e != nil {
		t.Fatal(e)
	}
	if dir := os.Getenv("GRPC_FIXTURE_DIR"); dir != "" {
		b, _ := json.MarshalIndent(state, "", "  ")
		if e = os.WriteFile(filepath.Join(dir, "public-history-state.json"), b, 0600); e != nil {
			t.Fatal(e)
		}
	}
}

func TestGRPCOrdinaryBoundaries(t *testing.T) {
	g, p := grpcGatewayFixture(t)
	s := grpcTestSpec(t, "127.0.0.1:21001", "")
	grpcGatewayApply(t, g, p, s, "ordinary-grpc")
	other := textSpecFixture()
	other.Listen = grpcTestSpec(t, "127.0.0.1:21001", "").Listen
	grpcGatewayApply(t, g, p, other, "ordinary-http")
	req := ServiceConfigExportRequest{Version: g.state.Version, Names: []string{other.Name, s.Name}}
	if _, e := g.ExportServiceConfiguration(context.Background(), p, req); e == nil {
		t.Fatal("mixed export accepted")
	}
	if _, e := g.PreviewBulkStop(p, req.Names, req.Version); e == nil {
		t.Fatal("mixed BulkStop accepted")
	}
	req.Names = []string{other.Name}
	out, e := g.ExportServiceConfiguration(context.Background(), p, req)
	if e != nil {
		t.Fatal("ordinary export", e)
	}
	if bytes.Contains(out.Body, []byte(`"grpc"`)) {
		t.Fatal("grpc entered export DTO")
	}
}

func TestGRPCGatewayCloseUnderLock(t *testing.T) { grpcGatewayCloseUnderLock(t, true) }

// Separate evidence, not a substitute for enabled-access-log acceptance.
func TestGRPCGatewayCloseUnderLockWithoutEnabledAccessLog(t *testing.T) {
	grpcGatewayCloseUnderLock(t, false)
}
func grpcGatewayCloseUnderLock(t *testing.T, enableLog bool) {
	for _, stop := range []string{"close", "reserved-stop", "fence"} {
		t.Run(stop, func(t *testing.T) {
			for _, mode := range []string{"request-read", "pipe-write", "frontend-write"} {
				t.Run(mode, func(t *testing.T) {
					var target, root string
					var peerDone <-chan *grpcRawResult
					var peerReady <-chan struct{}
					if mode == "pipe-write" {
						target, root, peerDone, peerReady = grpcZeroWindowClosePeer(t)
					} else {
						target, root = grpcTestUpstream(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
							w.Header().Set("Content-Type", "application/grpc")
							w.Header().Set("Trailer", "Grpc-Status")
							if mode == "frontend-write" {
								w.Write(grpcRuntimeFrame(string(bytes.Repeat([]byte("x"), 128<<10))))
								http.NewResponseController(w).Flush()
								w.Header().Set("Grpc-Status", "0")
							} else {
								w.WriteHeader(200)
								http.NewResponseController(w).Flush()
								io.Copy(io.Discard, r.Body)
							}
						}))
					}
					g, pOwner := grpcGatewayFixture(t)
					if enableLog {
						policy, e := g.AccessLogPolicy(pOwner)
						if e != nil {
							t.Fatal(e)
						}
						logPlan, e := g.PreviewAccessLog(pOwner, policy.Version, AccessLogPolicy{Enabled: true, RetentionHours: 24, MaxEntries: 16})
						if e != nil {
							t.Fatal(e)
						}
						if _, e = g.ExecuteAccessLog(pOwner, logPlan.ID, "grpc-log-enable"); e != nil {
							t.Fatal(e)
						}
					}
					spec := grpcTestSpec(t, target, root)
					spec.Enabled = true
					spec.GRPC.MaxRPCSeconds = 30
					grpcGatewayApply(t, g, pOwner, spec, "close-enable")
					rt := g.forwards[spec.Name].grpc
					if stop == "reserved-stop" {
						reserveStopSeed(t, g)
					}
					var returned chan struct{}
					var sourceDone chan struct{}
					if mode == "pipe-write" {
						cc := grpcTestConn(t, rt.address())
						source, writeSource := io.Pipe()
						t.Cleanup(func() { source.Close(); writeSource.Close() })
						r, _ := http.NewRequestWithContext(grpcCtx(t), "POST", "http://"+rt.address()+"/S/M", source)
						r.Header.Set("Content-Type", "application/grpc")
						r.Header.Set("Te", "trailers")
						returned = make(chan struct{})
						go func() {
							defer close(returned)
							resp, e := cc.RoundTrip(r)
							if e == nil {
								io.Copy(io.Discard, resp.Body)
								resp.Body.Close()
							}
						}()
						grpcAwait(t, peerReady)
						sourceDone = make(chan struct{})
						go func() {
							defer close(sourceDone)
							defer writeSource.Close()
							writeSource.Write(grpcRuntimeFrame(string(bytes.Repeat([]byte("x"), 4<<20))))
						}()
						grpcWait(t, func() bool { return grpcPumpBlocked("io.(*pipe).write") })
					} else {
						p := grpcWireOpen(t, rt.address(), 1024)
						p.headers(t, 1, "/S/M", mode == "frontend-write")
						if mode == "request-read" {
							grpcWait(t, func() bool { return grpcPumpBlocked("internal/http2.(*pipe).Read") })
						} else {
							n := 0
							for n < 1024 {
								ev := p.next(t)
								if ev.kind == "data" {
									n += len(ev.data)
								}
							}
							if n != 1024 {
								t.Fatal("not flow blocked", n)
							}
						}
					}
					done := make(chan error, 1)
					go func() {
						if stop == "close" {
							g.Close()
							done <- nil
							return
						}
						after := copySpec(spec)
						if stop == "reserved-stop" {
							after.Enabled = false
						}
						plan, e := g.Preview(pOwner, after)
						if e != nil {
							done <- e
							return
						}
						if stop == "fence" {
							g.mu.Lock()
							g.writer = &failingWriter{path: g.path, at: 1, after: true}
							g.mu.Unlock()
						}
						_, e = g.Execute(pOwner, plan.ID, "close-operation")
						if stop == "fence" && e != nil && e.Error() == "outcome_unknown" {
							e = nil
						}
						done <- e
					}()
					select {
					case e := <-done:
						if e != nil {
							t.Fatal(e)
						}
					case <-time.After(3 * time.Second):
						t.Fatal("Gateway lifecycle join deadlock")
					}
					g.Close()
					if returned != nil {
						grpcAwait(t, returned)
					}
					if peerDone != nil {
						grpcServiceClosePeerResult(t, peerDone)
					}
					if sourceDone != nil {
						grpcAwait(t, sourceDone)
					}
					if len(rt.global) != 0 {
						t.Fatal("owned tokens retained")
					}
					rt.mu.Lock()
					calls, fronts := len(rt.calls), len(rt.fronts)
					rt.mu.Unlock()
					if calls != 0 || fronts != 0 {
						t.Fatal("registered resources retained")
					}
				})
			}
		})
	}
}

func TestGRPCGatewayNoPreflightAcrossReopen(t *testing.T) {
	g, p := grpcGatewayFixture(t)
	target, root, count := grpcGatewayUpstream(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("unexpected application RPC") }))
	s := grpcTestSpec(t, target, root)
	grpcGatewayApply(t, g, p, s, "no-preflight-create")
	s.Enabled = true
	grpcGatewayApply(t, g, p, s, "no-preflight-enable")
	if e := preflightTargetContext(context.Background(), s); e != nil {
		t.Fatal(e)
	}
	if count.Load() != 0 {
		t.Fatal("create/enable/preflight connected", count.Load())
	}
	path := g.path
	g.Close()
	reopened, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer reopened.Close()
	if reopened.runtime[s.Name] != "listening" || count.Load() != 0 {
		t.Fatal("reopen preflight", count.Load())
	}
	p, e = reopened.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "no-preflight-reopen")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = reopened.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	s.Enabled = false
	grpcGatewayApply(t, reopened, p, s, "no-preflight-stop")
	if count.Load() != 0 {
		t.Fatal("stop preflight", count.Load())
	}
}

func TestGRPCGatewayIndirectAndReservedBindings(t *testing.T) {
	target, root, count := grpcGatewayUpstream(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	_, port, _ := net.SplitHostPort(target)
	n, _ := strconv.Atoi(port)
	g, e := OpenWithOptions(filepath.Join(t.TempDir(), "state.json"), OpenOptions{ManagementPort: n})
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	if e = g.installIdentity(fixtureIdentity(t)); e != nil {
		t.Fatal(e)
	}
	p, e := g.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "indirect")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.IssueManagementSession(p); e != nil {
		t.Fatal(e)
	}
	hop := Spec{Name: "hop", Kind: "tcp", Listen: grpcTestSpec(t, target, root).Listen, Target: target, Enabled: true}
	grpcGatewayApply(t, g, p, hop, "indirect-hop")
	s := grpcTestSpec(t, hop.Listen, root)
	s.Enabled = true
	before := count.Load()
	_, e = g.Preview(p, s)
	code(t, e, "network_management_port_reserved")
	if count.Load() != before {
		t.Fatal("indirect refusal dialed")
	}
	// A real shared HTTP listener cannot be reused by the dedicated h2c service.
	text := textSpecFixture()
	text.Listen = grpcTestSpec(t, hop.Listen, root).Listen
	text.Enabled = true
	grpcGatewayApply(t, g, p, text, "binding-http")
	s.Listen = text.Listen
	s.Target = "127.0.0.1:21001"
	_, e = g.Preview(p, s)
	code(t, e, "listen_conflict")
	// Reserved TLS policy guard, independent of private-key custody. This is a
	// synthetic reservation unit test, not successful TLS material installation.
	s.Listen = grpcTestSpec(t, hop.Listen, root).Listen
	g.mu.Lock()
	g.state.TLSListeners = append(g.state.TLSListeners, frontendTLSPolicy{Listen: s.Listen, Enabled: true})
	g.mu.Unlock()
	_, e = g.Preview(p, s)
	code(t, e, "frontend_tls_protocol_conflict")
	g.mu.Lock()
	_, e = g.prepareForward(s)
	g.mu.Unlock()
	code(t, e, "frontend_tls_protocol_conflict")
}

func grpcCapturePublic(t *testing.T, g *Gateway, p Principal, name string, plan Plan, j Job) {
	t.Helper()
	dir := os.Getenv("GRPC_FIXTURE_DIR")
	if dir == "" {
		return
	}
	state, e := g.PublicState(p)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.MkdirAll(dir, 0700); e != nil {
		t.Fatal(e)
	}
	for key, v := range map[string]any{"state": state, "plan": plan, "job": j} {
		b, e := json.MarshalIndent(v, "", "  ")
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(dir, name+"-"+key+".json"), b, 0600); e != nil {
			t.Fatal(e)
		}
	}
}

func TestGRPCGatewayReservedStopUnknown(t *testing.T) {
	g, p := grpcGatewayFixture(t)
	s := grpcTestSpec(t, "127.0.0.1:21001", "")
	s.Enabled = true
	grpcGatewayApply(t, g, p, s, "reserved-unknown-enable")
	reserveStopSeed(t, g)
	rt := g.forwards[s.Name].grpc
	s.Enabled = false
	plan, e := g.Preview(p, s)
	if e != nil {
		t.Fatal(e)
	}
	g.writer = &failingWriter{path: g.path, at: 1, after: true}
	_, e = g.Execute(p, plan.ID, "reserved-unknown-stop")
	code(t, e, "outcome_unknown")
	if rt.healthy() || g.runtime[s.Name] != "failed" || !g.state.WriteBlocked || len(g.connectionBudget) != 0 {
		t.Fatal("unknown stop must not report confirmed stopped", g.runtime[s.Name])
	}
}
