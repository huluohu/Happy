package core

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// The runtime harness deliberately binds only owned loopback sockets. The public
// gateway never accepts these listeners for private-v1; actual private binding
// is covered separately inside an isolated internal Docker network.
func TestPrivateNetworkRuntimeAdmissionAcrossTransports(t *testing.T) {
	for _, kind := range []string{"tcp", "http", "udp"} {
		for _, allowed := range []bool{false, true} {
			t.Run(kind+"/"+map[bool]string{false: "denied", true: "allowed"}[allowed], func(t *testing.T) {
				var contacts atomic.Int32
				var target string
				if kind == "udp" {
					u, observed := udpFixture(t)
					target = u.LocalAddr().String()
					_ = observed
				} else if kind == "http" {
					u := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { contacts.Add(1); io.WriteString(w, "fixture") }))
					defer u.Close()
					target = strings.TrimPrefix(u.URL, "http://")
				} else {
					u, e := net.Listen("tcp4", "127.0.0.1:0")
					if e != nil {
						t.Fatal(e)
					}
					defer u.Close()
					target = u.Addr().String()
					go func() {
						for {
							c, e := u.Accept()
							if e != nil {
								return
							}
							contacts.Add(1)
							go func() { defer c.Close(); io.Copy(c, c) }()
						}
					}()
				}
				s := privateSpec()
				s.Kind = kind
				s.Listen = "127.0.0.1:0"
				s.Target = target
				s.Network.SourceCIDRs = []string{"10.77.0.0/24"}
				if allowed {
					s.Network.SourceCIDRs = []string{"127.0.0.1/32"}
				}
				budget := make(chan struct{}, 4)
				f, e := newForward(s, budget)
				if e != nil {
					t.Fatal(e)
				}
				defer f.close()
				f.start()
				if kind == "udp" {
					c := udpClient(t, f.address())
					c.SetDeadline(time.Now().Add(150 * time.Millisecond))
					c.Write([]byte("fixture"))
					b := make([]byte, 32)
					n, e := c.Read(b)
					if allowed && (e != nil || string(b[:n]) != "fixture") {
						t.Fatal(n, e)
					}
					if !allowed && e == nil {
						t.Fatal("denied UDP relayed")
					}
					f.udp.mu.Lock()
					sessions := len(f.udp.sessions)
					f.udp.mu.Unlock()
					if !allowed && sessions != 0 {
						t.Fatal("denied UDP allocated association")
					}
				} else if kind == "http" {
					client := &http.Client{Timeout: time.Second}
					req, _ := http.NewRequest("GET", "http://"+f.address(), nil)
					req.Header.Set("X-Forwarded-For", "10.77.0.3")
					r, e := client.Do(req)
					if e == nil {
						defer r.Body.Close()
						if !allowed {
							t.Fatal("spoofed header admitted")
						}
						if r.StatusCode != 200 {
							t.Fatal(r.Status)
						}
					} else if allowed {
						t.Fatal(e)
					}
				} else {
					c, e := net.DialTimeout("tcp4", f.address(), time.Second)
					if e != nil {
						t.Fatal(e)
					}
					defer c.Close()
					c.SetDeadline(time.Now().Add(time.Second))
					c.Write([]byte("fixture"))
					b := make([]byte, 7)
					_, e = io.ReadFull(c, b)
					if allowed && (e != nil || string(b) != "fixture") {
						t.Fatal(e)
					}
					if !allowed && e == nil {
						t.Fatal("denied TCP relayed")
					}
				}
				if !allowed && (contacts.Load() != 0 || len(budget) != 0) {
					t.Fatal("denied peer reached target or consumed slots")
				}
			})
		}
	}
}

func TestPrivateNetworkScopedOwnerCannotCreateOrReplacePolicy(t *testing.T) {
	g, p, target := accessGateway(t)
	defer g.Close()
	plan, e := g.PreviewAccountChange(p, AccountDraft{Operation: "scope", TargetID: target.ID, Scoped: true, ServiceNames: []string{}}, "synthetic persistent identity fixture")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.ExecuteAccountChange(p, plan.ID, "private-scope"); e != nil {
		t.Fatal(e)
	}
	scoped, e := g.AuthenticateIdentity(target.Username, "synthetic persistent identity fixture", "private-scoped")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = g.Preview(scoped, privateSpec()); e == nil {
		t.Fatal("scoped owner created private listener")
	}
	g.state.Services = []Spec{privateSpec()}
	s := privateSpec()
	s.Network = nil
	s.Listen = "127.0.0.1:18080"
	s.Target = "127.0.0.1:19090"
	if _, e = g.Preview(scoped, s); e == nil {
		t.Fatal("scoped owner replaced private policy")
	}
}

func privateSpec() Spec {
	return Spec{Name: "private-fixture", Kind: "tcp", Listen: "10.77.0.2:18080", Target: "10.77.0.3:19090", Enabled: false, Network: &NetworkPolicy{Mode: "private-v1", SourceCIDRs: []string{"10.77.0.0/24"}, TargetCIDR: "10.77.0.0/24"}}
}
func TestPrivateNetworkDeploymentGuardAndManagementRangeAreTrusted(t *testing.T) {
	g, p, _ := accessGateway(t)
	defer g.Close()
	g.privateNetworkBlocked = true
	if g.CanConfigurePrivateNetwork(p) {
		t.Fatal("blocked deployment advertised private capability")
	}
	if _, e := g.Preview(p, privateSpec()); e == nil || e.Error() != "network_management_policy_required" {
		t.Fatal(e)
	}
	g.privateNetworkBlocked = false
	g.managementNetwork = netip.MustParsePrefix("10.77.0.0/24")
	if _, e := g.Preview(p, privateSpec()); e == nil || e.Error() != "network_management_network_reserved" {
		t.Fatal(e)
	}
	s := privateSpec()
	s.Listen = "10.78.0.2:18080"
	s.Target = "10.78.0.3:19090"
	s.Network.TargetCIDR = "10.78.0.0/24"
	s.Network.SourceCIDRs = []string{"10.0.0.0/8"}
	if _, e := g.Preview(p, s); e == nil || e.Error() != "network_management_network_reserved" {
		t.Fatal("management source overlap", e)
	}
	s.Network.SourceCIDRs = []string{"10.78.0.4/32"}
	if _, e := g.Preview(p, s); e != nil {
		t.Fatal("disjoint business policy", e)
	}
}
func TestPrivateNetworkRestartRejectsMissingOrOverlappingManagementProtection(t *testing.T) {
	g, _, _ := accessGateway(t)
	g.state.Services = []Spec{privateSpec()}
	if e := save(g.path, g.state); e != nil {
		t.Fatal(e)
	}
	path := g.path
	g.Close()
	called := false
	for _, options := range []OpenOptions{
		{PrivateNetworkBlocked: true, StartupCheck: func(string) error { called = true; return nil }},
		{ManagementNetwork: "10.77.0.0/24", StartupCheck: func(string) error { called = true; return nil }},
	} {
		if reopened, e := OpenWithOptions(path, options); e == nil {
			reopened.Close()
			t.Fatal("unsafe restart accepted")
		}
	}
	if called {
		t.Fatal("unsafe state reached bootstrap credential callback")
	}
	valid, e := OpenWithOptions(path, OpenOptions{ManagementNetwork: "172.30.89.0/24"})
	if e != nil {
		t.Fatal(e)
	}
	valid.Close()
}
func TestPrivateNetworkManagementChainCannotBeCreatedByEitherEnd(t *testing.T) {
	g, p, _ := accessGateway(t)
	defer g.Close()
	private := privateSpec()
	private.Enabled = true
	private.Target = "127.0.0.1:18081"
	private.Network.TargetCIDR = "127.0.0.1/32"
	bridge := Spec{Name: "bridge", Listen: "127.0.0.1:18081", Target: "127.0.0.1:16666", Enabled: true}
	g.state.Services = []Spec{bridge}
	if _, e := g.Preview(p, private); e == nil || e.Error() != "network_management_port_reserved" {
		t.Fatal("private ingress chained into management", e)
	}
	g.state.Services = []Spec{private}
	if _, e := g.Preview(p, bridge); e == nil || e.Error() != "network_management_port_reserved" {
		t.Fatal("later bridge opened private management route", e)
	}
}
func TestPrivateNetworkFailedAttemptConsumesApprovalButRetainsReceipt(t *testing.T) {
	g, p, _ := accessGateway(t)
	defer g.Close()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	address := l.Addr().String()
	l.Close() // deterministically refused preflight, no private bind
	s := privateSpec()
	s.Enabled = true
	s.Target = address
	s.Network.TargetCIDR = "127.0.0.1/32"
	plan, e := g.Preview(p, s)
	if e != nil {
		t.Fatal(e)
	}
	first, e := g.Execute(p, plan.ID, "private-fail-once")
	if e != nil || first.Status != "failed" {
		t.Fatal(first, e)
	}
	receipt, e := g.Execute(p, plan.ID, "private-fail-once")
	if e != nil || receipt.ID != first.ID {
		t.Fatal("same-key receipt", e)
	}
	if _, e = g.Execute(p, plan.ID, "private-fail-again"); e == nil || e.Error() != "approval_consumed" {
		t.Fatal("approval reused for contact", e)
	}
}
func TestPrivateNetworkUnknownIntentNeverContactsTargetAndSurvivesRestart(t *testing.T) {
	for _, after := range []bool{false, true} {
		t.Run(map[bool]string{false: "before-save", true: "after-save"}[after], func(t *testing.T) {
			g, p, _ := accessGateway(t)
			l, e := net.Listen("tcp4", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer l.Close()
			var contacts atomic.Int32
			go func() {
				for {
					c, e := l.Accept()
					if e != nil {
						return
					}
					contacts.Add(1)
					c.Close()
				}
			}()
			s := privateSpec()
			s.Enabled = true
			s.Target = l.Addr().String()
			s.Network.TargetCIDR = "127.0.0.1/32"
			plan, e := g.Preview(p, s)
			if e != nil {
				t.Fatal(e)
			}
			g.writer = &failingWriter{path: g.path, at: 1, after: after}
			if _, e = g.Execute(p, plan.ID, "private-unknown"); e == nil || e.Error() != "outcome_unknown" {
				t.Fatal(e)
			}
			if contacts.Load() != 0 || !g.state.WriteBlocked || len(g.forwards) != 0 {
				t.Fatal("uncertain intent performed network action")
			}
			if _, e := g.Execute(p, plan.ID, "private-unknown"); e == nil || e.Error() != "unauthorized" {
				t.Fatal("enrolled write fence accepted old authority", e)
			}
			path := g.path
			g.Close()
			fresh, e := Open(path)
			if e != nil {
				t.Fatal(e)
			}
			defer fresh.Close()
			if len(fresh.forwards) != 0 || contacts.Load() != 0 {
				t.Fatal("restarted unapproved network action")
			}
			reauthenticated, e := fresh.AuthenticateIdentity("fixture-owner", "synthetic persistent identity fixture", "private-after-restart")
			if e != nil {
				t.Fatal(e)
			}
			job, e := fresh.Execute(reauthenticated, plan.ID, "private-unknown")
			if after {
				if e != nil || job.Status != "unknown" {
					t.Fatal("durable unknown receipt lost", e)
				}
			} else if e == nil || e.Error() != "plan_missing" {
				t.Fatal("non-durable intent replayed", e)
			}
			if contacts.Load() != 0 {
				t.Fatal("receipt retrieval dialed target")
			}
		})
	}
}
func TestPrivateNetworkValidationRetainsLoopbackDefaults(t *testing.T) {
	s := privateSpec()
	if e := validate(s); e != nil {
		t.Fatal(e)
	}
	s.Network = nil
	if validate(s) == nil {
		t.Fatal("private endpoint admitted without policy")
	}
	for _, change := range []func(*Spec){func(s *Spec) { s.Listen = "0.0.0.0:18080" }, func(s *Spec) { s.Listen = "8.8.8.8:18080" }, func(s *Spec) { s.Target = "169.254.169.254:19090" }, func(s *Spec) { s.Target = "upstream:19090" }, func(s *Spec) { s.Target = "10.77.0.3:019090" }, func(s *Spec) { s.Network.SourceCIDRs = []string{"0.0.0.0/0"} }, func(s *Spec) { s.Network.SourceCIDRs = []string{"10.77.0.1/24"} }, func(s *Spec) { s.Network.SourceCIDRs = []string{"10.77.0.0/24", "10.77.0.0/24"} }, func(s *Spec) { s.Network.TargetCIDR = "10.78.0.0/24" }, func(s *Spec) { s.Network.HTTPAuthority = "127.0.0.1:18080" }, func(s *Spec) { s.Kind = "static"; s.Target = ""; s.Site = "fixture" }, func(s *Spec) { s.Network.Mode = "allow-all" }} {
		bad := privateSpec()
		change(&bad)
		if validate(bad) == nil {
			t.Fatal("invalid private policy", bad)
		}
	}
	s = privateSpec()
	s.Kind = "http"
	s.Network.HTTPAuthority = "127.0.0.1:18080"
	if validate(s) != nil {
		t.Fatal("explicit business authority rejected")
	}
	s.Network.HTTPAuthority = "127.0.0.1:16666"
	if validate(s) == nil {
		t.Fatal("different host port")
	}
}
func TestPrivateNetworkOwnerAndPreviewNeverContactTarget(t *testing.T) {
	bootstrap := openTest(t)
	if _, e := bootstrap.Preview(owner, privateSpec()); e == nil {
		t.Fatal("bootstrap expanded networking")
	}
	g, p, _ := accessGateway(t)
	defer g.Close()
	s := privateSpec()
	s.Enabled = true
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	var contacts atomic.Int32
	go func() {
		for {
			c, e := listener.Accept()
			if e != nil {
				return
			}
			contacts.Add(1)
			c.Close()
		}
	}()
	s.Target = listener.Addr().String()
	s.Network.TargetCIDR = "127.0.0.1/32"
	plan, e := g.Preview(p, s)
	if e != nil {
		t.Fatal(e)
	}
	if contacts.Load() != 0 || len(g.forwards) != 0 {
		t.Fatal("preview contacted target or opened listener")
	}
	s.Network.SourceCIDRs[0] = "10.78.0.0/24"
	plan.After.Network.SourceCIDRs[0] = "10.79.0.0/24"
	stored := g.plans[plan.ID]
	if stored.After.Network.SourceCIDRs[0] != "10.77.0.0/24" {
		t.Fatal("approval policy alias")
	}
	if e = g.Cancel(p, plan.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = g.Execute(p, plan.ID, "private-cancel"); e == nil {
		t.Fatal("cancel executed")
	}
	if contacts.Load() != 0 {
		t.Fatal("cancel dialed")
	}
}
func TestPrivateNetworkManagementPortAndSourcePredicate(t *testing.T) {
	s := privateSpec()
	if e := validateManagementPort(s, 16666); e != nil {
		t.Fatal(e)
	}
	s.Target = "10.77.0.3:16666"
	if validateManagementPort(s, 16666) == nil {
		t.Fatal("management alias target")
	}
	s = privateSpec()
	s.Listen = "10.77.0.2:16666"
	if validateManagementPort(s, 16666) == nil {
		t.Fatal("management business listener")
	}
	s = privateSpec()
	allow := sourceAdmission(s)
	if !allow(&net.TCPAddr{IP: net.ParseIP("10.77.0.7"), Port: 50000}) || allow(&net.TCPAddr{IP: net.ParseIP("10.78.0.7"), Port: 50000}) || allow(&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 50000}) {
		t.Fatal("source ACL ignored")
	}
	s.Network.SourceCIDRs[0] = "10.78.0.0/24"
	if !allow(&net.TCPAddr{IP: net.ParseIP("10.77.0.7"), Port: 50000}) {
		t.Fatal("source ACL captured mutable slice")
	}
}
func TestPrivateNetworkChangedRuntimeNeedsDisableAndStartupPortIsBound(t *testing.T) {
	g, p, _ := accessGateway(t)
	defer g.Close()
	s := privateSpec()
	g.state.Services = []Spec{s}
	g.state.Services[0].Enabled = true
	if _, e := g.Preview(p, s); e != nil {
		t.Fatal("disable must remain possible", e)
	}
	changed := privateSpec()
	changed.Enabled = true
	changed.Target = "10.77.0.4:19090"
	if _, e := g.Preview(p, changed); e == nil || e.Error() != "network_change_requires_stop" {
		t.Fatal("live retarget", e)
	}
	g.state.Services[0].Enabled = false
	plan, e := g.Preview(p, privateSpec())
	if e != nil {
		t.Fatal(e)
	}
	g.now = func() time.Time { return plan.Expires }
	if _, e = g.Execute(p, plan.ID, "expired-private"); e == nil {
		t.Fatal("expired executed")
	}
	path := g.path
	if e = save(path, g.state); e != nil {
		t.Fatal(e)
	}
	g.Close()
	if reopened, e := OpenWithOptions(path, OpenOptions{ManagementPort: 19090}); e == nil {
		reopened.Close()
		t.Fatal("changed management port restored unsafe target")
	}
	if _, e = OpenWithOptions(filepath.Join(t.TempDir(), "uncreated.json"), OpenOptions{ManagementPort: 80}); e == nil {
		t.Fatal("invalid trusted port")
	}
}
